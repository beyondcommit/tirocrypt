use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use reqwest::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
    AUTHORIZATION, CONTENT_TYPE, ORIGIN,
};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use vault_api::grpc::GrpcVaultService;
use vault_api::proto::vault_service_client::VaultServiceClient;
use vault_api::proto::vault_service_server::VaultServiceServer;
use vault_api::proto::{
    self, Action as ProtoAction, BatchDecryptItem as ProtoBatchDecryptItem,
    BatchEncryptItem as ProtoBatchEncryptItem, BatchRewrapItem as ProtoBatchRewrapItem,
    CipherAlgorithm as ProtoCipherAlgorithm, Effect as ProtoEffect,
};
use vault_api::rate_limit::{RateLimitConfig, RateLimiter};
use vault_api::rest::{build_router, RestConfig};
use vault_auth::{CompositeAuthenticator, TokenAuthenticator};
use vault_core::{
    AuditEvent, AuditPage, AuditQuery, AuditSink, Authenticator, ChainStatus, CoreError,
    RootKeyWrapper, SecretBytes, SystemClock, WrappedKeyBlob,
};
use vault_crypto::{decode_hex_32, wrap_imported_dek, AutoSeal, CipherRegistry, ShamirSeal};
use vault_service::{ServiceConfig, VaultService};
use vault_storage::InMemoryStorage;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::metadata::MetadataValue;
use tonic::transport::Server as TonicServer;
use tonic::{Code, Request};

/// Simple in-memory queryable `AuditSink` for E2E tests.
#[derive(Default)]
struct InMemoryAuditSink {
    events: RwLock<Vec<AuditEvent>>,
}

#[async_trait]
impl AuditSink for InMemoryAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        self.events.write().await.push(event.clone());
        Ok(())
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        let events = self.events.read().await;
        let last = events
            .iter()
            .rev()
            .find(|e| e.node_id == node_id && e.chain_status == ChainStatus::Signed);
        let Some(event) = last else {
            return Ok(None);
        };
        let hash = decode_hex_32(&event.event_hash)?;
        Ok(Some((event.seq, hash)))
    }

    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
        let events = self.events.read().await;
        let filtered: Vec<AuditEvent> = events
            .iter()
            .filter(|e| q.namespace_id.is_none_or(|ns| e.namespace_id == Some(ns)))
            .filter(|e| q.action.as_deref().is_none_or(|a| e.action == a))
            .filter(|e| {
                q.key_spec
                    .as_deref()
                    .is_none_or(|k| e.resource_key_spec.as_deref() == Some(k))
            })
            .cloned()
            .collect();
        let total = filtered.len() as u64;
        let start = q.offset as usize;
        let limit = q.limit as usize;
        let page = if start >= filtered.len() {
            Vec::new()
        } else {
            filtered.into_iter().skip(start).take(limit).collect()
        };
        Ok(AuditPage {
            events: page,
            total,
            offset: q.offset,
            limit: q.limit,
        })
    }
}

fn build_stack() -> (Arc<VaultService>, Arc<dyn Authenticator>) {
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(ShamirSeal::new_uninitialized());
    let ciphers = Arc::new(CipherRegistry::new_default());
    let audit_sink = Arc::new(InMemoryAuditSink::default());
    let clock = Arc::new(SystemClock);
    let config = ServiceConfig {
        enable_scheduler: false,
        ..ServiceConfig::default()
    };

    let service = Arc::new(VaultService::new(
        config,
        storage.clone(),
        seal.clone(),
        ciphers,
        audit_sink,
        clock.clone(),
    ));
    let token_auth = Arc::new(TokenAuthenticator::new(storage, seal, clock));
    let auth: Arc<dyn Authenticator> = Arc::new(CompositeAuthenticator::new(vec![token_auth]));
    (service, auth)
}

async fn spawn_rest(
    service: Arc<VaultService>,
    auth: Arc<dyn Authenticator>,
    config: RestConfig,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let router = build_router(service, auth, config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_grpc(
    service: Arc<VaultService>,
    auth: Arc<dyn Authenticator>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_grpc_with_rate_limiter(
        service,
        auth,
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
    )
    .await
}

async fn spawn_grpc_with_rate_limiter(
    service: Arc<VaultService>,
    auth: Arc<dyn Authenticator>,
    rate_limiter: Arc<RateLimiter>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let grpc_svc = GrpcVaultService::with_rate_limiter(service, auth, rate_limiter);
    let handle = tokio::spawn(async move {
        TonicServer::builder()
            .add_service(VaultServiceServer::new(grpc_svc))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    (addr, handle)
}

fn with_bearer<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    let val = MetadataValue::try_from(format!("Bearer {token}")).unwrap();
    req.metadata_mut().insert("authorization", val);
    req
}

#[tokio::test]
async fn rest_full_lifecycle_malformed_ciphertext_and_cors() {
    let (service, auth) = build_stack();
    let allowed_origin = "https://admin.vault.local";
    let (addr, handle) = spawn_rest(
        service,
        auth,
        RestConfig {
            cors_allowed_origins: vec![allowed_origin.into()],
            max_body_bytes: 1024 * 1024,
            max_concurrency: 64,
            ..RestConfig::default()
        },
    )
    .await;
    let base = format!("http://{addr}");
    let client = Client::new();

    // Uninitialized health check -> 503
    let health = client.get(format!("{base}/v1/sys/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::SERVICE_UNAVAILABLE);

    // CORS preflight: allowed origin succeeds
    let preflight_ok = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/v1/namespaces/payments/keys/card/encrypt"),
        )
        .header(ORIGIN, allowed_origin)
        .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "authorization,content-type")
        .send()
        .await
        .unwrap();
    assert_eq!(
        preflight_ok
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some(allowed_origin)
    );

    // CORS preflight: unlisted origin is rejected (no Allow-Origin header)
    let preflight_bad = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/v1/namespaces/payments/keys/card/encrypt"),
        )
        .header(ORIGIN, "https://evil.example.com")
        .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "authorization,content-type")
        .send()
        .await
        .unwrap();
    assert!(preflight_bad
        .headers()
        .get(ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // Init 3/5
    let init_resp: Value = client
        .post(format!("{base}/v1/sys/init"))
        .json(&json!({ "threshold": 3, "shares": 5 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let shares = init_resp["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 5);
    let bootstrap_token = init_resp["bootstrap_token"].as_str().unwrap().to_string();

    // Unseal with 3 of 5 shares
    for (idx, share) in shares.iter().take(3).enumerate() {
        let resp: Value = client
            .post(format!("{base}/v1/sys/unseal"))
            .json(&json!({ "share": share }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["sealed"], idx < 2);
    }

    // Health -> 200
    let health = client.get(format!("{base}/v1/sys/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Seal status -> Unsealed
    let status: Value = client
        .get(format!("{base}/v1/sys/seal-status"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["state"], "Unsealed");
    assert_eq!(status["threshold"], 3);
    assert_eq!(status["shares"], 5);

    // Audit pubkey -> 200 with 32-byte key
    let pubkey_resp: Value = client
        .get(format!("{base}/v1/sys/audit-pubkey"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pk_bytes = STANDARD
        .decode(pubkey_resp["public_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(pk_bytes.len(), 32);

    // Missing auth on control plane -> 401
    let unauth = client
        .post(format!("{base}/v1/namespaces"))
        .json(&json!({ "name": "payments" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Create namespace
    let ns_resp: Value = client
        .post(format!("{base}/v1/namespaces"))
        .bearer_auth(&bootstrap_token)
        .json(&json!({ "name": "payments" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ns_resp["name"], "payments");

    // Create key spec
    let key_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys"))
        .bearer_auth(&bootstrap_token)
        .json(&json!({
            "name": "card-vault",
            "algorithm": "HkdfAes256Gcm",
            "require_aad": false
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(key_resp["current_version"], 1);

    // Create scoped policy & token
    let policy_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/policies"))
        .bearer_auth(&bootstrap_token)
        .json(&json!({
            "name": "app-crypto",
            "rules": [{
                "effect": "Allow",
                "key_spec_pattern": "card-*",
                "actions": [
                    "Encrypt",
                    "Decrypt",
                    "Rewrap",
                    "GenerateDataKey",
                    "DecryptDataKey"
                ]
            }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let policy_id = policy_resp["id"].as_str().unwrap();

    let token_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/tokens"))
        .bearer_auth(&bootstrap_token)
        .json(&json!({
            "name": "checkout-svc",
            "policy_ids": [policy_id],
            "ttl_secs": 3600
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let app_token = token_resp["token"].as_str().unwrap().to_string();

    let identity = format!("{base}/v1/auth/self");
    let response = client.get(&identity).bearer_auth(&app_token).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["auth_method"], "ScopedToken");
    assert!(!body.to_string().contains(&app_token));
    assert_eq!(client.get(identity).send().await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // Scoped token cannot perform admin ops -> 403
    let forbidden = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/rotate"))
        .bearer_auth(&app_token)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Encrypt with app token
    let plaintext = b"pan=4111-1111-1111-1111";
    let aad = b"tenant=acme";
    let pt_b64 = STANDARD.encode(plaintext);
    let aad_b64 = STANDARD.encode(aad);
    let enc_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/encrypt"))
        .bearer_auth(&app_token)
        .json(&json!({ "plaintext": pt_b64, "aad": aad_b64 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ct_v1 = enc_resp["ciphertext"].as_str().unwrap().to_string();
    assert!(ct_v1.starts_with(vault_core::brand::CIPHERTEXT_PREFIX));
    assert_eq!(enc_resp["key_version"], 1);

    // Malformed REST ciphertext returns HTTP 400 without panicking
    let bad_ct = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/decrypt"))
        .bearer_auth(&app_token)
        .json(&json!({ "ciphertext": "tc:v1:!!!bad!!!", "aad": aad_b64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), StatusCode::BAD_REQUEST);
    let bad_body = bad_ct.text().await.unwrap();
    assert!(!bad_body.contains("!!!bad!!!"));

    // Decrypt v1
    let dec_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/decrypt"))
        .bearer_auth(&app_token)
        .json(&json!({ "ciphertext": ct_v1, "aad": aad_b64, "key_version": 1 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        STANDARD.decode(dec_resp["plaintext"].as_str().unwrap()).unwrap(),
        plaintext
    );
    assert_eq!(dec_resp["key_version"], 1);

    // Rotate key spec -> version 2
    let rotated: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/rotate"))
        .bearer_auth(&bootstrap_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rotated["current_version"], 2);

    // Rewrap v1 ciphertext -> v2
    let rewrap_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/rewrap"))
        .bearer_auth(&app_token)
        .json(&json!({ "ciphertext": ct_v1, "aad": aad_b64 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ct_v2 = rewrap_resp["ciphertext"].as_str().unwrap().to_string();
    assert!(ct_v2.starts_with(vault_core::brand::CIPHERTEXT_PREFIX));
    assert_eq!(rewrap_resp["key_version"], 2);

    // Decrypt rewrapped v2
    let dec_v2: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/decrypt"))
        .bearer_auth(&app_token)
        .json(&json!({ "ciphertext": ct_v2, "aad": aad_b64 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        STANDARD.decode(dec_v2["plaintext"].as_str().unwrap()).unwrap(),
        plaintext
    );
    assert_eq!(dec_v2["key_version"], 2);

    // Batch encrypt -> batch decrypt (with 1 malformed item) -> batch rewrap
    let batch_enc: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/batch-encrypt"))
        .bearer_auth(&app_token)
        .json(&json!({
            "items": [
                { "plaintext": STANDARD.encode(b"alpha"), "aad": aad_b64 },
                { "plaintext": STANDARD.encode(b"beta") }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let bct0 = batch_enc["results"][0]["ok"]["ciphertext"].as_str().unwrap();
    let bct1 = batch_enc["results"][1]["ok"]["ciphertext"].as_str().unwrap();

    let batch_dec: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/batch-decrypt"))
        .bearer_auth(&app_token)
        .json(&json!({
            "items": [
                { "ciphertext": bct0, "aad": aad_b64 },
                { "ciphertext": "tc:v1:!!!bad!!!" },
                { "ciphertext": bct1 }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        STANDARD
            .decode(batch_dec["results"][0]["ok"]["plaintext"].as_str().unwrap())
            .unwrap(),
        b"alpha"
    );
    assert_eq!(batch_dec["results"][1]["error"]["code"], "INVALID_INPUT");
    assert_eq!(
        STANDARD
            .decode(batch_dec["results"][2]["ok"]["plaintext"].as_str().unwrap())
            .unwrap(),
        b"beta"
    );

    let batch_rewrap: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/batch-rewrap"))
        .bearer_auth(&app_token)
        .json(&json!({
            "items": [
                { "ciphertext": ct_v1, "aad": aad_b64 },
                { "ciphertext": bct1 }
            ]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch_rewrap["results"][0]["ok"]["key_version"], 2);
    assert_eq!(batch_rewrap["results"][1]["ok"]["key_version"], 2);

    // Generate data key & decrypt data key
    let dk_resp: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/datakey"))
        .bearer_auth(&app_token)
        .json(&json!({ "aad": aad_b64 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dk_plain = STANDARD
        .decode(dk_resp["plaintext_key"].as_str().unwrap())
        .unwrap();
    let dk_wrapped = dk_resp["wrapped_key"].as_str().unwrap();
    assert_eq!(dk_plain.len(), 32);
    assert!(dk_wrapped.starts_with(vault_core::brand::CIPHERTEXT_PREFIX));

    let dk_dec: Value = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/datakey/decrypt"))
        .bearer_auth(&app_token)
        .json(&json!({ "wrapped_key": dk_wrapped, "aad": aad_b64 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        STANDARD
            .decode(dk_dec["plaintext_key"].as_str().unwrap())
            .unwrap(),
        dk_plain
    );

    // Query audit events
    let audit_page: Value = client
        .get(format!("{base}/v1/namespaces/payments/audit?limit=50"))
        .bearer_auth(&bootstrap_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit_page["total"].as_u64().unwrap() >= 10);

    // Seal node
    let seal_resp: Value = client
        .post(format!("{base}/v1/sys/seal"))
        .header(AUTHORIZATION, format!("Bearer {bootstrap_token}"))
        .header(CONTENT_TYPE, "application/json")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seal_resp["sealed"], true);

    // Health is now 503
    let sealed_health = client.get(format!("{base}/v1/sys/health")).send().await.unwrap();
    assert_eq!(sealed_health.status(), StatusCode::SERVICE_UNAVAILABLE);

    handle.abort();
}

#[tokio::test]
async fn grpc_full_lifecycle() {
    let (service, auth) = build_stack();
    let (addr, handle) = spawn_grpc(service, auth).await;
    let endpoint = format!("http://{addr}");
    let mut client = VaultServiceClient::connect(endpoint).await.unwrap();

    // Uninitialized health
    let health = client
        .health(proto::HealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!health.initialized);
    assert!(health.sealed);

    // Init 3/5
    let init = client
        .init(proto::InitRequest {
            threshold: 3,
            shares: 5,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(init.shares.len(), 5);
    let bootstrap_token = init.bootstrap_token;

    // Unseal 3/5
    for (idx, share) in init.shares.iter().take(3).enumerate() {
        let resp = client
            .unseal(proto::UnsealRequest {
                share: share.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.sealed, idx < 2);
    }

    // Health -> unsealed
    let health = client
        .health(proto::HealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(health.initialized);
    assert!(!health.sealed);
    assert_eq!(health.status, "ok");

    // Audit pubkey
    let pubkey = client
        .audit_pubkey(proto::AuditPubkeyRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pubkey.public_key.len(), 32);

    // Unauthenticated create namespace -> UNAUTHENTICATED
    let err = client
        .create_namespace(proto::CreateNamespaceRequest {
            name: "payments".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    // Create namespace
    let ns = client
        .create_namespace(with_bearer(
            proto::CreateNamespaceRequest {
                name: "payments".into(),
            },
            &bootstrap_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ns.name, "payments");

    // Create key spec
    let spec = client
        .create_key_spec(with_bearer(
            proto::CreateKeySpecRequest {
                namespace: "payments".into(),
                name: "card-vault".into(),
                algorithm: ProtoCipherAlgorithm::HkdfAes256Gcm as i32,
                ff1_format: None,
                allowed_ops: None,
                require_aad: false,
                max_payload_bytes: None,
                rotation_policy: None,
            },
            &bootstrap_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(spec.current_version, 1);

    // Create policy & scoped token
    let policy = client
        .create_policy(with_bearer(
            proto::CreatePolicyRequest {
                namespace: "payments".into(),
                name: "app-crypto".into(),
                rules: vec![proto::PolicyRule {
                    effect: ProtoEffect::Allow as i32,
                    key_spec_pattern: "card-*".into(),
                    actions: vec![
                        ProtoAction::Encrypt as i32,
                        ProtoAction::Decrypt as i32,
                        ProtoAction::Rewrap as i32,
                        ProtoAction::GenerateDataKey as i32,
                        ProtoAction::DecryptDataKey as i32,
                    ],
                    algorithms: Vec::new(),
                }],
            },
            &bootstrap_token,
        ))
        .await
        .unwrap()
        .into_inner();

    let token_resp = client
        .create_token(with_bearer(
            proto::CreateTokenRequest {
                namespace: "payments".into(),
                name: "checkout-svc".into(),
                policy_ids: vec![policy.id],
                ttl_secs: 3600,
            },
            &bootstrap_token,
        ))
        .await
        .unwrap()
        .into_inner();
    let app_token = token_resp.token;

    // Scoped token denied rotate -> PERMISSION_DENIED
    let err = client
        .rotate_key_spec(with_bearer(
            proto::RotateKeySpecRequest {
                namespace: "payments".into(),
                name: "card-vault".into(),
            },
            &app_token,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    let ff1 = client
        .create_key_spec(with_bearer(
            proto::CreateKeySpecRequest {
                namespace: "payments".into(),
                name: "card-token".into(),
                algorithm: ProtoCipherAlgorithm::FpeFf1 as i32,
                ff1_format: Some("pan".into()),
                ..Default::default()
            },
            &bootstrap_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(ff1.require_aad);
    assert_eq!(ff1.ff1_format.as_deref(), Some("pan"));
    let request = proto::EncryptRequest {
        namespace: "payments".into(),
        key_spec: ff1.name,
        plaintext: b"4111111111111111".to_vec(),
        aad: Some(b"tenant01".to_vec()),
    };
    let token = client
        .encrypt(with_bearer(request.clone(), &app_token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(token.ciphertext.len(), 16);
    assert!(token.ciphertext.iter().all(u8::is_ascii_digit));
    let mut recover = proto::DecryptRequest {
        namespace: request.namespace,
        key_spec: request.key_spec,
        ciphertext: token.ciphertext,
        aad: request.aad,
        key_version: None,
    };
    assert!(client.decrypt(with_bearer(recover.clone(), &app_token)).await.is_err());
    recover.key_version = Some(token.key_version);
    let recovered = client.decrypt(with_bearer(recover, &app_token)).await.unwrap().into_inner();
    assert_eq!(recovered.plaintext, request.plaintext);

    // Encrypt / Decrypt raw binary bytes
    let plaintext = b"grpc-secret-payload".to_vec();
    let aad = b"grpc-aad".to_vec();
    let enc = client
        .encrypt(with_bearer(
            proto::EncryptRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                plaintext: plaintext.clone(),
                aad: Some(aad.clone()),
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(enc.key_version, 1);

    let dec = client
        .decrypt(with_bearer(
            proto::DecryptRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                ciphertext: enc.ciphertext.clone(),
                aad: Some(aad.clone()),
                key_version: Some(1),
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(dec.plaintext, plaintext);
    assert_eq!(dec.key_version, 1);

    // Rotate -> v2
    let rotated = client
        .rotate_key_spec(with_bearer(
            proto::RotateKeySpecRequest {
                namespace: "payments".into(),
                name: "card-vault".into(),
            },
            &bootstrap_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rotated.current_version, 2);

    // Rewrap v1 -> v2
    let rewrapped = client
        .rewrap(with_bearer(
            proto::RewrapRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                ciphertext: enc.ciphertext.clone(),
                aad: Some(aad.clone()),
                key_version: Some(1),
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rewrapped.key_version, 2);

    // Batch encrypt / decrypt / rewrap
    let batch_enc = client
        .batch_encrypt(with_bearer(
            proto::BatchEncryptRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                items: vec![
                    ProtoBatchEncryptItem {
                        plaintext: b"one".to_vec(),
                        aad: Some(aad.clone()),
                    },
                    ProtoBatchEncryptItem {
                        plaintext: b"two".to_vec(),
                        aad: None,
                    },
                ],
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    let ct0 = match &batch_enc.results[0].result {
        Some(proto::batch_encrypt_result::Result::Ok(r)) => r.ciphertext.clone(),
        other => panic!("expected ok, got {other:?}"),
    };
    let ct1 = match &batch_enc.results[1].result {
        Some(proto::batch_encrypt_result::Result::Ok(r)) => r.ciphertext.clone(),
        other => panic!("expected ok, got {other:?}"),
    };

    let batch_dec = client
        .batch_decrypt(with_bearer(
            proto::BatchDecryptRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                items: vec![
                    ProtoBatchDecryptItem {
                        ciphertext: ct0.clone(),
                        aad: Some(aad.clone()),
                        key_version: None,
                    },
                    ProtoBatchDecryptItem {
                        ciphertext: b"corrupt".to_vec(),
                        aad: None,
                        key_version: None,
                    },
                    ProtoBatchDecryptItem {
                        ciphertext: ct1.clone(),
                        aad: None,
                        key_version: Some(2),
                    },
                ],
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    match &batch_dec.results[0].result {
        Some(proto::batch_decrypt_result::Result::Ok(r)) => assert_eq!(r.plaintext, b"one"),
        other => panic!("expected ok, got {other:?}"),
    }
    match &batch_dec.results[1].result {
        Some(proto::batch_decrypt_result::Result::Error(e)) => assert_eq!(e.code, "INVALID_INPUT"),
        other => panic!("expected error, got {other:?}"),
    }
    match &batch_dec.results[2].result {
        Some(proto::batch_decrypt_result::Result::Ok(r)) => assert_eq!(r.plaintext, b"two"),
        other => panic!("expected ok, got {other:?}"),
    }

    let batch_rewrap = client
        .batch_rewrap(with_bearer(
            proto::BatchRewrapRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                items: vec![ProtoBatchRewrapItem {
                    ciphertext: enc.ciphertext,
                    aad: Some(aad.clone()),
                    key_version: None,
                }],
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    match &batch_rewrap.results[0].result {
        Some(proto::batch_rewrap_result::Result::Ok(r)) => assert_eq!(r.key_version, 2),
        other => panic!("expected ok, got {other:?}"),
    }

    // Generate & decrypt data key
    let dk = client
        .generate_data_key(with_bearer(
            proto::GenerateDataKeyRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                key_bits: Some(256),
                aad: Some(aad.clone()),
                return_plaintext: None,
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    let plain_dk = dk.plaintext_key.expect("default return_plaintext is true");
    assert_eq!(plain_dk.len(), 32);

    let dk_dec = client
        .decrypt_data_key(with_bearer(
            proto::DecryptDataKeyRequest {
                namespace: "payments".into(),
                key_spec: "card-vault".into(),
                wrapped_key: dk.wrapped_key,
                aad: Some(aad),
                key_version: None,
            },
            &app_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(dk_dec.plaintext_key, plain_dk);

    // Seal
    let sealed = client
        .seal(with_bearer(proto::SealRequest {}, &bootstrap_token))
        .await
        .unwrap()
        .into_inner();
    assert!(sealed.sealed);

    let health = client
        .health(proto::HealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(health.sealed);

    handle.abort();
}

#[tokio::test]
async fn rest_probes_metrics_rekey_day2_extractors_auth_audit_and_rate_limit() {
    let (service, auth) = build_stack();
    let (addr, handle) = spawn_rest(
        service.clone(),
        auth.clone(),
        RestConfig {
            trusted_proxies: vault_api::TrustedProxies::parse(&["127.0.0.1/32".into()]).unwrap(),
            metrics_enabled: true,
            ..RestConfig::default()
        },
    )
    .await;
    let base = format!("http://{addr}");
    let client = Client::new();

    // Also spawn a default router to confirm /metrics is disabled by default.
    let (default_addr, default_handle) =
        spawn_rest(service.clone(), auth.clone(), RestConfig::default()).await;
    let default_metrics = client
        .get(format!("http://{default_addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(default_metrics.status(), StatusCode::NOT_FOUND);
    default_handle.abort();

    // Uninitialized: live -> 200, ready -> 503.
    let live = client
        .get(format!("{base}/v1/sys/health/live"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    let live_body: Value = live.json().await.unwrap();
    assert_eq!(live_body["status"], "alive");

    let ready = client
        .get(format!("{base}/v1/sys/health/ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Malformed JSON and malformed UUID path param return structured JSON INVALID_INPUT (400).
    let bad_json = client
        .post(format!("{base}/v1/sys/init"))
        .header(CONTENT_TYPE, "application/json")
        .body("{not-valid-json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    let bad_json_body: Value = bad_json.json().await.unwrap();
    assert_eq!(bad_json_body["error"]["code"], "INVALID_INPUT");

    // Init 2/3 -> verify SealMetadataBody exposes generation and hides canary/wrapped_rk.
    let init_resp: Value = client
        .post(format!("{base}/v1/sys/init"))
        .json(&json!({ "threshold": 2, "shares": 3 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init_resp["metadata"]["generation"], 1);
    assert!(init_resp["metadata"].get("canary_ciphertext").is_none());
    assert!(init_resp["metadata"].get("canary_nonce").is_none());
    assert!(init_resp["metadata"].get("wrapped_rk").is_none());
    assert!(init_resp["metadata"].get("wrapped_rk_nonce").is_none());
    let shares: Vec<String> = init_resp["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let admin_token = init_resp["bootstrap_token"].as_str().unwrap().to_string();

    // Sealed: live -> 200, ready -> 503.
    let ready_sealed = client
        .get(format!("{base}/v1/sys/health/ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_sealed.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Unseal 1 of 2 -> verify progress & generation in seal-status.
    client
        .post(format!("{base}/v1/sys/unseal"))
        .json(&json!({ "share": shares[0] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let partial_status: Value = client
        .get(format!("{base}/v1/sys/seal-status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(partial_status["progress"], 1);
    assert_eq!(partial_status["generation"], 1);

    // Unseal 2 of 2 -> ready becomes 200.
    client
        .post(format!("{base}/v1/sys/unseal"))
        .json(&json!({ "share": shares[1] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let ready_ok = client
        .get(format!("{base}/v1/sys/health/ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_ok.status(), StatusCode::OK);

    // Malformed UUID path param returns structured JSON INVALID_INPUT (400).
    let bad_uuid = client
        .delete(format!("{base}/v1/namespaces/default/tokens/not-a-uuid"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_uuid.status(), StatusCode::BAD_REQUEST);
    let bad_uuid_body: Value = bad_uuid.json().await.unwrap();
    assert_eq!(bad_uuid_body["error"]["code"], "INVALID_INPUT");

    // Failed auth with invalid token emits auth.failed audit event without leaking token.
    let secret_bad_tok = "tok_should_never_appear_in_audit_or_metrics";
    let unauth = client
        .get(format!("{base}/v1/namespaces"))
        .header("x-forwarded-for", "192.0.2.9, 198.51.100.1")
        .bearer_auth(secret_bad_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Create namespaces, keys, policies, bindings, tokens for Day-2 & pagination tests.
    for ns in ["alpha", "beta", "gamma"] {
        client
            .post(format!("{base}/v1/namespaces"))
            .bearer_auth(&admin_token)
            .json(&json!({ "name": ns }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // Pagination on list_namespaces: 4 total (default, alpha, beta, gamma).
    let ns_page: Value = client
        .get(format!("{base}/v1/namespaces?offset=0&limit=2"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ns_page["items"].as_array().unwrap().len(), 2);
    assert_eq!(ns_page["total"], 4);
    assert_eq!(ns_page["next_offset"], 2);

    // Keys + rotate + list_key_versions + pagination.
    for k in ["k1", "k2", "k3"] {
        client
            .post(format!("{base}/v1/namespaces/alpha/keys"))
            .bearer_auth(&admin_token)
            .json(&json!({ "name": k, "algorithm": "HkdfAes256Gcm" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    client
        .post(format!("{base}/v1/namespaces/alpha/keys/k1/rotate"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let key_page: Value = client
        .get(format!("{base}/v1/namespaces/alpha/keys?offset=1&limit=2"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(key_page["items"].as_array().unwrap().len(), 2);
    assert_eq!(key_page["total"], 3);
    assert!(key_page["next_offset"].is_null());

    let versions: Value = client
        .get(format!("{base}/v1/namespaces/alpha/keys/k1/versions"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ver_arr = versions.as_array().unwrap();
    assert_eq!(ver_arr.len(), 2);
    assert!(ver_arr[0].get("wrapped_dek").is_none());

    // Policies: create, update (PUT), bind, list_policy_bindings, list_policies pagination.
    let p1: Value = client
        .post(format!("{base}/v1/namespaces/alpha/policies"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "p1",
            "rules": [{ "effect": "Allow", "key_spec_pattern": "k1", "actions": ["Encrypt"] }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let p1_id = p1["id"].as_str().unwrap().to_string();
    client
        .post(format!("{base}/v1/namespaces/alpha/policies"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "p2",
            "rules": [{ "effect": "Allow", "key_spec_pattern": "k2", "actions": ["Decrypt"] }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let updated_p1: Value = client
        .put(format!("{base}/v1/namespaces/alpha/policies/p1"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "rules": [{ "effect": "Allow", "key_spec_pattern": "k*", "actions": ["Encrypt", "Decrypt"] }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_p1["rules"][0]["key_spec_pattern"], "k*");

    client
        .post(format!("{base}/v1/namespaces/alpha/policies/p1/bindings"))
        .bearer_auth(&admin_token)
        .json(&json!({ "subject_type": "Principal", "subject_id": "svc:billing" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let bindings: Value = client
        .get(format!("{base}/v1/namespaces/alpha/policies/p1/bindings"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bindings.as_array().unwrap().len(), 1);
    assert_eq!(bindings[0]["subject_id"], "svc:billing");

    let pol_page: Value = client
        .get(format!("{base}/v1/namespaces/alpha/policies?offset=0&limit=1"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pol_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(pol_page["total"], 2);
    assert_eq!(pol_page["next_offset"], 1);

    // Tokens pagination.
    for t in ["t1", "t2"] {
        client
            .post(format!("{base}/v1/namespaces/alpha/tokens"))
            .bearer_auth(&admin_token)
            .json(&json!({ "name": t, "policy_ids": [p1_id], "ttl_secs": 300 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    let tok_page: Value = client
        .get(format!("{base}/v1/namespaces/alpha/tokens?offset=0&limit=1"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tok_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(tok_page["total"], 2);
    assert_eq!(tok_page["next_offset"], 1);

    // Rekey cancel flow.
    let _rekey_c: Value = client
        .post(format!("{base}/v1/sys/rekey/init"))
        .bearer_auth(&admin_token)
        .json(&json!({ "new_shares": 3, "new_threshold": 2 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let rekey_stat: Value = client
        .get(format!("{base}/v1/sys/rekey/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rekey_stat["active"], true);
    let cancelled: Value = client
        .delete(format!("{base}/v1/sys/rekey"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cancelled["active"], false);

    // Full rekey flow -> generation advances from 1 to 2 and new shares unseal cleanly.
    let rekey_init: Value = client
        .post(format!("{base}/v1/sys/rekey/init"))
        .bearer_auth(&admin_token)
        .json(&json!({ "new_shares": 4, "new_threshold": 2 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce = rekey_init["nonce"].as_str().unwrap().to_string();

    let upd1: Value = client
        .post(format!("{base}/v1/sys/rekey/update"))
        .json(&json!({ "nonce": nonce, "share": shares[0] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd1["complete"], false);
    assert_eq!(upd1["status"]["progress"], 1);
    assert!(upd1.get("audit_warning").is_some());

    let upd2: Value = client
        .post(format!("{base}/v1/sys/rekey/update"))
        .json(&json!({ "nonce": nonce, "share": shares[1] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd2["complete"], true);
    assert_eq!(upd2["status"]["generation"], 2);
    assert!(upd2.get("audit_warning").is_some());
    let new_shares = upd2["shares"].as_array().unwrap();
    assert_eq!(new_shares.len(), 4);

    // Seal and unseal using the NEW shares.
    client
        .post(format!("{base}/v1/sys/seal"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let ready_after_seal = client
        .get(format!("{base}/v1/sys/health/ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_after_seal.status(), StatusCode::SERVICE_UNAVAILABLE);
    for share in new_shares.iter().take(2) {
        client
            .post(format!("{base}/v1/sys/unseal"))
            .json(&json!({ "share": share }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    let post_rekey_status: Value = client
        .get(format!("{base}/v1/sys/seal-status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post_rekey_status["state"], "Unsealed");
    assert_eq!(post_rekey_status["generation"], 2);

    // Verify /metrics content-type, counters, and absence of sensitive strings.
    let metrics_resp = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        metrics_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let metrics_text = metrics_resp.text().await.unwrap();
    assert!(metrics_text.contains("tirocrypt_seal_state{state=\"unsealed\"} 1"));
    assert!(metrics_text.contains("tirocrypt_requests_total{op=\"rekey_update\",outcome=\"ok\"}"));
    assert!(metrics_text.contains("tirocrypt_auth_failures_total{method=\"token\"} 1"));
    assert!(!metrics_text.contains(secret_bad_tok));
    assert!(!metrics_text.contains(&admin_token));
    assert!(!metrics_text.contains("/v1/namespaces/alpha"));

    // Verify auth.failed audit event via gRPC cluster-wide audit query.
    let (grpc_addr, grpc_handle) = spawn_grpc(service.clone(), auth.clone()).await;
    let mut grpc_client = VaultServiceClient::connect(format!("http://{grpc_addr}"))
        .await
        .unwrap();
    let audit_page = grpc_client
        .query_audit(with_bearer(
            proto::QueryAuditRequest {
                namespace: None,
                action: Some("auth.failed".into()),
                key_spec: None,
                from: None,
                to: None,
                offset: 0,
                limit: 10,
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(audit_page.total, 1);
    assert_eq!(audit_page.events[0].client_addr.as_deref(), Some("198.51.100.1"));
    assert_eq!(audit_page.events[0].action, "auth.failed");
    assert_eq!(audit_page.events[0].error_code.as_deref(), Some("UNAUTHENTICATED"));
    grpc_handle.abort();

    // Rate limiting over REST: strict unseal tier returns 429 + Retry-After, probes stay 200.
    let (rl_addr, rl_handle) = spawn_rest(
        service.clone(),
        auth.clone(),
        RestConfig {
            trusted_proxies: vault_api::TrustedProxies::parse(&["127.0.0.1/32".into()]).unwrap(),
            metrics_enabled: true,
            rate_limit: RateLimitConfig {
                enabled: true,
                requests_per_sec: 1,
                burst: 2,
                unseal_requests_per_sec: 1,
                unseal_burst: 1,
                max_tracked_ips: 16,
            },
            ..RestConfig::default()
        },
    )
    .await;
    let rl_base = format!("http://{rl_addr}");
    let _ = client
        .post(format!("{rl_base}/v1/sys/unseal"))
        .json(&json!({ "share": "AAAA" }))
        .send()
        .await
        .unwrap();
    let limited = client
        .post(format!("{rl_base}/v1/sys/unseal"))
        .json(&json!({ "share": "AAAA" }))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().get("retry-after").is_some());
    let limited_body: Value = limited.json().await.unwrap();
    assert_eq!(limited_body["error"]["code"], "RATE_LIMITED");

    let other_client = client
        .post(format!("{rl_base}/v1/sys/unseal"))
        .header("x-forwarded-for", "192.0.2.42")
        .json(&json!({ "share": "AAAA" }))
        .send()
        .await
        .unwrap();
    assert_ne!(other_client.status(), StatusCode::TOO_MANY_REQUESTS);

    // Probes stay exempt from rate limiting.
    let rl_live = client
        .get(format!("{rl_base}/v1/sys/health/live"))
        .send()
        .await
        .unwrap();
    assert_eq!(rl_live.status(), StatusCode::OK);

    // Rate limit metric recorded.
    let rl_metrics = client
        .get(format!("{rl_base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(rl_metrics.contains("tirocrypt_rate_limited_total{tier=\"unseal\"} 1"));

    rl_handle.abort();
    handle.abort();
}

#[tokio::test]
async fn grpc_rekey_day2_pagination_auth_audit_and_rate_limit() {
    let (service, auth) = build_stack();
    let (addr, handle) = spawn_grpc(service.clone(), auth.clone()).await;
    let mut client = VaultServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // Init & unseal.
    let init = client
        .init(proto::InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(init.metadata.as_ref().unwrap().generation, 1);
    let admin_token = init.bootstrap_token;
    let shares = init.shares;

    let u1 = client
        .unseal(proto::UnsealRequest {
            share: shares[0].clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(u1.sealed);
    let st = client
        .seal_status(proto::SealStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.progress, 1);
    assert_eq!(st.generation, 1);

    let u2 = client
        .unseal(proto::UnsealRequest {
            share: shares[1].clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!u2.sealed);

    // Failed auth on gRPC records auth.failed audit event.
    let bad_err = client
        .list_namespaces(with_bearer(
            proto::ListNamespacesRequest {
                offset: None,
                limit: None,
            },
            "tok_invalid_grpc_token",
        ))
        .await
        .unwrap_err();
    assert_eq!(bad_err.code(), Code::Unauthenticated);

    // Create namespaces & check pagination.
    for ns in ["ns1", "ns2", "ns3"] {
        client
            .create_namespace(with_bearer(
                proto::CreateNamespaceRequest { name: ns.into() },
                &admin_token,
            ))
            .await
            .unwrap();
    }
    let ns_page = client
        .list_namespaces(with_bearer(
            proto::ListNamespacesRequest {
                offset: Some(0),
                limit: Some(2),
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ns_page.namespaces.len(), 2);
    assert_eq!(ns_page.total, 4);
    assert_eq!(ns_page.next_offset, Some(2));

    // Create key, rotate, list_key_versions, list_key_specs pagination.
    for k in ["k1", "k2"] {
        client
            .create_key_spec(with_bearer(
                proto::CreateKeySpecRequest {
                    namespace: "ns1".into(),
                    name: k.into(),
                    algorithm: ProtoCipherAlgorithm::HkdfAes256Gcm as i32,
                    ff1_format: None,
                    allowed_ops: None,
                    require_aad: false,
                    max_payload_bytes: None,
                    rotation_policy: None,
                },
                &admin_token,
            ))
            .await
            .unwrap();
    }
    client
        .rotate_key_spec(with_bearer(
            proto::RotateKeySpecRequest {
                namespace: "ns1".into(),
                name: "k1".into(),
            },
            &admin_token,
        ))
        .await
        .unwrap();
    let versions = client
        .list_key_versions(with_bearer(
            proto::ListKeyVersionsRequest {
                namespace: "ns1".into(),
                name: "k1".into(),
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(versions.versions.len(), 2);
    let key_page = client
        .list_key_specs(with_bearer(
            proto::ListKeySpecsRequest {
                namespace: "ns1".into(),
                offset: Some(0),
                limit: Some(1),
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(key_page.key_specs.len(), 1);
    assert_eq!(key_page.total, 2);
    assert_eq!(key_page.next_offset, Some(1));

    // Policy update, bind, list_policy_bindings, list_policies pagination.
    let policy = client
        .create_policy(with_bearer(
            proto::CreatePolicyRequest {
                namespace: "ns1".into(),
                name: "pol".into(),
                rules: vec![proto::PolicyRule {
                    effect: ProtoEffect::Allow as i32,
                    key_spec_pattern: "k1".into(),
                    actions: vec![ProtoAction::Encrypt as i32],
                    algorithms: Vec::new(),
                }],
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    let updated = client
        .update_policy(with_bearer(
            proto::UpdatePolicyRequest {
                namespace: "ns1".into(),
                name: "pol".into(),
                rules: vec![proto::PolicyRule {
                    effect: ProtoEffect::Allow as i32,
                    key_spec_pattern: "k*".into(),
                    actions: vec![ProtoAction::Encrypt as i32, ProtoAction::Decrypt as i32],
                    algorithms: Vec::new(),
                }],
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(updated.rules[0].key_spec_pattern, "k*");

    client
        .bind_policy(with_bearer(
            proto::BindPolicyRequest {
                namespace: "ns1".into(),
                policy_name: "pol".into(),
                subject_type: proto::SubjectType::Principal as i32,
                subject_id: "svc:grpc-app".into(),
            },
            &admin_token,
        ))
        .await
        .unwrap();
    let bindings = client
        .list_policy_bindings(with_bearer(
            proto::ListPolicyBindingsRequest {
                namespace: "ns1".into(),
                policy_name: "pol".into(),
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bindings.bindings.len(), 1);
    assert_eq!(bindings.bindings[0].subject_id, "svc:grpc-app");

    let pol_page = client
        .list_policies(with_bearer(
            proto::ListPoliciesRequest {
                namespace: "ns1".into(),
                offset: Some(0),
                limit: Some(1),
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pol_page.policies.len(), 1);
    assert_eq!(pol_page.total, 1);
    assert_eq!(pol_page.next_offset, None);

    // Tokens pagination.
    for name in ["gt1", "gt2"] {
        client
            .create_token(with_bearer(
                proto::CreateTokenRequest {
                    namespace: "ns1".into(),
                    name: name.into(),
                    policy_ids: vec![policy.id.clone()],
                    ttl_secs: 300,
                },
                &admin_token,
            ))
            .await
            .unwrap();
    }
    let tok_page = client
        .list_tokens(with_bearer(
            proto::ListTokensRequest {
                namespace: "ns1".into(),
                offset: Some(1),
                limit: Some(1),
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tok_page.tokens.len(), 1);
    assert_eq!(tok_page.total, 2);
    assert_eq!(tok_page.next_offset, None);

    // Rekey cancel + full rekey flow over gRPC.
    client
        .rekey_init(with_bearer(
            proto::RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
            &admin_token,
        ))
        .await
        .unwrap();
    let active = client
        .rekey_status(proto::RekeyStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(active.active);
    let cancelled = client
        .rekey_cancel(with_bearer(proto::RekeyCancelRequest {}, &admin_token))
        .await
        .unwrap()
        .into_inner();
    assert!(!cancelled.active);

    let rekey_init = client
        .rekey_init(with_bearer(
            proto::RekeyInitRequest {
                new_shares: 3,
                new_threshold: 2,
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    let r1 = client
        .rekey_update(proto::RekeyUpdateRequest {
            nonce: rekey_init.nonce.clone(),
            share: shares[0].clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r1.complete);
    let r2 = client
        .rekey_update(proto::RekeyUpdateRequest {
            nonce: rekey_init.nonce,
            share: shares[1].clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r2.complete);
    assert_eq!(r2.status.unwrap().generation, 2);
    assert_eq!(r2.shares.len(), 3);
    assert!(r2.audit_warning.is_none());

    // Verify auth.failed audit event recorded.
    let audit_page = client
        .query_audit(with_bearer(
            proto::QueryAuditRequest {
                namespace: None,
                action: Some("auth.failed".into()),
                key_spec: None,
                from: None,
                to: None,
                offset: 0,
                limit: 10,
            },
            &admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(audit_page.total, 1);

    handle.abort();

    // gRPC rate limiting on Unseal tier returns RESOURCE_EXHAUSTED.
    let (rl_addr, rl_handle) = spawn_grpc_with_rate_limiter(
        service,
        auth,
        Arc::new(RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_sec: 10,
            burst: 10,
            unseal_requests_per_sec: 1,
            unseal_burst: 1,
            max_tracked_ips: 16,
        })),
    )
    .await;
    let mut rl_client = VaultServiceClient::connect(format!("http://{rl_addr}"))
        .await
        .unwrap();
    let _ = rl_client
        .unseal(proto::UnsealRequest {
            share: vec![1, 2, 3],
        })
        .await;
    let err = rl_client
        .unseal(proto::UnsealRequest {
            share: vec![1, 2, 3],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    rl_handle.abort();
}

struct WrappedEntry {
    key_id: String,
    aad: Vec<u8>,
    plaintext: SecretBytes,
}

struct MockAutoSealWrapper {
    seal_type: &'static str,
    key_id: String,
    offline: std::sync::atomic::AtomicBool,
    next_id: std::sync::atomic::AtomicU64,
    entries: std::sync::Mutex<std::collections::HashMap<Vec<u8>, WrappedEntry>>,
}

impl MockAutoSealWrapper {
    fn new(seal_type: &'static str, key_id: &str) -> Self {
        Self {
            seal_type,
            key_id: key_id.to_string(),
            offline: std::sync::atomic::AtomicBool::new(false),
            next_id: std::sync::atomic::AtomicU64::new(1),
            entries: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn set_offline(&self, offline: bool) {
        self.offline.store(offline, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait]
impl RootKeyWrapper for MockAutoSealWrapper {
    fn seal_type(&self) -> &'static str {
        self.seal_type
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn wrap(&self, plaintext: &SecretBytes, aad: &[u8]) -> Result<WrappedKeyBlob, CoreError> {
        if self.offline.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CoreError::SealUnavailable("mock wrapper offline".into()));
        }
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ct = id.to_be_bytes().to_vec();
        self.entries.lock().unwrap().insert(
            ct.clone(),
            WrappedEntry {
                key_id: self.key_id.clone(),
                aad: aad.to_vec(),
                plaintext: plaintext.clone(),
            },
        );
        Ok(WrappedKeyBlob {
            seal_type: self.seal_type.to_string(),
            key_id: self.key_id.clone(),
            mechanism: "mock-wrap".to_string(),
            ciphertext: ct,
        })
    }

    async fn unwrap(&self, blob: &WrappedKeyBlob, aad: &[u8]) -> Result<SecretBytes, CoreError> {
        if self.offline.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CoreError::SealUnavailable("mock wrapper offline".into()));
        }
        if blob.seal_type != self.seal_type {
            return Err(CoreError::CryptoError("seal_type mismatch".into()));
        }
        let entries = self.entries.lock().unwrap();
        let Some(entry) = entries.get(&blob.ciphertext) else {
            return Err(CoreError::CryptoError("unknown wrapped blob".into()));
        };
        if entry.key_id != blob.key_id || entry.aad.as_slice() != aad {
            return Err(CoreError::CryptoError("aad or key_id mismatch".into()));
        }
        Ok(entry.plaintext.clone())
    }
}

fn build_auto_seal_stack(
    wrapper: Arc<MockAutoSealWrapper>,
) -> (Arc<VaultService>, Arc<dyn Authenticator>) {
    let storage = Arc::new(InMemoryStorage::new());
    let seal = Arc::new(AutoSeal::new_uninitialized(Some(wrapper)));
    let ciphers = Arc::new(CipherRegistry::new_default());
    let audit_sink = Arc::new(InMemoryAuditSink::default());
    let clock = Arc::new(SystemClock);
    let config = ServiceConfig {
        enable_scheduler: false,
        ..ServiceConfig::default()
    };

    let service = Arc::new(VaultService::new(
        config,
        storage.clone(),
        seal.clone(),
        ciphers,
        audit_sink,
        clock.clone(),
    ));
    let token_auth = Arc::new(TokenAuthenticator::new(storage, seal, clock));
    let auth: Arc<dyn Authenticator> = Arc::new(CompositeAuthenticator::new(vec![token_auth]));
    (service, auth)
}

#[tokio::test]
async fn rest_auto_unseal_recovery_and_seal_migration() {
    let wrapper = Arc::new(MockAutoSealWrapper::new("http_kms", "kms-key-1"));
    let (service, auth) = build_auto_seal_stack(wrapper.clone());
    let (addr, handle) = spawn_rest(
        service.clone(),
        auth.clone(),
        RestConfig {
            rate_limit: RateLimitConfig {
                unseal_requests_per_sec: 100,
                unseal_burst: 100,
                ..RateLimitConfig::default()
            },
            ..RestConfig::default()
        },
    )
    .await;
    let base = format!("http://{addr}");
    let client = Client::new();

    // Init 2-of-3 automatically unseals.
    let init_resp: Value = client
        .post(format!("{base}/v1/sys/init"))
        .json(&json!({ "threshold": 2, "shares": 3 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(init_resp["auto_unseal_warning"].is_null());
    assert_eq!(init_resp["metadata"]["seal_type"], "http_kms");
    let shares: Vec<String> = init_resp["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let token = init_resp["bootstrap_token"].as_str().unwrap().to_string();

    let status: Value = client
        .get(format!("{base}/v1/sys/seal-status"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["state"], "Unsealed");
    assert_eq!(status["seal_type"], "http_kms");
    assert_eq!(status["auto_unseal_enabled"], true);
    assert_eq!(status["generation"], 1);

    // Create a key and encrypt data to verify continuity across migrations.
    client
        .post(format!("{base}/v1/namespaces/default/keys"))
        .bearer_auth(&token)
        .json(&json!({ "name": "app-key", "algorithm": "HkdfAes256Gcm" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let enc: Value = client
        .post(format!("{base}/v1/namespaces/default/keys/app-key/encrypt"))
        .bearer_auth(&token)
        .json(&json!({ "plaintext": STANDARD.encode(b"auto-unseal-data") }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ciphertext = enc["ciphertext"].as_str().unwrap().to_string();

    // Emergency seal stays Sealed.
    client
        .post(format!("{base}/v1/sys/seal"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let sealed_status: Value = client
        .get(format!("{base}/v1/sys/seal-status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sealed_status["state"], "Sealed");

    // Manual auto-unseal retry (unauthenticated) unseals back to Unsealed.
    let retry_ok: Value = client
        .post(format!("{base}/v1/sys/unseal/auto"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(retry_ok["state"], "Unsealed");
    assert_eq!(retry_ok["auto_unseal_enabled"], true);

    // Wrapper outage fails closed on POST /v1/sys/unseal/auto.
    client
        .post(format!("{base}/v1/sys/seal"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wrapper.set_offline(true);
    let retry_fail = client
        .post(format!("{base}/v1/sys/unseal/auto"))
        .send()
        .await
        .unwrap();
    assert_eq!(retry_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
    let still_sealed: Value = client
        .get(format!("{base}/v1/sys/seal-status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_sealed["state"], "Sealed");

    // Shamir recovery shares unseal even while wrapper is offline.
    for (idx, share) in shares.iter().take(2).enumerate() {
        let unseal: Value = client
            .post(format!("{base}/v1/sys/unseal"))
            .json(&json!({ "share": share }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unseal["sealed"], idx == 0);
    }

    // Bring wrapper back online and validate migrate auth / input checks.
    wrapper.set_offline(false);
    let unauth_migrate = client
        .post(format!("{base}/v1/sys/seal/migrate"))
        .json(&json!({ "target": "shamir", "shares": &shares[..2] }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_migrate.status(), StatusCode::UNAUTHORIZED);

    let bad_target = client
        .post(format!("{base}/v1/sys/seal/migrate"))
        .bearer_auth(&token)
        .json(&json!({ "target": "bogus", "shares": &shares[..2] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_target.status(), StatusCode::BAD_REQUEST);

    // Migrate auto -> shamir.
    let migrated_shamir: Value = client
        .post(format!("{base}/v1/sys/seal/migrate"))
        .bearer_auth(&token)
        .json(&json!({ "target": "shamir", "shares": &shares[..2] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(migrated_shamir["seal_type"], "shamir");
    assert_eq!(migrated_shamir["auto_unseal_enabled"], false);
    assert_eq!(migrated_shamir["generation"], 2);

    // Ciphertext decrypts cleanly after migration.
    let dec: Value = client
        .post(format!("{base}/v1/namespaces/default/keys/app-key/decrypt"))
        .bearer_auth(&token)
        .json(&json!({ "ciphertext": ciphertext }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        STANDARD.decode(dec["plaintext"].as_str().unwrap()).unwrap(),
        b"auto-unseal-data"
    );

    // Seal while on shamir: auto-unseal returns 400, existing shares still unseal.
    client
        .post(format!("{base}/v1/sys/seal"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let auto_on_shamir = client
        .post(format!("{base}/v1/sys/unseal/auto"))
        .send()
        .await
        .unwrap();
    assert_eq!(auto_on_shamir.status(), StatusCode::BAD_REQUEST);
    for share in shares.iter().take(2) {
        client
            .post(format!("{base}/v1/sys/unseal"))
            .json(&json!({ "share": share }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // Migrate shamir -> auto (case-insensitive target accepted).
    let migrated_auto: Value = client
        .post(format!("{base}/v1/sys/seal/migrate"))
        .bearer_auth(&token)
        .json(&json!({ "target": "AUTO", "shares": &shares[..2] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(migrated_auto["seal_type"], "http_kms");
    assert_eq!(migrated_auto["auto_unseal_enabled"], true);
    assert_eq!(migrated_auto["generation"], 3);

    handle.abort();

    // Verify REST /v1/sys/unseal/auto and /v1/sys/seal/migrate enforce strict RateTier::Unseal limits.
    let (rl_addr, rl_handle) = spawn_rest(
        service,
        auth,
        RestConfig {
            rate_limit: RateLimitConfig {
                enabled: true,
                requests_per_sec: 10,
                burst: 10,
                unseal_requests_per_sec: 1,
                unseal_burst: 1,
                max_tracked_ips: 16,
            },
            ..RestConfig::default()
        },
    )
    .await;
    let rl_base = format!("http://{rl_addr}");
    let _ = client
        .post(format!("{rl_base}/v1/sys/unseal/auto"))
        .send()
        .await
        .unwrap();
    let rl_auto = client
        .post(format!("{rl_base}/v1/sys/unseal/auto"))
        .send()
        .await
        .unwrap();
    assert_eq!(rl_auto.status(), StatusCode::TOO_MANY_REQUESTS);
    let rl_migrate = client
        .post(format!("{rl_base}/v1/sys/seal/migrate"))
        .bearer_auth(&token)
        .json(&json!({ "target": "shamir", "shares": &shares[..2] }))
        .send()
        .await
        .unwrap();
    assert_eq!(rl_migrate.status(), StatusCode::TOO_MANY_REQUESTS);
    rl_handle.abort();
}

#[tokio::test]
async fn grpc_auto_unseal_recovery_and_seal_migration() {
    let wrapper = Arc::new(MockAutoSealWrapper::new("pkcs11_uds", "hsm-key-1"));
    let (service, auth) = build_auto_seal_stack(wrapper.clone());
    let (addr, handle) = spawn_grpc(service.clone(), auth.clone()).await;
    let mut client = VaultServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // Init 2-of-3 automatically unseals.
    let init_resp = client
        .init(proto::InitRequest {
            threshold: 2,
            shares: 3,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(init_resp.auto_unseal_warning.is_none());
    assert_eq!(init_resp.metadata.unwrap().seal_type, "pkcs11_uds");
    let token = init_resp.bootstrap_token;
    let shares = init_resp.shares;

    let status = client
        .seal_status(proto::SealStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.state, proto::SealState::Unsealed as i32);
    assert!(status.auto_unseal_enabled);
    assert_eq!(status.seal_type, "pkcs11_uds");

    // Seal stays Sealed, AutoUnseal restores Unsealed.
    client
        .seal(with_bearer(proto::SealRequest {}, &token))
        .await
        .unwrap();
    let sealed_status = client
        .seal_status(proto::SealStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(sealed_status.state, proto::SealState::Sealed as i32);

    let unsealed = client
        .auto_unseal(proto::AutoUnsealRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(unsealed.state, proto::SealState::Unsealed as i32);
    assert!(unsealed.auto_unseal_enabled);

    // Outage fails closed; Shamir recovery shares unseal while wrapper is offline.
    client
        .seal(with_bearer(proto::SealRequest {}, &token))
        .await
        .unwrap();
    wrapper.set_offline(true);
    let err = client
        .auto_unseal(proto::AutoUnsealRequest {})
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    for share in shares.iter().take(2) {
        client
            .unseal(proto::UnsealRequest {
                share: share.clone(),
            })
            .await
            .unwrap();
    }

    // Bring wrapper back online; check auth and validation on MigrateSeal.
    wrapper.set_offline(false);
    let unauth_err = client
        .migrate_seal(proto::MigrateSealRequest {
            target: "shamir".into(),
            shares: shares[..2].to_vec(),
        })
        .await
        .unwrap_err();
    assert_eq!(unauth_err.code(), Code::Unauthenticated);

    let bad_target = client
        .migrate_seal(with_bearer(
            proto::MigrateSealRequest {
                target: "invalid".into(),
                shares: shares[..2].to_vec(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(bad_target.code(), Code::InvalidArgument);

    let migrated_shamir = client
        .migrate_seal(with_bearer(
            proto::MigrateSealRequest {
                target: "shamir".into(),
                shares: shares[..2].to_vec(),
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(migrated_shamir.seal_type, "shamir");
    assert!(!migrated_shamir.auto_unseal_enabled);
    assert_eq!(migrated_shamir.generation, 2);

    let migrated_auto = client
        .migrate_seal(with_bearer(
            proto::MigrateSealRequest {
                target: "auto".into(),
                shares: shares[..2].to_vec(),
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(migrated_auto.seal_type, "pkcs11_uds");
    assert!(migrated_auto.auto_unseal_enabled);
    assert_eq!(migrated_auto.generation, 3);

    handle.abort();

    // Verify AutoUnseal and MigrateSeal enforce strict RateTier::Unseal rate limits.
    let (rl_addr, rl_handle) = spawn_grpc_with_rate_limiter(
        service,
        auth,
        Arc::new(RateLimiter::new(RateLimitConfig {
            enabled: true,
            requests_per_sec: 10,
            burst: 10,
            unseal_requests_per_sec: 1,
            unseal_burst: 1,
            max_tracked_ips: 16,
        })),
    )
    .await;
    let mut rl_client = VaultServiceClient::connect(format!("http://{rl_addr}"))
        .await
        .unwrap();
    let _ = rl_client.auto_unseal(proto::AutoUnsealRequest {}).await;
    let err = rl_client
        .auto_unseal(proto::AutoUnsealRequest {})
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    let err = rl_client
        .migrate_seal(with_bearer(
            proto::MigrateSealRequest {
                target: "shamir".into(),
                shares: shares[..2].to_vec(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    rl_handle.abort();
}

#[tokio::test]
async fn transit_compat_encrypt_decrypt_datakey_and_rotate() {
    let (service, auth) = build_stack();
    let (addr, handle) = spawn_rest(
        service,
        auth,
        RestConfig {
            transit_namespace: Some("transit".into()),
            ..RestConfig::default()
        },
    )
    .await;
    let base = format!("http://{addr}");
    let client = Client::new();

    let init_resp: Value = client
        .post(format!("{base}/v1/sys/init"))
        .json(&json!({ "threshold": 1, "shares": 1 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = init_resp["bootstrap_token"].as_str().unwrap().to_string();
    let share = init_resp["shares"][0].clone();
    client
        .post(format!("{base}/v1/sys/unseal"))
        .json(&json!({ "share": share }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Native namespace backing the Transit mount.
    client
        .post(format!("{base}/v1/namespaces"))
        .bearer_auth(&token)
        .json(&json!({ "name": "transit" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Transit: create key.
    let created: Value = client
        .post(format!("{base}/v1/transit/keys/app"))
        .bearer_auth(&token)
        .json(&json!({ "type": "aes256-gcm96" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["data"]["name"], "app");
    assert_eq!(created["data"]["latest_version"], 1);

    // Transit: encrypt -> vault:v1: prefix, decrypt round-trips.
    let plaintext_b64 = STANDARD.encode(b"transit-secret");
    let enc: Value = client
        .post(format!("{base}/v1/transit/encrypt/app"))
        .bearer_auth(&token)
        .json(&json!({ "plaintext": plaintext_b64 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let vault_ct = enc["data"]["ciphertext"].as_str().unwrap().to_string();
    assert!(vault_ct.starts_with("vault:v1:"), "got {vault_ct}");

    let dec: Value = client
        .post(format!("{base}/v1/transit/decrypt/app"))
        .bearer_auth(&token)
        .json(&json!({ "ciphertext": vault_ct }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dec["data"]["plaintext"], plaintext_b64);

    // Native ciphertexts are rejected by the Transit decrypt endpoint.
    let bad = client
        .post(format!("{base}/v1/transit/decrypt/app"))
        .bearer_auth(&token)
        .json(&json!({ "ciphertext": "tc:v1:AAAA" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // Transit: datakey returns plaintext + wrapped ciphertext.
    let dk: Value = client
        .post(format!("{base}/v1/transit/datakey/plaintext/app"))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(dk["data"]["ciphertext"].as_str().unwrap().starts_with("vault:v1:"));
    assert_eq!(
        STANDARD.decode(dk["data"]["plaintext"].as_str().unwrap()).unwrap().len(),
        32
    );

    // Transit: rotate bumps latest_version; old ciphertext still decrypts.
    let rot: Value = client
        .post(format!("{base}/v1/transit/keys/app/rotate"))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rot["data"]["latest_version"], 2);
    let dec2: Value = client
        .post(format!("{base}/v1/transit/decrypt/app"))
        .bearer_auth(&token)
        .json(&json!({ "ciphertext": vault_ct, "key_version": 1 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dec2["data"]["plaintext"], plaintext_b64);

    handle.abort();
}

#[tokio::test]
async fn policy_validate_dry_run_rest_and_grpc_does_not_persist() {
    let (service, auth) = build_stack();
    let (addr, handle) = spawn_rest(
        service.clone(),
        auth.clone(),
        RestConfig::default(),
    )
    .await;
    let (grpc_addr, grpc_handle) = spawn_grpc(service, auth).await;
    let base = format!("http://{addr}");
    let client = Client::new();

    let init_resp: Value = client
        .post(format!("{base}/v1/sys/init"))
        .json(&json!({ "threshold": 1, "shares": 1 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = init_resp["bootstrap_token"].as_str().unwrap().to_string();
    client
        .post(format!("{base}/v1/sys/unseal"))
        .json(&json!({ "share": init_resp["shares"][0] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let rules = json!([{
        "effect": "Allow",
        "key_spec_pattern": "app-*",
        "actions": ["Encrypt", "Decrypt"]
    }]);
    let valid: Value = client
        .post(format!("{base}/v1/namespaces/default/policies/validate"))
        .bearer_auth(&token)
        .json(&json!({ "name": "candidate", "rules": rules }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(valid["valid"], true);
    assert_eq!(valid["name"], "candidate");
    assert_eq!(valid["rule_count"], 1);

    let missing = client
        .get(format!("{base}/v1/namespaces/default/policies/candidate"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let invalid = client
        .post(format!("{base}/v1/namespaces/default/policies/validate"))
        .bearer_auth(&token)
        .json(&json!({
            "rules": [{
                "effect": "Allow",
                "key_spec_pattern": "app-*-bad",
                "actions": ["Encrypt"]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let mut grpc = VaultServiceClient::connect(format!("http://{grpc_addr}"))
        .await
        .unwrap();
    let grpc_valid = grpc
        .validate_policy(with_bearer(
            proto::ValidatePolicyRequest {
                namespace: "default".into(),
                name: Some("grpc-candidate".into()),
                rules: vec![proto::PolicyRule {
                    effect: ProtoEffect::Allow as i32,
                    key_spec_pattern: "app-*".into(),
                    actions: vec![ProtoAction::Encrypt as i32],
                    algorithms: Vec::new(),
                }],
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(grpc_valid.valid);
    assert_eq!(grpc_valid.name.as_deref(), Some("grpc-candidate"));
    assert_eq!(grpc_valid.rule_count, 1);

    let missing_grpc = client
        .get(format!("{base}/v1/namespaces/default/policies/grpc-candidate"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_grpc.status(), StatusCode::NOT_FOUND);

    grpc_handle.abort();
    handle.abort();
}

#[tokio::test]
async fn rest_byok_import_lifecycle() {
    let (service, auth) = build_stack();
    let (addr, handle) = spawn_rest(service, auth, RestConfig::default()).await;
    let base = format!("http://{addr}");
    let client = Client::new();

    let init_resp: Value = client
        .post(format!("{base}/v1/sys/init"))
        .json(&json!({ "threshold": 1, "shares": 1 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = init_resp["bootstrap_token"].as_str().unwrap().to_string();
    let share = init_resp["shares"][0].clone();
    client
        .post(format!("{base}/v1/sys/unseal"))
        .json(&json!({ "share": share }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .post(format!("{base}/v1/namespaces"))
        .bearer_auth(&token)
        .json(&json!({ "name": "app" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Issue an import token and wrap a known DEK under its key.
    let token_resp: Value = client
        .post(format!("{base}/v1/namespaces/app/keys/import-token"))
        .bearer_auth(&token)
        .json(&json!({ "name": "imported" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token_id = token_resp["token_id"].as_str().unwrap().to_string();
    let namespace_id =
        uuid::Uuid::parse_str(token_resp["namespace_id"].as_str().unwrap()).unwrap();
    let wrap_key = STANDARD
        .decode(token_resp["wrapping_key"].as_str().unwrap())
        .unwrap();
    let dek = [0x2au8; 32];
    let wrapped = wrap_imported_dek(
        &wrap_key,
        namespace_id,
        uuid::Uuid::parse_str(&token_id).unwrap(),
        &dek,
    )
    .unwrap();
    let import_body = json!({
        "name": "imported",
        "algorithm": "HkdfAes256Gcm",
        "token_id": token_id,
        "wrapped_dek": STANDARD.encode(&wrapped),
    });
    let spec: Value = client
        .post(format!("{base}/v1/namespaces/app/keys/import"))
        .bearer_auth(&token)
        .json(&import_body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(spec["name"], "imported");
    assert_eq!(spec["current_version"], 1);

    // The token is single-use: replaying the same import fails.
    let replay = client
        .post(format!("{base}/v1/namespaces/app/keys/import"))
        .bearer_auth(&token)
        .json(&import_body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

    // The imported key encrypts and decrypts.
    let enc: Value = client
        .post(format!("{base}/v1/namespaces/app/keys/imported/encrypt"))
        .bearer_auth(&token)
        .json(&json!({ "plaintext": STANDARD.encode(b"hello byok") }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dec: Value = client
        .post(format!("{base}/v1/namespaces/app/keys/imported/decrypt"))
        .bearer_auth(&token)
        .json(&json!({ "ciphertext": enc["ciphertext"] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        STANDARD.decode(dec["plaintext"].as_str().unwrap()).unwrap(),
        b"hello byok"
    );

    handle.abort();
}

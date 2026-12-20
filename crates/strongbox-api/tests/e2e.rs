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
use strongbox_api::grpc::StrongboxGrpcService;
use strongbox_api::proto::vault_service_client::VaultServiceClient;
use strongbox_api::proto::vault_service_server::VaultServiceServer;
use strongbox_api::proto::{
    self, Action as ProtoAction, BatchDecryptItem as ProtoBatchDecryptItem,
    BatchEncryptItem as ProtoBatchEncryptItem, BatchRewrapItem as ProtoBatchRewrapItem,
    CipherAlgorithm as ProtoCipherAlgorithm, Effect as ProtoEffect,
};
use strongbox_api::rest::{build_router, RestConfig};
use strongbox_auth::{CompositeAuthenticator, TokenAuthenticator};
use strongbox_core::{
    AuditEvent, AuditPage, AuditQuery, AuditSink, Authenticator, ChainStatus, CoreError,
    SystemClock,
};
use strongbox_crypto::{decode_hex_32, CipherRegistry, ShamirSeal};
use strongbox_service::{ServiceConfig, VaultService};
use strongbox_storage::InMemoryStorage;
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
        axum::serve(listener, router).await.unwrap();
    });
    (addr, handle)
}

async fn spawn_grpc(
    service: Arc<VaultService>,
    auth: Arc<dyn Authenticator>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let grpc_svc = StrongboxGrpcService::new(service, auth);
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
    let allowed_origin = "https://admin.strongbox.local";
    let (addr, handle) = spawn_rest(
        service,
        auth,
        RestConfig {
            cors_allowed_origins: vec![allowed_origin.into()],
            max_body_bytes: 1024 * 1024,
            max_concurrency: 64,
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
    assert!(ct_v1.starts_with("sbx:v1:"));
    assert_eq!(enc_resp["key_version"], 1);

    // Malformed REST ciphertext returns HTTP 400 without panicking
    let bad_ct = client
        .post(format!("{base}/v1/namespaces/payments/keys/card-vault/decrypt"))
        .bearer_auth(&app_token)
        .json(&json!({ "ciphertext": "sbx:v1:!!!bad!!!", "aad": aad_b64 }))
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
    assert!(ct_v2.starts_with("sbx:v1:"));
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
                { "ciphertext": "sbx:v1:!!!bad!!!" },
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
    assert!(dk_wrapped.starts_with("sbx:v1:"));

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

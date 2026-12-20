use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use vault_core::{
    AuthMethod, AuthRequest, Authenticator, Clock, CoreError, Principal, Seal, SecretBytes,
    StorageBackend,
};
use vault_crypto::kdf::{derive_token_hash_key, hash_token};
use zeroize::Zeroizing;

pub const TOKEN_PREFIX: &str = vault_core::brand::TOKEN_PREFIX;

/// Generates a random bearer token formatted as `<TOKEN_PREFIX><base64url_no_pad(32 random bytes)>`.
pub fn generate_token_string() -> SecretBytes {
    let mut random = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(random.as_mut());
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(*random));

    let mut buf = Vec::with_capacity(TOKEN_PREFIX.len() + encoded.len());
    buf.extend_from_slice(TOKEN_PREFIX.as_bytes());
    buf.extend_from_slice(encoded.as_bytes());
    SecretBytes::new(buf)
}

/// Uncached service-token authenticator backed by `StorageBackend`, `Seal`, and `Clock`.
pub struct TokenAuthenticator {
    storage: Arc<dyn StorageBackend>,
    seal: Arc<dyn Seal>,
    clock: Arc<dyn Clock>,
}

impl TokenAuthenticator {
    pub fn new(storage: Arc<dyn StorageBackend>, seal: Arc<dyn Seal>, clock: Arc<dyn Clock>) -> Self {
        Self {
            storage,
            seal,
            clock,
        }
    }
}

#[async_trait]
impl Authenticator for TokenAuthenticator {
    async fn authenticate(&self, req: &AuthRequest) -> Result<Option<Principal>, CoreError> {
        let Some(bearer) = &req.bearer_token else {
            return Ok(None);
        };
        if !bearer.as_bytes().starts_with(TOKEN_PREFIX.as_bytes()) {
            return Ok(None);
        }

        let Ok(raw_token) = std::str::from_utf8(bearer.as_bytes()) else {
            return Err(CoreError::Unauthenticated);
        };

        let root_key = self.seal.root_key().await?;
        let token_hash_key = derive_token_hash_key(&root_key)?;
        let hash = hash_token(&token_hash_key, raw_token)?;

        let Some(record) = self.storage.get_token_by_hash(&hash).await? else {
            return Err(CoreError::Unauthenticated);
        };
        if record.revoked_at.is_some() || record.expires_at <= self.clock.now() {
            return Err(CoreError::Unauthenticated);
        }

        let roles = record
            .policy_ids
            .iter()
            .map(|id| format!("policy:{id}"))
            .collect();

        Ok(Some(Principal {
            id: format!("token:{}", record.id),
            auth_method: AuthMethod::ScopedToken,
            namespace_scope: Some(record.namespace_id),
            allowed_namespaces: Vec::new(),
            roles,
            direct_policy_ids: record.policy_ids,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Duration, Utc};
    use std::sync::RwLock;
    use vault_core::{Namespace, SealInitConfig, ServiceTokenRecord};
    use vault_crypto::seal::ShamirSeal;
    use vault_storage::InMemoryStorage;
    use uuid::Uuid;

    struct FakeClock {
        now: RwLock<DateTime<Utc>>,
    }

    impl FakeClock {
        fn new(now: DateTime<Utc>) -> Self {
            Self {
                now: RwLock::new(now),
            }
        }

        fn advance(&self, delta: Duration) {
            let mut guard = self.now.write().unwrap();
            *guard += delta;
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> DateTime<Utc> {
            *self.now.read().unwrap()
        }
    }

    #[tokio::test]
    async fn token_auth_validates_live_rejects_expired_and_immediately_rejects_revoked() {
        let storage = Arc::new(InMemoryStorage::new());
        let seal = Arc::new(ShamirSeal::new_uninitialized());

        let start = DateTime::parse_from_rfc3339("2026-12-20T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = Arc::new(FakeClock::new(start));

        let raw_token = generate_token_string();
        let raw_str = std::str::from_utf8(raw_token.as_bytes()).unwrap();
        assert!(raw_str.starts_with(TOKEN_PREFIX));
        assert_eq!(raw_str.len(), TOKEN_PREFIX.len() + 43);

        let auth = TokenAuthenticator::new(storage.clone(), seal.clone(), clock.clone());
        let req = AuthRequest {
            bearer_token: Some(raw_token.clone()),
            ..Default::default()
        };

        // Uninitialized seal -> CoreError::Uninitialized
        assert_eq!(auth.authenticate(&req).await, Err(CoreError::Uninitialized));

        let init = seal
            .initialize(SealInitConfig {
                threshold: 2,
                shares: 3,
            })
            .await
            .unwrap();

        // Sealed check: before unsealing, a prefixed token request must fail with Sealed
        assert_eq!(auth.authenticate(&req).await, Err(CoreError::Sealed));

        let ns_id = Uuid::now_v7();
        storage
            .create_namespace(&Namespace {
                id: ns_id,
                name: "payments".into(),
                created_at: start,
                deleted_at: None,
            })
            .await
            .unwrap();

        // Unseal
        seal.submit_unseal_share(init.shares[0].clone()).await.unwrap();
        seal.submit_unseal_share(init.shares[1].clone()).await.unwrap();
        let rk = seal.root_key().await.unwrap();
        let token_hash_key = derive_token_hash_key(&rk).unwrap();
        let token_hash = hash_token(&token_hash_key, raw_str).unwrap();

        // Unknown token rejected
        assert_eq!(auth.authenticate(&req).await, Err(CoreError::Unauthenticated));

        let policy_id = Uuid::now_v7();
        let token_id = Uuid::now_v7();
        storage
            .create_token(&ServiceTokenRecord {
                id: token_id,
                namespace_id: ns_id,
                name: "ci-runner".into(),
                token_hash,
                policy_ids: vec![policy_id],
                created_by: "admin".into(),
                created_at: start,
                expires_at: start + Duration::seconds(300),
                revoked_at: None,
            })
            .await
            .unwrap();

        // Live token validates
        let principal = auth.authenticate(&req).await.unwrap().expect("principal");
        assert_eq!(principal.auth_method, AuthMethod::ScopedToken);
        assert_eq!(principal.namespace_scope, Some(ns_id));
        assert_eq!(principal.direct_policy_ids, vec![policy_id]);
        assert!(principal.roles.contains(&format!("policy:{policy_id}")));

        // Non-prefixed bearer returns Ok(None) so CompositeAuthenticator can try OIDC
        let jwt_req = AuthRequest {
            bearer_token: Some(SecretBytes::from_slice(b"eyJhbGciOiJSUzI1NiJ9.e30.sig")),
            ..Default::default()
        };
        assert_eq!(auth.authenticate(&jwt_req).await, Ok(None));

        // Revocation takes effect immediately (uncached)
        assert!(storage
            .revoke_token(ns_id, token_id, start + Duration::seconds(10))
            .await
            .unwrap());
        assert_eq!(auth.authenticate(&req).await, Err(CoreError::Unauthenticated));

        // Separate unrevoked token expires when clock passes expires_at
        let raw_token_2 = generate_token_string();
        let raw_str_2 = std::str::from_utf8(raw_token_2.as_bytes()).unwrap();
        let hash_2 = hash_token(&token_hash_key, raw_str_2).unwrap();
        storage
            .create_token(&ServiceTokenRecord {
                id: Uuid::now_v7(),
                namespace_id: ns_id,
                name: "ephemeral".into(),
                token_hash: hash_2,
                policy_ids: vec![policy_id],
                created_by: "admin".into(),
                created_at: start,
                expires_at: start + Duration::seconds(60),
                revoked_at: None,
            })
            .await
            .unwrap();

        let req_2 = AuthRequest {
            bearer_token: Some(raw_token_2),
            ..Default::default()
        };
        assert!(auth.authenticate(&req_2).await.unwrap().is_some());
        clock.advance(Duration::seconds(60));
        assert_eq!(
            auth.authenticate(&req_2).await,
            Err(CoreError::Unauthenticated)
        );
    }
}

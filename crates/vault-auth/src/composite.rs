use std::sync::Arc;

use async_trait::async_trait;
use vault_core::{AuthRequest, Authenticator, CoreError, Principal};

/// Chains multiple [`Authenticator`] implementations in priority order.
pub struct CompositeAuthenticator {
    auths: Vec<Arc<dyn Authenticator>>,
}

impl CompositeAuthenticator {
    pub fn new(auths: Vec<Arc<dyn Authenticator>>) -> Self {
        Self { auths }
    }
}

#[async_trait]
impl Authenticator for CompositeAuthenticator {
    async fn authenticate(&self, req: &AuthRequest) -> Result<Option<Principal>, CoreError> {
        for auth in &self.auths {
            if let Some(principal) = auth.authenticate(req).await? {
                return Ok(Some(principal));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtls::{MtlsAuthenticator, MtlsMatchType, MtlsRule};
    use crate::token::{generate_token_string, TokenAuthenticator};
    use time::{Duration, OffsetDateTime};
    use vault_core::{
        AuthMethod, Namespace, Seal, SealInitConfig, ServiceTokenRecord, StorageBackend,
        SystemClock,
    };
    use vault_crypto::kdf::{derive_token_hash_key, hash_token};
    use vault_crypto::seal::ShamirSeal;
    use vault_storage::InMemoryStorage;
    use uuid::Uuid;

    #[tokio::test]
    async fn composite_authenticator_routes_and_fails_closed() {
        let storage = Arc::new(InMemoryStorage::new());
        let seal = Arc::new(ShamirSeal::new_uninitialized());
        let init = seal
            .initialize(SealInitConfig {
                threshold: 2,
                shares: 3,
            })
            .await
            .unwrap();
        seal.submit_unseal_share(init.shares[0].clone()).await.unwrap();
        seal.submit_unseal_share(init.shares[1].clone()).await.unwrap();

        let now = OffsetDateTime::now_utc();
        let ns_id = Uuid::now_v7();
        storage
            .create_namespace(&Namespace {
                id: ns_id,
                name: "default".into(),
                created_at: now,
                deleted_at: None,
            })
            .await
            .unwrap();

        let raw = generate_token_string();
        let raw_str = std::str::from_utf8(raw.as_bytes()).unwrap();
        let rk = seal.root_key().await.unwrap();
        let hash_key = derive_token_hash_key(&rk).unwrap();
        let hash = hash_token(&hash_key, raw_str).unwrap();

        storage
            .create_token(&ServiceTokenRecord {
                id: Uuid::now_v7(),
                namespace_id: ns_id,
                name: "tok".into(),
                token_hash: hash,
                policy_ids: vec![],
                created_by: "init".into(),
                created_at: now,
                expires_at: now + Duration::seconds(60),
                revoked_at: None,
            })
            .await
            .unwrap();

        let token_auth = Arc::new(TokenAuthenticator::new(
            storage,
            seal,
            Arc::new(SystemClock),
        ));
        let mtls_auth = Arc::new(MtlsAuthenticator::new(vec![MtlsRule {
            match_type: MtlsMatchType::CommonName,
            pattern: "trusted-svc".into(),
            allowed_namespaces: vec!["default".into()],
            roles: vec!["reader".into()],
        }]));
        let composite = CompositeAuthenticator::new(vec![token_auth, mtls_auth]);

        // Empty request -> Ok(None)
        assert_eq!(
            composite.authenticate(&AuthRequest::default()).await,
            Ok(None)
        );

        // Token authenticates even if mTLS not present
        let p = composite
            .authenticate(&AuthRequest {
                bearer_token: Some(raw),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.auth_method, AuthMethod::ScopedToken);

        // Invalid prefixed service token fails closed and does NOT fall through to valid mTLS
        let bogus = format!("{}bogus", vault_core::brand::TOKEN_PREFIX);
        let res = composite
            .authenticate(&AuthRequest {
                bearer_token: Some(vault_core::SecretBytes::from_slice(bogus.as_bytes())),
                mtls_cn: Some("trusted-svc".into()),
                ..Default::default()
            })
            .await;
        assert_eq!(res, Err(CoreError::Unauthenticated));

        // mTLS falls through from TokenAuthenticator (Ok(None)) to MtlsAuthenticator
        let p = composite
            .authenticate(&AuthRequest {
                mtls_cn: Some("trusted-svc".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.auth_method, AuthMethod::Mtls);
    }
}

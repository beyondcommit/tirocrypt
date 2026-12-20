use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, TimeDelta, Utc};
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use vault_core::{AuthMethod, AuthRequest, Authenticator, Clock, CoreError, Principal};
use tokio::sync::RwLock;

use crate::token::TOKEN_PREFIX;

const FORCED_REFRESH_COOLDOWN_SECS: i64 = 30;

fn jwks_refresh_ttl(secs: u64) -> Result<TimeDelta, CoreError> {
    let signed = i64::try_from(secs)
        .map_err(|_| CoreError::InvalidInput("jwks_refresh_secs exceeds signed 64-bit range".into()))?;
    TimeDelta::try_seconds(signed)
        .ok_or_else(|| CoreError::InvalidInput("jwks_refresh_secs exceeds representable duration range".into()))
}

fn can_force_refresh(fetched_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    let cooldown =
        TimeDelta::try_seconds(FORCED_REFRESH_COOLDOWN_SECS).unwrap_or(TimeDelta::MAX);
    now.signed_duration_since(fetched_at) >= cooldown
}

/// Configuration for a trusted OIDC/JWT issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIssuerConfig {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: String,
    pub role_claim: String,
    pub allowed_namespaces: Vec<String>,
    pub default_roles: Vec<String>,
    pub jwks_refresh_secs: u64,
}

#[derive(Clone)]
struct CachedJwks {
    jwks: JwkSet,
    fetched_at: DateTime<Utc>,
    is_static: bool,
}

/// OIDC/JWT bearer authenticator with JWKS caching and strict asymmetric algorithm allowlisting.
pub struct OidcAuthenticator {
    configs: Vec<OidcIssuerConfig>,
    jwks_cache: RwLock<HashMap<String, CachedJwks>>,
    http_client: reqwest::Client,
    clock: Arc<dyn Clock>,
}

impl OidcAuthenticator {
    pub fn new(configs: Vec<OidcIssuerConfig>, clock: Arc<dyn Clock>) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            configs,
            jwks_cache: RwLock::new(HashMap::new()),
            http_client,
            clock,
        }
    }

    /// Constructs an authenticator backed by pre-loaded static JWKS (for offline tests).
    pub fn with_static_jwks(
        configs: Vec<OidcIssuerConfig>,
        static_jwks: HashMap<String, JwkSet>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let now = clock.now();
        let mut cache = HashMap::new();
        for cfg in &configs {
            if let Some(jwks) = static_jwks
                .get(&cfg.issuer)
                .or_else(|| static_jwks.get(&cfg.jwks_url))
            {
                cache.insert(
                    cfg.issuer.clone(),
                    CachedJwks {
                        jwks: jwks.clone(),
                        fetched_at: now,
                        is_static: true,
                    },
                );
            }
        }
        Self {
            configs,
            jwks_cache: RwLock::new(cache),
            http_client: reqwest::Client::new(),
            clock,
        }
    }

    async fn get_jwks(
        &self,
        config: &OidcIssuerConfig,
        force_refresh: bool,
    ) -> Result<(JwkSet, bool), CoreError> {
        let now = self.clock.now();
        let refresh_ttl = jwks_refresh_ttl(config.jwks_refresh_secs)?;

        {
            let guard = self.jwks_cache.read().await;
            if let Some(entry) = guard.get(&config.issuer) {
                if entry.is_static {
                    return Ok((entry.jwks.clone(), true));
                }
                if force_refresh {
                    if !can_force_refresh(entry.fetched_at, now) {
                        return Err(CoreError::Unauthenticated);
                    }
                } else if now.signed_duration_since(entry.fetched_at) < refresh_ttl {
                    return Ok((entry.jwks.clone(), false));
                }
            }
        }

        let resp = self
            .http_client
            .get(&config.jwks_url)
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(issuer = %config.issuer, error = %err, "failed to fetch OIDC JWKS");
                CoreError::Unauthenticated
            })?;
        if !resp.status().is_success() {
            tracing::warn!(
                issuer = %config.issuer,
                status = %resp.status(),
                "OIDC JWKS endpoint returned non-success status"
            );
            return Err(CoreError::Unauthenticated);
        }
        let jwks: JwkSet = resp.json().await.map_err(|err| {
            tracing::warn!(issuer = %config.issuer, error = %err, "failed to parse OIDC JWKS");
            CoreError::Unauthenticated
        })?;

        let mut guard = self.jwks_cache.write().await;
        guard.insert(
            config.issuer.clone(),
            CachedJwks {
                jwks: jwks.clone(),
                fetched_at: now,
                is_static: false,
            },
        );
        Ok((jwks, false))
    }
}

#[derive(Debug, Deserialize)]
struct UnverifiedIssuer {
    iss: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OidcClaims {
    sub: Option<String>,
    exp: Option<i64>,
    nbf: Option<i64>,
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

fn is_allowed_algorithm(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA)
}

fn jwk_alg_matches(key_alg: KeyAlgorithm, alg: Algorithm) -> bool {
    matches!(
        (key_alg, alg),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}

fn extract_unverified_issuer(token: &str) -> Result<String, CoreError> {
    let mut parts = token.split('.');
    let _hdr = parts.next().ok_or(CoreError::Unauthenticated)?;
    let payload_b64 = parts.next().ok_or(CoreError::Unauthenticated)?;
    let _sig = parts.next().ok_or(CoreError::Unauthenticated)?;
    if parts.next().is_some() {
        return Err(CoreError::Unauthenticated);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| CoreError::Unauthenticated)?;
    let parsed: UnverifiedIssuer =
        serde_json::from_slice(&payload_bytes).map_err(|_| CoreError::Unauthenticated)?;
    parsed.iss.ok_or(CoreError::Unauthenticated)
}

fn select_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>, alg: Algorithm) -> Option<&'a Jwk> {
    let candidate = if let Some(kid) = kid {
        jwks.keys
            .iter()
            .find(|k| k.common.key_id.as_deref() == Some(kid))?
    } else if jwks.keys.len() == 1 {
        &jwks.keys[0]
    } else {
        let mut matches = jwks.keys.iter().filter(|k| {
            k.common
                .key_algorithm
                .is_some_and(|ka| jwk_alg_matches(ka, alg))
        });
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        first
    };

    if let Some(key_alg) = candidate.common.key_algorithm {
        if !jwk_alg_matches(key_alg, alg) {
            return None;
        }
    }
    Some(candidate)
}

fn lookup_claim<'a>(
    extra: &'a HashMap<String, serde_json::Value>,
    path: &str,
) -> Option<&'a serde_json::Value> {
    if path.is_empty() {
        return None;
    }
    if let Some(val) = extra.get(path) {
        return Some(val);
    }
    let mut segments = path.split('.');
    let first = segments.next()?;
    let mut current = extra.get(first)?;
    for seg in segments {
        current = current.as_object()?.get(seg)?;
    }
    Some(current)
}

fn extract_roles(
    extra: &HashMap<String, serde_json::Value>,
    role_claim: &str,
    default_roles: &[String],
) -> Vec<String> {
    let mut roles = Vec::new();
    let mut push_unique = |role: &str| {
        let trimmed = role.trim();
        if !trimmed.is_empty() && !roles.iter().any(|r| r == trimmed) {
            roles.push(trimmed.to_string());
        }
    };

    if let Some(val) = lookup_claim(extra, role_claim) {
        match val {
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(s) = item.as_str() {
                        push_unique(s);
                    }
                }
            }
            serde_json::Value::String(s) => {
                for part in s.split_whitespace() {
                    push_unique(part);
                }
            }
            _ => {}
        }
    }

    for default_role in default_roles {
        push_unique(default_role);
    }
    roles
}

#[async_trait]
impl Authenticator for OidcAuthenticator {
    async fn authenticate(&self, req: &AuthRequest) -> Result<Option<Principal>, CoreError> {
        let Some(bearer) = &req.bearer_token else {
            return Ok(None);
        };
        if bearer.as_bytes().starts_with(TOKEN_PREFIX.as_bytes()) {
            return Ok(None);
        }
        if self.configs.is_empty() {
            return Ok(None);
        }

        let Ok(token_str) = std::str::from_utf8(bearer.as_bytes()) else {
            return Err(CoreError::Unauthenticated);
        };

        let header =
            jsonwebtoken::decode_header(token_str).map_err(|_| CoreError::Unauthenticated)?;
        if !is_allowed_algorithm(header.alg) {
            return Err(CoreError::Unauthenticated);
        }

        let unverified_iss = extract_unverified_issuer(token_str)?;
        let Some(config) = self.configs.iter().find(|c| c.issuer == unverified_iss) else {
            return Err(CoreError::Unauthenticated);
        };

        let (mut jwks, is_static) = self.get_jwks(config, false).await?;
        let jwk = match select_jwk(&jwks, header.kid.as_deref(), header.alg) {
            Some(jwk) => jwk.clone(),
            None if !is_static => {
                let (refreshed, _) = self.get_jwks(config, true).await?;
                jwks = refreshed;
                select_jwk(&jwks, header.kid.as_deref(), header.alg)
                    .cloned()
                    .ok_or(CoreError::Unauthenticated)?
            }
            None => return Err(CoreError::Unauthenticated),
        };

        let decoding_key =
            DecodingKey::from_jwk(&jwk).map_err(|_| CoreError::Unauthenticated)?;

        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.set_issuer(&[&config.issuer]);
        validation.set_audience(&[&config.audience]);
        validation.validate_aud = true;
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.required_spec_claims.clear();

        let token_data =
            jsonwebtoken::decode::<OidcClaims>(token_str, &decoding_key, &validation)
                .map_err(|_| CoreError::Unauthenticated)?;
        let claims = token_data.claims;

        let now_ts = self.clock.now().timestamp();
        let exp = claims.exp.ok_or(CoreError::Unauthenticated)?;
        if now_ts >= exp {
            return Err(CoreError::Unauthenticated);
        }
        if let Some(nbf) = claims.nbf {
            if now_ts < nbf {
                return Err(CoreError::Unauthenticated);
            }
        }

        let sub = claims
            .sub
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(CoreError::Unauthenticated)?;

        let roles = extract_roles(&claims.extra, &config.role_claim, &config.default_roles);

        Ok(Some(Principal {
            id: format!("oidc:{}:{sub}", config.issuer),
            auth_method: AuthMethod::OidcJwt,
            namespace_scope: None,
            allowed_namespaces: config.allowed_namespaces.clone(),
            roles,
            direct_policy_ids: Vec::new(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, TimeDelta, Utc};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;
    use std::sync::RwLock as StdRwLock;
    use vault_core::SecretBytes;

    struct FakeClock(StdRwLock<DateTime<Utc>>);
    impl Clock for FakeClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.read().unwrap()
        }
    }

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        iss: String,
        aud: String,
        exp: i64,
        nbf: i64,
        roles: Vec<String>,
    }

    #[tokio::test]
    async fn oidc_auth_validates_eddsa_es256_rs256_rejects_bad_aud_expired_and_alg_none() {
        let now = DateTime::parse_from_rfc3339("2026-12-20T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = Arc::new(FakeClock(StdRwLock::new(now)));
        let rng = SystemRandom::new();

        // 1. EdDSA keypair + JWK
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let ed_x = URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref());
        let ed_enc = EncodingKey::from_ed_der(ed_pkcs8.as_ref());

        // 2. ES256 keypair + JWK
        let ec_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref(), &rng)
                .unwrap();
        let ec_pub = ec_kp.public_key().as_ref();
        assert_eq!(ec_pub.len(), 65);
        let ec_x = URL_SAFE_NO_PAD.encode(&ec_pub[1..33]);
        let ec_y = URL_SAFE_NO_PAD.encode(&ec_pub[33..65]);
        let ec_enc = EncodingKey::from_ec_der(ec_pkcs8.as_ref());

        // 3. RS256 keypair + JWK
        let mut rsa_rng = rand_core::OsRng;
        let rsa_priv = RsaPrivateKey::new(&mut rsa_rng, 2048).unwrap();
        let rsa_pub = rsa_priv.to_public_key();
        let rsa_n = URL_SAFE_NO_PAD.encode(rsa_pub.n().to_bytes_be());
        let rsa_e = URL_SAFE_NO_PAD.encode(rsa_pub.e().to_bytes_be());
        let rsa_pem = rsa_priv
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap();
        let rsa_enc = EncodingKey::from_rsa_pem(rsa_pem.as_bytes()).unwrap();

        let jwks_json = serde_json::json!({
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": ed_x,
                    "kid": "ed-1",
                    "alg": "EdDSA",
                    "use": "sig"
                },
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": ec_x,
                    "y": ec_y,
                    "kid": "ec-1",
                    "alg": "ES256",
                    "use": "sig"
                },
                {
                    "kty": "RSA",
                    "n": rsa_n,
                    "e": rsa_e,
                    "kid": "rsa-1",
                    "alg": "RS256",
                    "use": "sig"
                }
            ]
        });
        let jwk_set: JwkSet = serde_json::from_value(jwks_json).unwrap();

        let issuer = "https://auth.example.com".to_string();
        let audience = "vault".to_string();
        let cfg = OidcIssuerConfig {
            issuer: issuer.clone(),
            audience: audience.clone(),
            jwks_url: "https://auth.example.com/.well-known/jwks.json".into(),
            role_claim: "roles".into(),
            allowed_namespaces: vec!["payments".into()],
            default_roles: vec!["base-user".into()],
            jwks_refresh_secs: 300,
        };
        let mut map = HashMap::new();
        map.insert(issuer.clone(), jwk_set);
        let auth = OidcAuthenticator::with_static_jwks(vec![cfg], map, clock);

        let valid_claims = TestClaims {
            sub: "svc-payments".into(),
            iss: issuer.clone(),
            aud: audience.clone(),
            exp: (now + TimeDelta::seconds(120)).timestamp(),
            nbf: (now - TimeDelta::seconds(10)).timestamp(),
            roles: vec!["payments-encrypt".into()],
        };

        for (alg, kid, enc) in [
            (Algorithm::EdDSA, "ed-1", &ed_enc),
            (Algorithm::ES256, "ec-1", &ec_enc),
            (Algorithm::RS256, "rsa-1", &rsa_enc),
        ] {
            let mut hdr = Header::new(alg);
            hdr.kid = Some(kid.into());
            let jwt = encode(&hdr, &valid_claims, enc).unwrap();
            let req = AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(jwt.as_bytes())),
                ..Default::default()
            };
            let principal = auth.authenticate(&req).await.unwrap().expect("principal");
            assert_eq!(principal.auth_method, AuthMethod::OidcJwt);
            assert_eq!(principal.namespace_scope, None);
            assert_eq!(principal.allowed_namespaces, vec!["payments".to_string()]);
            assert!(principal.direct_policy_ids.is_empty());
            assert!(principal.roles.contains(&"payments-encrypt".to_string()));
            assert!(principal.roles.contains(&"base-user".to_string()));
        }

        // Bad audience rejected
        let bad_aud_claims = TestClaims {
            sub: "svc".into(),
            iss: issuer.clone(),
            aud: "wrong-aud".into(),
            exp: (now + TimeDelta::seconds(120)).timestamp(),
            nbf: (now - TimeDelta::seconds(10)).timestamp(),
            roles: vec![],
        };
        let mut hdr = Header::new(Algorithm::EdDSA);
        hdr.kid = Some("ed-1".into());
        let bad_aud_jwt = encode(&hdr, &bad_aud_claims, &ed_enc).unwrap();
        assert_eq!(
            auth.authenticate(&AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(bad_aud_jwt.as_bytes())),
                ..Default::default()
            })
            .await,
            Err(CoreError::Unauthenticated)
        );

        // Expired token rejected
        let expired_claims = TestClaims {
            sub: "svc".into(),
            iss: issuer.clone(),
            aud: audience.clone(),
            exp: (now - TimeDelta::seconds(1)).timestamp(),
            nbf: (now - TimeDelta::seconds(60)).timestamp(),
            roles: vec![],
        };
        let expired_jwt = encode(&hdr, &expired_claims, &ed_enc).unwrap();
        assert_eq!(
            auth.authenticate(&AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(expired_jwt.as_bytes())),
                ..Default::default()
            })
            .await,
            Err(CoreError::Unauthenticated)
        );

        // Not yet valid (nbf in future) rejected
        let future_nbf_claims = TestClaims {
            sub: "svc".into(),
            iss: issuer.clone(),
            aud: audience.clone(),
            exp: (now + TimeDelta::seconds(300)).timestamp(),
            nbf: (now + TimeDelta::seconds(30)).timestamp(),
            roles: vec![],
        };
        let future_nbf_jwt = encode(&hdr, &future_nbf_claims, &ed_enc).unwrap();
        assert_eq!(
            auth.authenticate(&AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(future_nbf_jwt.as_bytes())),
                ..Default::default()
            })
            .await,
            Err(CoreError::Unauthenticated)
        );

        // alg: none rejected
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims).unwrap());
        let none_jwt = format!("{none_hdr}.{payload}.");
        assert_eq!(
            auth.authenticate(&AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(none_jwt.as_bytes())),
                ..Default::default()
            })
            .await,
            Err(CoreError::Unauthenticated)
        );

        // HS256 rejected
        let mut hs_hdr = Header::new(Algorithm::HS256);
        hs_hdr.kid = Some("ed-1".into());
        let hs_jwt = encode(
            &hs_hdr,
            &valid_claims,
            &EncodingKey::from_secret(b"symmetric-secret"),
        )
        .unwrap();
        assert_eq!(
            auth.authenticate(&AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(hs_jwt.as_bytes())),
                ..Default::default()
            })
            .await,
            Err(CoreError::Unauthenticated)
        );

        // Prefixed service token returns Ok(None) so TokenAuthenticator handles it in CompositeAuthenticator
        let prefixed = format!("{TOKEN_PREFIX}abc");
        assert_eq!(
            auth.authenticate(&AuthRequest {
                bearer_token: Some(SecretBytes::from_slice(prefixed.as_bytes())),
                ..Default::default()
            })
            .await,
            Ok(None)
        );
    }

    #[tokio::test]
    async fn forced_jwks_refresh_respects_cooldown_and_validates_ttl() {
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(!can_force_refresh(now, now));
        assert!(!can_force_refresh(now, now + TimeDelta::seconds(29)));
        assert!(!can_force_refresh(now, now - TimeDelta::seconds(5)));
        assert!(can_force_refresh(now, now + TimeDelta::seconds(30)));
        assert!(can_force_refresh(now, now + TimeDelta::seconds(60)));

        assert!(matches!(
            jwks_refresh_ttl(u64::MAX),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            jwks_refresh_ttl(i64::MAX as u64),
            Err(CoreError::InvalidInput(_))
        ));
        assert_eq!(jwks_refresh_ttl(300).unwrap(), TimeDelta::seconds(300));

        let clock = Arc::new(FakeClock(StdRwLock::new(now)));
        let cfg = OidcIssuerConfig {
            issuer: "https://idp.example.test".into(),
            audience: "vault".into(),
            jwks_url: "http://127.0.0.1:9/jwks.json".into(),
            role_claim: "roles".into(),
            allowed_namespaces: vec!["default".into()],
            default_roles: vec![],
            jwks_refresh_secs: 300,
        };
        let auth = OidcAuthenticator::new(vec![cfg.clone()], clock);
        auth.jwks_cache.write().await.insert(
            cfg.issuer.clone(),
            CachedJwks {
                jwks: JwkSet { keys: vec![] },
                fetched_at: now,
                is_static: false,
            },
        );
        // Within cooldown window, forced refresh immediately fails closed with Unauthenticated.
        assert_eq!(
            auth.get_jwks(&cfg, true).await,
            Err(CoreError::Unauthenticated)
        );
        // Non-forced call still returns cached JWKS.
        assert!(auth.get_jwks(&cfg, false).await.is_ok());
    }
}

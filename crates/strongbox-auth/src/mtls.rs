use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use strongbox_core::{AuthMethod, AuthRequest, Authenticator, CoreError, Principal};

/// Certificate identity field matched by [`MtlsRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MtlsMatchType {
    SpiffeUri,
    DnsSan,
    CommonName,
}

/// Mapping from a client certificate identity pattern to namespaces and roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsRule {
    pub match_type: MtlsMatchType,
    pub pattern: String,
    pub allowed_namespaces: Vec<String>,
    pub roles: Vec<String>,
}

/// Mutual TLS client certificate authenticator.
pub struct MtlsAuthenticator {
    rules: Vec<MtlsRule>,
}

impl MtlsAuthenticator {
    pub fn new(rules: Vec<MtlsRule>) -> Self {
        Self { rules }
    }
}

fn mtls_matches(pattern: &str, value: &str, allow_dns_wildcard: bool) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return !prefix.contains('*') && value.starts_with(prefix);
    }
    if allow_dns_wildcard {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if !suffix.contains('*') {
                if let Some(rest) = value.strip_suffix(suffix) {
                    if let Some(label) = rest.strip_suffix('.') {
                        return !label.is_empty() && !label.contains('.');
                    }
                }
            }
            return false;
        }
    }
    pattern == value
}

#[async_trait]
impl Authenticator for MtlsAuthenticator {
    async fn authenticate(&self, req: &AuthRequest) -> Result<Option<Principal>, CoreError> {
        let has_mtls = !req.mtls_san_uris.is_empty()
            || !req.mtls_dns_names.is_empty()
            || req.mtls_cn.is_some();
        if !has_mtls {
            return Ok(None);
        }

        for rule in &self.rules {
            let matched: Option<&str> = match rule.match_type {
                MtlsMatchType::SpiffeUri => req
                    .mtls_san_uris
                    .iter()
                    .find(|uri| mtls_matches(&rule.pattern, uri, false))
                    .map(String::as_str),
                MtlsMatchType::DnsSan => req
                    .mtls_dns_names
                    .iter()
                    .find(|dns| mtls_matches(&rule.pattern, dns, true))
                    .map(String::as_str),
                MtlsMatchType::CommonName => req
                    .mtls_cn
                    .as_deref()
                    .filter(|cn| mtls_matches(&rule.pattern, cn, false)),
            };

            if let Some(identity) = matched {
                return Ok(Some(Principal {
                    id: format!("mtls:{identity}"),
                    auth_method: AuthMethod::Mtls,
                    namespace_scope: None,
                    allowed_namespaces: rule.allowed_namespaces.clone(),
                    roles: rule.roles.clone(),
                    direct_policy_ids: Vec::new(),
                }));
            }
        }

        Err(CoreError::Unauthenticated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mtls_auth_maps_spiffe_uri_dns_and_cn_and_rejects_unknown() {
        let auth = MtlsAuthenticator::new(vec![
            MtlsRule {
                match_type: MtlsMatchType::SpiffeUri,
                pattern: "spiffe://cluster.local/ns/payments/sa/*".into(),
                allowed_namespaces: vec!["payments".into()],
                roles: vec!["payments-writer".into()],
            },
            MtlsRule {
                match_type: MtlsMatchType::DnsSan,
                pattern: "*.billing.internal".into(),
                allowed_namespaces: vec!["billing".into()],
                roles: vec!["billing-reader".into()],
            },
            MtlsRule {
                match_type: MtlsMatchType::CommonName,
                pattern: "legacy-batch-job".into(),
                allowed_namespaces: vec!["default".into()],
                roles: vec!["batch".into()],
            },
        ]);

        // No mTLS info -> Ok(None)
        assert_eq!(auth.authenticate(&AuthRequest::default()).await, Ok(None));

        // SPIFFE URI match
        let spiffe_req = AuthRequest {
            mtls_san_uris: vec!["spiffe://cluster.local/ns/payments/sa/checkout".into()],
            ..Default::default()
        };
        let p = auth.authenticate(&spiffe_req).await.unwrap().unwrap();
        assert_eq!(p.auth_method, AuthMethod::Mtls);
        assert_eq!(
            p.id,
            "mtls:spiffe://cluster.local/ns/payments/sa/checkout"
        );
        assert_eq!(p.allowed_namespaces, vec!["payments".to_string()]);
        assert_eq!(p.roles, vec!["payments-writer".to_string()]);
        assert!(p.direct_policy_ids.is_empty());

        // DNS SAN match
        let dns_req = AuthRequest {
            mtls_dns_names: vec!["api.billing.internal".into()],
            ..Default::default()
        };
        let p = auth.authenticate(&dns_req).await.unwrap().unwrap();
        assert_eq!(p.allowed_namespaces, vec!["billing".to_string()]);
        assert_eq!(p.roles, vec!["billing-reader".to_string()]);

        // Multi-label DNS does not match single-label wildcard
        let multi_label_dns_req = AuthRequest {
            mtls_dns_names: vec!["a.b.billing.internal".into()],
            ..Default::default()
        };
        assert_eq!(
            auth.authenticate(&multi_label_dns_req).await,
            Err(CoreError::Unauthenticated)
        );

        // CN match
        let cn_req = AuthRequest {
            mtls_cn: Some("legacy-batch-job".into()),
            ..Default::default()
        };
        let p = auth.authenticate(&cn_req).await.unwrap().unwrap();
        assert_eq!(p.allowed_namespaces, vec!["default".to_string()]);
        assert_eq!(p.roles, vec!["batch".to_string()]);

        // Unknown cert identity rejected
        let unknown_req = AuthRequest {
            mtls_san_uris: vec!["spiffe://evil.local/ns/other/sa/x".into()],
            mtls_dns_names: vec!["evil.example.com".into()],
            mtls_cn: Some("attacker".into()),
            ..Default::default()
        };
        assert_eq!(
            auth.authenticate(&unknown_req).await,
            Err(CoreError::Unauthenticated)
        );
    }
}

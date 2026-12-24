use vault_core::{Action, CipherAlgorithm, CoreError, Effect, Namespace, Policy, Principal};
use uuid::Uuid;

/// Stateless RBAC policy evaluation and token-delegation validation engine.
pub struct PolicyEngine;

impl PolicyEngine {
    /// Matches a key spec name against an exact name, trailing-`*` prefix glob, or `"*"`.
    pub fn matches_pattern(pattern: &str, key_spec_name: &str) -> bool {
        if pattern == "*" {
            return true;
        }
        if let Some(prefix) = pattern.strip_suffix('*') {
            return !prefix.contains('*') && key_spec_name.starts_with(prefix);
        }
        pattern == key_spec_name
    }

    /// Returns `true` if `principal` is authorized to access the given namespace.
    pub fn principal_can_access_namespace(
        principal: &Principal,
        namespace_id: Uuid,
        namespace_name: &str,
    ) -> bool {
        principal.namespace_scope == Some(namespace_id)
            || principal
                .allowed_namespaces
                .iter()
                .any(|ns| ns == namespace_name || ns == "*")
    }

    /// Evaluates whether `principal` may perform `action` on `key_spec_name` in `namespace`.
    ///
    /// Evaluation order:
    /// 1. Verify namespace access via [`Self::principal_can_access_namespace`].
    /// 2. Collect all rules in `policies` belonging to `namespace.id` matching
    ///    `key_spec_name` and `action`.
    /// 3. Any matching `Deny` rule denies immediately.
    /// 4. Any matching `Allow` rule allows; otherwise default-deny.
    pub fn evaluate(
        principal: &Principal,
        namespace: &Namespace,
        policies: &[Policy],
        key_spec_name: &str,
        action: Action,
    ) -> Result<(), CoreError> {
        Self::evaluate_with_algorithm(principal, namespace, policies, key_spec_name, action, None)
    }

    /// Algorithm dimension of rule matching (POL-001). With a known
    /// `algorithm`, a restricted rule matches only when listed. With
    /// `None` (algorithm-free evaluation, used where no algorithm is
    /// known or applicable — administration and other non-key
    /// actions), a restricted rule never matches, so it can neither
    /// grant nor deny there. Data-plane authorization runs in two
    /// phases: a potential probe (see the service layer) followed by
    /// exact evaluation with the key's algorithm.
    fn algorithm_matches(
        rule: &vault_core::PolicyRule,
        algorithm: Option<CipherAlgorithm>,
    ) -> bool {
        if rule.algorithms.is_empty() {
            return true;
        }
        match algorithm {
            Some(a) => rule.algorithms.contains(&a),
            None => false,
        }
    }

    /// Like [`Self::evaluate`], but also evaluates each rule's
    /// algorithm restriction against a known `algorithm` (POL-001):
    /// a rule with a non-empty `algorithms` list matches only when
    /// the algorithm is listed. Rules with an empty list match as
    /// before.
    pub fn evaluate_with_algorithm(
        principal: &Principal,
        namespace: &Namespace,
        policies: &[Policy],
        key_spec_name: &str,
        action: Action,
        algorithm: Option<CipherAlgorithm>,
    ) -> Result<(), CoreError> {
        if !Self::principal_can_access_namespace(principal, namespace.id, &namespace.name) {
            return Err(CoreError::PermissionDenied);
        }

        let mut allowed = false;
        for policy in policies {
            if policy.namespace_id != namespace.id {
                continue;
            }
            for rule in &policy.rules {
                if Self::matches_pattern(&rule.key_spec_pattern, key_spec_name)
                    && rule.actions.contains(&action)
                    && Self::algorithm_matches(rule, algorithm)
                {
                    match rule.effect {
                        Effect::Deny => return Err(CoreError::PermissionDenied),
                        Effect::Allow => allowed = true,
                    }
                }
            }
        }

        if allowed {
            Ok(())
        } else {
            Err(CoreError::PermissionDenied)
        }
    }

    /// Whether any policy in `policies` carries an explicit `Deny`
    /// rule matching name, action, and the algorithm dimension (see
    /// [`Self::algorithm_matches`]). Used for system-admin bypass
    /// checks, where an explicit deny must win over the bypass.
    pub fn has_explicit_deny(
        policies: &[Policy],
        namespace_id: Uuid,
        key_spec_name: &str,
        action: Action,
        algorithm: Option<CipherAlgorithm>,
    ) -> bool {
        policies.iter().any(|policy| {
            policy.namespace_id == namespace_id
                && policy.rules.iter().any(|rule| {
                    rule.effect == Effect::Deny
                        && Self::matches_pattern(&rule.key_spec_pattern, key_spec_name)
                        && rule.actions.contains(&action)
                        && Self::algorithm_matches(rule, algorithm)
                })
        })
    }

    /// Validates that a `TokenAdmin` caller may attach `attached_policies` to a
    /// service token scoped to `target_namespace_id`.
    ///
    /// Per Decision 3A, a `TokenAdmin` caller may attach any existing policy
    /// belonging to `target_namespace_id` that does not reference [`Action::SystemAdmin`].
    pub fn validate_token_delegation(
        _caller_policies: &[Policy],
        target_namespace_id: Uuid,
        attached_policies: &[Policy],
    ) -> Result<(), CoreError> {
        for policy in attached_policies {
            if policy.namespace_id != target_namespace_id {
                return Err(CoreError::PermissionDenied);
            }
            if policy
                .rules
                .iter()
                .any(|rule| rule.actions.contains(&Action::SystemAdmin))
            {
                return Err(CoreError::PermissionDenied);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;
    use vault_core::{AuthMethod, CipherAlgorithm, PolicyRule};

    fn test_namespace(name: &str) -> Namespace {
        Namespace {
            id: Uuid::now_v7(),
            name: name.to_string(),
            created_at: OffsetDateTime::now_utc(),
            deleted_at: None,
        }
    }

    fn test_principal(ns_id: Option<Uuid>, allowed_ns: Vec<&str>, roles: Vec<&str>) -> Principal {
        Principal {
            id: "test-principal".into(),
            auth_method: AuthMethod::OidcJwt,
            namespace_scope: ns_id,
            allowed_namespaces: allowed_ns.into_iter().map(String::from).collect(),
            roles: roles.into_iter().map(String::from).collect(),
            direct_policy_ids: Vec::new(),
        }
    }

    fn make_policy(ns_id: Uuid, name: &str, rules: Vec<PolicyRule>) -> Policy {
        let now = OffsetDateTime::now_utc();
        Policy {
            id: Uuid::now_v7(),
            namespace_id: ns_id,
            name: name.to_string(),
            rules,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn policy_matrix_encrypt_cannot_decrypt_or_rewrap() {
        let ns = test_namespace("payments");
        let principal = test_principal(None, vec!["payments"], vec!["encryptor"]);
        let policy = make_policy(
            ns.id,
            "encrypt-only",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt, Action::GenerateDataKey],
                algorithms: Vec::new(),
            }],
        );

        assert!(PolicyEngine::evaluate(
            &principal,
            &ns,
            std::slice::from_ref(&policy),
            "card-pan",
            Action::Encrypt
        )
        .is_ok());
        assert!(PolicyEngine::evaluate(
            &principal,
            &ns,
            std::slice::from_ref(&policy),
            "card-pan",
            Action::GenerateDataKey
        )
        .is_ok());
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns, std::slice::from_ref(&policy), "card-pan", Action::Decrypt),
            Err(CoreError::PermissionDenied)
        );
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns, std::slice::from_ref(&policy), "card-pan", Action::Rewrap),
            Err(CoreError::PermissionDenied)
        );
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns, &[policy], "card-pan", Action::KeyDelete),
            Err(CoreError::PermissionDenied)
        );
    }

    #[test]
    fn policy_deny_overrides_allow_and_default_is_deny() {
        let ns = test_namespace("payments");
        let principal = test_principal(None, vec!["payments"], vec!["svc"]);

        // Empty policy list -> default deny
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns, &[], "card-pan", Action::Encrypt),
            Err(CoreError::PermissionDenied)
        );

        let allow_all = make_policy(
            ns.id,
            "allow-all",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt, Action::Decrypt],
                algorithms: Vec::new(),
            }],
        );
        let deny_decrypt = make_policy(
            ns.id,
            "deny-card-decrypt",
            vec![PolicyRule {
                effect: Effect::Deny,
                key_spec_pattern: "card-*".into(),
                actions: vec![Action::Decrypt],
                algorithms: Vec::new(),
            }],
        );

        let policies = [allow_all, deny_decrypt];
        assert!(
            PolicyEngine::evaluate(&principal, &ns, &policies, "card-pan", Action::Encrypt).is_ok()
        );
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns, &policies, "card-pan", Action::Decrypt),
            Err(CoreError::PermissionDenied)
        );
        assert!(
            PolicyEngine::evaluate(&principal, &ns, &policies, "ssn", Action::Decrypt).is_ok()
        );
    }

    #[test]
    fn policy_prefix_glob_matches_payments_star() {
        assert!(PolicyEngine::matches_pattern("payments-*", "payments-pan"));
        assert!(PolicyEngine::matches_pattern("payments-*", "payments-"));
        assert!(!PolicyEngine::matches_pattern("payments-*", "payments"));
        assert!(!PolicyEngine::matches_pattern("payments-*", "billing-pan"));
        assert!(!PolicyEngine::matches_pattern("pay*ments-*", "payments-pan"));
        assert!(PolicyEngine::matches_pattern("*", "anything"));
        assert!(PolicyEngine::matches_pattern("exact-key", "exact-key"));
        assert!(!PolicyEngine::matches_pattern("exact-key", "exact-key-2"));

        let ns = test_namespace("prod");
        let principal = test_principal(Some(ns.id), vec![], vec![]);
        let policy = make_policy(
            ns.id,
            "payments-glob",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "payments-*".into(),
                actions: vec![Action::Encrypt],
                algorithms: Vec::new(),
            }],
        );
        assert!(PolicyEngine::evaluate(
            &principal,
            &ns,
            std::slice::from_ref(&policy),
            "payments-cvv",
            Action::Encrypt
        )
        .is_ok());
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns, &[policy], "users-ssn", Action::Encrypt),
            Err(CoreError::PermissionDenied)
        );
    }

    #[test]
    fn policy_cross_namespace_denied_even_with_matching_role_name() {
        let ns_a = test_namespace("ns-a");
        let ns_b = test_namespace("ns-b");
        let principal = test_principal(None, vec!["ns-a"], vec!["shared-role"]);
        let policy_in_a = make_policy(
            ns_a.id,
            "a-encrypt",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt],
                algorithms: Vec::new(),
            }],
        );
        let policy_in_b = make_policy(
            ns_b.id,
            "b-encrypt",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt],
                algorithms: Vec::new(),
            }],
        );

        // Positive control: works in ns-a
        assert!(PolicyEngine::evaluate(
            &principal,
            &ns_a,
            std::slice::from_ref(&policy_in_a),
            "k1",
            Action::Encrypt
        )
        .is_ok());

        // Cross-namespace denied even with matching role name
        assert_eq!(
            PolicyEngine::evaluate(&principal, &ns_b, &[policy_in_b], "k1", Action::Encrypt),
            Err(CoreError::PermissionDenied)
        );

        // Even with wildcard allowed_namespaces, a policy belonging to ns-a does not grant access in ns-b
        let principal_star = test_principal(None, vec!["*"], vec!["shared-role"]);
        assert_eq!(
            PolicyEngine::evaluate(&principal_star, &ns_b, &[policy_in_a], "k1", Action::Encrypt),
            Err(CoreError::PermissionDenied)
        );
    }

    #[test]
    fn policy_algorithm_restriction_matrix() {
        let ns = test_namespace("payments");
        let principal = test_principal(None, vec!["payments"], vec!["svc"]);
        let aes_only = make_policy(
            ns.id,
            "aes-only",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt, Action::KeyCreate],
                algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
            }],
        );

        // Matching algorithm is allowed; a different one is not.
        assert!(PolicyEngine::evaluate_with_algorithm(
            &principal,
            &ns,
            std::slice::from_ref(&aes_only),
            "k1",
            Action::Encrypt,
            Some(CipherAlgorithm::HkdfAes256Gcm),
        )
        .is_ok());
        assert_eq!(
            PolicyEngine::evaluate_with_algorithm(
                &principal,
                &ns,
                std::slice::from_ref(&aes_only),
                "k1",
                Action::Encrypt,
                Some(CipherAlgorithm::XChaCha20Poly1305),
            ),
            Err(CoreError::PermissionDenied)
        );
        // With no algorithm being evaluated, a restricted rule never
        // matches (the data-plane potential probe lives in the
        // service layer; exact evaluation happens there too).
        assert_eq!(
            PolicyEngine::evaluate(
                &principal,
                &ns,
                std::slice::from_ref(&aes_only),
                "k1",
                Action::Encrypt
            ),
            Err(CoreError::PermissionDenied)
        );
        // ...but it can never grant an action that carries no
        // algorithm, such as policy administration.
        let restricted_admin = make_policy(
            ns.id,
            "restricted-admin",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::PolicyAdmin],
                algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
            }],
        );
        assert_eq!(
            PolicyEngine::evaluate(
                &principal,
                &ns,
                std::slice::from_ref(&restricted_admin),
                "*",
                Action::PolicyAdmin
            ),
            Err(CoreError::PermissionDenied)
        );

        // A restricted Deny blocks only its algorithms; an
        // unrestricted Allow still covers the rest.
        let deny_aes = make_policy(
            ns.id,
            "deny-aes-decrypt",
            vec![PolicyRule {
                effect: Effect::Deny,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Decrypt],
                algorithms: vec![CipherAlgorithm::HkdfAes256Gcm],
            }],
        );
        let allow_decrypt = make_policy(
            ns.id,
            "allow-decrypt",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Decrypt],
                algorithms: Vec::new(),
            }],
        );
        let policies = [allow_decrypt, deny_aes];
        assert_eq!(
            PolicyEngine::evaluate_with_algorithm(
                &principal,
                &ns,
                &policies,
                "k1",
                Action::Decrypt,
                Some(CipherAlgorithm::HkdfAes256Gcm),
            ),
            Err(CoreError::PermissionDenied)
        );
        assert!(PolicyEngine::evaluate_with_algorithm(
            &principal,
            &ns,
            &policies,
            "k1",
            Action::Decrypt,
            Some(CipherAlgorithm::Aes256GcmSiv),
        )
        .is_ok());
        // Algorithm-free evaluation does not see the restricted
        // Deny at all; only the exact evaluation above applies it.
        assert!(PolicyEngine::evaluate(
            &principal, &ns, &policies, "k1", Action::Decrypt
        )
        .is_ok());
    }

    #[test]
    fn token_admin_delegation_allows_namespace_encrypt_policy_and_rejects_system_admin_or_other_ns()
    {
        let ns_a = Uuid::now_v7();
        let ns_b = Uuid::now_v7();

        let caller_token_admin = make_policy(
            ns_a,
            "token-admin",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::TokenAdmin],
                algorithms: Vec::new(),
            }],
        );
        let ns_a_encrypt = make_policy(
            ns_a,
            "encrypt-only",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt],
                algorithms: Vec::new(),
            }],
        );
        let ns_a_sysadmin = make_policy(
            ns_a,
            "sys-admin",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::SystemAdmin],
                algorithms: Vec::new(),
            }],
        );
        let ns_b_encrypt = make_policy(
            ns_b,
            "other-ns-encrypt",
            vec![PolicyRule {
                effect: Effect::Allow,
                key_spec_pattern: "*".into(),
                actions: vec![Action::Encrypt],
                algorithms: Vec::new(),
            }],
        );

        assert!(PolicyEngine::validate_token_delegation(
            std::slice::from_ref(&caller_token_admin),
            ns_a,
            std::slice::from_ref(&ns_a_encrypt),
        )
        .is_ok());

        assert_eq!(
            PolicyEngine::validate_token_delegation(
                std::slice::from_ref(&caller_token_admin),
                ns_a,
                &[ns_a_encrypt.clone(), ns_a_sysadmin],
            ),
            Err(CoreError::PermissionDenied)
        );

        assert_eq!(
            PolicyEngine::validate_token_delegation(
                &[caller_token_admin],
                ns_a,
                &[ns_a_encrypt, ns_b_encrypt],
            ),
            Err(CoreError::PermissionDenied)
        );
    }
}

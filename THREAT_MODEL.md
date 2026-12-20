# TiroCrypt threat model

## Assets and trust boundaries

Clients send credentials, plaintext and associated data to the engine over TLS.
An unsealed engine can access root material, cached data keys and plaintext.
Trust the host, runtime, release process and administrators of that host accordingly.
A database administrator can see metadata and wrapped keys. Operators holding
a threshold of shares can reconstruct the seal key for that generation.
Keep shares on separate systems from backups and from one another.

| Scenario | Controls | Residual risk and operator action |
| --- | --- | --- |
| Stolen bearer token | Scope, policy checks, expiry and revocation | Revoke promptly and review audit records. Use short lifetimes. |
| Client impersonation through a proxy | Explicit CIDRs and right-to-left forwarding chain evaluation | A trusted proxy can assert addresses. Restrict ingress and have each proxy append the socket peer. IP is never a credential. |
| Cross-tenant data access | Namespace checks, key policies and authenticated encryption | Review privileged policy changes and use application-specific AAD. |
| Backup theft or rollback | Wrapped key material, seal generations and signed audit links | Old shares paired with matching old backups remain sensitive. Protect backups and retain audit heads separately to detect truncation. |
| Compromised web origin | In-memory Portal sessions and content security policy | Same-origin code and browser extensions can access displayed secrets. Isolate the operator origin. |
| Denial of service | Request size and concurrency bounds, per-IP rate limits and readiness probes | Limit upstream traffic and monitor disk capacity, audit failures and shared NAT buckets. |
| Supply chain compromise | Locked builds, action pins, dependency checks and signed release checksums | Verify artifact identity and repository provenance. Restrict tag creation and workflow changes. |

## Limits

An attacker controlling the live process, privileged debugger, kernel or build
identity is outside the isolation boundary. Pending audit entries before unseal
are unsigned. A local audit file alone cannot establish that its tail is complete.
The evaluator mode prints an administrator credential and uses plaintext loopback.
Do not run it on shared hosts or with sensitive data.

Revisit this model when changing identity sources, wrapping keys, proxy trust,
audit formats, administrative privileges or distribution infrastructure.

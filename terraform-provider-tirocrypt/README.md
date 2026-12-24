# TiroCrypt Terraform Provider (INT-006, partial)

Manage TiroCrypt namespaces, key specs, and RBAC policies as code
through the REST API. The provider manages metadata only; it never
sees key material or plaintext.

## Resources

| Resource | Maps to | Delete behavior |
| --- | --- | --- |
| `tirocrypt_namespace` | `POST /v1/namespaces`; `GET /v1/namespaces/{ns}` | Removes the namespace from Terraform state only; the server has no namespace deletion API |
| `tirocrypt_key_spec` | `POST/GET/PATCH /v1/namespaces/{ns}/keys` | Schedules server-side deletion (recovery window); versions are not purged |
| `tirocrypt_policy` | `POST/GET/PUT/DELETE /v1/namespaces/{ns}/policies` | Deletes the policy and its bindings |
| `tirocrypt_policy_binding` | `POST/GET/DELETE /v1/namespaces/{ns}/policies/{policy}/bindings` | Deletes the binding |

Key and policy resource IDs are `<namespace>/<name>`. Policy
binding IDs are `<namespace>/<policy>/<binding-id>`. The namespace
resource ID is its name. All resources support `terraform import`.

Because namespace destroy only removes Terraform state, applying
the same namespace name again fails with `ALREADY_EXISTS`. Recover
by importing the surviving namespace before applying again:

```sh
terraform import tirocrypt_namespace.app app
```

## Configuration

```hcl
provider "tirocrypt" {
  address = "http://127.0.0.1:8200" # or TIROCRYPT_ADDR
  token   = var.tirocrypt_token     # or TIROCRYPT_TOKEN; sensitive
}
```

Keep the token in `TIROCRYPT_TOKEN` or a secret variable; it is
marked sensitive and is never printed by the provider.

## Local development

```sh
go build -o /tmp/tfbin/terraform-provider-tirocrypt .
cat > /tmp/dev.tfrc <<EOF
provider_installation {
  dev_overrides {
    "beyondcommit/tirocrypt" = "/tmp/tfbin"
  }
  direct {}
}
EOF
TF_CLI_CONFIG_FILE=/tmp/dev.tfrc TIROCRYPT_TOKEN=<token> terraform -chdir=examples apply
```

Earlier key/policy resources were verified end to end against a
local `tirocryptd --dev`: apply created both resources, a second
plan reported no changes, `terraform import` into a fresh state
also planned clean, and destroy removed them. The namespace
resource is covered by local provider tests. Server-side approval
workflows for Terraform changes are not part of this provider; use
the CLI's hash-bound policy plan/apply for reviewed policy changes.

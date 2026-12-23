# TiroCrypt Terraform Provider (INT-006, partial)

Manage TiroCrypt key specs and RBAC policies as code through the
REST API. The provider manages metadata only; it never sees key
material or plaintext.

## Resources

| Resource | Maps to | Delete behavior |
| --- | --- | --- |
| `tirocrypt_key_spec` | `POST/GET/PATCH /v1/namespaces/{ns}/keys` | Schedules server-side deletion (recovery window); versions are not purged |
| `tirocrypt_policy` | `POST/GET/PUT/DELETE /v1/namespaces/{ns}/policies` | Deletes the policy |

Namespaces are not managed by this provider yet; create them first
(`tirocrypt-cli ns create <name>`). Resource IDs are
`<namespace>/<name>` and both resources support `terraform import`
with that ID.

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

Verified end to end against a local `tirocryptd --dev`: apply
creates both example resources, a second plan reports no changes,
`terraform import` of pre-existing resources into a fresh state
also plans clean, and destroy removes them. Server-side approval workflows for
Terraform changes are not part of this provider; use the CLI's
hash-bound policy plan/apply for reviewed policy changes.

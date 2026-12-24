terraform {
  required_providers {
    tirocrypt = {
      source = "beyondcommit/tirocrypt"
    }
  }
}

# Address and token come from TIROCRYPT_ADDR / TIROCRYPT_TOKEN when
# not set here.
provider "tirocrypt" {}

resource "tirocrypt_namespace" "app" {
  name = "app"
}

resource "tirocrypt_key_spec" "card" {
  namespace     = tirocrypt_namespace.app.name
  name          = "card-key"
  algorithm     = "HkdfAes256Gcm"
  require_aad   = true
  auto_rotate   = true
  rotation_interval_secs = 2592000
}

resource "tirocrypt_policy" "app_crypto" {
  namespace = tirocrypt_namespace.app.name
  name      = "app-crypto"

  rules {
    effect           = "Allow"
    key_spec_pattern = "card-*"
    actions          = ["Encrypt", "Decrypt", "Rewrap"]
    # Optional POL-001 restriction: this rule applies only to keys
    # using one of the listed algorithms. Omit for any algorithm.
    algorithms = ["HkdfAes256Gcm", "Aes256GcmSiv"]
  }
}

resource "tirocrypt_policy_binding" "operators" {
  namespace    = tirocrypt_namespace.app.name
  policy_name  = tirocrypt_policy.app_crypto.name
  subject_type = "Role"
  subject_id   = "operators"
}

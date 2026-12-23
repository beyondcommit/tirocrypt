terraform {
  required_providers {
    tirocrypt = {
      source = "beyondcommit/tirocrypt"
    }
  }
}

# Address and token come from TIROCRYPT_ADDR / TIROCRYPT_TOKEN when
# not set here. The namespace must already exist (create it with
# `tirocrypt-cli ns create app` or the REST API).
provider "tirocrypt" {}

resource "tirocrypt_key_spec" "card" {
  namespace     = "app"
  name          = "card-key"
  algorithm     = "HkdfAes256Gcm"
  require_aad   = true
  auto_rotate   = true
  rotation_interval_secs = 2592000
}

resource "tirocrypt_policy" "app_crypto" {
  namespace = "app"
  name      = "app-crypto"

  rules {
    effect           = "Allow"
    key_spec_pattern = "card-*"
    actions          = ["Encrypt", "Decrypt", "Rewrap"]
  }
}

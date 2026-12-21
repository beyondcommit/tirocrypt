//! Live smoke test: `TIROCRYPT_SDK_URL` + `TIROCRYPT_SDK_TOKEN` +
//! `TIROCRYPT_SDK_NS` + `TIROCRYPT_SDK_KEY` must be set (see scripts).
use vault_sdk::{Client, ClientConfig};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new(ClientConfig {
        base_url: std::env::var("TIROCRYPT_SDK_URL")?,
        token: Some(Zeroizing::new(std::env::var("TIROCRYPT_SDK_TOKEN")?)),
        ..ClientConfig::default()
    })?;
    let ns = std::env::var("TIROCRYPT_SDK_NS")?;
    let key = std::env::var("TIROCRYPT_SDK_KEY")?;

    let (ct, kv) = client.encrypt(&ns, &key, b"sdk-smoke", b"ctx").await?;
    assert!(ct.starts_with("tc:v1:"), "unexpected ciphertext: {ct}");
    let pt = client.decrypt(&ns, &key, &ct, b"ctx", Some(kv)).await?;
    assert_eq!(pt, b"sdk-smoke");

    let env = client.encrypt_local(&ns, &key, b"local-bulk", b"ctx").await?;
    assert!(env.starts_with("tcsdk:v1:"));
    let pt = client.decrypt_local(&ns, &key, &env, b"ctx").await?;
    assert_eq!(pt, b"local-bulk");

    println!("SDK SMOKE PASS (key_version={kv})");
    Ok(())
}

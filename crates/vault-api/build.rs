use std::env;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    env::set_var("PROTOC", protoc);

    println!("cargo:rerun-if-changed=../../proto/vault/v1/vault.proto");
    println!("cargo:rerun-if-changed=../../proto");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["../../proto/vault/v1/vault.proto", "../../proto/kms/v2.proto"],
            &["../../proto"],
        )?;
    Ok(())
}

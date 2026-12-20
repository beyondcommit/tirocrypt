use std::env;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    env::set_var("PROTOC", protoc);

    println!("cargo:rerun-if-changed=../../proto/strongbox/v1/strongbox.proto");
    println!("cargo:rerun-if-changed=../../proto");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["../../proto/strongbox/v1/strongbox.proto"],
            &["../../proto"],
        )?;
    Ok(())
}

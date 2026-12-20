#![forbid(unsafe_code)]

#[cfg(unix)]
mod plugin;

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    plugin::run().await
}

#[cfg(not(unix))]
fn main() {
    eprintln!("KMS v2 requires Unix sockets");
    std::process::exit(1)
}

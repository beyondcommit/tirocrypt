mod config;
mod server;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::config::StrongboxConfig;

#[derive(Debug, Parser)]
#[command(
    name = "strongboxd",
    about = "Strongbox Core cryptographic vault daemon",
    version
)]
struct CliArgs {
    /// Path to TOML configuration file.
    #[arg(long, value_name = "PATH", env = "STRONGBOX_CONFIG")]
    config: Option<PathBuf>,

    /// Allow plaintext HTTP/gRPC without TLS (unsafe; forbidden when auth.mtls is enabled).
    #[arg(
        long,
        default_value_t = false,
        env = "STRONGBOX_INSECURE_ALLOW_PLAINTEXT"
    )]
    insecure_allow_plaintext: bool,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("strongboxd=info,strongbox_service=info,strongbox_api=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(true)
        .try_init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let args = CliArgs::parse();

    let mut cfg = match &args.config {
        Some(path) => match StrongboxConfig::from_file(path) {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(error = %err, "configuration load failed");
                return ExitCode::FAILURE;
            }
        },
        None => StrongboxConfig::default(),
    };

    if let Err(err) = cfg.apply_env_overrides() {
        tracing::error!(error = %err, "environment configuration override failed");
        return ExitCode::FAILURE;
    }

    if let Err(err) = cfg.validate(args.insecure_allow_plaintext) {
        tracing::error!(error = %err, "configuration validation failed");
        return ExitCode::FAILURE;
    }

    if args.insecure_allow_plaintext {
        tracing::warn!(
            "SECURITY WARNING: --insecure-allow-plaintext is enabled! REST and gRPC traffic, tokens, shares, and plaintexts are NOT encrypted in transit. Do NOT use in production."
        );
    }

    if let Err(err) = server::run(cfg, args.insecure_allow_plaintext).await {
        tracing::error!(error = %err, "strongboxd terminated with error");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

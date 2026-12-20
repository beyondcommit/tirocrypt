mod client;
mod commands;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use zeroize::Zeroizing;

use crate::client::{ClientConfig, VaultClient};
use crate::commands::{run_offline_audit_verify, AuditCommand, Command};

#[derive(Debug, Parser)]
#[command(
    name = "strongbox-cli",
    about = "Strongbox Core administrative and data-plane CLI",
    version
)]
struct Cli {
    /// Strongbox REST API base URL.
    #[arg(
        long,
        default_value = "https://127.0.0.1:8200",
        env = "STRONGBOX_ADDR"
    )]
    addr: String,

    /// Bearer token (service token or OIDC JWT). Prefer STRONGBOX_TOKEN env var.
    #[arg(long, env = "STRONGBOX_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// Path to PEM CA certificate bundle to trust when connecting over TLS.
    #[arg(long, env = "STRONGBOX_CA_CERT")]
    ca_cert: Option<PathBuf>,

    /// Path to PEM client certificate for mTLS authentication.
    #[arg(long, env = "STRONGBOX_CLIENT_CERT")]
    client_cert: Option<PathBuf>,

    /// Path to PEM client private key for mTLS authentication.
    #[arg(long, env = "STRONGBOX_CLIENT_KEY")]
    client_key: Option<PathBuf>,

    /// Target tenant namespace.
    #[arg(long, default_value = "default", env = "STRONGBOX_NAMESPACE")]
    namespace: String,

    #[command(subcommand)]
    command: Command,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    // `audit verify` runs 100% offline without constructing a network client.
    if let Command::Audit {
        cmd: AuditCommand::Verify { pubkey, file },
    } = &cli.command
    {
        return match run_offline_audit_verify(pubkey, file) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let token = cli.token.map(Zeroizing::new);
    let client = match VaultClient::new(ClientConfig {
        base_url: cli.addr,
        token,
        ca_cert_path: cli.ca_cert,
        client_cert_path: cli.client_cert,
        client_key_path: cli.client_key,
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match commands::execute(&client, &cli.namespace, cli.command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

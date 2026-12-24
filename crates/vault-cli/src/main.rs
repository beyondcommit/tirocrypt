mod client;
mod commands;
mod discovery;
mod sigv4;
mod timestamp;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches, Parser};
use vault_core::brand;
use zeroize::Zeroizing;

use crate::client::{ClientConfig, VaultClient};
use crate::commands::{
    run_discovery_sqlite, run_offline_audit_bundle, run_offline_audit_verify, AuditCommand,
    Command, DiscoveryCommand,
};

#[derive(Debug, Parser)]
#[command(name = brand::CLI_NAME, version)]
struct Cli {
    /// REST API base URL.
    #[arg(long)]
    addr: Option<String>,

    /// Bearer token (service token or OIDC JWT).
    #[arg(long)]
    token: Option<String>,

    /// Path to PEM CA certificate bundle to trust when connecting over TLS.
    #[arg(long)]
    ca_cert: Option<PathBuf>,

    /// Path to PEM client certificate for mTLS authentication.
    #[arg(long)]
    client_cert: Option<PathBuf>,

    /// Path to PEM client private key for mTLS authentication.
    #[arg(long)]
    client_key: Option<PathBuf>,

    /// Target tenant namespace.
    #[arg(long)]
    namespace: Option<String>,

    #[command(subcommand)]
    command: Command,
}

fn env_non_empty(suffix: &str) -> Option<String> {
    std::env::var(brand::env_var(suffix))
        .ok()
        .filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    let about = format!("{} administrative and data-plane CLI", brand::BRAND_NAME);
    let addr_help = format!(
        "{} REST API base URL (default: https://127.0.0.1:8200; env: {}).",
        brand::BRAND_NAME,
        brand::env_var("ADDR")
    );
    let token_help = format!(
        "Bearer token (service token or OIDC JWT). Prefer {} env var.",
        brand::env_var("TOKEN")
    );
    let ca_cert_help = format!(
        "Path to PEM CA certificate bundle to trust when connecting over TLS (env: {}).",
        brand::env_var("CA_CERT")
    );
    let client_cert_help = format!(
        "Path to PEM client certificate for mTLS authentication (env: {}).",
        brand::env_var("CLIENT_CERT")
    );
    let client_key_help = format!(
        "Path to PEM client private key for mTLS authentication (env: {}).",
        brand::env_var("CLIENT_KEY")
    );
    let namespace_help = format!(
        "Target tenant namespace (default: default; env: {}).",
        brand::env_var("NAMESPACE")
    );

    let matches = Cli::command()
        .about(about)
        .mut_arg("addr", |a| a.help(addr_help))
        .mut_arg("token", |a| a.help(token_help))
        .mut_arg("ca_cert", |a| a.help(ca_cert_help))
        .mut_arg("client_cert", |a| a.help(client_cert_help))
        .mut_arg("client_key", |a| a.help(client_key_help))
        .mut_arg("namespace", |a| a.help(namespace_help))
        .get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => err.exit(),
    };

    // `discovery` runs 100% offline without constructing a network
    // client. Every variant is handled here so a future variant cannot
    // fall through to network dispatch by accident.
    if let Command::Discovery { cmd } = &cli.command {
        let result = match cmd {
            DiscoveryCommand::Sqlite {
                database,
                sample_rows,
            } => run_discovery_sqlite(database, *sample_rows).await,
        };
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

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
    if let Command::Audit {
        cmd: AuditCommand::Bundle { pubkey, out, file },
    } = &cli.command
    {
        return match run_offline_audit_bundle(pubkey, file, out) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let addr = cli
        .addr
        .or_else(|| env_non_empty("ADDR"))
        .unwrap_or_else(|| "https://127.0.0.1:8200".to_string());
    let token = cli
        .token
        .or_else(|| env_non_empty("TOKEN"))
        .map(Zeroizing::new);
    let ca_cert_path = cli.ca_cert.or_else(|| env_non_empty("CA_CERT").map(PathBuf::from));
    let client_cert_path = cli
        .client_cert
        .or_else(|| env_non_empty("CLIENT_CERT").map(PathBuf::from));
    let client_key_path = cli
        .client_key
        .or_else(|| env_non_empty("CLIENT_KEY").map(PathBuf::from));
    let namespace = cli
        .namespace
        .or_else(|| env_non_empty("NAMESPACE"))
        .unwrap_or_else(|| "default".to_string());

    let client = match VaultClient::new(ClientConfig {
        base_url: addr,
        token,
        ca_cert_path,
        client_cert_path,
        client_key_path,
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match commands::execute(&client, &namespace, cli.command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

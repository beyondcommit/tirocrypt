mod config;
mod seal_http;
mod seal_pkcs11_uds;
mod server;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches, Parser};
use vault_core::brand;
use tracing_subscriber::EnvFilter;

use crate::config::{parse_bool_env, ServerConfig};

#[derive(Debug, Parser)]
#[command(name = brand::DAEMON_NAME, version)]
struct CliArgs {
    /// Ephemeral, automatically unsealed loopback server. Ignores configuration overrides.
    #[arg(long, conflicts_with_all = ["config", "insecure_allow_plaintext"])]
    dev: bool,
    /// Path to TOML configuration file.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Allow plaintext HTTP/gRPC without TLS (unsafe; forbidden when auth.mtls is enabled).
    #[arg(long, default_value_t = false)]
    insecure_allow_plaintext: bool,
}

fn init_tracing() {
    let target = brand::DAEMON_NAME.replace('-', "_");
    let default_filter = format!("{target}=info,vault_service=info,vault_api=info");
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(true)
        .try_init();
}

fn env_non_empty(suffix: &str) -> Option<String> {
    std::env::var(brand::env_var(suffix))
        .ok()
        .filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let about = format!("{} cryptographic vault daemon", brand::BRAND_NAME);
    let config_help = format!(
        "Path to TOML configuration file (default location: {}; env: {}).",
        brand::DEFAULT_CONFIG_PATH,
        brand::env_var("CONFIG")
    );
    let insecure_help = format!(
        "Allow plaintext HTTP/gRPC without TLS (unsafe; forbidden when auth.mtls is enabled; env: {}).",
        brand::env_var("INSECURE_ALLOW_PLAINTEXT")
    );
    let matches = CliArgs::command()
        .about(about)
        .mut_arg("config", |a| a.help(config_help))
        .mut_arg("insecure_allow_plaintext", |a| a.help(insecure_help))
        .get_matches();
    let args = match CliArgs::from_arg_matches(&matches) {
        Ok(a) => a,
        Err(err) => err.exit(),
    };

    if args.dev {
        if let Some(seal_type) = env_non_empty("SEAL_TYPE") {
            if !seal_type.trim().eq_ignore_ascii_case("shamir") {
                tracing::error!(
                    seal_type = %seal_type,
                    "configuration validation failed: --dev cannot be combined with non-shamir [seal].type"
                );
                return ExitCode::FAILURE;
            }
        }
        let mut cfg = ServerConfig::default();
        cfg.storage.backend = config::StorageBackendKind::Memory;
        cfg.audit.json_file.enabled = false;
        cfg.audit.stdout.enabled = true;
        eprintln!("WARNING: local development only. Plaintext, ephemeral storage, automatic unseal.");
        return match server::run(cfg, true, true).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!(%err, "development server failed");
                ExitCode::FAILURE
            }
        };
    }

    let config_path = args.config.or_else(|| env_non_empty("CONFIG").map(PathBuf::from));
    let insecure_allow_plaintext = if args.insecure_allow_plaintext {
        true
    } else if let Some(val) = env_non_empty("INSECURE_ALLOW_PLAINTEXT") {
        let key = brand::env_var("INSECURE_ALLOW_PLAINTEXT");
        match parse_bool_env(&key, &val) {
            Ok(b) => b,
            Err(err) => {
                tracing::error!(error = %err, "environment configuration override failed");
                return ExitCode::FAILURE;
            }
        }
    } else {
        false
    };

    let mut cfg = match &config_path {
        Some(path) => match ServerConfig::from_file(path) {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(error = %err, "configuration load failed");
                return ExitCode::FAILURE;
            }
        },
        None => ServerConfig::default(),
    };

    if let Err(err) = cfg.apply_env_overrides() {
        tracing::error!(error = %err, "environment configuration override failed");
        return ExitCode::FAILURE;
    }

    if let Err(err) = cfg.validate(insecure_allow_plaintext) {
        tracing::error!(error = %err, "configuration validation failed");
        return ExitCode::FAILURE;
    }

    if insecure_allow_plaintext {
        tracing::warn!(
            "SECURITY WARNING: --insecure-allow-plaintext is enabled! REST and gRPC traffic, tokens, shares, and plaintexts are NOT encrypted in transit. Do NOT use in production."
        );
    }

    if let Err(err) = server::run(cfg, insecure_allow_plaintext, false).await {
        tracing::error!(error = %err, daemon = brand::DAEMON_NAME, "daemon terminated with error");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

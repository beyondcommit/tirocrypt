#![forbid(unsafe_code)]

#[cfg(unix)]
mod pkcs11;
#[cfg(unix)]
mod protocol;

#[cfg(unix)]
mod server {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use clap::Parser;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Semaphore;
    use tracing::{error, info, warn};
    use zeroize::Zeroizing;

    use crate::pkcs11::{trim_single_trailing_newline, Pkcs11Backend, Pkcs11Config};
    use crate::protocol::{handle_request_frame, read_frame_bounded, FrameError, KeyBackend, MechanismKind};

    const MAX_CONCURRENT_CONNS: usize = 16;
    const IO_TIMEOUT: Duration = Duration::from_secs(10);
    const PIN_ENV_VAR: &str = "TIROCRYPT_PKCS11_PIN";

    #[derive(Debug, Parser)]
    #[command(
        name = "tirocrypt-pkcs11",
        about = "Isolated PKCS#11 auto-unseal helper serving wrap/unwrap over a private 0600 Unix socket"
    )]
    pub struct Cli {
        /// Absolute path to the Unix domain socket inside a private (0700) directory.
        #[arg(long)]
        pub socket: PathBuf,
        /// Path to the PKCS#11 vendor shared library (.so / .dylib).
        #[arg(long)]
        pub library: PathBuf,
        /// PKCS#11 slot ID (mutually exclusive with --token-label).
        #[arg(long, conflicts_with = "token_label", required_unless_present = "token_label")]
        pub slot_id: Option<u64>,
        /// PKCS#11 token label (mutually exclusive with --slot-id).
        #[arg(long, conflicts_with = "slot_id", required_unless_present = "slot_id")]
        pub token_label: Option<String>,
        /// File containing the token User PIN (falls back to TIROCRYPT_PKCS11_PIN env var).
        #[arg(long)]
        pub pin_file: Option<PathBuf>,
        /// Active AES wrapping key label (used for wrap and unwrap).
        #[arg(long)]
        pub key_label: String,
        /// Previous AES wrapping key label (repeatable; unwrap-only during key rotation).
        #[arg(long = "previous-key-label", action = clap::ArgAction::Append)]
        pub previous_key_labels: Vec<String>,
        /// PKCS#11 wrapping mechanism.
        #[arg(long, value_enum, default_value_t = MechanismKind::AesGcm)]
        pub mechanism: MechanismKind,
    }

    #[cfg(any(target_os = "linux", test))]
    fn parse_effective_uid(status: &str) -> Option<u32> {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut cols = rest.split_whitespace();
                let _real = cols.next()?;
                return cols.next()?.parse::<u32>().ok();
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn verify_owner_uid(uid: u32, what: &str) -> Result<(), String> {
        let status = fs::read_to_string("/proc/self/status")
            .map_err(|_| "unable to verify effective UID".to_string())?;
        let euid = parse_effective_uid(&status)
            .ok_or_else(|| "unable to parse effective UID".to_string())?;
        if uid != euid {
            return Err(format!("{what} is not owned by the current effective UID"));
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn verify_owner_uid(_uid: u32, _what: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn prepare_socket_path(socket_path: &Path) -> Result<(), String> {
        if !socket_path.is_absolute() {
            return Err("--socket must be an absolute path".into());
        }
        if socket_path.file_name().is_none() {
            return Err("--socket must reference a file name".into());
        }
        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| "--socket must have a parent directory".to_string())?;

        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("socket parent must be a real directory (not a symlink)".into());
                }
                if meta.mode() & 0o077 != 0 {
                    return Err(
                        "socket parent directory permissions are too permissive (expected mode 0700)"
                            .into(),
                    );
                }
                verify_owner_uid(meta.uid(), "socket parent directory")?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
                builder
                    .create(parent)
                    .map_err(|e| format!("failed to create socket parent directory: {e}"))?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to set socket parent directory mode 0700: {e}"))?;
                let meta = fs::symlink_metadata(parent)
                    .map_err(|e| format!("failed to inspect socket parent directory: {e}"))?;
                if meta.file_type().is_symlink()
                    || !meta.file_type().is_dir()
                    || meta.mode() & 0o077 != 0
                {
                    return Err("created socket parent directory failed security verification".into());
                }
                verify_owner_uid(meta.uid(), "socket parent directory")?;
            }
            Err(err) => {
                return Err(format!("failed to inspect socket parent directory: {err}"));
            }
        }

        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("existing socket path is a symlink; refusing to remove".into());
                }
                if !meta.file_type().is_socket() {
                    return Err("existing socket path is not a Unix domain socket; refusing to remove".into());
                }
                verify_owner_uid(meta.uid(), "existing socket")?;
                fs::remove_file(socket_path)
                    .map_err(|e| format!("failed to remove stale socket: {e}"))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed to inspect existing socket path: {err}"));
            }
        }

        Ok(())
    }

    fn bind_private_socket(socket_path: &Path) -> Result<UnixListener, String> {
        prepare_socket_path(socket_path)?;
        let listener =
            UnixListener::bind(socket_path).map_err(|e| format!("failed to bind socket: {e}"))?;
        if let Err(err) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(socket_path);
            return Err(format!("failed to chmod socket to 0600: {err}"));
        }
        let meta = match fs::symlink_metadata(socket_path) {
            Ok(m) => m,
            Err(err) => {
                let _ = fs::remove_file(socket_path);
                return Err(format!("failed to stat bound socket: {err}"));
            }
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_socket()
            || meta.mode() & 0o077 != 0
        {
            let _ = fs::remove_file(socket_path);
            return Err("bound socket failed security verification".into());
        }
        if let Err(err) = verify_owner_uid(meta.uid(), "bound socket") {
            let _ = fs::remove_file(socket_path);
            return Err(err);
        }
        Ok(listener)
    }

    fn cleanup_socket(socket_path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(socket_path) {
            if !meta.file_type().is_symlink() && meta.file_type().is_socket() {
                let _ = fs::remove_file(socket_path);
            }
        }
    }

    pub fn load_pin(pin_file: Option<&Path>) -> Result<Zeroizing<String>, String> {
        if let Some(path) = pin_file {
            let raw = Zeroizing::new(
                fs::read_to_string(path).map_err(|_| "failed to read --pin-file".to_string())?,
            );
            return Ok(trim_single_trailing_newline(raw));
        }
        match std::env::var(PIN_ENV_VAR) {
            Ok(val) => Ok(trim_single_trailing_newline(Zeroizing::new(val))),
            Err(std::env::VarError::NotPresent) => Ok(Zeroizing::new(String::new())),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("{PIN_ENV_VAR} is not valid UTF-8"))
            }
        }
    }

    async fn handle_connection(mut stream: UnixStream, backend: Arc<dyn KeyBackend>) {
        let work = async move {
            let frame = match read_frame_bounded(&mut stream).await {
                Ok(Some(f)) => f,
                Ok(None) => return,
                Err(FrameError::TooLarge) => {
                    let _ = stream
                        .write_all(b"{\"ok\":false,\"error\":\"request exceeded frame limit\"}\n")
                        .await;
                    let _ = stream.flush().await;
                    return;
                }
                Err(FrameError::Incomplete) => {
                    let _ = stream
                        .write_all(b"{\"ok\":false,\"error\":\"incomplete request frame\"}\n")
                        .await;
                    let _ = stream.flush().await;
                    return;
                }
                Err(FrameError::Io) => return,
            };

            let backend_clone = Arc::clone(&backend);
            let resp = match tokio::task::spawn_blocking(move || {
                handle_request_frame(&frame, backend_clone.as_ref())
            })
            .await
            {
                Ok(r) => r,
                Err(_) => Zeroizing::new(
                    b"{\"ok\":false,\"error\":\"internal worker failure\"}\n".to_vec(),
                ),
            };

            let _ = stream.write_all(&resp).await;
            let _ = stream.flush().await;
        };

        if tokio::time::timeout(IO_TIMEOUT, work).await.is_err() {
            warn!("timed out handling pkcs11 helper connection");
        }
    }

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_target(false)
            .init();

        let cli = Cli::parse();
        let pin = load_pin(cli.pin_file.as_deref())?;
        let cfg = Pkcs11Config {
            library_path: cli.library,
            slot_id: cli.slot_id,
            token_label: cli.token_label,
            pin,
            key_label: cli.key_label,
            previous_key_labels: cli.previous_key_labels,
            mechanism: cli.mechanism,
        };

        let backend: Arc<dyn KeyBackend> = Arc::new(Pkcs11Backend::open(cfg)?);
        let listener = bind_private_socket(&cli.socket)?;
        info!(
            socket = %cli.socket.display(),
            key_label = backend.active_key_id(),
            mechanism = backend.mechanism().as_str(),
            "tirocrypt-pkcs11 listening"
        );

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

        loop {
            let permit = tokio::select! {
                _ = sigterm.recv() => {
                    info!("received SIGTERM; shutting down");
                    break;
                }
                _ = sigint.recv() => {
                    info!("received SIGINT; shutting down");
                    break;
                }
                res = Arc::clone(&semaphore).acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };

            tokio::select! {
                _ = sigterm.recv() => {
                    drop(permit);
                    info!("received SIGTERM; shutting down");
                    break;
                }
                _ = sigint.recv() => {
                    drop(permit);
                    info!("received SIGINT; shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let backend_ref = Arc::clone(&backend);
                            tokio::spawn(async move {
                                handle_connection(stream, backend_ref).await;
                                drop(permit);
                            });
                        }
                        Err(err) => {
                            drop(permit);
                            error!(error = %err, "failed to accept Unix socket connection");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }

        // Drain in-flight requests briefly before removing the socket.
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            semaphore.acquire_many(MAX_CONCURRENT_CONNS as u32),
        )
        .await;
        cleanup_socket(&cli.socket);
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use clap::Parser;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct TempDir(PathBuf);
        impl TempDir {
            fn new(mode: u32) -> Self {
                use std::sync::atomic::{AtomicU64, Ordering};
                static COUNTER: AtomicU64 = AtomicU64::new(0);
                let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
                let p = std::env::temp_dir().join(format!(
                    "tc-p11-srv-{}-{}-{}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos(),
                    seq
                ));
                fs::create_dir(&p).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
                Self(p)
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn parses_effective_uid_from_proc_status() {
            let sample = "Name:\ttirocrypt-pkcs11\nUid:\t1000\t10001\t10001\t10001\n";
            assert_eq!(parse_effective_uid(sample), Some(10001));
            assert_eq!(parse_effective_uid("Name:\tx\n"), None);
        }

        #[test]
        fn cli_enforces_slot_xor_token_and_has_no_pin_flag() {
            assert!(Cli::try_parse_from([
                "tirocrypt-pkcs11",
                "--socket",
                "/run/tc/p11.sock",
                "--library",
                "/usr/lib/libsofthsm2.so",
                "--slot-id",
                "0",
                "--key-label",
                "wrap-v2",
                "--previous-key-label",
                "wrap-v1",
                "--previous-key-label",
                "wrap-v0",
                "--mechanism",
                "aes-key-wrap-pad",
            ])
            .is_ok());

            assert!(Cli::try_parse_from([
                "tirocrypt-pkcs11",
                "--socket",
                "/run/tc/p11.sock",
                "--library",
                "/usr/lib/libsofthsm2.so",
                "--token-label",
                "tirocrypt",
                "--key-label",
                "wrap-v2",
            ])
            .is_ok());

            // Neither slot-id nor token-label.
            assert!(Cli::try_parse_from([
                "tirocrypt-pkcs11",
                "--socket",
                "/run/tc/p11.sock",
                "--library",
                "/usr/lib/libsofthsm2.so",
                "--key-label",
                "wrap-v2",
            ])
            .is_err());

            // Both slot-id and token-label.
            assert!(Cli::try_parse_from([
                "tirocrypt-pkcs11",
                "--socket",
                "/run/tc/p11.sock",
                "--library",
                "/usr/lib/libsofthsm2.so",
                "--slot-id",
                "0",
                "--token-label",
                "tirocrypt",
                "--key-label",
                "wrap-v2",
            ])
            .is_err());

            // --pin CLI flag must not exist.
            assert!(Cli::try_parse_from([
                "tirocrypt-pkcs11",
                "--socket",
                "/run/tc/p11.sock",
                "--library",
                "/usr/lib/libsofthsm2.so",
                "--slot-id",
                "0",
                "--key-label",
                "wrap-v2",
                "--pin",
                "1234",
            ])
            .is_err());
        }

        #[test]
        fn pin_file_trims_single_trailing_newline() {
            let dir = TempDir::new(0o700);
            let pin_path = dir.0.join("pin.txt");
            fs::write(&pin_path, "secret-pin\r\n").unwrap();
            assert_eq!(load_pin(Some(&pin_path)).unwrap().as_str(), "secret-pin");
        }

        #[tokio::test]
        async fn socket_dir_and_stale_socket_security_checks() {
            let bad_dir = TempDir::new(0o755);
            let bad_sock = bad_dir.0.join("pkcs11.sock");
            assert!(prepare_socket_path(&bad_sock)
                .unwrap_err()
                .contains("permissive"));

            let good_dir = TempDir::new(0o700);
            let relative = Path::new("relative.sock");
            assert!(prepare_socket_path(relative)
                .unwrap_err()
                .contains("absolute"));

            // Refuse to remove regular file.
            let reg = good_dir.0.join("regular");
            fs::write(&reg, b"keep").unwrap();
            assert!(prepare_socket_path(&reg)
                .unwrap_err()
                .contains("not a Unix domain socket"));
            assert!(reg.exists());

            // Refuse to remove symlink.
            let link = good_dir.0.join("link.sock");
            std::os::unix::fs::symlink(&reg, &link).unwrap();
            assert!(prepare_socket_path(&link).unwrap_err().contains("symlink"));
            assert!(link.symlink_metadata().is_ok());

            // Refuse symlinked parent directory.
            let parent_link = good_dir.0.join("dir-link");
            std::os::unix::fs::symlink(&good_dir.0, &parent_link).unwrap();
            assert!(prepare_socket_path(&parent_link.join("p.sock"))
                .unwrap_err()
                .contains("symlink"));

            // Remove stale socket safely and bind with 0600.
            let sock = good_dir.0.join("pkcs11.sock");
            {
                let _stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            }
            assert!(sock.exists());
            let listener = bind_private_socket(&sock).unwrap();
            let meta = fs::symlink_metadata(&sock).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600);
            drop(listener);
            cleanup_socket(&sock);
            assert!(!sock.exists());

            // Missing leaf dir is created with 0700.
            let nested = good_dir.0.join("sub").join("pkcs11.sock");
            let nested_listener = bind_private_socket(&nested).unwrap();
            let nested_dir_meta = fs::symlink_metadata(nested.parent().unwrap()).unwrap();
            assert_eq!(nested_dir_meta.mode() & 0o777, 0o700);
            drop(nested_listener);
            cleanup_socket(&nested);
        }

        #[tokio::test]
        async fn unix_socket_handler_serves_ping_and_rejects_oversized_frame() {
            use crate::protocol::{MechanismKind, ROOT_KEY_LEN};
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

            struct PingBackend;
            impl KeyBackend for PingBackend {
                fn active_key_id(&self) -> &str {
                    "wrap-key"
                }
                fn mechanism(&self) -> MechanismKind {
                    MechanismKind::AesGcm
                }
                fn is_allowed_unwrap_key(&self, key_id: &str) -> bool {
                    key_id == "wrap-key"
                }
                fn wrap(&self, _: &str, _: &[u8; ROOT_KEY_LEN], _: &[u8]) -> Result<Vec<u8>, &'static str> {
                    Err("unused")
                }
                fn unwrap(
                    &self,
                    _: &str,
                    _: MechanismKind,
                    _: &[u8],
                    _: &[u8],
                ) -> Result<Zeroizing<[u8; ROOT_KEY_LEN]>, &'static str> {
                    Err("unused")
                }
            }

            let dir = TempDir::new(0o700);
            let sock = dir.0.join("handler.sock");
            let listener = bind_private_socket(&sock).unwrap();
            let backend: Arc<dyn KeyBackend> = Arc::new(PingBackend);

            let srv = tokio::spawn(async move {
                for _ in 0..2 {
                    let (stream, _) = listener.accept().await.unwrap();
                    handle_connection(stream, Arc::clone(&backend)).await;
                }
            });

            // 1. Valid ping frame.
            let mut s1 = UnixStream::connect(&sock).await.unwrap();
            s1.write_all(b"{\"op\":\"ping\"}\n").await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut s1).read_line(&mut line).await.unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(v["ok"], true);
            assert_eq!(v["key_id"], "wrap-key");
            assert_eq!(v["mechanism"], "aes-gcm");

            // 2. Oversized frame rejected cleanly.
            let mut s2 = UnixStream::connect(&sock).await.unwrap();
            let mut big = vec![b'x'; crate::protocol::MAX_FRAME_BYTES + 16];
            big.push(b'\n');
            let _ = s2.write_all(&big).await;
            let mut err_line = String::new();
            let _ = BufReader::new(&mut s2).read_line(&mut err_line).await;
            let ev: serde_json::Value = serde_json::from_str(&err_line).unwrap();
            assert_eq!(ev["ok"], false);
            assert!(ev["error"].as_str().unwrap().contains("frame limit"));

            srv.await.unwrap();
            cleanup_socket(&sock);
        }
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    server::run().await
}

#[cfg(not(unix))]
fn main() {
    eprintln!("tirocrypt-pkcs11 requires Unix domain sockets");
    std::process::exit(1);
}

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use axum_server::Handle;
use vault_api::proto::vault_service_server::VaultServiceServer;
use vault_api::{
    build_reloadable_server_config, build_router, extract_peer_identities, PeerIdentities,
    RateLimiter, ReloadableCertResolver, RestConfig, GrpcVaultService, TlsConfig,
};
use vault_audit::{
    CompositeAuditSink, JsonFileAuditSink, PostgresAuditSink, StdoutAuditSink,
};
use vault_auth::{
    CompositeAuthenticator, MtlsAuthenticator, OidcAuthenticator, TokenAuthenticator,
};
use vault_core::{AuditSink, Authenticator, RootKeyWrapper, Seal, StorageBackend, SystemClock};
use vault_crypto::{AutoSeal, CipherRegistry, SEAL_TYPE};
use vault_service::{VaultMetrics, VaultService};
use vault_storage::{InMemoryStorage, PostgresStorage, SqliteStorage};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server as TonicServer;

use crate::config::{SealKind, ServerConfig, StorageBackendKind};
use crate::seal_http::HttpKmsWrapper;
use crate::seal_pkcs11_uds::Pkcs11UdsWrapper;

const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone, Debug)]
struct MtlsRestAcceptor {
    inner: RustlsAcceptor,
}

impl MtlsRestAcceptor {
    fn new(inner: RustlsAcceptor) -> Self {
        Self { inner }
    }
}

#[derive(Clone)]
struct PeerExtensionService<S> {
    inner: S,
    peer: PeerIdentities,
}

impl<S, ReqBody> tower::Service<http::Request<ReqBody>> for PeerExtensionService<S>
where
    S: tower::Service<http::Request<ReqBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<ReqBody>) -> Self::Future {
        req.extensions_mut().insert(self.peer.clone());
        self.inner.call(req)
    }
}

impl<S> Accept<TcpStream, S> for MtlsRestAcceptor
where
    S: Send + 'static,
{
    type Stream = TlsStream<TcpStream>;
    type Service = PeerExtensionService<<RustlsAcceptor as Accept<TcpStream, S>>::Service>;
    type Future =
        Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let fut = self.inner.accept(stream, service);
        Box::pin(async move {
            let (tls_stream, svc) = fut.await?;
            let (_, server_conn) = tls_stream.get_ref();
            let peer = server_conn
                .peer_certificates()
                .map(extract_peer_identities)
                .unwrap_or_default();
            Ok((tls_stream, PeerExtensionService { inner: svc, peer }))
        })
    }
}

enum WiredStorage {
    Memory(Arc<InMemoryStorage>),
    Sqlite(Arc<SqliteStorage>),
    Postgres(Arc<PostgresStorage>),
}

impl WiredStorage {
    fn as_backend(&self) -> Arc<dyn StorageBackend> {
        match self {
            Self::Memory(s) => s.clone(),
            Self::Sqlite(s) => s.clone(),
            Self::Postgres(s) => s.clone(),
        }
    }

    fn pg_pool(&self) -> Option<vault_storage::PostgresStorage> {
        match self {
            Self::Postgres(pg) => Some((**pg).clone()),
            _ => None,
        }
    }
}

async fn wire_storage(cfg: &ServerConfig) -> Result<WiredStorage, String> {
    match cfg.storage.backend {
        StorageBackendKind::Memory => Ok(WiredStorage::Memory(Arc::new(InMemoryStorage::new()))),
        StorageBackendKind::Sqlite => {
            let url = cfg
                .storage
                .database_url
                .as_deref()
                .ok_or_else(|| "missing sqlite database_url".to_string())?;
            let storage = SqliteStorage::connect(url)
                .await
                .map_err(|e| format!("failed to connect to sqlite storage: {e}"))?;
            Ok(WiredStorage::Sqlite(Arc::new(storage)))
        }
        StorageBackendKind::Postgres => {
            let url = cfg
                .storage
                .database_url
                .as_deref()
                .ok_or_else(|| "missing postgres database_url".to_string())?;
            let storage = PostgresStorage::connect(url, cfg.storage.max_connections)
                .await
                .map_err(|e| format!("failed to connect to postgres storage: {e}"))?;
            Ok(WiredStorage::Postgres(Arc::new(storage)))
        }
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    Ok(())
}

fn wire_audit_sink(
    cfg: &ServerConfig,
    wired_storage: &WiredStorage,
) -> Result<Arc<dyn AuditSink>, String> {
    let mut sinks: Vec<Arc<dyn AuditSink>> = Vec::new();

    if cfg.audit.json_file.enabled {
        ensure_parent_dir(&cfg.audit.json_file.path)?;
        let file_sink =
            JsonFileAuditSink::open(&cfg.audit.json_file.path, cfg.audit.json_file.fsync)
                .map_err(|e| format!("failed to open json_file audit sink: {e}"))?;
        sinks.push(Arc::new(file_sink));
    }

    if cfg.audit.stdout.enabled {
        sinks.push(Arc::new(StdoutAuditSink::new()));
    }

    if cfg.audit.postgres.enabled {
        let pg = wired_storage.pg_pool().ok_or_else(|| {
            "audit.postgres.enabled requires storage.backend = \"postgres\"".to_string()
        })?;
        sinks.push(Arc::new(PostgresAuditSink::new(pg.pool().clone())));
    }

    match sinks.len() {
        0 => Err("no audit sinks configured".into()),
        1 => Ok(sinks.into_iter().next().expect("checked len == 1")),
        _ => Ok(Arc::new(CompositeAuditSink::new(
            sinks,
            cfg.audit.mode.into(),
        ))),
    }
}

fn wire_authenticator(
    cfg: &ServerConfig,
    storage: Arc<dyn StorageBackend>,
    seal: Arc<dyn Seal>,
    clock: Arc<SystemClock>,
) -> Arc<dyn Authenticator> {
    let mut auths: Vec<Arc<dyn Authenticator>> = Vec::new();
    auths.push(Arc::new(TokenAuthenticator::new(storage, seal, clock.clone())));

    if !cfg.auth.oidc.issuers.is_empty() {
        auths.push(Arc::new(OidcAuthenticator::new(
            cfg.auth.oidc.issuers.clone(),
            clock,
        )));
    }

    if cfg.auth.mtls.is_active() {
        auths.push(Arc::new(MtlsAuthenticator::new(cfg.auth.mtls.rules.clone())));
    }

    Arc::new(CompositeAuthenticator::new(auths))
}

struct TlsListener {
    incoming: TcpListenerStream,
    acceptor: TlsAcceptor,
    handshakes: JoinSet<io::Result<TlsStream<TcpStream>>>,
    incoming_closed: bool,
}

impl TlsListener {
    fn new(incoming: TcpListenerStream, acceptor: TlsAcceptor) -> Self {
        Self {
            incoming,
            acceptor,
            handshakes: JoinSet::new(),
            incoming_closed: false,
        }
    }
}

impl tokio_stream::Stream for TlsListener {
    type Item = io::Result<TlsStream<TcpStream>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.handshakes.poll_join_next(cx) {
                Poll::Ready(Some(Ok(Ok(tls_stream)))) => {
                    return Poll::Ready(Some(Ok(tls_stream)));
                }
                Poll::Ready(Some(Ok(Err(err)))) => {
                    tracing::debug!(error = %err, "gRPC TLS handshake failed");
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Err(join_err))) => {
                    tracing::debug!(error = %join_err, "gRPC TLS handshake task failed");
                    continue;
                }
                Poll::Ready(None) | Poll::Pending => {}
            }

            if self.incoming_closed {
                return if self.handshakes.is_empty() {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                };
            }

            match Pin::new(&mut self.incoming).poll_next(cx) {
                Poll::Ready(Some(Ok(tcp_stream))) => {
                    let acceptor = self.acceptor.clone();
                    self.handshakes
                        .spawn(async move { acceptor.accept(tcp_stream).await });
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(None) => {
                    self.incoming_closed = true;
                    if self.handshakes.is_empty() {
                        return Poll::Ready(None);
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn build_tls_configs(
    cfg: &ServerConfig,
    metrics: Arc<VaultMetrics>,
) -> Result<(RustlsConfig, TlsAcceptor, Arc<ReloadableCertResolver>), String> {
    let cert_path = cfg
        .tls
        .cert_path
        .clone()
        .ok_or_else(|| "tls.cert_path is required".to_string())?;
    let key_path = cfg
        .tls
        .key_path
        .clone()
        .ok_or_else(|| "tls.key_path is required".to_string())?;

    let tls_cfg = TlsConfig {
        cert_path: cert_path.clone(),
        key_path: key_path.clone(),
        client_ca_path: cfg.tls.client_ca_path.clone(),
        require_client_cert: cfg.tls.require_client_cert,
    };

    let cert_resolver = Arc::new(
        ReloadableCertResolver::load(&cert_path, &key_path, Some(metrics))
            .map_err(|e| format!("failed to load reloadable TLS certificate/key: {e}"))?,
    );
    let mut rest_server_cfg = build_reloadable_server_config(&tls_cfg, cert_resolver.clone())
        .map_err(|e| format!("failed to build REST TLS config: {e}"))?;
    rest_server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let rest_rustls = RustlsConfig::from_config(Arc::new(rest_server_cfg));

    let mut grpc_server_cfg = build_reloadable_server_config(&tls_cfg, cert_resolver.clone())
        .map_err(|e| format!("failed to build gRPC TLS config: {e}"))?;
    grpc_server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let grpc_tls = TlsAcceptor::from(Arc::new(grpc_server_cfg));

    Ok((rest_rustls, grpc_tls, cert_resolver))
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = match tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        ) {
            Ok(s) => Some(s),
            Err(err) => {
                tracing::warn!(error = %err, "failed to register SIGTERM handler");
                None
            }
        };

        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    tracing::error!(error = %err, "SIGINT listener failed");
                }
            }
            _ = async {
                if let Some(ref mut stream) = sigterm {
                    stream.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "SIGINT listener failed");
        }
    }
}

async fn wait_for_watch_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn spawn_rest_server(
    router: Router,
    listen_addr: SocketAddr,
    rest_tls: Option<RustlsConfig>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<(), String>>), String> {
    match rest_tls {
        Some(rustls_cfg) => {
            let std_listener = std::net::TcpListener::bind(listen_addr)
                .map_err(|e| format!("failed to bind REST TLS listener on {listen_addr}: {e}"))?;
            let bound_addr = std_listener
                .local_addr()
                .map_err(|e| format!("failed to read REST listener local_addr: {e}"))?;
            let server = axum_server::from_tcp(std_listener)
                .map_err(|e| format!("failed to configure REST TLS listener: {e}"))?;
            let handle = Handle::new();
            let shutdown_handle = handle.clone();
            tokio::spawn(async move {
                wait_for_watch_shutdown(shutdown_rx).await;
                shutdown_handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
            });

            let acceptor = MtlsRestAcceptor::new(RustlsAcceptor::new(rustls_cfg));
            let task = tokio::spawn(async move {
                server
                    .acceptor(acceptor)
                    .handle(handle)
                    .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .map_err(|e| format!("REST TLS server failed: {e}"))
            });
            Ok((bound_addr, task))
        }
        None => {
            let std_listener = std::net::TcpListener::bind(listen_addr)
                .map_err(|e| format!("failed to bind REST listener on {listen_addr}: {e}"))?;
            std_listener
                .set_nonblocking(true)
                .map_err(|e| format!("failed to set REST listener nonblocking: {e}"))?;
            let listener = TcpListener::from_std(std_listener)
                .map_err(|e| format!("failed to adopt REST listener: {e}"))?;
            let bound_addr = listener
                .local_addr()
                .map_err(|e| format!("failed to read REST listener local_addr: {e}"))?;

            let task = tokio::spawn(async move {
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(wait_for_watch_shutdown(shutdown_rx))
                .await
                .map_err(|e| format!("REST server failed: {e}"))
            });
            Ok((bound_addr, task))
        }
    }
}

fn spawn_grpc_server(
    grpc_service: GrpcVaultService,
    listen_addr: SocketAddr,
    grpc_tls: Option<TlsAcceptor>,
    max_body_bytes: usize,
    max_concurrency: usize,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<(), String>>), String> {
    let std_listener = std::net::TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind gRPC listener on {listen_addr}: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set gRPC listener nonblocking: {e}"))?;
    let listener = TcpListener::from_std(std_listener)
        .map_err(|e| format!("failed to adopt gRPC listener: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read gRPC listener local_addr: {e}"))?;
    let incoming = TcpListenerStream::new(listener);

    let svc = VaultServiceServer::new(grpc_service).max_decoding_message_size(max_body_bytes);
    let mut builder = TonicServer::builder().concurrency_limit_per_connection(max_concurrency);

    let task = tokio::spawn(async move {
        let res = match grpc_tls {
            Some(acceptor) => {
                builder
                    .add_service(svc)
                    .serve_with_incoming_shutdown(
                        TlsListener::new(incoming, acceptor),
                        wait_for_watch_shutdown(shutdown_rx),
                    )
                    .await
            }
            None => {
                builder
                    .add_service(svc)
                    .serve_with_incoming_shutdown(incoming, wait_for_watch_shutdown(shutdown_rx))
                    .await
            }
        };
        res.map_err(|e| format!("gRPC server failed: {e}"))
    });
    Ok((bound_addr, task))
}

async fn metrics_handler(State(service): State<Arc<VaultService>>) -> Response {
    let health = service.health().await;
    let body = service.metrics().render_prometheus(health.seal_state);
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE))],
        body,
    )
        .into_response()
}

fn spawn_metrics_server(
    service: Arc<VaultService>,
    listen_addr: SocketAddr,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<(), String>>), String> {
    let std_listener = std::net::TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind metrics listener on {listen_addr}: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set metrics listener nonblocking: {e}"))?;
    let listener = TcpListener::from_std(std_listener)
        .map_err(|e| format!("failed to adopt metrics listener: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read metrics listener local_addr: {e}"))?;

    let router = Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(service);

    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(wait_for_watch_shutdown(shutdown_rx))
            .await
            .map_err(|e| format!("metrics server failed: {e}"))
    });
    Ok((bound_addr, task))
}

async fn wait_optional_task(
    task: &mut Option<tokio::task::JoinHandle<Result<(), String>>>,
) -> Result<Result<(), String>, tokio::task::JoinError> {
    match task {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    }
}

async fn wait_optional_interval(interval: &mut Option<tokio::time::Interval>) {
    match interval {
        Some(timer) => {
            timer.tick().await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
async fn wait_sighup(signal: &mut Option<tokio::signal::unix::Signal>) {
    match signal {
        Some(stream) => {
            if stream.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(not(unix))]
async fn wait_sighup(_signal: &mut Option<()>) {
    std::future::pending::<()>().await;
}

async fn handle_sighup(
    cert_resolver: Option<&Arc<ReloadableCertResolver>>,
    service: &Arc<VaultService>,
) {
    tracing::info!("SIGHUP received; reloading TLS certificates and audit sinks");
    if let Some(resolver) = cert_resolver {
        if let Err(err) = resolver.reload() {
            tracing::warn!(error = %err, "SIGHUP TLS certificate reload failed");
        }
    }
    if let Err(err) = service.reopen_audit_sinks().await {
        tracing::error!(error = %err, "SIGHUP audit sink reopen failed");
    } else {
        tracing::info!("reopened audit sinks on SIGHUP");
    }
}

fn wire_seal_wrapper(cfg: &ServerConfig) -> Result<Option<Arc<dyn RootKeyWrapper>>, String> {
    match cfg.seal.seal_type {
        SealKind::Shamir => Ok(None),
        SealKind::HttpKms => Ok(Some(Arc::new(HttpKmsWrapper::new(&cfg.seal.http_kms)?))),
        SealKind::Pkcs11Uds => Ok(Some(Arc::new(Pkcs11UdsWrapper::new(
            &cfg.seal.pkcs11_uds,
        )?))),
    }
}

async fn attempt_startup_auto_unseal(
    service: &VaultService,
    retries: u32,
    retry_delay: Duration,
    shutdown_rx: watch::Receiver<bool>,
) -> bool {
    let initial_manual_seal = service.manual_seal_count();
    let total_attempts = retries.saturating_add(1);
    for attempt in 1..=total_attempts {
        if *shutdown_rx.borrow() {
            tracing::info!("startup auto-unseal cancelled by shutdown signal");
            return false;
        }
        if service.manual_seal_count() != initial_manual_seal {
            tracing::info!("startup auto-unseal cancelled after manual seal");
            return false;
        }
        if service.health().await.seal_state != vault_core::SealState::Sealed {
            return true;
        }

        let outcome = tokio::select! {
            biased;
            _ = wait_for_watch_shutdown(shutdown_rx.clone()) => {
                tracing::info!("startup auto-unseal cancelled by shutdown signal");
                return false;
            }
            res = service.auto_unseal_if_not_manually_sealed(initial_manual_seal) => res,
        };

        match outcome {
            Ok(status) => {
                tracing::info!(
                    seal_type = %status.seal_type,
                    generation = status.generation,
                    attempt,
                    "startup auto-unseal succeeded"
                );
                return true;
            }
            Err(err) => {
                if *shutdown_rx.borrow() {
                    tracing::info!("startup auto-unseal cancelled by shutdown signal");
                    return false;
                }
                if service.manual_seal_count() != initial_manual_seal {
                    tracing::info!("startup auto-unseal cancelled after manual seal");
                    return false;
                }
                if service.health().await.seal_state == vault_core::SealState::Unsealed {
                    return true;
                }
                if matches!(err, vault_core::CoreError::Sealed) {
                    return false;
                }
                if attempt < total_attempts {
                    tracing::warn!(
                        attempt,
                        total_attempts,
                        retry_delay_secs = retry_delay.as_secs(),
                        error = %err,
                        "startup auto-unseal attempt failed; retrying"
                    );
                    if !retry_delay.is_zero() {
                        tokio::select! {
                            _ = tokio::time::sleep(retry_delay) => {}
                            _ = wait_for_watch_shutdown(shutdown_rx.clone()) => {
                                tracing::info!("startup auto-unseal cancelled by shutdown signal");
                                return false;
                            }
                        }
                    }
                    if service.manual_seal_count() != initial_manual_seal {
                        tracing::info!("startup auto-unseal cancelled after manual seal");
                        return false;
                    }
                } else {
                    tracing::error!(
                        attempts = total_attempts,
                        error = %err,
                        "startup auto-unseal exhausted retries; staying Sealed (use Shamir recovery shares or POST /v1/sys/unseal/auto)"
                    );
                }
            }
        }
    }
    false
}

pub async fn run(cfg: ServerConfig, insecure_allow_plaintext: bool, dev: bool) -> Result<(), String> {
    if dev && cfg.seal.seal_type != SealKind::Shamir {
        return Err("refusing to start: --dev cannot be combined with non-shamir [seal].type".into());
    }

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let wired_storage = wire_storage(&cfg).await?;
    let storage = wired_storage.as_backend();

    let wrapper = wire_seal_wrapper(&cfg)?;
    let persisted_meta = storage
        .get_seal_metadata()
        .await
        .map_err(|e| format!("failed to load seal metadata from storage: {e}"))?;

    let configured_seal_type = cfg.seal.seal_type();
    let seal_mismatch = persisted_meta
        .as_ref()
        .is_some_and(|meta| meta.seal_type != configured_seal_type);
    if let Some(meta) = &persisted_meta {
        if seal_mismatch {
            tracing::warn!(
                persisted_seal_type = %meta.seal_type,
                configured_seal_type = %configured_seal_type,
                "persisted seal_type does not match configured [seal].type; keeping persisted metadata unchanged — unseal with Shamir recovery shares and run POST /v1/sys/seal/migrate"
            );
        }
    }

    let should_auto_unseal = !dev
        && persisted_meta.as_ref().is_some_and(|meta| {
            !seal_mismatch
                && meta.seal_type != SEAL_TYPE
                && meta.auto_seal_ciphertext.is_some()
        });

    let seal: Arc<AutoSeal> = match persisted_meta {
        Some(metadata) => {
            tracing::info!(
                seal_type = %metadata.seal_type,
                threshold = metadata.threshold,
                shares = metadata.shares,
                "loaded persisted seal metadata; starting in Sealed state"
            );
            Arc::new(AutoSeal::new_sealed(metadata, wrapper))
        }
        None => {
            tracing::info!(
                configured_seal_type = %configured_seal_type,
                "no persisted seal metadata found; starting in Uninitialized state"
            );
            Arc::new(AutoSeal::new_uninitialized(wrapper))
        }
    };

    let ciphers = Arc::new(CipherRegistry::new_default());
    let audit_sink = wire_audit_sink(&cfg, &wired_storage)?;
    let clock = Arc::new(SystemClock);

    let service = Arc::new(VaultService::new(
        cfg.to_service_config(),
        storage.clone(),
        seal.clone(),
        ciphers,
        audit_sink,
        clock.clone(),
    ));
    let (rest_tls, grpc_tls, cert_resolver) = if insecure_allow_plaintext {
        (None, None, None)
    } else {
        let (r, g, resolver) = build_tls_configs(&cfg, service.metrics())?;
        (Some(r), Some(g), Some(resolver))
    };

    let proxies = vault_api::TrustedProxies::parse(&cfg.server.trusted_proxies)?;
    let dev_token = if dev {
        let init = service.init(vault_service::InitRequest { shares: 1, threshold: 1 })
            .await.map_err(|e| e.to_string())?;
        service.unseal(init.shares.into_iter().next().ok_or("missing development share")?)
            .await.map_err(|e| e.to_string())?;
        Some(init.bootstrap_token)
    } else {
        None
    };

    let authenticator = wire_authenticator(&cfg, storage, seal, clock);

    let bg_handle = service.start_background_tasks();

    let dedicated_metrics_addr = if cfg.server.metrics_enabled {
        cfg.server.metrics_listen_addr
    } else {
        None
    };
    let rest_metrics_enabled = cfg.server.metrics_enabled && dedicated_metrics_addr.is_none();
    let rate_limit_cfg = cfg.rate_limit.to_rate_limit_config();

    let router = build_router(
        service.clone(),
        authenticator.clone(),
        RestConfig {
            trusted_proxies: proxies.clone(),
            cors_allowed_origins: cfg.server.cors_allowed_origins.clone(),
            max_body_bytes: cfg.server.max_body_bytes,
            max_concurrency: cfg.server.max_concurrency,
            metrics_enabled: rest_metrics_enabled,
            rate_limit: rate_limit_cfg.clone(),
            transit_namespace: cfg
                .transit_compat
                .enabled
                .then(|| cfg.transit_compat.namespace.clone()),
        },
    );
    let grpc_rate_limiter = Arc::new(RateLimiter::new(rate_limit_cfg));
    let grpc_service =
        GrpcVaultService::with_rate_limiter(service.clone(), authenticator, grpc_rate_limiter)
            .with_trusted_proxies(proxies);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let (rest_addr, mut rest_task) = spawn_rest_server(
        router,
        cfg.server.rest_listen_addr,
        rest_tls,
        shutdown_rx.clone(),
    )?;
    let (grpc_addr, mut grpc_task) = spawn_grpc_server(
        grpc_service,
        cfg.server.grpc_listen_addr,
        grpc_tls,
        cfg.server.max_body_bytes,
        cfg.server.max_concurrency,
        shutdown_rx.clone(),
    )?;
    let (metrics_addr, mut metrics_task) = match dedicated_metrics_addr {
        Some(addr) => {
            let (bound, task) = spawn_metrics_server(service.clone(), addr, shutdown_rx.clone())?;
            (Some(bound), Some(task))
        }
        None => (None, None),
    };

    // Run startup auto-unseal after binding listeners so health probes, Shamir recovery,
    // and SIGTERM remain responsive during an external KMS/HSM outage.
    let mut startup_unseal_task = if should_auto_unseal {
        let svc = service.clone();
        let retries = cfg.seal.startup_retries;
        let delay = Duration::from_secs(cfg.seal.startup_retry_delay_secs);
        let rx = shutdown_rx;
        Some(tokio::spawn(async move {
            let _ = attempt_startup_auto_unseal(&svc, retries, delay, rx).await;
        }))
    } else {
        None
    };

    if let Some(secret) = dev_token {
        let token = std::str::from_utf8(secret.as_bytes())
            .map_err(|_| "invalid development token")?;
        eprintln!("Development bootstrap token (keep private): {token}");
        eprintln!("curl -H 'Authorization: Bearer <token>' http://127.0.0.1:8200/v1/auth/self");
    }
    let scheme = if insecure_allow_plaintext {
        "http"
    } else {
        "https"
    };
    tracing::info!(
        node_id = %cfg.server.node_id,
        rest_addr = %format!("{scheme}://{rest_addr}"),
        grpc_addr = %format!("{scheme}://{grpc_addr}"),
        metrics_addr = ?metrics_addr.map(|a| format!("http://{a}/metrics")),
        metrics_enabled = cfg.server.metrics_enabled,
        tls_enabled = !insecure_allow_plaintext,
        tls_reload_interval_secs = cfg.tls.reload_interval_secs,
        daemon = vault_core::brand::DAEMON_NAME,
        "daemon listening"
    );

    #[cfg(unix)]
    let mut sighup_stream = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(error = %err, "failed to register SIGHUP handler");
            None
        }
    };
    #[cfg(not(unix))]
    let mut sighup_stream: Option<()> = None;

    let mut tls_poll_interval = if cert_resolver.is_some() && cfg.tls.reload_interval_secs > 0 {
        let mut interval = tokio::time::interval(Duration::from_secs(cfg.tls.reload_interval_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        Some(interval)
    } else {
        None
    };

    let mut fatal_err: Option<String> = None;

    loop {
        tokio::select! {
            _ = wait_for_shutdown_signal() => {
                tracing::info!("shutdown signal received; sealing node and draining listeners");
                break;
            }
            _ = wait_sighup(&mut sighup_stream) => {
                handle_sighup(cert_resolver.as_ref(), &service).await;
            }
            _ = wait_optional_interval(&mut tls_poll_interval) => {
                if let Some(resolver) = &cert_resolver {
                    let _ = resolver.reload_if_modified();
                }
            }
            res = &mut rest_task => {
                match res {
                    Ok(Ok(())) => fatal_err = Some("REST listener exited unexpectedly".into()),
                    Ok(Err(e)) => fatal_err = Some(e),
                    Err(e) => fatal_err = Some(format!("REST task panicked: {e}")),
                }
                break;
            }
            res = &mut grpc_task => {
                match res {
                    Ok(Ok(())) => fatal_err = Some("gRPC listener exited unexpectedly".into()),
                    Ok(Err(e)) => fatal_err = Some(e),
                    Err(e) => fatal_err = Some(format!("gRPC task panicked: {e}")),
                }
                break;
            }
            res = wait_optional_task(&mut metrics_task) => {
                metrics_task = None;
                match res {
                    Ok(Ok(())) => fatal_err = Some("metrics listener exited unexpectedly".into()),
                    Ok(Err(e)) => fatal_err = Some(e),
                    Err(e) => fatal_err = Some(format!("metrics task panicked: {e}")),
                }
                break;
            }
        }
    }

    let _ = shutdown_tx.send(true);
    if let Some(task) = startup_unseal_task.take() {
        let abort_handle = task.abort_handle();
        if tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, task)
            .await
            .is_err()
        {
            abort_handle.abort();
        }
    }
    let seal_resp = service.system_seal_on_shutdown().await;
    if let Some(warning) = seal_resp.audit_warning {
        tracing::warn!(warning = %warning, "shutdown seal completed with audit warning");
    }

    let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, async {
        let _ = bg_handle.await;
        let _ = rest_task.await;
        let _ = grpc_task.await;
        if let Some(task) = metrics_task {
            let _ = task.await;
        }
    })
    .await;

    if let Some(err) = fatal_err {
        return Err(err);
    }

    tracing::info!(daemon = vault_core::brand::DAEMON_NAME, "daemon shut down cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use tokio_rustls::TlsConnector;
    use tokio_stream::StreamExt;
    use tonic::transport::server::Connected;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "{}-tls-reload-test-{}",
                vault_core::brand::DAEMON_NAME,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn generate_self_signed_cert(cert_path: &Path, key_path: &Path, cn: &str) {
        let subj = format!("/CN={cn}");
        let output = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
            ])
            .arg(key_path)
            .arg("-out")
            .arg(cert_path)
            .args(["-days", "1", "-subj", &subj])
            .output()
            .expect("run openssl");
        assert!(
            output.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[derive(Debug)]
    struct AcceptAnyCertVerifier;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
    }

    async fn handshake_and_get_leaf_der(
        addr: SocketAddr,
    ) -> (
        Vec<u8>,
        Option<Vec<u8>>,
        tokio_rustls::client::TlsStream<TcpStream>,
    ) {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.unwrap();
        let (_, conn) = tls.get_ref();
        let leaf = conn.peer_certificates().unwrap()[0].as_ref().to_vec();
        let alpn = conn.alpn_protocol().map(|p| p.to_vec());
        (leaf, alpn, tls)
    }

    #[tokio::test]
    async fn grpc_tls_listener_hot_reloads_shared_cert_and_exposes_connect_info() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let tmp = TempDir::new();
        let cert_path = tmp.0.join("server.crt");
        let key_path = tmp.0.join("server.key");
        let rotated_cert = tmp.0.join("rotated.crt");
        let rotated_key = tmp.0.join("rotated.key");
        generate_self_signed_cert(&cert_path, &key_path, "initial.grpc.local");
        generate_self_signed_cert(&rotated_cert, &rotated_key, "rotated.grpc.local");

        let mut cfg = ServerConfig::default();
        cfg.tls.cert_path = Some(cert_path.clone());
        cfg.tls.key_path = Some(key_path.clone());

        let metrics = Arc::new(VaultMetrics::new());
        let (_rest_tls, grpc_acceptor, resolver) = build_tls_configs(&cfg, metrics).unwrap();
        let expected_initial = resolver.current_cert_key().cert[0].as_ref().to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut tls_listener = TlsListener::new(TcpListenerStream::new(listener), grpc_acceptor);

        let (leaf1, alpn1, _client_tls1) = {
            let client = handshake_and_get_leaf_der(addr);
            let server = async {
                let accepted = tls_listener.next().await.unwrap().unwrap();
                let info = accepted.connect_info();
                assert!(info.get_ref().remote_addr().is_some());
                assert!(info.peer_certs().is_none());
            };
            let (client_res, ()) = tokio::time::timeout(
                Duration::from_secs(10),
                async move { tokio::join!(client, server) },
            )
            .await
            .expect("initial gRPC TLS handshake timed out");
            client_res
        };
        assert_eq!(leaf1, expected_initial);
        assert_eq!(alpn1.as_deref(), Some(b"h2".as_slice()));

        std::fs::copy(&rotated_cert, &cert_path).unwrap();
        std::fs::copy(&rotated_key, &key_path).unwrap();
        assert!(resolver.reload().unwrap());
        let expected_rotated = resolver.current_cert_key().cert[0].as_ref().to_vec();
        assert_ne!(expected_rotated, expected_initial);

        let (leaf2, alpn2, _client_tls2) = {
            let client = handshake_and_get_leaf_der(addr);
            let server = async {
                let accepted = tls_listener.next().await.unwrap().unwrap();
                let info = accepted.connect_info();
                assert!(info.get_ref().remote_addr().is_some());
            };
            let (client_res, ()) = tokio::time::timeout(
                Duration::from_secs(10),
                async move { tokio::join!(client, server) },
            )
            .await
            .expect("reloaded gRPC TLS handshake timed out");
            client_res
        };
        assert_eq!(leaf2, expected_rotated);
        assert_eq!(alpn2.as_deref(), Some(b"h2".as_slice()));
    }

    struct FlakyWrapper {
        fail_unwraps: std::sync::atomic::AtomicU32,
        attempts: std::sync::atomic::AtomicU32,
    }

    #[async_trait::async_trait]
    impl RootKeyWrapper for FlakyWrapper {
        fn seal_type(&self) -> &'static str {
            "http_kms"
        }

        fn key_id(&self) -> &str {
            "test-key"
        }

        async fn wrap(
            &self,
            plaintext: &vault_core::SecretBytes,
            aad: &[u8],
        ) -> Result<vault_core::WrappedKeyBlob, vault_core::CoreError> {
            let mut ct = aad.to_vec();
            ct.extend_from_slice(plaintext.as_bytes());
            Ok(vault_core::WrappedKeyBlob {
                seal_type: "http_kms".into(),
                key_id: "test-key".into(),
                mechanism: "mock".into(),
                ciphertext: ct,
            })
        }

        async fn unwrap(
            &self,
            blob: &vault_core::WrappedKeyBlob,
            aad: &[u8],
        ) -> Result<vault_core::SecretBytes, vault_core::CoreError> {
            let n = self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let fail_until = self.fail_unwraps.load(std::sync::atomic::Ordering::SeqCst);
            if n < fail_until {
                return Err(vault_core::CoreError::Internal("wrapper down".into()));
            }
            if !blob.ciphertext.starts_with(aad) {
                return Err(vault_core::CoreError::CryptoError("aad mismatch".into()));
            }
            Ok(vault_core::SecretBytes::from_slice(
                &blob.ciphertext[aad.len()..],
            ))
        }
    }

    #[tokio::test]
    async fn startup_auto_unseal_retries_bounded_and_stays_sealed_on_outage() {
        let storage = Arc::new(InMemoryStorage::new());
        let wrapper = Arc::new(FlakyWrapper {
            fail_unwraps: std::sync::atomic::AtomicU32::new(0),
            attempts: std::sync::atomic::AtomicU32::new(0),
        });
        let init_seal = Arc::new(AutoSeal::new_uninitialized(Some(wrapper.clone())));
        let audit = Arc::new(StdoutAuditSink::new());
        let clock = Arc::new(SystemClock);
        let init_service = VaultService::new(
            ServerConfig::default().to_service_config(),
            storage.clone(),
            init_seal,
            Arc::new(CipherRegistry::new_default()),
            audit.clone(),
            clock.clone(),
        );
        let init_resp = init_service
            .init(vault_service::InitRequest {
                shares: 2,
                threshold: 2,
            })
            .await
            .unwrap();
        assert!(init_resp.auto_unseal_warning.is_none());

        // Case 1: Outage longer than 1 + retries (2 retries = 3 attempts) stays Sealed.
        wrapper
            .attempts
            .store(0, std::sync::atomic::Ordering::SeqCst);
        wrapper
            .fail_unwraps
            .store(10, std::sync::atomic::Ordering::SeqCst);
        let meta = storage.get_seal_metadata().await.unwrap().unwrap();
        let sealed = Arc::new(AutoSeal::new_sealed(meta.clone(), Some(wrapper.clone())));
        let svc_down = VaultService::new(
            ServerConfig::default().to_service_config(),
            storage.clone(),
            sealed,
            Arc::new(CipherRegistry::new_default()),
            audit.clone(),
            clock.clone(),
        );
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        assert!(
            !attempt_startup_auto_unseal(&svc_down, 2, Duration::ZERO, shutdown_rx.clone()).await
        );
        assert_eq!(wrapper.attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(
            svc_down.health().await.seal_state,
            vault_core::SealState::Sealed
        );

        // Case 2: Wrapper recovers on 3rd attempt (after 2 failures).
        wrapper
            .attempts
            .store(0, std::sync::atomic::Ordering::SeqCst);
        wrapper
            .fail_unwraps
            .store(2, std::sync::atomic::Ordering::SeqCst);
        let sealed_recover = Arc::new(AutoSeal::new_sealed(meta.clone(), Some(wrapper.clone())));
        let svc_recover = VaultService::new(
            ServerConfig::default().to_service_config(),
            storage.clone(),
            sealed_recover,
            Arc::new(CipherRegistry::new_default()),
            audit.clone(),
            clock.clone(),
        );
        assert!(attempt_startup_auto_unseal(&svc_recover, 2, Duration::ZERO, shutdown_rx).await);
        assert_eq!(wrapper.attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(
            svc_recover.health().await.seal_state,
            vault_core::SealState::Unsealed
        );

        // Case 3: Shutdown signal cancels retry delay promptly.
        wrapper
            .attempts
            .store(0, std::sync::atomic::Ordering::SeqCst);
        wrapper
            .fail_unwraps
            .store(10, std::sync::atomic::Ordering::SeqCst);
        let sealed_cancel = Arc::new(AutoSeal::new_sealed(meta, Some(wrapper.clone())));
        let svc_cancel = VaultService::new(
            ServerConfig::default().to_service_config(),
            storage,
            sealed_cancel,
            Arc::new(CipherRegistry::new_default()),
            audit,
            clock,
        );
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_task = tokio::spawn(async move {
            attempt_startup_auto_unseal(&svc_cancel, 5, Duration::from_secs(60), cancel_rx).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_tx.send(true).unwrap();
        let res = tokio::time::timeout(Duration::from_secs(2), cancel_task)
            .await
            .expect("startup auto-unseal did not cancel promptly")
            .unwrap();
        assert!(!res);
        assert_eq!(wrapper.attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn startup_auto_unseal_stops_retrying_after_manual_seal() {
        let storage = Arc::new(InMemoryStorage::new());
        let wrapper = Arc::new(FlakyWrapper {
            fail_unwraps: std::sync::atomic::AtomicU32::new(0),
            attempts: std::sync::atomic::AtomicU32::new(0),
        });
        let init_seal = Arc::new(AutoSeal::new_uninitialized(Some(wrapper.clone())));
        let audit = Arc::new(StdoutAuditSink::new());
        let clock = Arc::new(SystemClock);
        let init_service = VaultService::new(
            ServerConfig::default().to_service_config(),
            storage.clone(),
            init_seal,
            Arc::new(CipherRegistry::new_default()),
            audit.clone(),
            clock.clone(),
        );
        let init_resp = init_service
            .init(vault_service::InitRequest {
                shares: 2,
                threshold: 2,
            })
            .await
            .unwrap();

        wrapper
            .attempts
            .store(0, std::sync::atomic::Ordering::SeqCst);
        wrapper
            .fail_unwraps
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let meta = storage.get_seal_metadata().await.unwrap().unwrap();
        let sealed = Arc::new(AutoSeal::new_sealed(meta, Some(wrapper.clone())));
        let svc = Arc::new(VaultService::new(
            ServerConfig::default().to_service_config(),
            storage,
            sealed,
            Arc::new(CipherRegistry::new_default()),
            audit,
            clock,
        ));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let svc_task = svc.clone();
        let task = tokio::spawn(async move {
            attempt_startup_auto_unseal(&svc_task, 3, Duration::from_millis(200), shutdown_rx)
                .await
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while wrapper.attempts.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(tokio::time::Instant::now() < deadline, "attempt 1 never ran");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let admin_ctx = vault_service::RequestContext {
            principal: vault_core::Principal {
                id: "operator".into(),
                auth_method: vault_core::AuthMethod::Mtls,
                namespace_scope: None,
                allowed_namespaces: vec!["default".into()],
                roles: vec!["admin".into()],
                direct_policy_ids: vec![init_resp.system_admin_policy_id],
            },
            request_id: "req-manual-seal".into(),
            client_addr: None,
        };
        svc.seal(&admin_ctx).await.unwrap();
        assert_eq!(svc.manual_seal_count(), 1);

        let unsealed = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("startup auto-unseal did not exit after retry sleep")
            .unwrap();
        assert!(!unsealed);
        assert_eq!(wrapper.attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(svc.health().await.seal_state, vault_core::SealState::Sealed);
    }
}

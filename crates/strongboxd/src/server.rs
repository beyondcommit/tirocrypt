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
use strongbox_api::proto::vault_service_server::VaultServiceServer;
use strongbox_api::{
    build_reloadable_server_config, build_router, extract_peer_identities, PeerIdentities,
    RateLimiter, ReloadableCertResolver, RestConfig, StrongboxGrpcService, TlsConfig,
};
use strongbox_audit::{
    CompositeAuditSink, JsonFileAuditSink, PostgresAuditSink, StdoutAuditSink,
};
use strongbox_auth::{
    CompositeAuthenticator, MtlsAuthenticator, OidcAuthenticator, TokenAuthenticator,
};
use strongbox_core::{AuditSink, Authenticator, Seal, StorageBackend, SystemClock};
use strongbox_crypto::{CipherRegistry, ShamirSeal};
use strongbox_service::{VaultMetrics, VaultService};
use strongbox_storage::{InMemoryStorage, PostgresStorage, SqliteStorage};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, Identity, Server as TonicServer, ServerTlsConfig};
use zeroize::Zeroizing;

use crate::config::{StorageBackendKind, StrongboxConfig};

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
    type Service = PeerExtensionService<S>;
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

    fn pg_pool(&self) -> Option<strongbox_storage::PostgresStorage> {
        match self {
            Self::Postgres(pg) => Some((**pg).clone()),
            _ => None,
        }
    }
}

async fn wire_storage(cfg: &StrongboxConfig) -> Result<WiredStorage, String> {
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
    cfg: &StrongboxConfig,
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
    cfg: &StrongboxConfig,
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

fn build_tls_configs(
    cfg: &StrongboxConfig,
    metrics: Arc<VaultMetrics>,
) -> Result<(RustlsConfig, ServerTlsConfig, Arc<ReloadableCertResolver>), String> {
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

    let cert_pem = std::fs::read(&cert_path)
        .map_err(|e| format!("failed to read TLS cert '{}': {e}", cert_path.display()))?;
    let key_pem = Zeroizing::new(
        std::fs::read(&key_path)
            .map_err(|e| format!("failed to read TLS key '{}': {e}", key_path.display()))?,
    );

    let mut grpc_tls = ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, &*key_pem));
    if let Some(ca_path) = &cfg.tls.client_ca_path {
        let ca_pem = std::fs::read(ca_path).map_err(|e| {
            format!(
                "failed to read TLS client CA '{}': {e}",
                ca_path.display()
            )
        })?;
        grpc_tls = grpc_tls
            .client_ca_root(Certificate::from_pem(ca_pem))
            .client_auth_optional(!cfg.tls.require_client_cert);
    }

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
            let handle = Handle::new();
            let shutdown_handle = handle.clone();
            tokio::spawn(async move {
                wait_for_watch_shutdown(shutdown_rx).await;
                shutdown_handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
            });

            let acceptor = MtlsRestAcceptor::new(RustlsAcceptor::new(rustls_cfg));
            let task = tokio::spawn(async move {
                axum_server::from_tcp(std_listener)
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
    grpc_service: StrongboxGrpcService,
    listen_addr: SocketAddr,
    grpc_tls: Option<ServerTlsConfig>,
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

    let mut builder = TonicServer::builder().concurrency_limit_per_connection(max_concurrency);
    if let Some(tls) = grpc_tls {
        builder = builder
            .tls_config(tls)
            .map_err(|e| format!("failed to configure gRPC TLS: {e}"))?;
    }

    let task = tokio::spawn(async move {
        builder
            .add_service(
                VaultServiceServer::new(grpc_service).max_decoding_message_size(max_body_bytes),
            )
            .serve_with_incoming_shutdown(incoming, wait_for_watch_shutdown(shutdown_rx))
            .await
            .map_err(|e| format!("gRPC server failed: {e}"))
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

pub async fn run(cfg: StrongboxConfig, insecure_allow_plaintext: bool) -> Result<(), String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let wired_storage = wire_storage(&cfg).await?;
    let storage = wired_storage.as_backend();

    let seal: Arc<ShamirSeal> = match storage
        .get_seal_metadata()
        .await
        .map_err(|e| format!("failed to load seal metadata from storage: {e}"))?
    {
        Some(metadata) => {
            tracing::info!(
                seal_type = %metadata.seal_type,
                threshold = metadata.threshold,
                shares = metadata.shares,
                "loaded persisted seal metadata; starting in Sealed state"
            );
            Arc::new(ShamirSeal::new_sealed(metadata))
        }
        None => {
            tracing::info!("no persisted seal metadata found; starting in Uninitialized state");
            Arc::new(ShamirSeal::new_uninitialized())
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
            cors_allowed_origins: cfg.server.cors_allowed_origins.clone(),
            max_body_bytes: cfg.server.max_body_bytes,
            max_concurrency: cfg.server.max_concurrency,
            metrics_enabled: rest_metrics_enabled,
            rate_limit: rate_limit_cfg.clone(),
        },
    );
    let grpc_rate_limiter = Arc::new(RateLimiter::new(rate_limit_cfg));
    let grpc_service =
        StrongboxGrpcService::with_rate_limiter(service.clone(), authenticator, grpc_rate_limiter);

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
            let (bound, task) = spawn_metrics_server(service.clone(), addr, shutdown_rx)?;
            (Some(bound), Some(task))
        }
        None => (None, None),
    };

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
        "strongboxd listening"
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

    tracing::info!("strongboxd shut down cleanly");
    Ok(())
}

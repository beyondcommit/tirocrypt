use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use axum_server::Handle;
use strongbox_api::proto::vault_service_server::VaultServiceServer;
use strongbox_api::{
    build_router, build_server_config, extract_peer_identities, PeerIdentities, RestConfig,
    StrongboxGrpcService, TlsConfig,
};
use strongbox_audit::{
    CompositeAuditSink, JsonFileAuditSink, PostgresAuditSink, StdoutAuditSink,
};
use strongbox_auth::{
    CompositeAuthenticator, MtlsAuthenticator, OidcAuthenticator, TokenAuthenticator,
};
use strongbox_core::{AuditSink, Authenticator, Seal, StorageBackend, SystemClock};
use strongbox_crypto::{CipherRegistry, ShamirSeal};
use strongbox_service::VaultService;
use strongbox_storage::{InMemoryStorage, PostgresStorage, SqliteStorage};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, Identity, Server as TonicServer, ServerTlsConfig};
use zeroize::Zeroizing;

use crate::config::{StorageBackendKind, StrongboxConfig};

const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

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
) -> Result<(RustlsConfig, ServerTlsConfig), String> {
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

    let mut rest_server_cfg = build_server_config(&tls_cfg)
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

    Ok((rest_rustls, grpc_tls))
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

pub async fn run(cfg: StrongboxConfig, insecure_allow_plaintext: bool) -> Result<(), String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let (rest_tls, grpc_tls) = if insecure_allow_plaintext {
        (None, None)
    } else {
        let (r, g) = build_tls_configs(&cfg)?;
        (Some(r), Some(g))
    };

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
    let authenticator = wire_authenticator(&cfg, storage, seal, clock);

    let bg_handle = service.start_background_tasks();

    let router = build_router(
        service.clone(),
        authenticator.clone(),
        RestConfig {
            cors_allowed_origins: cfg.server.cors_allowed_origins.clone(),
            max_body_bytes: cfg.server.max_body_bytes,
            max_concurrency: cfg.server.max_concurrency,
        },
    );
    let grpc_service = StrongboxGrpcService::new(service.clone(), authenticator);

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
        shutdown_rx,
    )?;

    let scheme = if insecure_allow_plaintext {
        "http"
    } else {
        "https"
    };
    tracing::info!(
        node_id = %cfg.server.node_id,
        rest_addr = %format!("{scheme}://{rest_addr}"),
        grpc_addr = %format!("{scheme}://{grpc_addr}"),
        tls_enabled = !insecure_allow_plaintext,
        "strongboxd listening"
    );

    let mut fatal_err: Option<String> = None;

    tokio::select! {
        _ = wait_for_shutdown_signal() => {
            tracing::info!("shutdown signal received; sealing node and draining listeners");
        }
        res = &mut rest_task => {
            match res {
                Ok(Ok(())) => fatal_err = Some("REST listener exited unexpectedly".into()),
                Ok(Err(e)) => fatal_err = Some(e),
                Err(e) => fatal_err = Some(format!("REST task panicked: {e}")),
            }
        }
        res = &mut grpc_task => {
            match res {
                Ok(Ok(())) => fatal_err = Some("gRPC listener exited unexpectedly".into()),
                Ok(Err(e)) => fatal_err = Some(e),
                Err(e) => fatal_err = Some(format!("gRPC task panicked: {e}")),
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
    })
    .await;

    if let Some(err) = fatal_err {
        return Err(err);
    }

    tracing::info!("strongboxd shut down cleanly");
    Ok(())
}

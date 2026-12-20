use clap::Parser;
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Server},
    Request, Response, Status,
};
use vault_api::{
    kms::{
        self,
        key_management_service_server::{KeyManagementService, KeyManagementServiceServer},
    },
    proto::{self, vault_service_client::VaultServiceClient},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(about = "Kubernetes KMS v2 plugin for a dedicated TiroCrypt HKDF-AES-256-GCM key")]
struct Options {
    /// Absolute socket path under a private (0700) directory
    #[arg(long)]
    socket: PathBuf,
    /// HTTPS gRPC endpoint
    #[arg(long)]
    endpoint: String,
    #[arg(long)]
    ca: PathBuf,
    /// Scoped bearer token, read on each request
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long, default_value = "default")]
    namespace: String,
    #[arg(long)]
    key: String,
    /// Immutable key spec UUID
    #[arg(long)]
    key_id: String,
}

struct Plugin {
    opts: Options,
    client: VaultServiceClient<Channel>,
}

fn unavailable<T>(_: T) -> Status {
    Status::unavailable("vault request failed")
}

// Tonic RPC helpers propagate its standard Status type directly.
#[allow(clippy::result_large_err)]
impl Plugin {
    async fn request<T>(&self, body: T) -> Result<Request<T>, Status> {
        let path = self.opts.token_file.clone();
        let token =
            tokio::task::spawn_blocking(move || fs::read_to_string(path).map(Zeroizing::new))
                .await
                .map_err(unavailable)?
                .map_err(unavailable)?;
        let mut req = Request::new(body);
        let mut auth = tonic::metadata::MetadataValue::try_from(format!("Bearer {}", token.trim()))
            .map_err(unavailable)?;
        auth.set_sensitive(true);
        req.metadata_mut().insert("authorization", auth);
        Ok(req)
    }

    fn id(&self, version: u32) -> String {
        format!("{}:{version}", self.opts.key_id)
    }

    fn aad(&self) -> Option<Vec<u8>> {
        Some(format!("tirocrypt:kms:v2:{}", self.opts.key_id).into_bytes())
    }

    async fn current(&self) -> Result<u32, Status> {
        let req = self
            .request(proto::GetKeySpecRequest {
                namespace: self.opts.namespace.clone(),
                name: self.opts.key.clone(),
            })
            .await?;
        let spec = self
            .client
            .clone()
            .get_key_spec(req)
            .await
            .map_err(unavailable)?
            .into_inner();
        let direct = u32::from(
            (vault_core::KeyUsageFlags::ENCRYPT | vault_core::KeyUsageFlags::DECRYPT).bits(),
        );
        if spec.id != self.opts.key_id
            || spec.state() != proto::KeyStateKind::Active
            || spec.algorithm() != proto::CipherAlgorithm::HkdfAes256Gcm
            || spec.allowed_ops & direct != direct
            || spec.current_version == 0
        {
            return Err(Status::failed_precondition("unusable KMS key"));
        }
        Ok(spec.current_version)
    }
}

#[tonic::async_trait]
impl KeyManagementService for Plugin {
    async fn status(
        &self,
        _: Request<kms::StatusRequest>,
    ) -> Result<Response<kms::StatusResponse>, Status> {
        Ok(Response::new(kms::StatusResponse {
            version: "v2".into(),
            healthz: "ok".into(),
            key_id: self.id(self.current().await?),
        }))
    }

    async fn encrypt(
        &self,
        req: Request<kms::EncryptRequest>,
    ) -> Result<Response<kms::EncryptResponse>, Status> {
        let input = req.into_inner();
        if input.uid.is_empty() || input.plaintext.len() != 32 {
            return Err(Status::invalid_argument("expected UID and 32-byte seed"));
        }
        self.current().await?;
        let req = self
            .request(proto::EncryptRequest {
                namespace: self.opts.namespace.clone(),
                key_spec: self.opts.key.clone(),
                plaintext: input.plaintext,
                aad: self.aad(),
            })
            .await?;
        let out = self
            .client
            .clone()
            .encrypt(req)
            .await
            .map_err(unavailable)?
            .into_inner();
        // Do not return a seed envelope under a stale ID if the key changed mid-call.
        if self.current().await? != out.key_version {
            return Err(Status::aborted("KMS key changed during encryption"));
        }
        if !(1..1024).contains(&out.ciphertext.len()) {
            return Err(Status::internal("invalid envelope size"));
        }
        Ok(Response::new(kms::EncryptResponse {
            ciphertext: out.ciphertext,
            key_id: self.id(out.key_version),
            annotations: Default::default(),
        }))
    }

    async fn decrypt(
        &self,
        req: Request<kms::DecryptRequest>,
    ) -> Result<Response<kms::DecryptResponse>, Status> {
        let input = req.into_inner();
        if input.uid.is_empty()
            || !input.annotations.is_empty()
            || !(1..1024).contains(&input.ciphertext.len())
        {
            return Err(Status::invalid_argument("invalid KMS metadata"));
        }
        let envelope = vault_crypto::envelope::decode_binary(&input.ciphertext)
            .map_err(|_| Status::invalid_argument("invalid envelope"))?;
        let version = envelope.key_version;
        if input.key_id != self.id(version)
            || envelope.algorithm != vault_core::CipherAlgorithm::HkdfAes256Gcm
            || envelope.usage != vault_core::CipherUsage::Direct
        {
            return Err(Status::invalid_argument("unexpected key or envelope"));
        }
        let req = self
            .request(proto::DecryptRequest {
                namespace: self.opts.namespace.clone(),
                key_spec: self.opts.key.clone(),
                ciphertext: input.ciphertext,
                aad: self.aad(),
                key_version: Some(version),
            })
            .await?;
        let out = self
            .client
            .clone()
            .decrypt(req)
            .await
            .map_err(unavailable)?
            .into_inner();
        if out.key_version != version || out.plaintext.len() != 32 {
            return Err(Status::internal("unexpected seed response"));
        }
        Ok(Response::new(kms::DecryptResponse {
            plaintext: out.plaintext,
        }))
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let opts = Options::parse();
    let path = opts.socket.clone();
    let dir = fs::symlink_metadata(path.parent().ok_or("missing directory")?)?;
    if !path.is_absolute() || !dir.is_dir() || dir.permissions().mode() & 0o077 != 0 {
        return Err("use an absolute socket path in a private directory".into());
    }
    let endpoint = Endpoint::from_shared(opts.endpoint.clone())?;
    if endpoint.uri().scheme_str() != Some("https") {
        return Err("HTTPS required".into());
    }
    let tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(fs::read(&opts.ca)?));
    let channel = endpoint
        .tls_config(tls)?
        .timeout(Duration::from_secs(2))
        .connect_timeout(Duration::from_secs(2))
        .connect_lazy();
    let plugin = Plugin {
        opts,
        client: VaultServiceClient::new(channel),
    };
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = Server::builder()
        .timeout(Duration::from_secs(3))
        .add_service(KeyManagementServiceServer::new(plugin).max_decoding_message_size(4096))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
            tokio::select! { _ = term.recv() => (), _ = tokio::signal::ctrl_c() => () }
        })
        .await;
    fs::remove_file(path)?;
    Ok(result?)
}

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use strongbox_core::{AuditEvent, AuditPage, AuditQuery, AuditSink, ChainStatus, CoreError};
use strongbox_crypto::audit_signer::decode_hex_32;
use tokio::sync::Mutex;

#[derive(Debug)]
struct JsonFileState {
    file: File,
    last_links: HashMap<String, (u64, [u8; 32])>,
}

/// Append-only JSONL file audit sink that resumes per-node chain state on open.
#[derive(Debug)]
pub struct JsonFileAuditSink {
    path: PathBuf,
    state: Mutex<JsonFileState>,
    fsync: bool,
}

impl JsonFileAuditSink {
    /// Opens (or creates) an append-only JSONL audit log and loads the latest `Signed`
    /// `(seq, event_hash)` per `node_id` so hash chains resume across restarts.
    pub fn open(path: impl AsRef<Path>, fsync: bool) -> Result<Self, CoreError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| CoreError::AuditUnavailable(format!("failed to open audit log: {e}")))?;

        let mut last_links = HashMap::new();
        let reader = BufReader::new(&file);
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| {
                CoreError::AuditUnavailable(format!(
                    "failed to read audit log line {}: {e}",
                    idx + 1
                ))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: AuditEvent = serde_json::from_str(trimmed).map_err(|e| {
                CoreError::AuditUnavailable(format!(
                    "invalid audit event JSON at line {}: {e}",
                    idx + 1
                ))
            })?;
            if event.chain_status == ChainStatus::Signed {
                let hash = decode_hex_32(&event.event_hash)?;
                last_links.insert(event.node_id, (event.seq, hash));
            }
        }

        Ok(Self {
            path,
            state: Mutex::new(JsonFileState { file, last_links }),
            fsync,
        })
    }
}

#[async_trait]
impl AuditSink for JsonFileAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        let signed_hash = if event.chain_status == ChainStatus::Signed {
            Some(decode_hex_32(&event.event_hash)?)
        } else {
            None
        };

        let mut line = serde_json::to_string(event).map_err(|e| {
            CoreError::AuditUnavailable(format!("failed to serialize audit event: {e}"))
        })?;
        line.push('\n');

        let mut guard = self.state.lock().await;
        guard.file.write_all(line.as_bytes()).map_err(|e| {
            CoreError::AuditUnavailable(format!("failed to write audit event: {e}"))
        })?;
        if self.fsync {
            guard.file.sync_data().map_err(|e| {
                CoreError::AuditUnavailable(format!("failed to fsync audit log: {e}"))
            })?;
        }
        if let Some(hash) = signed_hash {
            guard
                .last_links
                .insert(event.node_id.clone(), (event.seq, hash));
        }

        Ok(())
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        let guard = self.state.lock().await;
        Ok(guard.last_links.get(node_id).copied())
    }

    async fn query(&self, _q: &AuditQuery) -> Result<AuditPage, CoreError> {
        Err(CoreError::InvalidInput("non-queryable sink".into()))
    }

    async fn reopen(&self) -> Result<(), CoreError> {
        let mut guard = self.state.lock().await;
        let file = OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                CoreError::AuditUnavailable(format!("failed to reopen audit log: {e}"))
            })?;
        guard.file = file;
        Ok(())
    }
}

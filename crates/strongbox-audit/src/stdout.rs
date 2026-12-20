use std::io::Write;

use async_trait::async_trait;
use strongbox_core::{AuditEvent, AuditPage, AuditQuery, AuditSink, CoreError};

/// Single-line JSON stdout audit sink.
///
/// `last_chain_link` always returns `Ok(None)` so each boot starts a fresh
/// signed chain from the all-zero genesis hash.
#[derive(Debug, Clone, Default)]
pub struct StdoutAuditSink;

impl StdoutAuditSink {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AuditSink for StdoutAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        let mut line = serde_json::to_string(event).map_err(|e| {
            CoreError::AuditUnavailable(format!("failed to serialize audit event: {e}"))
        })?;
        line.push('\n');

        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        handle
            .write_all(line.as_bytes())
            .and_then(|()| handle.flush())
            .map_err(|e| {
                CoreError::AuditUnavailable(format!("failed to write stdout audit event: {e}"))
            })?;
        Ok(())
    }

    async fn last_chain_link(&self, _node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        Ok(None)
    }

    async fn query(&self, _q: &AuditQuery) -> Result<AuditPage, CoreError> {
        Err(CoreError::InvalidInput("non-queryable sink".into()))
    }
}

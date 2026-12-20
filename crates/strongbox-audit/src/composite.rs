use std::sync::Arc;

use async_trait::async_trait;
use strongbox_core::{AuditEvent, AuditPage, AuditQuery, AuditSink, CoreError};

/// Failure-handling mode for [`CompositeAuditSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeMode {
    AllMustSucceed,
    AtLeastOneRequired,
}

/// Fan-out audit sink forwarding unchanged events to multiple backing sinks.
pub struct CompositeAuditSink {
    sinks: Vec<Arc<dyn AuditSink>>,
    mode: CompositeMode,
}

impl CompositeAuditSink {
    pub fn new(sinks: Vec<Arc<dyn AuditSink>>, mode: CompositeMode) -> Self {
        Self { sinks, mode }
    }
}

#[async_trait]
impl AuditSink for CompositeAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<(), CoreError> {
        if self.sinks.is_empty() {
            return Err(CoreError::AuditUnavailable(
                "no audit sinks configured".into(),
            ));
        }

        let mut success_count = 0usize;
        let mut first_err: Option<CoreError> = None;

        for sink in &self.sinks {
            match sink.record(event).await {
                Ok(()) => success_count += 1,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        match self.mode {
            CompositeMode::AllMustSucceed => {
                if let Some(err) = first_err {
                    Err(err)
                } else {
                    Ok(())
                }
            }
            CompositeMode::AtLeastOneRequired => {
                if success_count > 0 {
                    Ok(())
                } else {
                    Err(first_err.unwrap_or_else(|| {
                        CoreError::AuditUnavailable("all audit sinks failed".into())
                    }))
                }
            }
        }
    }

    async fn last_chain_link(&self, node_id: &str) -> Result<Option<(u64, [u8; 32])>, CoreError> {
        let mut first_err: Option<CoreError> = None;
        let mut saw_none = false;

        for sink in &self.sinks {
            match sink.last_chain_link(node_id).await {
                Ok(Some(link)) => return Ok(Some(link)),
                Ok(None) => saw_none = true,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        match first_err {
            None => Ok(None),
            Some(_) if self.mode == CompositeMode::AtLeastOneRequired && saw_none => Ok(None),
            Some(err) => Err(err),
        }
    }

    async fn query(&self, q: &AuditQuery) -> Result<AuditPage, CoreError> {
        for sink in &self.sinks {
            match sink.query(q).await {
                Err(CoreError::InvalidInput(_)) => continue,
                other => return other,
            }
        }
        Err(CoreError::InvalidInput("non-queryable sink".into()))
    }

    async fn reopen(&self) -> Result<(), CoreError> {
        if self.sinks.is_empty() {
            return Ok(());
        }

        let mut success_count = 0usize;
        let mut first_err: Option<CoreError> = None;

        for sink in &self.sinks {
            match sink.reopen().await {
                Ok(()) => success_count += 1,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        match self.mode {
            CompositeMode::AllMustSucceed => {
                if let Some(err) = first_err {
                    Err(err)
                } else {
                    Ok(())
                }
            }
            CompositeMode::AtLeastOneRequired => {
                if success_count > 0 {
                    Ok(())
                } else {
                    Err(first_err.unwrap_or_else(|| {
                        CoreError::AuditUnavailable("all audit sinks failed to reopen".into())
                    }))
                }
            }
        }
    }
}

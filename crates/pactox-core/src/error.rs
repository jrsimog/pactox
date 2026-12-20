//! Error types produced by `pactox-core`.

use thiserror::Error;

/// Errors returned by deterministic `pactox-core` operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CoreError {
    /// Failed to serialize or deserialize a canonical JSON contract snapshot.
    #[error("failed to serialize contract snapshot: {0}")]
    Serialization(#[from] serde_json::Error),

    /// A requested rule identifier does not exist in the built-in catalog.
    #[error("unknown rule identifier: {0}")]
    UnknownRule(String),

    /// A requested compatibility provider name is not supported.
    #[error("unknown compatibility provider: {0}")]
    InvalidProvider(String),

    /// A requested severity level name is not supported.
    #[error("unknown severity level: {0}")]
    InvalidSeverity(String),
}

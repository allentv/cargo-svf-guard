//! Shared error type for infrastructure failures.
//!
//! Analysis *findings* are never errors — they are diagnostics in a
//! [`crate::DiagnosticReport`]. [`CoreError`] is reserved for things that
//! prevent an analysis from producing a trustworthy report at all:
//! missing toolchain binaries, timeouts, broken IR artifacts.

use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(
        "required tool {tool:?} was not found on PATH; run inside the pinned container image (see Dockerfile)"
    )]
    ToolMissing { tool: String },

    #[error("{phase} timed out after {timeout:?}")]
    Timeout { phase: String, timeout: Duration },

    #[error("failed to {operation}: {source}")]
    Io {
        operation: String,
        #[source]
        source: std::io::Error,
    },

    #[error("{tool} exited with status {status}: {stderr}")]
    ToolFailed {
        tool: String,
        status: i32,
        stderr: String,
    },

    #[error("failed to parse {what}: {detail}")]
    Parse { what: String, detail: String },

    #[error("artifact missing: {path}")]
    MissingArtifact { path: PathBuf },

    #[error("{0}")]
    Other(String),
}

impl CoreError {
    pub fn io(operation: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            operation: operation.into(),
            source,
        }
    }
}

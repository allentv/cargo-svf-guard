//! `svf-guard-core` — shared, versioned contracts for cargo-svf-guard.
//!
//! Everything that crosses a crate boundary in this workspace lives here:
//! the [`schema`] wire types (JSON-serializable diagnostics), the
//! [`rules`] registry of stable rule IDs, the [`backend::AnalyzerBackend`]
//! trait implemented by the SVF and RUPTA engines, and the [`error`]
//! taxonomy for infrastructure failures.

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod rules;
pub mod schema;

pub use backend::{
    AnalysisRequest, AnalysisTarget, AnalyzerBackend, BackendKind, DEFAULT_TIMEOUT_SECS,
};
pub use error::CoreError;
pub use schema::{
    DiagnosticReport, SvfDiagnostic, SourceSpan, ValueFlowStep, SCHEMA_VERSION, SEVERITY_ERROR,
    SEVERITY_WARNING, STATUS_UPSTREAM_SVF_ASSERTION,
};

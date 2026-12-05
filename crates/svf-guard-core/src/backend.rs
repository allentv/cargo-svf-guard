//! Pluggable analyzer backend abstraction.
//!
//! Every backend consumes an [`AnalysisRequest`] and returns a
//! [`DiagnosticReport`] deterministically: same input bitcode/toolchain ⇒
//! byte-identical diagnostics and the same exit code.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use crate::error::CoreError;
use crate::schema::DiagnosticReport;

/// Default per-invocation timeout for a single backend analysis run.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Which analysis engine to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    /// SABER leak / double-free / file-descriptor checkers over LLVM bitcode.
    Saber,
    /// WPA (whole-program Andersen points-to + null-deref/alias checks) over
    /// LLVM bitcode.
    Wpa,
    /// RUPTA MIR-level pointer analysis (Rust traits, generics, vtables).
    Rupta,
}

impl BackendKind {
    pub const ALL: [BackendKind; 3] = [BackendKind::Saber, BackendKind::Wpa, BackendKind::Rupta];

    /// CLI/wire name (lowercase).
    pub fn as_str(&self) -> &'static str {
        match self {
            BackendKind::Saber => "saber",
            BackendKind::Wpa => "wpa",
            BackendKind::Rupta => "rupta",
        }
    }

    /// True when the backend consumes merged LLVM bitcode rather than a
    /// Cargo manifest (Rupta operates on MIR directly).
    pub fn consumes_bitcode(&self) -> bool {
        !matches!(self, BackendKind::Rupta)
    }
}

impl std::fmt::Display for BackendKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBackend(String);

impl std::fmt::Display for InvalidBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unknown backend {:?}; expected one of: saber, wpa, rupta",
            self.0
        )
    }
}

impl std::error::Error for InvalidBackend {}

impl FromStr for BackendKind {
    type Err = InvalidBackend;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "saber" => Ok(BackendKind::Saber),
            "wpa" => Ok(BackendKind::Wpa),
            "rupta" => Ok(BackendKind::Rupta),
            other => Err(InvalidBackend(other.to_string())),
        }
    }
}

/// What the backend analyzes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisTarget {
    /// Merged crate+dependency bitcode produced by `cargo-ir-extract`
    /// (SVF backends: `saber`, `wpa`).
    Bitcode { merged_bc: PathBuf },
    /// Cargo manifest of the crate under test (MIR-based backends:
    /// `rupta`).
    Crate { manifest_path: PathBuf },
}

/// Everything a backend needs for one deterministic run.
#[derive(Debug, Clone)]
pub struct AnalysisRequest {
    pub target: AnalysisTarget,
    /// Crate name of the package under analysis (used for report labels and
    /// cache keys, not for locating artifacts).
    pub crate_name: String,
    /// Directory of the package under analysis — span normalization anchor
    /// (findings are reported crate-relative, e.g. `src/lib.rs:14:9`).
    pub crate_root: PathBuf,
    /// Workspace root: absolute debug paths are resolved against this and
    /// anything outside it (std/sysroot) is rejected.
    pub workspace_root: PathBuf,
    /// Entry function for MIR-based backends (Rupta). `None` lets the
    /// backend choose its documented default (`main`).
    pub entry_func: Option<String>,
    pub timeout: Duration,
}

impl AnalysisRequest {
    pub fn with_bitcode(
        merged_bc: impl Into<PathBuf>,
        crate_name: impl Into<String>,
        crate_root: impl Into<PathBuf>,
        workspace_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            target: AnalysisTarget::Bitcode {
                merged_bc: merged_bc.into(),
            },
            crate_name: crate_name.into(),
            crate_root: crate_root.into(),
            workspace_root: workspace_root.into(),
            entry_func: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        }
    }

    pub fn with_crate(
        manifest_path: impl Into<PathBuf>,
        crate_name: impl Into<String>,
        crate_root: impl Into<PathBuf>,
        workspace_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            target: AnalysisTarget::Crate {
                manifest_path: manifest_path.into(),
            },
            crate_name: crate_name.into(),
            crate_root: crate_root.into(),
            workspace_root: workspace_root.into(),
            entry_func: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        }
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn entry_func(mut self, entry_func: impl Into<String>) -> Self {
        self.entry_func = Some(entry_func.into());
        self
    }
}

/// A deterministic analysis engine.
///
/// Contract:
/// * `Ok(report)` — analysis ran to completion; `report.diagnostics` may be
///   empty. Running twice on identical inputs yields identical reports
///   (modulo `elapsed_ms`).
/// * `Err(_)` — the report could not be produced faithfully (missing binary,
///   timeout, unparseable output). Callers surface this as a hard failure
///   rather than a passing report.
pub trait AnalyzerBackend {
    fn kind(&self) -> BackendKind;

    fn analyze(&self, request: &AnalysisRequest) -> Result<DiagnosticReport, CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_names_parse_round_trip() {
        for kind in BackendKind::ALL {
            let s = kind.as_str();
            assert_eq!(s.parse::<BackendKind>().unwrap(), kind);
            assert_eq!(kind.to_string(), s);
        }
    }

    #[test]
    fn invalid_backend_is_rejected_with_hint() {
        let err = "asan".parse::<BackendKind>().unwrap_err();
        assert!(err.to_string().contains("saber, wpa, rupta"));
    }

    #[test]
    fn only_svf_backends_consume_bitcode() {
        assert!(BackendKind::Saber.consumes_bitcode());
        assert!(BackendKind::Wpa.consumes_bitcode());
        assert!(!BackendKind::Rupta.consumes_bitcode());
    }

    #[test]
    fn request_builders_carry_timeout_and_roots() {
        let req = AnalysisRequest::with_bitcode(
            "target/svf-cache/x/merged.bc",
            "demo",
            "/ws/demo",
            "/ws",
        )
        .timeout(Duration::from_secs(7))
        .entry_func("run");
        assert_eq!(req.timeout, Duration::from_secs(7));
        assert_eq!(req.crate_root, PathBuf::from("/ws/demo"));
        assert_eq!(req.workspace_root, PathBuf::from("/ws"));
        assert_eq!(req.entry_func.as_deref(), Some("run"));
        assert!(matches!(req.target, AnalysisTarget::Bitcode { .. }));

        let req = AnalysisRequest::with_crate("bench/Cargo.toml", "demo", "/ws/demo", "/ws");
        assert!(matches!(req.target, AnalysisTarget::Crate { .. }));
        assert_eq!(req.timeout, Duration::from_secs(DEFAULT_TIMEOUT_SECS));
        assert_eq!(req.entry_func, None);
    }
}

//! Versioned JSON schemas exchanged with downstream coding agents.
//!
//! These structs are the wire contract of `cargo-svf-guard`: field names and
//! shapes are stable within a given `DiagnosticReport` schema version. Add
//! fields additively; never rename or remove without bumping
//! [`SCHEMA_VERSION`].

use serde::{Deserialize, Serialize};

/// Schema version of the `DiagnosticReport` wire format.
/// History: 1.1.0 added the optional `status` field (infrastructure
/// failures such as upstream analyzer assertions); 1.0.0 is the original.
pub const SCHEMA_VERSION: &str = "1.1.0";

/// Severity carried by [`SvfDiagnostic::severity`].
pub const SEVERITY_ERROR: &str = "error";
pub const SEVERITY_WARNING: &str = "warning";

/// Half-open-ish source range, mapped from LLVM `!DILocation` metadata back
/// to a Rust source file. Columns are 1-based, mirroring rustc diagnostics.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SourceSpan {
    pub file: String,
    pub line_start: u32,
    pub col_start: u32,
    pub line_end: u32,
    pub col_end: u32,
}

impl SourceSpan {
    /// Point span at `file:line:col` (end equals start).
    pub fn point(file: impl Into<String>, line: u32, col: u32) -> Self {
        Self {
            file: file.into(),
            line_start: line,
            col_start: col,
            line_end: line,
            col_end: col,
        }
    }

    /// rustc-style `file:line:col` rendering.
    pub fn location(&self) -> String {
        format!("{}:{}:{}", self.file, self.line_start, self.col_start)
    }
}

/// One hop of a value-flow trace leading to (or from) the bug site.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowStep {
    pub step_index: usize,
    pub description: String,
    pub span: Option<SourceSpan>,
}

/// A single structured diagnostic translated from raw SVF output.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SvfDiagnostic {
    /// Stable rule identifier, e.g. `"SVF-UAF-001"`, `"SVF-LEAK-002"`,
    /// `"SVF-DBL-FREE-003"`. See [`crate::rules`].
    pub rule_id: String,
    /// `"error"` or `"warning"` (see [`SEVERITY_ERROR`] / [`SEVERITY_WARNING`]).
    pub severity: String,
    pub message: String,
    pub primary_span: Option<SourceSpan>,
    pub value_flow_trace: Vec<ValueFlowStep>,
    /// Actionable invariant an AI coding agent must restore, phrased in terms
    /// of ownership/RAII constraints rather than raw LLVM IR.
    pub structural_constraint: String,
}

impl SvfDiagnostic {
    pub fn is_error(&self) -> bool {
        self.severity == SEVERITY_ERROR
    }
}

/// `DiagnosticReport::status` value: an SVF tool aborted on an internal
/// C++ assertion instead of producing a report. This is an infrastructure
/// condition (exit code 2), never a pass — and never a silent skip.
pub const STATUS_UPSTREAM_SVF_ASSERTION: &str = "upstream_svf_assertion";

/// Top-level report produced by one `cargo-svf-guard check` run.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticReport {
    pub crate_name: String,
    pub backend: String,
    pub elapsed_ms: u64,
    /// `true` iff no error-severity diagnostic was found.
    pub passed: bool,
    pub diagnostics: Vec<SvfDiagnostic>,
    /// Present only when the analysis could not complete faithfully —
    /// currently [`STATUS_UPSTREAM_SVF_ASSERTION`] when an SVF tool aborts
    /// on an internal assertion. Omitted from the wire when `None`
    /// (additive schema change; schema 1.1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

impl DiagnosticReport {
    pub fn new(crate_name: impl Into<String>, backend: impl Into<String>) -> Self {
        Self {
            crate_name: crate_name.into(),
            backend: backend.into(),
            elapsed_ms: 0,
            passed: true,
            diagnostics: Vec::new(),
            status: None,
        }
    }

    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(SvfDiagnostic::is_error)
    }

    /// Process exit code contract: `0` when there are no diagnostics, `1`
    /// when at least one error-severity diagnostic is present, `2` when the
    /// analysis itself failed ([`Self::status`] set — infrastructure class,
    /// same as a missing binary or timeout).
    pub fn exit_code(&self) -> i32 {
        if self.status.is_some() {
            2
        } else if self.has_errors() {
            1
        } else {
            0
        }
    }

    /// Recompute [`Self::passed`] from the current diagnostics and status.
    /// Call after mutating either so the fields never disagree.
    pub fn recompute_passed(&mut self) {
        self.passed = self.status.is_none() && !self.has_errors();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error_diag(rule: &str) -> SvfDiagnostic {
        SvfDiagnostic {
            rule_id: rule.to_string(),
            severity: SEVERITY_ERROR.to_string(),
            message: format!("{rule} triggered"),
            primary_span: Some(SourceSpan::point("src/lib.rs", 14, 9)),
            value_flow_trace: vec![ValueFlowStep {
                step_index: 0,
                description: "allocation here".into(),
                span: Some(SourceSpan::point("src/lib.rs", 14, 9)),
            }],
            structural_constraint: "single owner".into(),
        }
    }

    #[test]
    fn empty_report_passes_with_exit_zero() {
        let report = DiagnosticReport::new("case_01", "saber");
        assert!(report.passed);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn error_diagnostic_fails_with_exit_one() {
        let mut report = DiagnosticReport::new("case_01", "saber");
        report.diagnostics.push(error_diag("SVF-LEAK-002"));
        report.recompute_passed();
        assert!(!report.passed);
        assert_eq!(report.exit_code(), 1);
    }

    #[test]
    fn warning_only_report_exits_zero() {
        let mut report = DiagnosticReport::new("case_01", "wpa");
        let mut d = error_diag("SVF-ALIAS-006");
        d.severity = SEVERITY_WARNING.to_string();
        report.diagnostics.push(d);
        report.recompute_passed();
        assert!(report.passed);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn report_round_trips_through_json() {
        let mut report = DiagnosticReport::new("case_01_raw_ptr_uaf", "saber");
        report.diagnostics.push(error_diag("SVF-UAF-001"));
        report.recompute_passed();
        let json = serde_json::to_string(&report).unwrap();
        let back: DiagnosticReport = serde_json::from_str(&json).unwrap();
        assert_eq!(report, back);
        // Wire contract: every field name is present verbatim.
        for key in [
            "crate_name",
            "backend",
            "elapsed_ms",
            "passed",
            "diagnostics",
            "rule_id",
            "severity",
            "message",
            "primary_span",
            "value_flow_trace",
            "structural_constraint",
            "step_index",
            "description",
            "span",
            "file",
            "line_start",
            "col_start",
            "line_end",
            "col_end",
        ] {
            assert!(json.contains(key), "missing wire field {key:?} in {json}");
        }
    }

    #[test]
    fn upstream_assertion_status_is_exit_two_never_a_pass() {
        let mut report = DiagnosticReport::new("case_08_send_sync_raw_wrapper", "saber");
        report.status = Some(STATUS_UPSTREAM_SVF_ASSERTION.to_string());
        report.recompute_passed();
        assert!(!report.passed, "a tool crash is never a pass");
        assert_eq!(report.exit_code(), 2, "infrastructure class, not 0/1");
        // Wire contract: status is omitted when absent.
        let clean = DiagnosticReport::new("case_11", "saber");
        let json = serde_json::to_string(&clean).unwrap();
        assert!(!json.contains("status"), "absent when None: {json}");
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("upstream_svf_assertion"));
        let back: DiagnosticReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
    }

    #[test]
    fn source_span_location_is_rustc_style() {
        let span = SourceSpan::point("src/lib.rs", 7, 12);
        assert_eq!(span.location(), "src/lib.rs:7:12");
    }
}

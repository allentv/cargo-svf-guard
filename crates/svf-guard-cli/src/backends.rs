//! Concrete [`AnalyzerBackend`] implementations wiring runners to the
//! translator:
//!
//! * [`SvfSaberBackend`] — `saber -leak`, `saber -dfree`, `saber -fileck`.
//! * [`SvfWpaBackend`] — `wpa -ander` plus `ae -overflow -null-deref`
//!   (upstream houses the null-deref/buffer checkers in the `ae` tool).
//! * [`RuptaBackend`] — `cargo-pta pta` MIR pointer analysis (no bug
//!   checkers upstream; a clean run means the crate analyzes cleanly).

use std::path::Path;
use std::time::Instant;

use svf_guard_core::{
    AnalysisRequest, AnalysisTarget, AnalyzerBackend, BackendKind, CoreError, DiagnosticReport,
    STATUS_UPSTREAM_SVF_ASSERTION,
};

use diag_translator::{
    build_report, parse_rupta_output, parse_saber_output, parse_wpa_output, OriginIndex,
    ParsedFindings,
};
use svf_runner::{run_rupta, run_saber, run_wpa};

/// SABER source-sink checkers over merged LLVM bitcode.
#[derive(Debug, Clone, Copy, Default)]
pub struct SvfSaberBackend;

/// SVF whole-program suite: Andersen points-to + abstract-execution bug
/// detectors, over merged LLVM bitcode.
#[derive(Debug, Clone, Copy, Default)]
pub struct SvfWpaBackend;

/// RUPTA MIR-level pointer analysis over a Cargo crate.
#[derive(Debug, Clone, Copy, Default)]
pub struct RuptaBackend;

fn bitcode_of(request: &AnalysisRequest, backend: BackendKind) -> Result<&Path, CoreError> {
    match &request.target {
        AnalysisTarget::Bitcode { merged_bc } => Ok(merged_bc),
        AnalysisTarget::Crate { .. } => Err(CoreError::Other(format!(
            "backend {backend} analyzes LLVM bitcode, but the request targets a crate \
             manifest — run cargo-ir-extract first"
        ))),
    }
}

/// True when a tool failure is an internal C++ assertion abort rather
/// than a usage/infra problem we should surface as a hard error.
fn is_upstream_assertion(stderr: &str) -> bool {
    stderr.contains("Assertion ") || stderr.contains("assertion failed")
}

/// Convert an assertion abort into a structured
/// [`STATUS_UPSTREAM_SVF_ASSERTION`] report (schema 1.1.0): the analysis
/// could not complete faithfully — recorded, never a pass, never a panic.
/// Every other error propagates unchanged.
fn upstream_status_or_propagate(
    request: &AnalysisRequest,
    backend: &'static str,
    started: Instant,
    result: Result<DiagnosticReport, CoreError>,
) -> Result<DiagnosticReport, CoreError> {
    match result {
        Err(CoreError::ToolFailed { stderr, .. }) if is_upstream_assertion(&stderr) => {
            let mut report = DiagnosticReport::new(&request.crate_name, backend);
            report.elapsed_ms = started.elapsed().as_millis() as u64;
            report.status = Some(STATUS_UPSTREAM_SVF_ASSERTION.to_string());
            report.recompute_passed();
            Ok(report)
        }
        other => other,
    }
}

fn crate_dir_of(request: &AnalysisRequest, backend: BackendKind) -> Result<&Path, CoreError> {
    match &request.target {
        AnalysisTarget::Crate { manifest_path } => manifest_path
            .parent()
            .ok_or_else(|| CoreError::Other(format!("manifest has no parent dir (backend {backend})"))),
        AnalysisTarget::Bitcode { .. } => Err(CoreError::Other(format!(
            "backend {backend} analyzes a Cargo crate via MIR, but the request carries \
             bitcode"
        ))),
    }
}

impl AnalyzerBackend for SvfSaberBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Saber
    }

    fn analyze(&self, request: &AnalysisRequest) -> Result<DiagnosticReport, CoreError> {
        let started = Instant::now();
        upstream_status_or_propagate(request, "saber", started, self.run(request, started))
    }
}

impl SvfSaberBackend {
    fn run(
        &self,
        request: &AnalysisRequest,
        started: Instant,
    ) -> Result<DiagnosticReport, CoreError> {
        let merged_bc = bitcode_of(request, BackendKind::Saber)?;
        let runs = run_saber(merged_bc, request.timeout)?;

        let mut findings = ParsedFindings::default();
        for run in &runs {
            findings.merge(parse_saber_output(
                &run.captured.stdout,
                &run.captured.stderr,
                &request.crate_root,
                &request.workspace_root,
            ));
        }
        Ok(build_report(
            &request.crate_name,
            "saber",
            started.elapsed().as_millis() as u64,
            findings,
        ))
    }
}

impl AnalyzerBackend for SvfWpaBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Wpa
    }

    fn analyze(&self, request: &AnalysisRequest) -> Result<DiagnosticReport, CoreError> {
        let started = Instant::now();
        upstream_status_or_propagate(request, "wpa", started, self.run(request, started))
    }
}

impl SvfWpaBackend {
    fn run(
        &self,
        request: &AnalysisRequest,
        started: Instant,
    ) -> Result<DiagnosticReport, CoreError> {
        let merged_bc = bitcode_of(request, BackendKind::Wpa)?;

        // Origin index for AE false-positive suppression: the module
        // disassembly sits next to the analyzed bitcode. Missing
        // disassembly disables suppression (conservative: report all).
        let origin = merged_bc
            .parent()
            .map(|dir| dir.join("merged.ll"))
            .and_then(|ll| OriginIndex::from_paths(&ll, &request.crate_root));

        let suite = run_wpa(merged_bc, request.timeout)?;

        // The wpa run itself reports stats; the ae run emits findings in
        // the shared SVFBugReport terminal format. Parse both defensively.
        let mut findings = ParsedFindings::default();
        for output in [(&suite.wpa, &suite.wpa.stdout, &suite.wpa.stderr), (&suite.ae, &suite.ae.stdout, &suite.ae.stderr)] {
            let (run, stdout, stderr) = output;
            let _ = run;
            findings.merge(parse_wpa_output(
                stdout,
                stderr,
                &request.crate_root,
                &request.workspace_root,
                origin.as_ref(),
            ));
        }
        Ok(build_report(
            &request.crate_name,
            "wpa",
            started.elapsed().as_millis() as u64,
            findings,
        ))
    }
}

impl AnalyzerBackend for RuptaBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Rupta
    }

    fn analyze(&self, request: &AnalysisRequest) -> Result<DiagnosticReport, CoreError> {
        let started = Instant::now();
        upstream_status_or_propagate(request, "rupta", started, self.run(request, started))
    }
}

impl RuptaBackend {
    fn run(
        &self,
        request: &AnalysisRequest,
        started: Instant,
    ) -> Result<DiagnosticReport, CoreError> {
        let crate_dir = crate_dir_of(request, BackendKind::Rupta)?;
        let entry_func = request.entry_func.clone().unwrap_or_else(|| "main".to_string());

        let dump_dir = std::env::temp_dir().join(format!("svf-guard-rupta-{}", std::process::id()));
        std::fs::create_dir_all(&dump_dir).map_err(|err| {
            CoreError::io(format!("create {}", dump_dir.display()), err)
        })?;

        let run = run_rupta(crate_dir, &entry_func, request.timeout, &dump_dir)?;
        let findings = parse_rupta_output(
            &run.stdout,
            &run.stderr,
            &request.crate_root,
            &request.workspace_root,
        );
        Ok(build_report(
            &request.crate_name,
            "rupta",
            started.elapsed().as_millis() as u64,
            findings,
        ))
    }
}

/// Deterministic entry-function choice for MIR analysis of a library crate:
/// the first `pub fn` declared in the crate root file (source order),
/// otherwise `main`.
pub fn detect_entry_func(crate_root: &Path) -> String {
    for candidate in [crate_root.join("src/lib.rs"), crate_root.join("src/main.rs")] {
        let Ok(text) = std::fs::read_to_string(&candidate) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim_start();
            let Some(rest) = trimmed.strip_prefix("pub ") else {
                continue;
            };
            let rest = rest.trim_start();
            let rest = match rest.strip_prefix("unsafe ") {
                Some(after) => after.trim_start(),
                None => rest,
            };
            let Some(after) = rest.strip_prefix("fn ") else {
                continue;
            };
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return name;
            }
        }
    }
    "main".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn entry_func_is_first_pub_fn_in_source_order() {
        let dir = std::env::temp_dir().join(format!("svf-guard-entry-{}", std::process::id()));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "pub struct T;\nimpl T {\n    pub fn second(&self) {}\n}\npub fn first(x: u8) -> u8 { x }\npub fn third() {}\n",
        )
        .unwrap();
        // `pub fn second` sits inside an impl; source order still decides —
        // first textual `pub fn` wins.
        assert_eq!(detect_entry_func(&dir), "second");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn entry_func_falls_back_to_main() {
        let dir = std::env::temp_dir().join(format!("svf-guard-entry-main-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(detect_entry_func(&dir), "main");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bitcode_backend_rejects_crate_requests() {
        let request = AnalysisRequest::with_crate("Cargo.toml", "x", "/ws/x", "/ws");
        let err = bitcode_of(&request, BackendKind::Saber).unwrap_err();
        assert!(err.to_string().contains("cargo-ir-extract"));
    }

    #[test]
    fn rupta_backend_rejects_bitcode_requests() {
        let request = AnalysisRequest::with_bitcode("merged.bc", "x", "/ws/x", "/ws");
        let err = crate_dir_of(&request, BackendKind::Rupta).unwrap_err();
        assert!(err.to_string().contains("MIR"));
    }
}

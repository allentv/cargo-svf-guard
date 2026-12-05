//! `cargo-svf-guard check` — extract → analyze → translate → report.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use cargo_metadata::MetadataCommand;

use cargo_ir_extract::{extract_bitcode, ExtractConfig};
use svf_guard_core::{AnalysisRequest, AnalyzerBackend, BackendKind, DiagnosticReport};

use crate::backends::{detect_entry_func, RuptaBackend, SvfSaberBackend, SvfWpaBackend};
use crate::{CheckArgs, OutputFormat};

/// Run one full check on the crate at `manifest_path` with `backend`.
///
/// This is the single orchestration path shared by `check`, `bench`, and
/// the MCP `verify_rust_crate` tool: bitcode backends extract first, the
/// MIR backend goes straight to RUPTA.
pub fn analyze_crate(
    manifest_path: &Path,
    backend: BackendKind,
    timeout: Duration,
) -> Result<DiagnosticReport> {
    let manifest = manifest_path
        .canonicalize()
        .with_context(|| format!("manifest path {} does not exist", manifest_path.display()))?;
    let crate_root = manifest
        .parent()
        .map(Path::to_path_buf)
        .context("manifest path has no parent directory")?;

    if backend.consumes_bitcode() {
        let extracted = extract_bitcode(&ExtractConfig::new(&manifest))?;
        let request = AnalysisRequest::with_bitcode(
            &extracted.merged_bc,
            &extracted.crate_name,
            &crate_root,
            &extracted.workspace_root,
        )
        .timeout(timeout);
        match backend {
            BackendKind::Saber => SvfSaberBackend.analyze(&request),
            BackendKind::Wpa => SvfWpaBackend.analyze(&request),
            BackendKind::Rupta => unreachable!("rupta does not consume bitcode"),
        }
        .map_err(anyhow::Error::from)
    } else {
        let metadata = MetadataCommand::new()
            .manifest_path(&manifest)
            .exec()
            .context("resolve cargo metadata for rupta analysis")?;
        let workspace_root = metadata.workspace_root.to_path_buf();
        let package = metadata
            .packages
            .iter()
            .find(|p| p.manifest_path.as_std_path() == manifest)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let request = AnalysisRequest::with_crate(&manifest, &package, &crate_root, &workspace_root)
            .entry_func(detect_entry_func(&crate_root))
            .timeout(timeout);
        RuptaBackend
            .analyze(&request)
            .map_err(anyhow::Error::from)
    }
}

pub fn run(args: CheckArgs) -> Result<i32> {
    let report = analyze_crate(
        &args.manifest_path,
        args.backend,
        Duration::from_secs(args.timeout_secs),
    )?;

    match args.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Human => print_human(&report),
    }
    Ok(report.exit_code())
}

fn print_human(report: &DiagnosticReport) {
    if let Some(status) = &report.status {
        // Infrastructure class: the analysis itself did not complete
        // (exit code 2 — never rendered as "no issues found").
        println!(
            "cargo-svf-guard: {} [{}]: analysis status: {status} ({} ms)",
            report.crate_name, report.backend, report.elapsed_ms
        );
        return;
    }
    if report.diagnostics.is_empty() {
        println!(
            "cargo-svf-guard: {} [{}]: no issues found ({} ms)",
            report.crate_name, report.backend, report.elapsed_ms
        );
        return;
    }

    for diag in &report.diagnostics {
        println!("{}[{}]: {}", diag.severity, diag.rule_id, diag.message);
        if let Some(span) = &diag.primary_span {
            println!("  --> {}", span.location());
        }
        for step in &diag.value_flow_trace {
            match &step.span {
                Some(span) => println!(
                    "      #{step_index} {description} ({location})",
                    step_index = step.step_index,
                    description = step.description,
                    location = span.location()
                ),
                None => println!("      #{step_index} {description}", step_index = step.step_index, description = step.description),
            }
        }
        println!("  constraint: {}", diag.structural_constraint);
        println!();
    }

    let errors = report.diagnostics.iter().filter(|d| d.is_error()).count();
    let warnings = report.diagnostics.len() - errors;
    println!(
        "cargo-svf-guard: {} [{}]: {errors} error(s), {warnings} warning(s) ({} ms)",
        report.crate_name, report.backend, report.elapsed_ms
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_format_is_stable_for_empty_report() {
        // print_human writes to stdout; validate the deterministic summary
        // contract via the report itself (exit code + passed).
        let report = DiagnosticReport::new("case_11_safe_control_raii", "saber");
        assert!(report.passed);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn human_format_maps_errors_to_exit_one() {
        let mut report = DiagnosticReport::new("case_01_raw_ptr_uaf", "saber");
        report.diagnostics.push(svf_guard_core::SvfDiagnostic {
            rule_id: svf_guard_core::rules::DOUBLE_FREE.to_string(),
            severity: svf_guard_core::SEVERITY_ERROR.to_string(),
            message: "double free at src/lib.rs:30:13".to_string(),
            primary_span: Some(svf_guard_core::SourceSpan::point("src/lib.rs", 30, 13)),
            value_flow_trace: vec![],
            structural_constraint: "single owner".to_string(),
        });
        report.recompute_passed();
        assert_eq!(report.exit_code(), 1);
    }
}

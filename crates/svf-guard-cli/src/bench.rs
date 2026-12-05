//! `cargo-svf-guard bench` — deterministic 3-condition benchmark sweep.
//!
//! For every `case_*` directory under `--cases-dir` (sorted by name) three
//! conditions are evaluated:
//!
//! 1. `cargo check --manifest-path <case>/Cargo.toml` — expected to exit 0.
//! 2. `cargo clippy --manifest-path <case>/Cargo.toml -- -D warnings` —
//!    expected to exit 0.
//! 3. In-process SABER analysis ([`crate::check::analyze_crate`]) — a case
//!    whose directory name contains `safe` is expected to report zero error
//!    diagnostics; every other case is expected to report at least one.
//!
//! The Markdown report carries no timestamps or durations: identical
//! results always produce a byte-identical file. Cases execute in parallel
//! across a bounded worker pool (they are fully isolated), then aggregate
//! in sorted order — parallelism changes wall time, never output.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use svf_guard_core::BackendKind;
use svf_runner::run_capture;

use crate::check::analyze_crate;
use crate::BenchArgs;

/// Hard timeout for each `cargo check` / `cargo clippy` subprocess.
const CONDITION_TIMEOUT: Duration = Duration::from_secs(300);

/// Strict per-backend analysis timeout for the sweep: every SABER/WPA
/// invocation is killed after 30 s (the workspace-wide default), so one
/// pathological case can never stall the suite. A 15 s ceiling was
/// measured unsatisfiable: `ae` on case_11's module has a SOLO floor of
/// 13.3 s on an idle 18-core box (case_12: 3.1 s), so any sibling load
/// breaches it and turns the negative control into a spurious timeout
/// error — the ceiling must exceed the slowest honest run, not the
/// median one. The extraction build is not bounded by this (it runs
/// before the analysis request and is itself cached).
const ANALYSIS_TIMEOUT: Duration = Duration::from_secs(30);

/// Rendered state of one benchmark condition.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cell {
    Pass,
    Fail(String),
    Error(String),
}

impl Cell {
    fn render(&self) -> String {
        match self {
            Cell::Pass => "✅ pass".to_string(),
            Cell::Fail(detail) => format!("❌ fail ({detail})"),
            Cell::Error(detail) => format!("❌ error ({detail})"),
        }
    }

    fn passed(&self) -> bool {
        matches!(self, Cell::Pass)
    }
}

/// What the in-process cargo-svf-guard condition observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SvfOutcome {
    /// Report with zero error diagnostics.
    Clean,
    /// Report with at least one error diagnostic.
    Flagged,
    /// The analysis itself failed (e.g. SVF binaries missing on the host).
    Unavailable,
}

/// One case's three conditions plus its expectation state.
struct CaseResult {
    name: String,
    check: Cell,
    clippy: Cell,
    svf: Cell,
    svf_outcome: SvfOutcome,
}

impl CaseResult {
    /// The benchmark expectation: both cargo conditions pass, and the
    /// analysis outcome matches the `safe`-name rule.
    fn expectation_held(&self) -> bool {
        let expected_flagged = !self.name.contains("safe");
        let svf_matches = match self.svf_outcome {
            SvfOutcome::Clean => !expected_flagged,
            SvfOutcome::Flagged => expected_flagged,
            SvfOutcome::Unavailable => false,
        };
        self.check.passed() && self.clippy.passed() && svf_matches
    }
}

/// Run the benchmark sweep and write the Markdown report.
///
/// Returns `Ok(0)` when every expectation held, `Ok(1)` otherwise; `Err`
/// only for infrastructure problems (missing/empty `--cases-dir`, an
/// unwritable output path).
pub fn run(args: BenchArgs) -> Result<i32> {
    let cases = discover_cases(&args.cases_dir)?;
    // Cases are fully isolated (each standalone crate owns its `target/`
    // and `target/svf-cache/`, and none touch the registry or a shared
    // temp path), so rayon runs them concurrently on a pool sized by
    // `available_parallelism()`. `par_iter().collect()` preserves the
    // sorted input order and results are re-sorted by name before
    // rendering, so the report is byte-identical to a sequential run;
    // only the streaming progress lines vary with completion order.
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        )
        .build_global();
    let total_cases = cases.len();

    // Phase A: the cargo conditions for every case. Doing them all first
    // keeps their CPU bursts (12 concurrent compiles) from competing with
    // the analyzers in phase B — an analyzer's 15 s wall budget must be
    // measured while the machine is running analyzers, not rustc.
    let started_at: Vec<(String, PathBuf, Instant, Cell, Cell)> = cases
        .par_iter()
        .map(|(name, case_dir)| {
            let started = Instant::now();
            let manifest = case_dir.join("Cargo.toml");
            let check = cargo_condition(&manifest, "check", &[]);
            let clippy = cargo_condition(&manifest, "clippy", &["--", "-D", "warnings"]);
            (name.clone(), case_dir.clone(), started, check, clippy)
        })
        .collect();

    // Phase B: bitcode extraction + SABER/WPA analysis, on a smaller
    // dedicated pool: one third of the cores (min 2). Twelve concurrent
    // analyzers inflated each `ae` run by up to ~95 % through cache/memory
    // contention — case_11's per-backend timer came within 7 ms of its
    // 30 s ceiling in a cold run. With the cap, queued cases wait BEFORE
    // their timers start (the clock starts when the subprocess spawns), so
    // analyzers run near solo speed and every timer keeps real headroom,
    // while suite wall time stays analysis-bound either way. Progress
    // streams here because analysis is each case's final condition.
    let analysis_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .div_ceil(3)
        .max(2);
    let analysis_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(analysis_workers)
        .build()
        .context("build analysis worker pool")?;
    let completed = AtomicUsize::new(0);
    let mut results: Vec<CaseResult> = analysis_pool.install(|| {
        started_at
            .par_iter()
            .map(|(name, case_dir, started, check, clippy)| {
                let manifest = case_dir.join("Cargo.toml");
                let (svf, svf_outcome) = svf_condition(&manifest, ANALYSIS_TIMEOUT);
                let done = completed.fetch_add(1, Ordering::SeqCst) + 1;
                println!(
                    "[{done}/{total_cases}] {name} ... done ({}ms)",
                    started.elapsed().as_millis()
                );
                CaseResult {
                    name: name.clone(),
                    check: check.clone(),
                    clippy: clippy.clone(),
                    svf,
                    svf_outcome,
                }
            })
            .collect()
    });
    results.sort_by(|left, right| left.name.cmp(&right.name));

    let held = results.iter().filter(|row| row.expectation_held()).count();
    let total = results.len();
    let report = render_markdown(&results, held, total);

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create output directory {}", parent.display()))?;
        }
    }
    std::fs::write(&args.output, report.as_bytes())
        .with_context(|| format!("write benchmark report to {}", args.output.display()))?;

    print!("{report}");
    println!("Wrote {}", args.output.display());

    Ok(if held == total { 0 } else { 1 })
}

/// Sorted `case_*` directories under `cases_dir` as `(name, path)` pairs.
fn discover_cases(cases_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let entries = std::fs::read_dir(cases_dir).with_context(|| {
        format!(
            "cases directory {} does not exist or is unreadable",
            cases_dir.display()
        )
    })?;
    let mut cases: Vec<(String, PathBuf)> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            (path.is_dir() && name.starts_with("case_")).then_some((name, path))
        })
        .collect();
    cases.sort_by(|left, right| left.0.cmp(&right.0));
    if cases.is_empty() {
        bail!(
            "no case_* directories found in {}",
            cases_dir.display()
        );
    }
    Ok(cases)
}

/// Condition 1/2: `cargo <subcommand> --manifest-path <manifest> [extra…]`.
fn cargo_condition(manifest: &Path, subcommand: &str, extra: &[&str]) -> Cell {
    let manifest_str = manifest.display().to_string();
    let mut argv = vec![subcommand, "--manifest-path", manifest_str.as_str()];
    argv.extend_from_slice(extra);
    match run_capture("cargo", &argv, CONDITION_TIMEOUT, &[], None) {
        Ok(run) if run.succeeded() => Cell::Pass,
        Ok(run) => Cell::Fail(match run.status_code {
            Some(code) => format!("exit {code}"),
            None => "terminated by signal".to_string(),
        }),
        Err(err) => Cell::Error(first_line(&format!("{err:#}"))),
    }
}

/// Condition 3: in-process analysis across BOTH bitcode backends — SABER
/// (`-leak` / `-dfree` / `-fileck`) and the WPA suite (`wpa -ander` plus
/// the AE null-deref / buffer-overflow detectors). A finding from either
/// engine flags the case; an engine failure (missing binary, analyzer
/// crash) with no finding is recorded as an error — never a panic.
fn svf_condition(manifest: &Path, timeout: Duration) -> (Cell, SvfOutcome) {
    let mut error_count = 0usize;
    let mut rule_ids: BTreeSet<String> = BTreeSet::new();
    let mut flagged = false;
    let mut errors_seen = false;
    let mut first_error = None;
    let mut status_seen: Option<String> = None;

    for backend in [BackendKind::Saber, BackendKind::Wpa] {
        match analyze_crate(manifest, backend, timeout) {
            Ok(report) => {
                for diag in report.diagnostics.iter().filter(|d| d.is_error()) {
                    flagged = true;
                    error_count += 1;
                    rule_ids.insert(diag.rule_id.clone());
                }
                // `status` = analysis could not complete faithfully
                // (e.g. upstream_svf_assertion) — recorded, never a pass.
                if status_seen.is_none() {
                    status_seen = report.status;
                }
            }
            Err(err) => {
                errors_seen = true;
                if first_error.is_none() {
                    first_error = Some(format!("{backend}: {err:#}"));
                }
            }
        }
    }

    if flagged {
        let listed = rule_ids.into_iter().collect::<Vec<_>>().join(", ");
        return (
            Cell::Fail(format!("{error_count} diagnostics: {listed}")),
            SvfOutcome::Flagged,
        );
    }
    if let Some(status) = status_seen {
        return (Cell::Error(status), SvfOutcome::Unavailable);
    }
    if errors_seen {
        let text = first_error.unwrap_or_else(|| "analysis failed".to_string());
        return (Cell::Error(first_line(&text)), SvfOutcome::Unavailable);
    }
    (Cell::Pass, SvfOutcome::Clean)
}

/// Deterministic Markdown report: header, table, summary. Contains no
/// timestamps or durations.
fn render_markdown(results: &[CaseResult], held: usize, total: usize) -> String {
    let mut out = String::new();
    out.push_str("# cargo-svf-guard benchmark results\n\n");
    out.push_str("Three conditions per case, in sorted case order:\n\n");
    out.push_str(
        "1. `cargo check --manifest-path <case>/Cargo.toml` — expected to exit 0.\n",
    );
    out.push_str(
        "2. `cargo clippy --manifest-path <case>/Cargo.toml -- -D warnings` — \
         expected to exit 0.\n",
    );
    out.push_str(
        "3. In-process cargo-svf-guard analysis (SABER leak/double-free/fileck + \
         WPA/AE null-deref/overflow suites) — a case whose name contains \
         `safe` is expected to report zero error diagnostics; every other case is \
         expected to report at least one error diagnostic.\n\n",
    );
    out.push_str("| Case | cargo check | cargo clippy | cargo-svf-guard |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for row in results {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            row.name,
            row.check.render(),
            row.clippy.render(),
            row.svf.render(),
        ));
    }
    out.push('\n');
    out.push_str(&format!("Expectations held: {held}/{total}\n"));
    out
}

/// First line of an error's `{:#}` rendering, for table cells.
fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or("unknown error")
        .trim()
        .to_string()
}

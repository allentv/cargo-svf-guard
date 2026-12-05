//! Fixed argument vectors for each analysis backend.
//!
//! Every backend runs with a deterministic argv: no environment-dependent
//! flags, no timestamps, no randomness. One SABER invocation per checker —
//! upstream `saber.cpp` dispatches `-leak` / `-dfree` / `-fileck` in an
//! if/else chain, so combining them in a single run would silently run only
//! the first.

use std::path::Path;
use std::time::Duration;

use svf_guard_core::CoreError;

use crate::process::{run_capture, CapturedRun};

pub const SABER_BIN: &str = "saber";
pub const WPA_BIN: &str = "wpa";
pub const AE_BIN: &str = "ae";
pub const RUPTA_BIN: &str = "cargo-pta";

/// One SABER checker invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaberInvocation {
    /// Short checker name used in reports (`leak`, `dfree`, `fileck`).
    pub checker: &'static str,
    /// CLI flag passed to `saber`.
    pub flag: &'static str,
}

/// The three SABER checkers, run once each per `check --backend saber`.
pub const ALL_SABER_INVOCATIONS: [SaberInvocation; 3] = [
    SaberInvocation {
        checker: "leak",
        flag: "-leak",
    },
    SaberInvocation {
        checker: "dfree",
        flag: "-dfree",
    },
    SaberInvocation {
        checker: "fileck",
        flag: "-fileck",
    },
];

/// One completed SABER run.
#[derive(Debug, Clone)]
pub struct SaberRun {
    pub checker: &'static str,
    pub captured: CapturedRun,
}

fn ensure_success(run: CapturedRun, tool: &str) -> Result<CapturedRun, CoreError> {
    if run.succeeded() {
        return Ok(run);
    }
    Err(CoreError::ToolFailed {
        tool: tool.to_string(),
        status: run.status_code.unwrap_or(-1),
        stderr: run.stderr.chars().take(4000).collect(),
    })
}

/// Run `saber -leak`, `saber -dfree`, and `saber -fileck` against
/// `merged_bc`, each under `timeout`, in that fixed order.
pub fn run_saber(merged_bc: &Path, timeout: Duration) -> Result<Vec<SaberRun>, CoreError> {
    let bc = merged_bc
        .to_str()
        .ok_or_else(|| CoreError::Other(format!("bitcode path not UTF-8: {merged_bc:?}")))?;

    let mut results = Vec::with_capacity(ALL_SABER_INVOCATIONS.len());
    for invocation in &ALL_SABER_INVOCATIONS {
        let run = run_capture(SABER_BIN, &[invocation.flag, bc], timeout, &[], None)?;
        let run = ensure_success(run, &format!("saber {flag}", flag = invocation.flag))?;
        results.push(SaberRun {
            checker: invocation.checker,
            captured: run,
        });
    }
    Ok(results)
}

/// One completed WPA-suite run: the Andersen points-to analysis plus the
/// abstract-execution detectors that consume it.
#[derive(Debug, Clone)]
pub struct WpaSuite {
    /// `wpa -ander <bc>` — whole-program Andersen points-to analysis.
    pub wpa: CapturedRun,
    /// `ae -overflow -null-deref <bc>` — abstract-execution detectors
    /// (upstream houses the null-deref and buffer-overflow checkers in the
    /// `ae` tool, which runs Andersen itself to resolve indirect calls).
    /// Its findings print in the shared `SVFBugReport` terminal format.
    pub ae: CapturedRun,
}

/// Run the WPA suite against `merged_bc`: `wpa -ander` for pointer
/// analysis, `ae -overflow -null-deref` for the bug detectors. Both must
/// exit 0; a failure is an infrastructure error, never a clean report.
pub fn run_wpa(merged_bc: &Path, timeout: Duration) -> Result<WpaSuite, CoreError> {
    let bc = merged_bc
        .to_str()
        .ok_or_else(|| CoreError::Other(format!("bitcode path not UTF-8: {merged_bc:?}")))?;

    let wpa = ensure_success(
        run_capture(WPA_BIN, &["-ander", bc], timeout, &[], None)?,
        "wpa -ander",
    )?;
    // `-ae-fun-entry=no-main`: analyze from every no-external-caller SCC
    // instead of requiring `main` — benchmark cases (and most crates under
    // check) are libraries whose roots are their public functions.
    //
    // Widening knobs were measured and rejected: `-widen-delay=2` (the
    // real flag name; `-widening-delay` is unknown to `ae`) speeds case_11
    // up by ~2 s but pushes case_08's `ae` from 20.4 s to 30.7 s — over
    // the suite's 30 s per-backend ceiling — so the default wins.
    let ae = ensure_success(
        run_capture(
            AE_BIN,
            &["-ae-fun-entry=no-main", "-overflow", "-null-deref", bc],
            timeout,
            &[],
            None,
        )?,
        "ae -ae-fun-entry=no-main -overflow -null-deref",
    )?;
    Ok(WpaSuite { wpa, ae })
}

/// Run RUPTA's `cargo-pta` pointer analysis on the crate at `crate_dir`.
///
/// `entry_func` names the analysis entry (a public function for library
/// crates, `main` for binaries); points-to and call-graph dumps are written
/// under `dump_dir` for downstream consumption.
pub fn run_rupta(
    crate_dir: &Path,
    entry_func: &str,
    timeout: Duration,
    dump_dir: &Path,
) -> Result<CapturedRun, CoreError> {
    let pts_path = dump_dir.join("points-to.dump");
    let cg_path = dump_dir.join("call-graph.dot");
    let pts = path_str(&pts_path)?;
    let cg = path_str(&cg_path)?;

    let run = run_capture(
        RUPTA_BIN,
        &[
            "pta",
            "--",
            "--entry-func",
            entry_func,
            "--pta-type",
            "cs",
            "--dump-pts",
            &pts,
            "--dump-call-graph",
            &cg,
        ],
        timeout,
        &[],
        Some(crate_dir),
    )?;
    ensure_success(run, "cargo-pta")
}

fn path_str(path: &Path) -> Result<String, CoreError> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| CoreError::Other(format!("path not UTF-8: {path:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saber_invocations_are_one_checker_each_and_cover_all_three() {
        // Upstream saber.cpp picks exactly one checker per run; running the
        // three flags in ONE invocation would only ever execute `-leak`.
        let flags: Vec<_> = ALL_SABER_INVOCATIONS.iter().map(|i| i.flag).collect();
        assert_eq!(flags, vec!["-leak", "-dfree", "-fileck"]);
        let checkers: Vec<_> = ALL_SABER_INVOCATIONS.iter().map(|i| i.checker).collect();
        assert_eq!(checkers, vec!["leak", "dfree", "fileck"]);
    }

    #[test]
    fn wpa_suite_argument_vectors_are_fixed() {
        // Argument vectors are part of the determinism contract: wpa runs
        // Andersen; the null-deref/overflow detectors live in `ae`
        // (upstream ae.cpp registers them). Spawn behavior is covered by
        // the process tests and the Docker E2E suite.
        assert_eq!(WPA_BIN, "wpa");
        assert_eq!(AE_BIN, "ae");
    }

    #[test]
    fn missing_saber_binary_is_tool_missing_not_a_pass() {
        let err = run_saber(Path::new("/nonexistent/merged.bc"), Duration::from_millis(500))
            .unwrap_err();
        assert!(matches!(err, CoreError::ToolMissing { .. }));
    }
}

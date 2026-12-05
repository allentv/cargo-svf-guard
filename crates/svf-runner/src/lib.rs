//! `svf-runner` — spawns SVF (`saber`, `wpa`) and RUPTA (`cargo-pta`)
//! subprocesses with hard timeouts and captures their raw output verbatim
//! for `diag-translator` to parse.
//!
//! Determinism rules enforced here:
//! * fixed argument vectors per backend (no locale/time-dependent flags),
//! * `LC_ALL=C`/`TZ=UTC` environment pinning,
//! * timeout ⇒ [`svf_guard_core::CoreError::Timeout`], never a partial
//!   "passing" report,
//! * one SABER invocation per checker (upstream dispatches a single checker
//!   per run).

#![forbid(unsafe_code)]

mod process;
mod runners;

pub use process::{run_capture, CapturedRun};
pub use runners::{
    run_rupta, run_saber, run_wpa, SaberInvocation, SaberRun, WpaSuite,
    ALL_SABER_INVOCATIONS, AE_BIN, RUPTA_BIN, SABER_BIN, WPA_BIN,
};

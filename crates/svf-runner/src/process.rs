//! Deterministic subprocess capture with hard timeouts.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use svf_guard_core::CoreError;
use wait_timeout::ChildExt;

/// Raw result of one subprocess run. Never contains partial output on
/// timeout — a timeout is [`CoreError::Timeout`], not a result.
#[derive(Debug, Clone)]
pub struct CapturedRun {
    pub program: String,
    pub args: Vec<String>,
    /// `None` when the process was terminated by a signal.
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
}

impl CapturedRun {
    pub fn succeeded(&self) -> bool {
        self.status_code == Some(0)
    }
}

/// Spawn `program args` with piped output, reading stdout/stderr on separate
/// threads so a chatty child can never deadlock its own pipe, and kill it if
/// it exceeds `timeout`.
///
/// Environment is pinned (`LC_ALL=C`, `LANG=C`, `TZ=UTC`) so parsing does not
/// depend on the host locale; `envs` adds process-specific overrides (e.g.
/// `CARGO_TARGET_DIR`, `CARGO_ENCODED_RUSTFLAGS`).
pub fn run_capture(
    program: &str,
    args: &[&str],
    timeout: Duration,
    envs: &[(String, String)],
    cwd: Option<&Path>,
) -> Result<CapturedRun, CoreError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("TZ", "UTC");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CoreError::ToolMissing {
                tool: program.to_string(),
            }
        } else {
            CoreError::io(format!("spawn {program}"), err)
        }
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(pipe) = stderr_pipe.as_mut() {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });

    let status = child
        .wait_timeout(timeout)
        .map_err(|err| CoreError::io("wait for child", err))?;

    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        // Reader threads observe EOF once the pipes close after kill.
        let _ = out_thread.join();
        let _ = err_thread.join();
        return Err(CoreError::Timeout {
            phase: format!("{program} {}", args.join(" ")),
            timeout,
        });
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    Ok(CapturedRun {
        program: program.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
        status_code: status.code(),
        stdout,
        stderr,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_stdout_and_stderr_separately() {
        let run = run_capture(
            "sh",
            &["-c", "echo out; echo err >&2"],
            Duration::from_secs(5),
            &[],
            None,
        )
        .unwrap();
        assert!(run.succeeded());
        assert_eq!(run.stdout.trim(), "out");
        assert_eq!(run.stderr.trim(), "err");
    }

    #[test]
    fn propagates_exit_codes() {
        let run = run_capture(
            "sh",
            &["-c", "exit 3"],
            Duration::from_secs(5),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(run.status_code, Some(3));
        assert!(!run.succeeded());
    }

    #[test]
    fn times_out_and_kills_the_child() {
        let err = run_capture(
            "sleep",
            &["30"],
            Duration::from_millis(200),
            &[],
            None,
        )
        .unwrap_err();
        match err {
            CoreError::Timeout { timeout, .. } => {
                assert_eq!(timeout, Duration::from_millis(200))
            }
            other => panic!("expected timeout, got {other}"),
        }
    }

    #[test]
    fn missing_binary_reports_tool_missing() {
        let err = run_capture(
            "cargo-svf-guard-definitely-not-a-real-binary",
            &[],
            Duration::from_secs(5),
            &[],
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::ToolMissing { .. }));
    }

    #[test]
    fn env_overrides_reach_the_child() {
        let run = run_capture(
            "sh",
            &["-c", "printf '%s' \"$SVF_GUARD_TEST\""],
            Duration::from_secs(5),
            &[("SVF_GUARD_TEST".into(), "42".into())],
            None,
        )
        .unwrap();
        assert_eq!(run.stdout, "42");
    }

    #[test]
    fn pinned_locale_environment() {
        let run = run_capture(
            "sh",
            &["-c", "printf '%s' \"$LC_ALL/$TZ\""],
            Duration::from_secs(5),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(run.stdout, "C/UTC");
    }
}

//! Binary-level and cross-crate contract tests for `cargo-svf-guard`.
//!
//! These tests must pass on a host WITHOUT LLVM/SVF installed: subprocess
//! contracts (help, exit codes) and the span→JSON wire contract are verified
//! with synthetic SABER output, and the bench harness is exercised on a
//! miniature fixture suite that accepts either a full pass (SVF present) or
//! the recorded graceful failure (SVF missing).

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use svf_guard_cli::{bench, BenchArgs};

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cargo-svf-guard"))
}

#[test]
fn root_help_renders_all_subcommands() {
    let output = binary().arg("--help").output().expect("spawn --help");
    assert!(
        output.status.success(),
        "--help must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for subcommand in ["check", "bench", "mcp"] {
        assert!(
            stdout.contains(subcommand),
            "--help must document `{subcommand}`: {stdout}"
        );
    }
}

#[test]
fn bench_help_renders_flags() {
    let output = binary()
        .args(["bench", "--help"])
        .output()
        .expect("spawn bench --help");
    assert!(
        output.status.success(),
        "bench --help must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for flag in ["--cases-dir", "--output"] {
        assert!(
            stdout.contains(flag),
            "bench --help must document `{flag}`: {stdout}"
        );
    }
}

#[test]
fn check_missing_manifest_is_infrastructure_error() {
    let output = binary()
        .args(["check", "--manifest-path", "/nonexistent/Cargo.toml"])
        .output()
        .expect("spawn check");
    assert_eq!(
        output.status.code(),
        Some(2),
        "missing manifest is an infrastructure failure: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not exist"),
        "stderr must say the manifest does not exist: {stderr}"
    );
}

/// End-to-end span-to-JSON contract: synthetic SABER output →
/// `parse_saber_output` → `build_report` → serde wire keys.
#[test]
fn saber_finding_maps_to_wire_json_contract() {
    let crate_root = PathBuf::from("/ws/case_x");
    let workspace_root = PathBuf::from("/ws");
    let saber_stderr = concat!(
        "\t NeverFree : memory allocation at : ",
        "({ \"ln\": 14, \"cl\": 9, \"fl\": \"src/lib.rs\" })\n",
        "\t\t leak path: \n",
        "\t\t  --> ({ \"ln\": 14, \"cl\": 9, \"fl\": \"src/lib.rs\" }|allocation)\n",
    );

    let findings =
        diag_translator::parse_saber_output("", saber_stderr, &crate_root, &workspace_root);
    assert_eq!(
        findings.diagnostics.len(),
        1,
        "one NeverFree finding expected"
    );
    assert_eq!(findings.dropped_out_of_crate, 0);

    let report = diag_translator::build_report("case_x", "saber", 0, findings);
    let wire = serde_json::to_value(&report).expect("report must serialize");

    for key in ["crate_name", "backend", "elapsed_ms", "passed", "diagnostics"] {
        assert!(
            wire.get(key).is_some(),
            "missing top-level wire key `{key}`: {wire}"
        );
    }

    let diagnostics = wire
        .get("diagnostics")
        .and_then(Value::as_array)
        .expect("`diagnostics` must be an array");
    assert_eq!(diagnostics.len(), 1);
    let diag = &diagnostics[0];
    for key in [
        "rule_id",
        "severity",
        "message",
        "primary_span",
        "value_flow_trace",
        "structural_constraint",
    ] {
        assert!(diag.get(key).is_some(), "missing diagnostic key `{key}`: {diag}");
    }
    assert_eq!(diag["rule_id"].as_str(), Some("SVF-LEAK-002"));
    assert_eq!(diag["severity"].as_str(), Some("error"));

    let span = &diag["primary_span"];
    for key in ["file", "line_start", "col_start", "line_end", "col_end"] {
        assert!(span.get(key).is_some(), "missing span key `{key}`: {span}");
    }
    assert_eq!(span["file"].as_str(), Some("src/lib.rs"));
    assert_eq!(span["line_start"].as_u64(), Some(14));
    assert_eq!(span["col_start"].as_u64(), Some(9));

    assert!(diag["value_flow_trace"].is_array(), "trace must be an array");
    assert!(
        diag["structural_constraint"].is_string(),
        "constraint must be a string"
    );
    assert_eq!(report.exit_code(), 1, "error diagnostics exit 1");
}

// ---------------------------------------------------------------------------
// bench smoke test on a miniature fixture suite
// ---------------------------------------------------------------------------

const FIXTURE_BAD_LIB: &str = "\
/// Deliberate leak fixture: the box is never freed.
pub fn leak_the_box() {
    let boxed = Box::new(0x5EED_u64);
    std::mem::forget(boxed);
}
";

const FIXTURE_SAFE_LIB: &str = "\
/// Negative-control fixture: nothing leaks.
pub fn add_one(value: u64) -> u64 {
    value + 1
}
";

fn write_fixture(root: &Path, name: &str, lib_source: &str) {
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join("src")).expect("fixture src dir");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n"
        ),
    )
    .expect("fixture manifest");
    std::fs::write(dir.join("src/lib.rs"), lib_source).expect("fixture lib source");
}

#[test]
fn bench_fixture_table_is_byte_deterministic() {
    let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/bench-fixture");
    // Fresh fixture set so the table has exactly the two expected rows.
    let _ = std::fs::remove_dir_all(&fixture_root);
    write_fixture(&fixture_root, "case_01_fixture_bad", FIXTURE_BAD_LIB);
    write_fixture(&fixture_root, "case_02_fixture_safe", FIXTURE_SAFE_LIB);
    let fixture_root = fixture_root.canonicalize().expect("fixture root exists");

    let out_first = fixture_root.join("results-first.md");
    let out_second = fixture_root.join("results-second.md");
    let first = bench::run(BenchArgs {
        cases_dir: fixture_root.clone(),
        output: out_first.clone(),
    })
    .expect("first bench run must not hit an infrastructure error");
    let second = bench::run(BenchArgs {
        cases_dir: fixture_root.clone(),
        output: out_second.clone(),
    })
    .expect("second bench run must not hit an infrastructure error");

    // Full pass (SVF on PATH) and graceful failure (SVF missing) are both
    // acceptable on this host; the contract is determinism and structure.
    assert!(
        matches!(first, 0 | 1),
        "exit code must be 0 or 1, got {first}"
    );
    assert_eq!(
        first, second,
        "identical inputs must yield identical exit codes"
    );

    let first_bytes = std::fs::read(&out_first).expect("first results file");
    let second_bytes = std::fs::read(&out_second).expect("second results file");
    assert_eq!(
        first_bytes, second_bytes,
        "bench output must be byte-deterministic across runs"
    );

    let text = String::from_utf8(first_bytes).expect("UTF-8 results");
    assert!(
        text.starts_with("# cargo-svf-guard benchmark results"),
        "header required: {text}"
    );
    assert!(
        text.contains("Expectations held: "),
        "summary line required: {text}"
    );

    let rows: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("| case_"))
        .collect();
    assert_eq!(rows.len(), 2, "exactly two case rows:\n{text}");
    assert!(rows[0].contains("case_01_fixture_bad"), "row 1: {}", rows[0]);
    assert!(rows[1].contains("case_02_fixture_safe"), "row 2: {}", rows[1]);

    for row in &rows {
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        // "| name | check | clippy | svf |" splits into 6 fields.
        assert_eq!(cells.len(), 6, "four columns expected: {row}");
        assert_eq!(cells[2], "✅ pass", "cargo check must pass: {row}");
        assert_eq!(cells[3], "✅ pass", "cargo clippy must pass: {row}");
        let svf = cells[4];
        assert!(
            svf == "✅ pass" || svf.starts_with("❌ fail (") || svf.starts_with("❌ error ("),
            "unexpected cargo-svf-guard cell: {svf}"
        );
    }
}

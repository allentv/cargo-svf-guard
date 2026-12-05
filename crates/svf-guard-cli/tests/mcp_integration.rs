//! Integration tests for the `cargo-svf-guard mcp` stdio server.
//!
//! Spawns the real binary with piped stdin/stdout and speaks line-delimited
//! JSON-RPC 2.0 to it. The happy-path analysis test is `#[ignore]`d because
//! it needs the SVF toolchain in PATH (it runs inside the Docker image).

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use serde_json::{json, Value};

fn spawn_server() -> Child {
    Command::new(env!("CARGO_BIN_EXE_cargo-svf-guard"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cargo-svf-guard mcp")
}

/// Feed raw request lines to a fresh server, close stdin (EOF = shutdown),
/// and return the parsed stdout lines.
fn roundtrip(requests: &[String]) -> Vec<Value> {
    let mut child = spawn_server();
    let mut stdin = child.stdin.take().expect("piped stdin");
    for req in requests {
        writeln!(stdin, "{req}").expect("write request");
    }
    stdin.flush().expect("flush requests");
    drop(stdin); // EOF → server must exit cleanly with code 0

    let output = child
        .wait_with_output()
        .expect("server runs to completion");
    assert!(
        output.status.success(),
        "server must exit 0 on EOF; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            // stdout must contain ONLY JSON: every line has to parse.
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("non-JSON line on stdout {line:?}: {e}"))
        })
        .collect()
}

#[test]
fn stdio_protocol_flow() {
    let responses = roundtrip(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                          "clientInfo": {"name": "itest", "version": "0"}}})
        .to_string(),
        // Notification: must produce no response at all.
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "explain_value_flow",
                          "arguments": {"rule_id": "SVF-NOPE-999"}}})
        .to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
               "params": {"name": "verify_rust_crate",
                          "arguments": {"manifest_path": "/nonexistent/cargo-svf-guard/Cargo.toml"}}})
        .to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "no/such/method"}).to_string(),
        // Invalid JSON → parse error with a null id.
        "{this is not json".to_string(),
    ]);

    // One response per request that expects one; the notification is absent.
    let ids: Vec<Value> = responses.iter().map(|r| r["id"].clone()).collect();
    assert_eq!(
        ids,
        vec![json!(1), json!(2), json!(3), json!(4), json!(5), Value::Null],
        "unexpected response ids: {ids:?}"
    );
    for resp in &responses {
        assert_eq!(resp["jsonrpc"], "2.0", "every response carries jsonrpc 2.0");
    }

    // initialize
    let init = &responses[0];
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert_eq!(init["result"]["serverInfo"]["name"], "cargo-svf-guard");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    // tools/list → exactly the two documented tools
    let tools = responses[1]["result"]["tools"]
        .as_array()
        .expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(names, ["verify_rust_crate", "explain_value_flow"]);

    // explain_value_flow for an unknown rule → tool-level error, no reports yet
    let explain = &responses[2];
    assert_eq!(explain["result"]["isError"], json!(true));
    let text = explain["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(text.contains("SVF-NOPE-999"), "message: {text}");

    // verify_rust_crate on a nonexistent manifest → tool-level isError
    let verify = &responses[3];
    assert_eq!(verify["result"]["isError"], json!(true));
    let text = verify["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(!text.is_empty(), "failure text must be non-empty");

    // unknown method → -32601 with the exact method name
    assert_eq!(responses[4]["error"]["code"], -32601);
    assert_eq!(
        responses[4]["error"]["message"],
        "method not found: no/such/method"
    );

    // parse error → -32700, null id
    assert_eq!(responses[5]["error"]["code"], -32700);
    assert_eq!(responses[5]["error"]["message"], "parse error");
    assert!(responses[5]["id"].is_null());
}

const FIXTURE_MANIFEST: &str = r#"[package]
name = "mcp_fixture_leak"
version = "0.1.0"
edition = "2021"

# Standalone fixture: detach from the repo workspace so bitcode extraction
# stays self-contained.
[workspace]
"#;

const FIXTURE_MAIN: &str = r#"//! Deliberate leak fixture: the boxed value becomes a raw pointer that is
//! never freed on any path — SABER reports NeverFree → SVF-LEAK-002.
fn main() {
    let boxed = Box::new(0x5A_u64);
    let raw = Box::into_raw(boxed);
    std::hint::black_box(raw);
}
"#;

#[test]
#[ignore = "requires SVF toolchain in PATH (Docker)"]
fn verify_rust_crate_reports_box_leak_end_to_end() {
    // Fixture lives under the workspace target/ so generated files stay
    // git-ignored; it is created fresh at test time.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/mcp-fixture");
    std::fs::create_dir_all(fixture.join("src")).expect("create fixture dirs");
    std::fs::write(fixture.join("Cargo.toml"), FIXTURE_MANIFEST)
        .expect("write fixture manifest");
    std::fs::write(fixture.join("src/main.rs"), FIXTURE_MAIN)
        .expect("write fixture source");
    let manifest = fixture.join("Cargo.toml");
    let manifest = manifest.to_str().expect("fixture path is UTF-8");

    let responses = roundtrip(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18"}})
        .to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "verify_rust_crate",
                          "arguments": {"manifest_path": manifest,
                                        "backend": "saber",
                                        "timeout_secs": 120}}})
        .to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "explain_value_flow",
                          "arguments": {"rule_id": "SVF-LEAK-002",
                                        "manifest_path": manifest}}})
        .to_string(),
    ]);
    assert_eq!(responses.len(), 3, "one response per request");

    // verify ran and produced a failing report with the leak rule.
    let verify = &responses[1];
    assert_eq!(verify["result"]["isError"], json!(false), "{verify}");
    let report: Value = serde_json::from_str(
        verify["result"]["content"][0]["text"]
            .as_str()
            .expect("report text"),
    )
    .expect("DiagnosticReport must be pretty JSON");
    assert_eq!(report["passed"], json!(false), "report must fail: {report}");
    let rules: Vec<&str> = report["diagnostics"]
        .as_array()
        .expect("diagnostics array")
        .iter()
        .map(|d| d["rule_id"].as_str().expect("rule_id"))
        .collect();
    assert!(
        rules.contains(&"SVF-LEAK-002"),
        "expected SVF-LEAK-002 among {rules:?}; report: {report}"
    );

    // explain_value_flow serves the trace from the stored report.
    let explain = &responses[2];
    assert_eq!(explain["result"]["isError"], json!(false), "{explain}");
    let payload: Value = serde_json::from_str(
        explain["result"]["content"][0]["text"]
            .as_str()
            .expect("explain text"),
    )
    .expect("explain payload must be pretty JSON");
    assert_eq!(payload["rule_id"], "SVF-LEAK-002");
    assert_eq!(payload["crate_name"], "mcp_fixture_leak");
    assert!(payload["steps"].is_array(), "steps: {payload}");
}

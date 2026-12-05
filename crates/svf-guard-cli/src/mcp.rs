//! `cargo-svf-guard mcp` — stdio JSON-RPC 2.0 MCP server.
//!
//! One JSON-RPC 2.0 message per line on stdin, one response line per request
//! on stdout, flushed after every write. Notifications (messages without an
//! `id`) receive no response. Human-readable logging goes to stderr and only
//! when `--verbose` is passed, so stdout carries protocol traffic exclusively.
//! EOF on stdin is a clean shutdown (exit code 0).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{json, Map, Value};

use svf_guard_core::{BackendKind, DiagnosticReport, DEFAULT_TIMEOUT_SECS};

use crate::check;
use crate::McpArgs;

/// MCP protocol version reported when the client does not request one.
const PROTOCOL_VERSION: &str = "2025-06-18";

// JSON-RPC 2.0 standard error codes.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;

/// JSON-RPC error code + message pair.
type RpcError = (i64, String);

/// Build an `-32602` error with a standard `invalid params: ` prefix.
fn invalid_params(detail: impl Into<String>) -> RpcError {
    (INVALID_PARAMS, format!("invalid params: {}", detail.into()))
}

/// In-memory MCP server state shared across messages.
///
/// Each successful `verify_rust_crate` call stores its report here, keyed by
/// canonical manifest path, so `explain_value_flow` can serve traces from the
/// most recent run without re-analyzing.
#[derive(Debug, Default)]
pub struct ServerState {
    /// Reports from successful verifies, oldest first; searched newest-first.
    reports: Vec<StoredReport>,
}

#[derive(Debug)]
struct StoredReport {
    manifest: PathBuf,
    report: DiagnosticReport,
}

/// Handle one line of input; returns the response line, or `None` for
/// notifications (messages without an `id`) that expect no response.
pub fn handle_message(state: &mut ServerState, line: &str) -> Option<String> {
    let value: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(error_response(&Value::Null, PARSE_ERROR, "parse error")),
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => {
            return Some(error_response(
                &Value::Null,
                INVALID_REQUEST,
                "invalid request: expected a JSON object",
            ));
        }
    };

    // No id (or a null id) → notification: never respond.
    let id = match obj.get("id") {
        None => return None,
        Some(Value::Null) => return None,
        Some(v) if v.is_string() || v.is_number() => v.clone(),
        Some(_) => {
            return Some(error_response(
                &Value::Null,
                INVALID_REQUEST,
                "invalid request: id must be a string or number",
            ));
        }
    };

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(error_response(
            &id,
            INVALID_REQUEST,
            "invalid request: missing method",
        ));
    };

    let outcome = match method {
        "initialize" => initialize(obj.get("params")),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_definitions()})),
        "tools/call" => tools_call(state, obj.get("params")),
        other => Err((METHOD_NOT_FOUND, format!("method not found: {other}"))),
    };

    Some(match outcome {
        Ok(result) => success_response(&id, &result),
        Err((code, message)) => error_response(&id, code, &message),
    })
}

/// Serve JSON-RPC 2.0 over stdin/stdout until EOF. Returns exit code 0.
pub fn run(args: McpArgs) -> Result<i32> {
    if args.verbose {
        eprintln!("cargo-svf-guard mcp: serving JSON-RPC 2.0 on stdio");
    }

    let mut state = ServerState::default();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();

    for line in stdin.lock().lines() {
        let line = line.context("read message from stdin")?;
        if line.trim().is_empty() {
            continue;
        }
        if args.verbose {
            eprintln!("<< {line}");
        }
        if let Some(response) = handle_message(&mut state, &line) {
            if args.verbose {
                eprintln!(">> {response}");
            }
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }

    if args.verbose {
        eprintln!("cargo-svf-guard mcp: EOF, shutting down");
    }
    Ok(0)
}

// --- method handlers -------------------------------------------------------

fn initialize(params: Option<&Value>) -> Result<Value, RpcError> {
    let protocol_version = match params {
        None | Some(Value::Null) => PROTOCOL_VERSION.to_string(),
        Some(p) => {
            let obj = p
                .as_object()
                .ok_or_else(|| invalid_params("expected a params object"))?;
            match obj.get("protocolVersion") {
                None | Some(Value::Null) => PROTOCOL_VERSION.to_string(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err(invalid_params("protocolVersion must be a string")),
            }
        }
    };
    Ok(json!({
        "protocolVersion": protocol_version,
        "capabilities": {"tools": {}},
        "serverInfo": {
            "name": "cargo-svf-guard",
            "version": env!("CARGO_PKG_VERSION"),
        },
    }))
}

fn tools_call(state: &mut ServerState, params: Option<&Value>) -> Result<Value, RpcError> {
    let params = match params {
        None | Some(Value::Null) => return Err(invalid_params("missing \"params\" object")),
        Some(p) => p,
    };
    let obj = params
        .as_object()
        .ok_or_else(|| invalid_params("expected a params object"))?;
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_params("missing tool \"name\""))?;

    let empty = Map::new();
    let args = match obj.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => return Err(invalid_params("\"arguments\" must be an object")),
    };

    match name {
        "verify_rust_crate" => tool_verify(state, args),
        "explain_value_flow" => tool_explain(state, args),
        other => Err(invalid_params(format!("unknown tool: {other}"))),
    }
}

fn tool_verify(state: &mut ServerState, args: &Map<String, Value>) -> Result<Value, RpcError> {
    let manifest = required_string(args, "manifest_path")?;
    let backend = match args.get("backend") {
        None | Some(Value::Null) => BackendKind::Saber,
        Some(Value::String(s)) => s.parse::<BackendKind>().map_err(|_| {
            invalid_params(format!(
                "unknown backend {s:?}: expected one of saber, wpa, rupta"
            ))
        })?,
        Some(_) => return Err(invalid_params("\"backend\" must be a string")),
    };
    let timeout_secs = match args.get("timeout_secs") {
        None | Some(Value::Null) => DEFAULT_TIMEOUT_SECS,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| invalid_params("\"timeout_secs\" must be a non-negative integer"))?,
    };

    let path = Path::new(manifest);
    match check::analyze_crate(path, backend, Duration::from_secs(timeout_secs)) {
        Ok(report) => {
            let text = serde_json::to_string_pretty(&report)
                .map_err(|e| (INTERNAL_ERROR, format!("internal error: {e}")))?;
            // Key the store by canonical path; analyze_crate already
            // canonicalized successfully, so this only normalizes `..` etc.
            let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            state.reports.push(StoredReport {
                manifest: key,
                report,
            });
            Ok(tool_text(&text, false))
        }
        // Tool-level failure (not a JSON-RPC error): the call itself was
        // well-formed, the analysis just could not run.
        Err(err) => Ok(tool_text(&format!("{err:#}"), true)),
    }
}

fn tool_explain(state: &mut ServerState, args: &Map<String, Value>) -> Result<Value, RpcError> {
    let rule_id = required_string(args, "rule_id")?;
    let filter = match args.get("manifest_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let p = Path::new(s);
            Some(std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        }
        Some(_) => return Err(invalid_params("\"manifest_path\" must be a string")),
    };

    // Search newest-first; collect known rule ids across all stored reports
    // so a miss can tell the caller what *is* available.
    let mut known_rule_ids: Vec<&str> = Vec::new();
    let mut found: Option<(&StoredReport, usize)> = None;
    for stored in state.reports.iter().rev() {
        for (idx, diag) in stored.report.diagnostics.iter().enumerate() {
            if !known_rule_ids.contains(&diag.rule_id.as_str()) {
                known_rule_ids.push(&diag.rule_id);
            }
            if found.is_none()
                && diag.rule_id == rule_id
                && filter.as_ref().is_none_or(|f| f == &stored.manifest)
            {
                found = Some((stored, idx));
            }
        }
    }

    let Some((stored, idx)) = found else {
        let message = if state.reports.is_empty() {
            format!("no verify results stored yet: run verify_rust_crate first (requested rule_id {rule_id:?})")
        } else if known_rule_ids.is_empty() {
            format!("no diagnostic with rule_id {rule_id:?} found in stored verify results")
        } else {
            format!(
                "no diagnostic with rule_id {rule_id:?} found in stored verify results; known rule_ids: {}",
                known_rule_ids.join(", ")
            )
        };
        return Ok(tool_text(&message, true));
    };

    let diag = &stored.report.diagnostics[idx];
    let payload = json!({
        "rule_id": &diag.rule_id,
        "crate_name": &stored.report.crate_name,
        "backend": &stored.report.backend,
        "message": &diag.message,
        "primary_span": &diag.primary_span,
        "structural_constraint": &diag.structural_constraint,
        "steps": &diag.value_flow_trace,
    });
    let text = serde_json::to_string_pretty(&payload)
        .map_err(|e| (INTERNAL_ERROR, format!("internal error: {e}")))?;
    Ok(tool_text(&text, false))
}

// --- helpers ---------------------------------------------------------------

fn required_string<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, RpcError> {
    match args.get(key) {
        None => Err(invalid_params(format!("missing required argument {key:?}"))),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(invalid_params(format!("{key:?} must be a string"))),
    }
}

fn tool_text(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "verify_rust_crate",
            "title": "Verify Rust crate",
            "description": "Extract LLVM bitcode from a Cargo crate, run the selected SVF/RUPTA backend, and return the full DiagnosticReport as pretty JSON.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": {
                        "type": "string",
                        "description": "Path to the Cargo.toml of the crate to analyze."
                    },
                    "backend": {
                        "type": "string",
                        "enum": ["saber", "wpa", "rupta"],
                        "default": "saber",
                        "description": "Analysis backend: saber, wpa, or rupta."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "default": 30,
                        "description": "Per-backend timeout in seconds."
                    }
                },
                "required": ["manifest_path"]
            }
        }),
        json!({
            "name": "explain_value_flow",
            "title": "Explain value flow",
            "description": "Returns the full step-by-step source trace for a diagnostic rule from the most recent verify.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Stable rule identifier, e.g. SVF-LEAK-002 or SVF-UAF-001."
                    },
                    "manifest_path": {
                        "type": "string",
                        "description": "Optional manifest path that narrows the search to one crate."
                    }
                },
                "required": ["rule_id"]
            }
        }),
    ]
}

fn success_response(id: &Value, result: &Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

fn error_response(id: &Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

// --- tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use svf_guard_core::SvfDiagnostic;

    fn request(id: i64, method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    fn send(state: &mut ServerState, msg: &Value) -> Value {
        let response =
            handle_message(state, &msg.to_string()).expect("expected a JSON-RPC response");
        serde_json::from_str(&response).expect("response must be valid JSON")
    }

    fn stored_report(rule_id: &str) -> StoredReport {
        let mut report = DiagnosticReport::new("mcp_fixture_leak", "saber");
        report.diagnostics.push(SvfDiagnostic {
            rule_id: rule_id.to_string(),
            severity: "error".to_string(),
            message: "memory never freed".to_string(),
            primary_span: None,
            value_flow_trace: vec![],
            structural_constraint: "the allocation must be owned".to_string(),
        });
        StoredReport {
            manifest: PathBuf::from("/tmp/mcp-fixture/Cargo.toml"),
            report,
        }
    }

    #[test]
    fn initialize_echoes_requested_protocol_version() {
        let mut state = ServerState::default();
        let resp = send(
            &mut state,
            &request(1, "initialize", json!({"protocolVersion": "2024-11-05"})),
        );
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert_eq!(resp["result"]["serverInfo"]["name"], "cargo-svf-guard");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        // Absent protocolVersion → server default.
        let resp = send(&mut state, &request(2, "initialize", json!({})));
        assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");
    }

    #[test]
    fn ping_returns_empty_result() {
        let mut state = ServerState::default();
        let resp = send(&mut state, &request(7, "ping", json!({})));
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["result"], json!({}));
    }

    #[test]
    fn tools_list_returns_exactly_the_two_tools() {
        let mut state = ServerState::default();
        let resp = send(&mut state, &request(1, "tools/list", json!({})));
        let tools = resp["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 2);
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(names, ["verify_rust_crate", "explain_value_flow"]);

        assert_eq!(tools[0]["inputSchema"]["required"], json!(["manifest_path"]));
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["backend"]["enum"],
            json!(["saber", "wpa", "rupta"])
        );
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["timeout_secs"]["default"],
            30
        );
        assert_eq!(tools[1]["inputSchema"]["required"], json!(["rule_id"]));
        assert!(tools[1]["inputSchema"]["properties"]["manifest_path"].is_object());
    }

    #[test]
    fn unknown_method_returns_method_not_found() {
        let mut state = ServerState::default();
        let resp = send(
            &mut state,
            &json!({"jsonrpc": "2.0", "id": "req-9", "method": "no/such/method"}),
        );
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], "req-9");
        assert_eq!(resp["error"]["code"], -32601);
        assert_eq!(resp["error"]["message"], "method not found: no/such/method");
    }

    #[test]
    fn invalid_json_returns_parse_error() {
        let mut state = ServerState::default();
        let response =
            handle_message(&mut state, "{definitely not json").expect("parse error response");
        let resp: Value = serde_json::from_str(&response).expect("valid JSON response");
        assert!(resp["id"].is_null());
        assert_eq!(resp["error"]["code"], -32700);
        assert_eq!(resp["error"]["message"], "parse error");
    }

    #[test]
    fn verify_without_manifest_path_returns_invalid_params() {
        let mut state = ServerState::default();
        let resp = send(
            &mut state,
            &request(
                1,
                "tools/call",
                json!({"name": "verify_rust_crate", "arguments": {}}),
            ),
        );
        assert_eq!(resp["error"]["code"], -32602);

        // Wrong type is also invalid params — and must not start an analysis.
        let resp = send(
            &mut state,
            &request(
                2,
                "tools/call",
                json!({"name": "verify_rust_crate", "arguments": {"manifest_path": 42}}),
            ),
        );
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[test]
    fn notifications_produce_no_response() {
        let mut state = ServerState::default();
        let initialized =
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string();
        assert!(handle_message(&mut state, &initialized).is_none());
        // Any message without an id is a notification, whatever the method.
        let ping = json!({"jsonrpc": "2.0", "method": "ping"}).to_string();
        assert!(handle_message(&mut state, &ping).is_none());
    }

    #[test]
    fn explain_unknown_rule_is_tool_error_listing_known_rules() {
        let mut state = ServerState::default();

        // No verifies stored yet → tool-level failure, not a JSON-RPC error.
        let resp = send(
            &mut state,
            &request(
                1,
                "tools/call",
                json!({"name": "explain_value_flow", "arguments": {"rule_id": "SVF-LEAK-002"}}),
            ),
        );
        assert!(
            resp["result"]["isError"].as_bool().unwrap_or(false),
            "expected isError: {resp}"
        );

        state.reports.push(stored_report("SVF-LEAK-002"));

        // Unknown rule → isError with the known rule ids listed.
        let resp = send(
            &mut state,
            &request(
                2,
                "tools/call",
                json!({"name": "explain_value_flow", "arguments": {"rule_id": "SVF-NOPE-009"}}),
            ),
        );
        assert_eq!(resp["result"]["isError"], json!(true));
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        assert!(text.contains("SVF-NOPE-009"), "names requested rule: {text}");
        assert!(
            text.contains("SVF-LEAK-002"),
            "lists known rule ids: {text}"
        );

        // Known rule → pretty JSON payload with the trace fields.
        let resp = send(
            &mut state,
            &request(
                3,
                "tools/call",
                json!({"name": "explain_value_flow", "arguments": {"rule_id": "SVF-LEAK-002"}}),
            ),
        );
        assert_eq!(resp["result"]["isError"], json!(false));
        let payload: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"]
                .as_str()
                .expect("text content"),
        )
        .expect("payload must be JSON");
        assert_eq!(payload["rule_id"], "SVF-LEAK-002");
        assert_eq!(payload["crate_name"], "mcp_fixture_leak");
        assert_eq!(payload["backend"], "saber");
        assert!(payload["steps"].is_array());
        assert_eq!(payload["structural_constraint"], "the allocation must be owned");
    }
}

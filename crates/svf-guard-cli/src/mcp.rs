//! `cargo-svf-guard mcp` — stdio JSON-RPC 2.0 MCP server.

use crate::McpArgs;

pub fn run(args: McpArgs) -> anyhow::Result<i32> {
    // JSON-RPC server lands in Phase 5.
    let _ = &args;
    anyhow::bail!("mcp server not yet wired")
}

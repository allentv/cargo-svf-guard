//! `cargo-svf-guard` command-line interface.
//!
//! Subcommands:
//! * `check`  — extract bitcode, run a backend, emit a [`DiagnosticReport`]
//!   (`--format json|human`); exit code follows `report.exit_code()`.
//! * `bench`  — run the deterministic benchmark suite, write a Markdown
//!   comparison table (cargo check vs clippy vs cargo-svf-guard).
//! * `mcp`    — stdio JSON-RPC 2.0 MCP server exposing `verify_rust_crate`
//!   and `explain_value_flow`.

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand, ValueEnum};

pub mod backends;
pub mod bench;
pub mod check;
pub mod mcp;

/// Deterministic static-analysis diagnostics for Rust via SVF/RUPTA.
#[derive(Debug, Parser)]
#[command(
    name = "cargo-svf-guard",
    version,
    about = "Deterministic SVF/RUPTA static-analysis diagnostics for Cargo crates",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Analyze a crate and emit structured value-flow diagnostics.
    Check(CheckArgs),
    /// Run the benchmark suite and write a Markdown comparison table.
    Bench(BenchArgs),
    /// Serve MCP tools over stdio (JSON-RPC 2.0).
    Mcp(McpArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Machine-readable DiagnosticReport JSON (one object on stdout).
    Json,
    /// Human-readable rustc-style rendering.
    Human,
}

#[derive(Debug, Parser)]
pub struct CheckArgs {
    /// Path to the Cargo.toml of the crate to analyze.
    #[arg(long, default_value = "Cargo.toml")]
    pub manifest_path: std::path::PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    pub format: OutputFormat,

    /// Analysis backend: saber (leak/double-free/fileck), wpa (Andersen +
    /// null-deref), or rupta (MIR pointer analysis). Parsed via FromStr;
    /// invalid values report `expected one of: saber, wpa, rupta`.
    #[arg(long, default_value = "saber", value_name = "BACKEND")]
    pub backend: svf_guard_core::BackendKind,

    /// Per-backend timeout in seconds.
    #[arg(long, default_value_t = svf_guard_core::DEFAULT_TIMEOUT_SECS)]
    pub timeout_secs: u64,
}

#[derive(Debug, Parser)]
pub struct BenchArgs {
    /// Directory containing benchmark case crates.
    #[arg(long, default_value = "benchmarks/cases")]
    pub cases_dir: std::path::PathBuf,

    /// Markdown output path for the comparison table.
    #[arg(long, default_value = "results.md")]
    pub output: std::path::PathBuf,
}

#[derive(Debug, Parser)]
pub struct McpArgs {
    /// Log MCP protocol traffic to stderr.
    #[arg(long)]
    pub verbose: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn check_defaults_are_json_saber_30s() {
        let cli = Cli::try_parse_from(["cargo-svf-guard", "check"]).unwrap();
        let Commands::Check(args) = cli.command else {
            panic!("expected check subcommand");
        };
        assert_eq!(args.format, OutputFormat::Json);
        assert_eq!(args.backend, svf_guard_core::BackendKind::Saber);
        assert_eq!(args.timeout_secs, 30);
        assert_eq!(args.manifest_path, std::path::PathBuf::from("Cargo.toml"));
    }

    #[test]
    fn check_accepts_all_backends_and_formats() {
        for backend in ["saber", "wpa", "rupta"] {
            for format in ["json", "human"] {
                let cli = Cli::try_parse_from([
                    "cargo-svf-guard",
                    "check",
                    "--backend",
                    backend,
                    "--format",
                    format,
                    "--manifest-path",
                    "benchmarks/cases/case_01_raw_ptr_uaf/Cargo.toml",
                ])
                .unwrap();
                let Commands::Check(args) = cli.command else {
                    panic!("expected check");
                };
                assert_eq!(args.backend, backend.parse().unwrap());
                assert!(args.manifest_path.ends_with("case_01_raw_ptr_uaf/Cargo.toml"));
            }
        }
    }

    #[test]
    fn bench_defaults_point_at_benchmark_suite() {
        let cli = Cli::try_parse_from([
            "cargo-svf-guard",
            "bench",
            "--cases-dir",
            "cases",
            "--output",
            "out.md",
        ])
        .unwrap();
        let Commands::Bench(args) = cli.command else {
            panic!("expected bench");
        };
        assert_eq!(args.cases_dir, std::path::PathBuf::from("cases"));
        assert_eq!(args.output, std::path::PathBuf::from("out.md"));
    }

    #[test]
    fn mcp_takes_optional_verbose_flag() {
        let cli = Cli::try_parse_from(["cargo-svf-guard", "mcp", "--verbose"]).unwrap();
        let Commands::Mcp(args) = cli.command else {
            panic!("expected mcp");
        };
        assert!(args.verbose);
    }

    #[test]
    fn unknown_subcommand_is_rejected() {
        assert!(Cli::try_parse_from(["cargo-svf-guard", "fuzz"]).is_err());
    }
}

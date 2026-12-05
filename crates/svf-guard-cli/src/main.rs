//! Binary entrypoint for `cargo-svf-guard`.

#![forbid(unsafe_code)]

use clap::Parser;
use svf_guard_cli::{Cli, Commands};

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Check(args) => svf_guard_cli::check::run(args),
        Commands::Bench(args) => svf_guard_cli::bench::run(args),
        Commands::Mcp(args) => svf_guard_cli::mcp::run(args),
    };

    match result {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            // Chain causes so container users see the root failure.
            eprintln!("error: {err:#}");
            std::process::exit(2);
        }
    }
}

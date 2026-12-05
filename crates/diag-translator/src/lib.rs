//! `diag-translator` — turns raw SABER/WPA/RUPTA output into
//! [`svf_guard_core::DiagnosticReport`]s.
//!
//! SVF's terminal report embeds `!DILocation`-derived location fragments
//! (`{ "ln": 42, "cl": 17, "fl": "src/lib.rs" }`). The parser strips ANSI
//! color, recovers those fragments (including wrapped headers), normalizes
//! paths against the crate/workspace roots — dropping findings that only
//! point into `std` — and builds the value-flow trace plus the structural
//! constraint for each rule.

#![forbid(unsafe_code)]

mod constraints;
mod origin;
mod parser;
mod spans;

pub use constraints::structural_constraint;
pub use origin::OriginIndex;
pub use parser::{
    build_report, parse_rupta_output, parse_saber_output, parse_wpa_output, ParsedFindings,
};
pub use spans::{normalize_span, LocationFragment, ParsedLocation};

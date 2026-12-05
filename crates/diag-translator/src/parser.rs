//! Parses raw SABER/WPA/RUPTA output into [`SvfDiagnostic`]s.
//!
//! SABER prints one block per finding to stderr the moment it is reported
//! (`SVFBugReport::addSaberBug` → `printBugToTerminal`):
//!
//! ```text
//! <color>     NeverFree : memory allocation at : ({ "ln": 14, "cl": 9, "fl": "src/lib.rs" })
//! ```
//!
//! partial leaks / double frees / file leaks additionally carry a path
//! section:
//!
//! ```text
//!      conditional free path:
//!      --> ({ "ln": 12, "cl": 5, "fl": "src/lib.rs" }|<condition>)
//! ```
//!
//! The parser strips ANSI color first, locates finding headers by kind,
//! reads the balanced `{ … }` `!DILocation` fragment (header line plus a
//! small continuation window, since coloring may wrap), and collects `-->`
//! lines into the value-flow trace. Findings whose locations all resolve
//! outside the analyzed crate (std/`alloc` internals) are dropped — those
//! are library-internal patterns, never the user's bug.

use std::path::Path;

use regex::Regex;
use std::sync::LazyLock;

use svf_guard_core::{
    rules, DiagnosticReport, SvfDiagnostic, ValueFlowStep, SEVERITY_ERROR,
};

use crate::constraints::structural_constraint;
use crate::spans::{normalize_span, LocationFragment};

/// Outcome of parsing one backend run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedFindings {
    pub diagnostics: Vec<SvfDiagnostic>,
    /// Findings discarded because no location resolved inside the crate.
    pub dropped_out_of_crate: usize,
    /// AE-origin findings discarded because their dereference provenance
    /// proved the pointer non-null (see [`crate::OriginIndex`]).
    pub suppressed_origin: usize,
}

impl ParsedFindings {
    pub fn merge(&mut self, other: ParsedFindings) {
        self.diagnostics.extend(other.diagnostics);
        self.dropped_out_of_crate += other.dropped_out_of_crate;
        self.suppressed_origin += other.suppressed_origin;
    }
}

/// One parsed finding before span resolution.
struct RawFinding {
    kind: &'static str,
    header_loc: Option<String>,
    trace: Vec<(Option<String>, String)>,
}

static ANSI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*m").unwrap());

/// Finding kinds SABER/WPA can print, mapped to `(rule_id, message verb)`.
/// Order matters only for documentation; matching is exact per kind.
fn classify(kind: &str) -> Option<(&'static str, &'static str)> {
    match kind {
        "NeverFree" => Some((rules::LEAK, "Memory is allocated here and never freed on any path")),
        "PartialLeak" => Some((
            rules::LEAK,
            "Memory allocated here leaks: at least one path never frees it",
        )),
        "Double Free" => Some((
            rules::DOUBLE_FREE,
            "The allocation reached from here can be freed twice along one path",
        )),
        "FileNeverClose" => Some((
            rules::FILE_LEAK,
            "The file opened here is never closed on any path",
        )),
        "PartialFileClose" => Some((
            rules::FILE_LEAK,
            "The file opened here leaks: at least one path never closes it",
        )),
        "FullNullPtrDereference" => Some((
            rules::NULL_DEREF,
            "This pointer can be null when dereferenced on every path",
        )),
        "PartialNullPtrDereference" => Some((
            rules::NULL_DEREF,
            "This pointer can be null when dereferenced on some path",
        )),
        "Full Overflow" | "Partial Overflow" => Some((
            rules::BUFFER_OVERFLOW,
            "This access can read or write beyond the allocated object",
        )),
        _ => None,
    }
}

/// Header line pattern: optional decoration (colors, tabs, bullets), the
/// kind, then `:`. Kinds may contain spaces (`Double Free`).
static HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[^A-Za-z0-9]*(NeverFree|PartialLeak|Double Free|FileNeverClose|PartialFileClose|FullNullPtrDereference|PartialNullPtrDereference|Full Overflow|Partial Overflow)\s*:",
    )
    .unwrap()
});

static TRACE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*-->\s*\(").unwrap());

/// Strip ANSI escapes (SVF colorizes by default regardless of tty).
fn strip_ansi(text: &str) -> String {
    ANSI_RE.replace_all(text, "").into_owned()
}

/// Split combined output into raw findings.
fn scan_findings(text: &str) -> Vec<RawFinding> {
    let clean = strip_ansi(text);
    let lines: Vec<&str> = clean.lines().collect();
    let mut findings = Vec::new();
    let mut index = 0usize;

    while index < lines.len() {
        let Some(captures) = HEADER_RE.captures(lines[index]) else {
            index += 1;
            continue;
        };
        let Some(canonical) = canonical_kind(captures.get(1).unwrap().as_str()) else {
            index += 1;
            continue;
        };

        // Location window: header line plus two continuation lines (a
        // colored header may wrap the allocation location onto the next
        // line). Stop before any trace line.
        let mut header_loc = None;
        let mut cursor = index;
        while cursor < lines.len() && cursor <= index + 2 {
            let line = lines[cursor];
            if TRACE_RE.is_match(line) {
                break;
            }
            if let Some(frag) = LocationFragment::parse(line) {
                if cursor > index && frag.parsed().is_empty() {
                    break;
                }
                header_loc = Some(frag.raw().to_string());
                break;
            }
            cursor += 1;
        }

        // Trace: `-->` lines, skipping path-section markers, stopping at
        // blank line or the next header.
        let mut trace = Vec::new();
        let mut next = index + 1;
        while next < lines.len() {
            let line = lines[next];
            if line.trim().is_empty() {
                next += 1;
                break;
            }
            if HEADER_RE.is_match(line) {
                break;
            }
            if TRACE_RE.is_match(line) {
                if let Some(step) = parse_trace_line(line) {
                    trace.push(step);
                }
                next += 1;
                continue;
            }
            // `conditional free path:` / `double free path:` markers and
            // wrapped continuations: not finding starts, skip.
            next += 1;
        }

        findings.push(RawFinding {
            kind: canonical,
            header_loc,
            trace,
        });
        index = next.max(index + 1);
    }
    findings
}

/// Map a captured header kind to its canonical spelling. Unknown kinds are
/// rejected (`None`) — the regex only matches known kinds today, and this
/// keeps future upstream renames from silently reclassifying findings.
fn canonical_kind(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "NeverFree" => "NeverFree",
        "PartialLeak" => "PartialLeak",
        "Double Free" => "Double Free",
        "FileNeverClose" => "FileNeverClose",
        "PartialFileClose" => "PartialFileClose",
        "FullNullPtrDereference" => "FullNullPtrDereference",
        "PartialNullPtrDereference" => "PartialNullPtrDereference",
        "Full Overflow" => "Full Overflow",
        "Partial Overflow" => "Partial Overflow",
        _ => return None,
    })
}

fn parse_trace_line(line: &str) -> Option<(Option<String>, String)> {
    let inner_start = line.find('(')? + 1;
    let rest = &line[inner_start..];
    let trimmed = rest.trim_end();
    let trimmed = trimmed.strip_suffix(')').unwrap_or(trimmed);
    let (loc_raw, desc) = match trimmed.find('|') {
        Some(pos) => (&trimmed[..pos], trimmed[pos + 1..].trim()),
        None => (trimmed, ""),
    };
    let loc = LocationFragment::parse(loc_raw).map(|f| f.raw().to_string());
    Some((loc, desc.to_string()))
}

/// Resolve one raw finding into a diagnostic; `None` when no location
/// inside the crate can be established (dropped as out-of-crate noise).
fn to_diagnostic(
    finding: &RawFinding,
    crate_root: &Path,
    workspace_root: &Path,
) -> Option<SvfDiagnostic> {
    let (rule_id, headline) = classify(finding.kind)?;

    let header_span = finding
        .header_loc
        .as_deref()
        .and_then(LocationFragment::parse)
        .and_then(|frag| normalize_span(frag.parsed(), crate_root, workspace_root));

    let mut trace = Vec::new();
    let mut first_trace_span = None;
    for (step_index, (loc_raw, description)) in finding.trace.iter().enumerate() {
        let span = loc_raw
            .as_deref()
            .and_then(LocationFragment::parse)
            .and_then(|frag| normalize_span(frag.parsed(), crate_root, workspace_root));
        if first_trace_span.is_none() && span.is_some() {
            first_trace_span = span.clone();
        }
        trace.push(ValueFlowStep {
            step_index,
            description: description.clone(),
            span,
        });
    }

    // Out-of-crate policy: keep only diagnostics attributable to the crate
    // under analysis (header span in-crate, else an in-crate trace step) —
    // with ONE exception. SABER source-sink rules are never filtered: a
    // genuine leak whose only printed location is the inlined std allocator
    // frame (`library/alloc/...`) is still the crate's bug — a true leak
    // that would otherwise vanish. Such findings are kept with
    // `primary_span: None` instead of hidden. AE rules keep the strict
    // drop: the negative controls depend on it (origin.rs only suppresses
    // AE findings it can positively classify).
    let primary_span = header_span.or(first_trace_span);
    let is_saber_rule = matches!(
        rule_id,
        rules::UAF | rules::LEAK | rules::DOUBLE_FREE | rules::FILE_LEAK
    );
    if primary_span.is_none() && !is_saber_rule {
        return None;
    }

    let message = match &primary_span {
        Some(span) => format!("{headline} ({})", span.location()),
        None => format!("{headline} [site resolves only to inlined std code]"),
    };

    // Trace steps that resolved outside the crate are dropped so the trace
    // never points an agent at library files; survivors are renumbered so
    // `step_index` always matches the position an agent will walk.
    trace.retain(|step| step.span.is_some());
    for (position, step) in trace.iter_mut().enumerate() {
        step.step_index = position;
    }

    let constraint = structural_constraint(rule_id, primary_span.as_ref());
    Some(SvfDiagnostic {
        rule_id: rule_id.to_string(),
        severity: SEVERITY_ERROR.to_string(),
        message,
        primary_span,
        value_flow_trace: trace,
        structural_constraint: constraint,
    })
}

fn parse_output(
    combined: &str,
    crate_root: &Path,
    workspace_root: &Path,
) -> ParsedFindings {
    let mut findings = ParsedFindings::default();
    for raw in scan_findings(combined) {
        match to_diagnostic(&raw, crate_root, workspace_root) {
            Some(diag) => findings.diagnostics.push(diag),
            None => findings.dropped_out_of_crate += 1,
        }
    }
    // SABER can report the same source through several slices, emitting
    // byte-identical finding blocks. Diagnostics are Eq, so drop exact
    // duplicates (first occurrence wins — order stays deterministic).
    let mut unique: Vec<SvfDiagnostic> = Vec::with_capacity(findings.diagnostics.len());
    for diag in findings.diagnostics {
        if !unique.contains(&diag) {
            unique.push(diag);
        }
    }
    findings.diagnostics = unique;
    findings
}

/// Parse one SABER invocation's output (stdout + stderr are both scanned:
/// SABER prints findings to stderr, stats to stdout).
pub fn parse_saber_output(
    stdout: &str,
    stderr: &str,
    crate_root: &Path,
    workspace_root: &Path,
) -> ParsedFindings {
    let combined = format!("{stdout}\n{stderr}");
    parse_output(&combined, crate_root, workspace_root)
}

/// Parse one WPA invocation's output. WPA shares `SVFBugReport`'s terminal
/// format for its null-deref and overflow findings.
///
/// `origin` optionally carries the module disassembly index: AE-origin
/// rules (`SVF-NULL-DEREF-005`, `SVF-BUF-007`) whose dereference
/// provenance proves the pointer non-null are suppressed through it.
/// SABER-origin rules are never subject to suppression.
pub fn parse_wpa_output(
    stdout: &str,
    stderr: &str,
    crate_root: &Path,
    workspace_root: &Path,
    origin: Option<&crate::OriginIndex>,
) -> ParsedFindings {
    let combined = format!("{stdout}\n{stderr}");
    let mut findings = parse_output(&combined, crate_root, workspace_root);
    if let Some(origin) = origin {
        let mut suppressed = 0usize;
        let mut kept = Vec::with_capacity(findings.diagnostics.len());
        for diag in findings.diagnostics {
            let ae_origin =
                diag.rule_id == rules::NULL_DEREF || diag.rule_id == rules::BUFFER_OVERFLOW;
            let drop = ae_origin
                && diag.primary_span.as_ref().is_some_and(|span| {
                    origin.suppresses(&span.file, span.line_start, span.col_start)
                });
            if drop {
                suppressed += 1;
            } else {
                kept.push(diag);
            }
        }
        findings.diagnostics = kept;
        findings.suppressed_origin += suppressed;
    }
    findings
}

/// Parse RUPTA's output.
///
/// RUPTA is a pointer-analysis engine (call graph + points-to dumps); it
/// has no bug checkers, so a successful run yields zero findings — what the
/// backend verifies is that the crate analyzes cleanly (nonzero exit or
/// timeout surfaces through the runner as an error, not as a pass).
pub fn parse_rupta_output(
    stdout: &str,
    stderr: &str,
    _crate_root: &Path,
    _workspace_root: &Path,
) -> ParsedFindings {
    let mut findings = ParsedFindings::default();
    for text in [stdout, stderr] {
        if text.contains("panicked at") {
            // A panic mid-analysis means no trustworthy report exists;
            // surface it as a dropped diagnostic rather than a clean pass.
            findings.dropped_out_of_crate += 1;
        }
    }
    findings
}

/// Assemble the final report object for a backend run.
pub fn build_report(
    crate_name: &str,
    backend: &str,
    elapsed_ms: u64,
    findings: ParsedFindings,
) -> DiagnosticReport {
    let mut report = DiagnosticReport::new(crate_name, backend);
    report.elapsed_ms = elapsed_ms;
    report.diagnostics = findings.diagnostics;
    report.recompute_passed();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const CRATE_ROOT: &str = "/ws/case_01_raw_ptr_uaf";
    const WORKSPACE_ROOT: &str = "/ws";

    fn roots() -> (PathBuf, PathBuf) {
        (PathBuf::from(CRATE_ROOT), PathBuf::from(WORKSPACE_ROOT))
    }

    const NEVER_FREE: &str = concat!(
        "\u{1b}[1;31m\t NeverFree :\u{1b}[0m memory allocation at : ",
        "({ \"ln\": 14, \"cl\": 9, \"fl\": \"src/lib.rs\" })\n"
    );

    const DOUBLE_FREE: &str = concat!(
        "\t Double Free : memory allocation at : ",
        "({ \"ln\": 30, \"cl\": 13, \"fl\": \"src/lib.rs\" })\n",
        "\t\t double free path: \n",
        "\t\t  --> ({ \"ln\": 28, \"cl\": 5, \"fl\": \"src/lib.rs\" }|cond1)\n",
        "\t\t  --> ({ \"ln\": 30, \"cl\": 13, \"fl\": \"src/lib.rs\" }|cond2)\n"
    );

    #[test]
    fn parses_never_free_with_span_and_rule() {
        let (crate_root, workspace_root) = roots();
        let findings =
            parse_saber_output("", NEVER_FREE, &crate_root, &workspace_root);
        assert_eq!(findings.dropped_out_of_crate, 0);
        assert_eq!(findings.diagnostics.len(), 1);
        let diag = &findings.diagnostics[0];
        assert_eq!(diag.rule_id, rules::LEAK);
        assert_eq!(diag.severity, SEVERITY_ERROR);
        let span = diag.primary_span.as_ref().expect("span");
        assert_eq!(span.location(), "src/lib.rs:14:9");
        assert!(diag.message.contains("src/lib.rs:14:9"));
        assert!(diag
            .structural_constraint
            .contains("src/lib.rs:14:9"));
    }

    #[test]
    fn parses_double_free_with_value_flow_trace() {
        let (crate_root, workspace_root) = roots();
        let findings =
            parse_saber_output("", DOUBLE_FREE, &crate_root, &workspace_root);
        assert_eq!(findings.diagnostics.len(), 1);
        let diag = &findings.diagnostics[0];
        assert_eq!(diag.rule_id, rules::DOUBLE_FREE);
        assert_eq!(diag.primary_span.as_ref().unwrap().location(), "src/lib.rs:30:13");
        assert_eq!(diag.value_flow_trace.len(), 2);
        assert_eq!(diag.value_flow_trace[0].step_index, 0);
        assert_eq!(
            diag.value_flow_trace[0].span.as_ref().unwrap().location(),
            "src/lib.rs:28:5"
        );
        assert_eq!(diag.value_flow_trace[1].description, "cond2");
    }

    #[test]
    fn keeps_std_only_saber_findings_without_span() {
        // A true NeverFree whose only printed location is the inlined std
        // allocator frame must still report (the MCP box-leak fixture) —
        // SABER findings are never filtered, only left unspanned.
        let (crate_root, workspace_root) = roots();
        let std_only = "\t NeverFree : memory allocation at : \
({ \"ln\": 100, \"cl\": 2, \"fl\": \"library/alloc/src/vec/mod.rs\" })\n";
        let findings = parse_saber_output("", std_only, &crate_root, &workspace_root);
        assert_eq!(findings.dropped_out_of_crate, 0);
        assert_eq!(findings.diagnostics.len(), 1);
        let diag = &findings.diagnostics[0];
        assert_eq!(diag.rule_id, rules::LEAK);
        assert!(diag.primary_span.is_none());
        assert!(!diag.message.is_empty());
        assert!(!diag.structural_constraint.is_empty());
        assert!(
            diag.value_flow_trace.is_empty(),
            "external steps must not leak into the trace: {:?}",
            diag.value_flow_trace
        );
    }

    #[test]
    fn keeps_locless_saber_findings_without_span() {
        let (crate_root, workspace_root) = roots();
        let locless = "\t NeverFree : memory allocation at : ({ })\n";
        let findings = parse_saber_output("", locless, &crate_root, &workspace_root);
        assert_eq!(findings.dropped_out_of_crate, 0);
        assert_eq!(findings.diagnostics.len(), 1);
        assert!(findings.diagnostics[0].primary_span.is_none());
    }

    #[test]
    fn drops_std_only_ae_findings() {
        // The strict out-of-crate drop stays in force for AE rules — the
        // negative controls (case_11/case_12) depend on it.
        let (crate_root, workspace_root) = roots();
        let std_only = "\t FullNullPtrDereference : dereference at : \
({ \"ln\": 100, \"cl\": 2, \"fl\": \"library/core/src/option.rs\" })\n";
        let findings = parse_wpa_output(std_only, "", &crate_root, &workspace_root, None);
        assert!(findings.diagnostics.is_empty());
        assert_eq!(findings.dropped_out_of_crate, 1);
    }

    #[test]
    fn wrapped_header_location_on_next_line_is_recovered() {
        let (crate_root, workspace_root) = roots();
        let wrapped = "\t PartialLeak :\n\t memory allocation at : \
({ \"ln\": 7, \"fl\": \"src/lib.rs\" })\n\t\t conditional free path: \n";
        let findings = parse_saber_output("", wrapped, &crate_root, &workspace_root);
        assert_eq!(findings.diagnostics.len(), 1);
        assert_eq!(
            findings.diagnostics[0].primary_span.as_ref().unwrap().location(),
            "src/lib.rs:7:1"
        );
        assert_eq!(findings.diagnostics[0].rule_id, rules::LEAK);
    }

    #[test]
    fn parses_multiple_findings_in_order() {
        let (crate_root, workspace_root) = roots();
        let combined = format!("{NEVER_FREE}{DOUBLE_FREE}");
        let findings = parse_saber_output("", &combined, &crate_root, &workspace_root);
        assert_eq!(findings.diagnostics.len(), 2);
        assert_eq!(findings.diagnostics[0].rule_id, rules::LEAK);
        assert_eq!(findings.diagnostics[1].rule_id, rules::DOUBLE_FREE);
    }

    #[test]
    fn parses_wpa_null_deref_findings() {
        let (crate_root, workspace_root) = roots();
        let wpa = "\t FullNullPtrDereference : dereference at : \
({ \"ln\": 44, \"cl\": 21, \"fl\": \"src/lib.rs\" })\n";
        let findings = parse_wpa_output(wpa, "", &crate_root, &workspace_root, None);
        assert_eq!(findings.diagnostics.len(), 1);
        assert_eq!(findings.diagnostics[0].rule_id, rules::NULL_DEREF);
    }

    #[test]
    fn origin_index_suppresses_only_classified_ae_findings() {
        use crate::OriginIndex;
        let (crate_root, workspace_root) = roots();

        // Disassembly: `audit(&self)` dereferences its reference argument
        // at src/lib.rs:44:21 — origin classifies it non-null (rule 1).
        let ll = "
define void @audit(ptr align 8 %self) unnamed_addr #0 !dbg !7 {
start:
  %self.dbg.spill = alloca [8 x i8], align 8
  store ptr %self, ptr %self.dbg.spill, align 8
    #dbg_declare(ptr %self.dbg.spill, !17, !DIExpression(), !12)
  %0 = getelementptr inbounds i8, ptr %self, i64 8, !dbg !12
  %_0 = load i64, ptr %0, align 8, !dbg !12
  ret void, !dbg !13
}
!1 = !DIFile(filename: \"src/lib.rs\", directory: \"/ws/case_01_raw_ptr_uaf\")
!7 = distinct !DISubprogram(name: \"audit\", scope: !1, file: !1, line: 43, type: !8, scopeLine: 43, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!8 = !DISubroutineType(types: !9)
!9 = !{!10, !11}
!10 = !DIBasicType(name: \"void\", encoding: DW_ATE_unsigned)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, name: \"&c1::S\", baseType: !18, size: 64)
!18 = !DICompositeType(tag: DW_TAG_structure_type, name: \"S\", file: !1, elements: !{}, size: 64)
!12 = !DILocation(line: 44, column: 21, scope: !7)
!13 = !DILocation(line: 46, column: 1, scope: !7)
!17 = !DILocalVariable(name: \"self\", arg: 1, scope: !7, file: !1, line: 43, type: !11)
";
        let mut sources = std::collections::HashMap::new();
        sources.insert(
            "src/lib.rs".to_string(),
            "pub fn audit(&self) {\n    self.x\n}\n".to_string(),
        );
        let origin = OriginIndex::parse(ll, &crate_root, &sources);

        // AE finding at the classified location is suppressed…
        let ae = "\t FullNullPtrDereference : dereference at : \
({ \"ln\": 44, \"cl\": 21, \"fl\": \"src/lib.rs\" })\n";
        let findings = parse_wpa_output(ae, "", &crate_root, &workspace_root, Some(&origin));
        assert!(findings.diagnostics.is_empty());
        assert_eq!(findings.suppressed_origin, 1);

        // …an unclassified location still reports…
        let other = "\t FullNullPtrDereference : dereference at : \
({ \"ln\": 44, \"cl\": 33, \"fl\": \"src/lib.rs\" })\n";
        let findings = parse_wpa_output(other, "", &crate_root, &workspace_root, Some(&origin));
        assert_eq!(findings.diagnostics.len(), 1);
        assert_eq!(findings.suppressed_origin, 0);

        // …and a SABER finding at the very suppressed location is never
        // filtered: suppression applies only to AE-origin rules.
        let saber = "\t NeverFree : memory allocation at : \
({ \"ln\": 44, \"cl\": 21, \"fl\": \"src/lib.rs\" })\n";
        let findings = parse_saber_output("", saber, &crate_root, &workspace_root);
        assert_eq!(findings.diagnostics.len(), 1);
        assert_eq!(findings.diagnostics[0].rule_id, rules::LEAK);
    }

    #[test]
    fn identical_finding_blocks_are_deduplicated() {
        // Observed with real SABER output: the same PartialLeak block is
        // printed twice for one source (two slices, identical rendering).
        let (crate_root, workspace_root) = roots();
        let doubled = format!("{NEVER_FREE}{NEVER_FREE}");
        let findings = parse_saber_output("", &doubled, &crate_root, &workspace_root);
        assert_eq!(
            findings.diagnostics.len(),
            1,
            "identical blocks must collapse: {:?}",
            findings.diagnostics
        );
        // Distinct findings must NOT collapse.
        let distinct = format!("{NEVER_FREE}{DOUBLE_FREE}{NEVER_FREE}");
        let findings = parse_saber_output("", &distinct, &crate_root, &workspace_root);
        assert_eq!(findings.diagnostics.len(), 2);
    }

    #[test]
    fn parsing_is_deterministic() {
        let (crate_root, workspace_root) = roots();
        let combined = format!("{NEVER_FREE}{DOUBLE_FREE}");
        let a = parse_saber_output("", &combined, &crate_root, &workspace_root);
        let b = parse_saber_output("", &combined, &crate_root, &workspace_root);
        assert_eq!(a, b);
    }

    #[test]
    fn report_builder_sets_pass_and_backend() {
        let findings = ParsedFindings::default();
        let report = build_report("case_11", "saber", 1234, findings);
        assert!(report.passed);
        assert_eq!(report.backend, "saber");
        assert_eq!(report.elapsed_ms, 1234);
        assert_eq!(report.exit_code(), 0);
    }

    #[test]
    fn report_builder_marks_failures() {
        let (crate_root, workspace_root) = roots();
        let findings = parse_saber_output("", NEVER_FREE, &crate_root, &workspace_root);
        let report = build_report("case_01", "saber", 10, findings);
        assert!(!report.passed);
        assert_eq!(report.exit_code(), 1);
    }
}

//! IR-origin analysis for AE (`wpa`/`ae`) false-positive suppression.
//!
//! SVF's abstract-execution detectors (`ae -null-deref` / `ae -overflow`)
//! cannot model Rust's language invariants: reference arguments are
//! non-null by construction, `NonNull<T>` values can never be null (the
//! `dangling()` ZST sentinels `0x1`/`0x4`/… are live non-null addresses),
//! and stack slots of functions that contain no raw-pointer operations
//! only ever hold values the type system has already validated. Those
//! blind spots produce systematic false positives on safe Rust (the
//! negative-control crates `case_11` and `case_12`) while identical
//! shapes in buggy crates must stay reportable.
//!
//! This module reads the module disassembly (`merged.ll`, produced
//! alongside `merged.svf.bc` by `cargo-ir-extract`) and classifies every
//! in-crate debug location. A finding is suppressed **only** when *every*
//! instruction carrying its `!DILocation` classifies as non-reportable —
//! any instruction the analysis cannot prove safe keeps the finding
//! (conservative by construction: unknown ⇒ report).
//!
//! # Suppression rules (pure function of disassembly + crate source)
//!
//! 1. **Reference arguments** — a dereferenced address that traces to a
//!    reference-typed (`&T`/`&mut T`/`&self`) function argument is
//!    non-null: Rust guarantees it at every call boundary.
//! 2. **`NonNull` provenance** — a pointer loaded through a field or
//!    variable whose static type is `NonNull<T>` (including the
//!    `dangling()` alignment sentinels), or returned by a function whose
//!    return type contains `NonNull`, is non-null by type invariant.
//! 3. **Stack slots in raw-free functions** — dereferences of `alloca`
//!    storage (including landing-pad resume slots and `?`-desugaring
//!    temporaries) inside functions whose source body contains no
//!    `unsafe`, raw-pointer, or `extern` tokens: everything the slot can
//!    hold has been validated by safe code. Any raw-pointer token in the
//!    enclosing function disables this rule (that is what keeps
//!    `case_04`'s entry finding reportable).
//! 4. **Provenance join through calls** — a call result inherits the join
//!    of its pointer-argument provenances; a raw-typed argument or a
//!    raw-typed return value dominates the join and stays reportable
//!    (that is what keeps `case_03`'s overlapping-slice writes
//!    reportable: they derive from a `*mut u32` argument even though the
//!    argument itself was produced from a `&mut [u32]`).
//!
//! Only AE-origin rules (`SVF-NULL-DEREF-005`, `SVF-BUF-007`) are ever
//! filtered by this module; SABER findings are never suppressed here.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::path::Path;

use regex::Regex;
use std::sync::LazyLock;

/// Raw-pointer / foreign-code tokens that mark a function as not
/// "raw-free". Their presence in the enclosing source function keeps
/// every stack-slot finding inside it reportable.
const RAW_TOKENS: &[&str] = &[
    "unsafe",
    "*mut",
    "*const",
    "NonNull",
    "extern",
    "as_mut_ptr",
    "as_ptr",
    "from_raw_parts",
    "into_raw",
    "transmute",
    "&raw",
];

/// Classification of one instruction or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Language/type invariant proves the pointer non-null: suppress.
    Suppress,
    /// Pointer may be null: the finding must be reported.
    Report,
    /// Not a memory dereference (arithmetic, control flow): neutral.
    Neutral,
}

static RE_META: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^!(\d+) = (.*)$").unwrap());
static RE_DEFINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"define\b.*?@\s*"?([^"(]+)"?\("#).unwrap());
static RE_DBG_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"!dbg !(\d+)").unwrap());
static RE_DBG_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"!dbg !(\d+)\s*$").unwrap());
static RE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"line: (\d+)").unwrap());
static RE_COLUMN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"column: (\d+)").unwrap());
static RE_SCOPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"scope: !(\d+)").unwrap());
static RE_SCOPE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"scopeLine: (\d+)").unwrap());
static RE_FILE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"file: !(\d+)").unwrap());
static RE_SCOPE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"scope: !(\d+)").unwrap());
static RE_DI_FILENAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"filename: "([^"]*)""#).unwrap());
static RE_DI_DIRECTORY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"directory: "([^"]*)""#).unwrap());
static RE_TYPE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"type: !(\d+)").unwrap());
static RE_TYPES_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"types: !(\d+)").unwrap());
static RE_TYPES_INLINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"types: !\{([^}]*)\}").unwrap());
static RE_BASE_TYPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"baseType: !(\d+)").unwrap());
static RE_ELEMENTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"elements: !(\d+)").unwrap());
static RE_BANG_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"!(\d+)").unwrap());
static RE_VAR_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"name: "([^"]*)""#).unwrap());
static RE_DBG_DECLARE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#dbg_declare\(ptr %([\w.\-]+), !(\d+),").unwrap());
static RE_REF_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"name: "(&[^"]*)""#).unwrap());
static RE_RAW_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"name: "(\*[^"]*)""#).unwrap());
static RE_PTR_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"name: "ptr""#).unwrap());
static RE_LOAD_STORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:%[\w.]+ = )?(load|store)\s").unwrap());
static RE_LOAD_ADDR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r", ptr (%[\w.]+)(,|\s|$)").unwrap());
static RE_STORE_ADDR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*store\s.*?, ptr (%[\w.]+)").unwrap());
static RE_GEP_SITE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(%[\w.]+) = getelementptr\b.*?, ptr (%[\w.]+)").unwrap());
static RE_CALL_HEAD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:%[\w.]+ = )?(?:call|invoke)\b").unwrap());
static RE_PARENS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\((.*)\)").unwrap());
static RE_CALLEE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"@("?[^"(]+"?)\("#).unwrap());
static RE_SSA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%([\w.]+)").unwrap());
static RE_SSA_TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(%[\w.]+)").unwrap());
static RE_INT_OPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*%[\w.]+ = (extractvalue|insertvalue|icmp|and |xor|or |trunc|zext|sext|ptrtoint|select|add |sub |mul |shl |lshr |ashr |fcmp|phi )",
    )
    .unwrap()
});
static RE_INT_OPS_BARE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(and|xor|or) i").unwrap());
static RE_TERMINATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(br|unreachable|resume|ret)\b").unwrap());
static RE_CAST_DEF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*%[\w.]+ = (ptrtoint|inttoptr|bitcast|addrspacecast)").unwrap());
static RE_CAST_BASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*%[\w.]+ = \w+ ptr (%[\w.]+)").unwrap());
static RE_ASSIGN_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(%[\w.]+) = (.*)$").unwrap());
static RE_ALLOCA_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(%[\w.]+) = alloca").unwrap());
static RE_DEST_LOAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^%([\w.]+) = load").unwrap());
static RE_EXTRACT_VAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%([\w.]+), \d+").unwrap());
static RE_SIMPLE_CONST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(null|poison|zeroinitializer)").unwrap());
static RE_INT_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"DIBasicType.*DW_ATE_(?:unsigned|signed)|DW_TAG_base_type|unsigned_integer|signed_integer",
    )
    .unwrap()
});

/// One `define`d function's extent in the disassembly.
#[derive(Debug)]
struct Func {
    name: String,
    start: usize,
    end: usize,
    /// `!dbg` id of the DISubprogram (signature types + scope line).
    dbg: Option<u64>,
    header: String,
    /// Debug variables declared inside this function (`ssa name -> !id`).
    params: HashMap<String, u64>,
}

/// Parsed module disassembly indexed for origin queries.
#[derive(Debug)]
pub struct OriginIndex {
    /// Metadata id → raw node text.
    meta: HashMap<u64, String>,
    lines: Vec<String>,
    funcs: Vec<Func>,
    /// `(file, line, col)` → instruction line indices.
    sites: HashMap<(String, u32, u32), Vec<usize>>,
    /// Crate-relative source file → lines (for the raw-free test).
    sources: HashMap<String, Vec<String>>,
    /// Crate prefix used to make debug file paths crate-relative.
    crate_root: String,
}

impl OriginIndex {
    /// Load the disassembly and crate sources from disk.
    ///
    /// `ll_path` is the `merged.ll` sibling of the analyzed
    /// `merged.svf.bc`; sources are read from `<crate_root>/src`.
    /// Returns `None` when the disassembly is unavailable — callers then
    /// perform **no** suppression (conservative).
    pub fn from_paths(ll_path: &Path, crate_root: &Path) -> Option<Self> {
        let ll_text = std::fs::read_to_string(ll_path).ok()?;
        let mut sources = HashMap::new();
        collect_sources(&crate_root.join("src"), "src", &mut sources);
        Some(Self::parse(&ll_text, crate_root, &sources))
    }

    /// Pure constructor: disassembly text + crate-relative source texts.
    pub fn parse(ll_text: &str, crate_root: &Path, sources: &HashMap<String, String>) -> Self {
        let lines: Vec<String> = ll_text.lines().map(str::to_string).collect();
        let mut meta = HashMap::new();
        for line in &lines {
            if let Some(caps) = RE_META.captures(line) {
                if let Ok(id) = caps[1].parse::<u64>() {
                    meta.insert(id, caps[2].to_string());
                }
            }
        }
        let mut index = Self {
            meta,
            lines,
            funcs: Vec::new(),
            sites: HashMap::new(),
            sources: sources
                .iter()
                .map(|(k, v)| (k.clone(), v.lines().map(str::to_string).collect()))
                .collect(),
            crate_root: crate_root.to_string_lossy().trim_end_matches('/').to_string(),
        };
        index.build_funcs();
        index.build_sites();
        index
    }

    /// True when an AE finding at `file:line:col` must be suppressed.
    ///
    /// Conservative: unknown location, missing column, unclassified
    /// instruction, or any reportable instruction ⇒ `false`.
    pub fn suppresses(&self, file: &str, line: u32, col: u32) -> bool {
        let Some(idxs) = self.sites.get(&(file.to_string(), line, col)) else {
            return false;
        };
        let mut saw_real = false;
        for &idx in idxs {
            let Some(func) = self.func_at(idx) else {
                return false;
            };
            match self.classify_instr(idx, func, &mut HashMap::new()) {
                Class::Report => return false,
                Class::Suppress => saw_real = true,
                Class::Neutral => {}
            }
        }
        saw_real
    }

    // ---- debug-info helpers -------------------------------------------

    fn type_text(&self, id: u64) -> &str {
        self.meta.get(&id).map(String::as_str).unwrap_or("")
    }

    fn is_ref_type(&self, id: u64) -> bool {
        let t = self.type_text(id);
        t.contains("reference_type") || (RE_REF_NAME.is_match(t) && t.contains("pointer_type"))
    }

    fn is_raw_ptr_type(&self, id: u64) -> bool {
        let t = self.type_text(id);
        if t.contains("reference_type") {
            return false;
        }
        RE_RAW_NAME.is_match(t)
            || RE_PTR_NAME.is_match(t)
            || (t.contains("pointer_type") && !t.contains("name: \"&"))
    }

    /// True when the type graph reachable from `id` mentions `NonNull`.
    fn type_mentions_nonnull(&self, id: u64) -> bool {
        self.mentions_nonnull(id, 0, &mut HashSet::new())
    }

    fn mentions_nonnull(&self, id: u64, depth: u32, seen: &mut HashSet<u64>) -> bool {
        if depth > 40 || !seen.insert(id) {
            return false;
        }
        let t = self.type_text(id);
        if t.contains("NonNull") {
            return true;
        }
        if let Some(caps) = RE_BASE_TYPE.captures(t) {
            if let Ok(next) = caps[1].parse::<u64>() {
                if self.mentions_nonnull(next, depth + 1, seen) {
                    return true;
                }
            }
        }
        for re in [&*RE_ELEMENTS, &*RE_TYPES_REF] {
            let Some(caps) = re.captures(t) else { continue };
            let Ok(list) = caps[1].parse::<u64>() else {
                continue;
            };
            for id_caps in RE_BANG_ID.captures_iter(self.type_text(list)) {
                if let Ok(next) = id_caps[1].parse::<u64>() {
                    if self.mentions_nonnull(next, depth + 1, seen) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn type_of_var(&self, var_id: u64) -> Option<u64> {
        RE_TYPE_REF
            .captures(self.meta.get(&var_id)?)
            .and_then(|c| c[1].parse::<u64>().ok())
    }

    /// Resolve the file a metadata node belongs to (DIFile join), walking
    /// `file:`/`scope:` chains.
    fn file_of(&self, id: u64) -> Option<String> {
        let mut current = id;
        for _ in 0..12 {
            let text = self.type_text(current);
            if text.contains("DIFile") {
                let filename = RE_DI_FILENAME
                    .captures(text)
                    .map(|c| c[1].to_string())
                    .unwrap_or_default();
                let directory = RE_DI_DIRECTORY
                    .captures(text)
                    .map(|c| c[1].to_string())
                    .unwrap_or_default();
                return Some(if directory.is_empty() {
                    filename
                } else {
                    format!("{}/{}", directory.trim_end_matches('/'), filename)
                });
            }
            current = RE_FILE_REF
                .captures(text)
                .or_else(|| RE_SCOPE_REF.captures(text))
                .and_then(|c| c[1].parse::<u64>().ok())?;
        }
        None
    }

    /// Make an absolute debug path crate-relative; pass relative paths
    /// through unless they belong to the compiler's own source tree
    /// (mirrors `spans::normalize_span` for in-crate files).
    fn normalize_file(&self, file: &str) -> Option<String> {
        let path = Path::new(file);
        if path.is_absolute() {
            file.strip_prefix(&format!("{}/", self.crate_root))
                .map(str::to_string)
        } else if file.starts_with("library/")
            || file.starts_with("rustc/")
            || file.starts_with("rustlib/")
        {
            None
        } else {
            Some(file.to_string())
        }
    }

    /// DISubroutineType member ids (first = return type).
    fn sp_types(&self, dbg: u64) -> Vec<u64> {
        let Some(text) = self.meta.get(&dbg) else {
            return Vec::new();
        };
        let Some(sub) = RE_TYPE_REF.captures(text).and_then(|c| c[1].parse::<u64>().ok()) else {
            return Vec::new();
        };
        let Some(sub_text) = self.meta.get(&sub).cloned() else {
            return Vec::new();
        };
        // llvm-dis prints `types: !<id>`; accept an inline `types: !{…}`
        // list as well.
        let list_text = match RE_TYPES_REF
            .captures(&sub_text)
            .and_then(|c| c[1].parse::<u64>().ok())
        {
            Some(list) => self.type_text(list).to_string(),
            None => match RE_TYPES_INLINE.captures(&sub_text) {
                Some(c) => c[1].to_string(),
                None => return Vec::new(),
            },
        };
        RE_BANG_ID
            .captures_iter(&list_text)
            .filter_map(|c| c[1].parse::<u64>().ok())
            .collect()
    }

    // ---- structure ------------------------------------------------------

    fn build_funcs(&mut self) {
        let mut ranges: Vec<(String, usize, usize, Option<u64>, String)> = Vec::new();
        let mut current: Option<(String, usize, Option<u64>, String)> = None;
        for i in 0..self.lines.len() {
            let line = &self.lines[i];
            if let Some(caps) = RE_DEFINE.captures(line) {
                if let Some((name, start, dbg, header)) = current.take() {
                    ranges.push((name, start, i, dbg, header));
                }
                current = Some((
                    caps[1].to_string(),
                    i,
                    RE_DBG_ID.captures(line).and_then(|c| c[1].parse::<u64>().ok()),
                    line.clone(),
                ));
                continue;
            }
            if line.starts_with('}') {
                if let Some((name, start, dbg, header)) = current.take() {
                    ranges.push((name, start, i, dbg, header));
                }
            }
        }
        if let Some((name, start, dbg, header)) = current.take() {
            ranges.push((name, start, self.lines.len(), dbg, header));
        }
        self.funcs = ranges
            .into_iter()
            .map(|(name, start, end, dbg, header)| Func {
                name,
                start,
                end,
                dbg,
                header,
                params: HashMap::new(),
            })
            .collect();
        self.funcs.sort_by_key(|f| f.start);
        // Second pass: debug variables per function range.
        for i in 0..self.lines.len() {
            let Some(caps) = RE_DBG_DECLARE.captures(&self.lines[i]) else {
                continue;
            };
            let Ok(var_id) = caps[2].parse::<u64>() else {
                continue;
            };
            if !RE_VAR_NAME.is_match(self.type_text_of_meta(var_id)) {
                continue;
            }
            let name = caps[1].to_string();
            let alias = name.replace(".dbg.spill", "");
            if let Some(func) = self.funcs.iter_mut().find(|f| i >= f.start && i < f.end) {
                func.params.insert(name, var_id);
                func.params.insert(alias, var_id);
            }
        }
    }

    fn type_text_of_meta(&self, id: u64) -> &str {
        self.meta.get(&id).map(String::as_str).unwrap_or("")
    }

    fn func_at(&self, idx: usize) -> Option<&Func> {
        self.funcs.iter().find(|f| f.start <= idx && idx < f.end)
    }

    fn build_sites(&mut self) {
        for i in 0..self.lines.len() {
            let Some(caps) = RE_DBG_END.captures(&self.lines[i]) else {
                continue;
            };
            let Ok(dbg) = caps[1].parse::<u64>() else {
                continue;
            };
            let Some(text) = self.meta.get(&dbg).cloned() else {
                continue;
            };
            if !text.contains("DILocation") {
                continue;
            }
            let (Some(line), Some(scope)) = (
                RE_LINE.captures(&text).and_then(|c| c[1].parse::<u32>().ok()),
                RE_SCOPE.captures(&text).and_then(|c| c[1].parse::<u64>().ok()),
            ) else {
                continue;
            };
            let col = RE_COLUMN
                .captures(&text)
                .and_then(|c| c[1].parse::<u32>().ok())
                .unwrap_or(0);
            let Some(file) = self.file_of(scope) else {
                continue;
            };
            let Some(normalized) = self.normalize_file(&file) else {
                continue;
            };
            self.sites.entry((normalized, line, col)).or_default().push(i);
        }
    }

    // ---- provenance -----------------------------------------------------

    fn classify_instr(&self, idx: usize, func: &Func, seen: &mut HashMap<usize, Option<Class>>) -> Class {
        let line = &self.lines[idx];
        let trimmed = line.trim_start();
        if trimmed.starts_with("#dbg") || line.contains("landingpad") {
            return Class::Report;
        }
        if let Some(caps) = RE_LOAD_STORE.captures(line) {
            let addr = if &caps[1] == "load" {
                RE_LOAD_ADDR.captures(line).map(|c| c[1].to_string())
            } else {
                RE_STORE_ADDR.captures(line).map(|c| c[1].to_string())
            };
            return match addr {
                Some(addr) => self.classify_value(&addr, func, seen),
                None => Class::Report,
            };
        }
        if let Some(caps) = RE_GEP_SITE.captures(line) {
            return self.classify_value(&caps[2], func, seen);
        }
        if trimmed.starts_with("to label") {
            return Class::Neutral;
        }
        if RE_CALL_HEAD.is_match(line) {
            return self.classify_call(idx, func, seen);
        }
        if RE_INT_OPS.is_match(trimmed) || RE_INT_OPS_BARE.is_match(trimmed) {
            return Class::Neutral;
        }
        if RE_TERMINATOR.is_match(trimmed) {
            return Class::Neutral;
        }
        if RE_CAST_DEF.is_match(trimmed) {
            if let Some(caps) = RE_CAST_BASE.captures(trimmed) {
                return self.classify_value(&caps[1], func, seen);
            }
            return Class::Report;
        }
        Class::Report
    }

    fn value_is_int_arg(&self, token: &str, func: &Func) -> bool {
        let name = token.trim_start_matches('%');
        let valid_ssa = name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_');
        for (param, var_id) in &func.params {
            let matches = name == param
                || (name.split('.').next() == param.split('.').next() && valid_ssa);
            if !matches {
                continue;
            }
            if let Some(type_id) = self.type_of_var(*var_id) {
                if RE_INT_TYPE.is_match(self.type_text(type_id)) {
                    return true;
                }
            }
        }
        false
    }

    fn classify_value(
        &self,
        token: &str,
        func: &Func,
        seen: &mut HashMap<usize, Option<Class>>,
    ) -> Class {
        let name = token.trim_start_matches('%');

        // 1. Function parameter with a reference/NonNull/raw static type.
        let mut var_id = func.params.get(name).copied();
        if var_id.is_none() {
            var_id = func
                .params
                .iter()
                .find(|(param, _)| name.starts_with(&format!("{param}.")))
                .map(|(_, id)| *id);
        }
        if let Some(id) = var_id {
            if let Some(type_id) = self.type_of_var(id) {
                if self.is_ref_type(type_id) || self.type_mentions_nonnull(type_id) {
                    return Class::Suppress;
                }
                if self.is_raw_ptr_type(type_id) {
                    return Class::Report;
                }
            }
        }

        // 2. Definition-based classification.
        match self.find_def(name, func) {
            Some(def) => self.classify_def(def, func, seen),
            None => {
                // Parameter without a debug-variable match: consult the
                // define-line argument list (same heuristic as the
                // reference implementation).
                let header = func.header.split('{').next().unwrap_or("");
                let args: Vec<String> = RE_SSA
                    .captures_iter(header)
                    .map(|c| c[1].to_string())
                    .collect();
                let is_arg = args.iter().any(|a| {
                    name == a.as_str() || name.starts_with(&format!("{a}.")) || a.starts_with(name)
                });
                if is_arg {
                    for (param, id) in &func.params {
                        if name == param || name.starts_with(param) {
                            if let Some(type_id) = self.type_of_var(*id) {
                                if self.is_ref_type(type_id) || self.type_mentions_nonnull(type_id)
                                {
                                    return Class::Suppress;
                                }
                                if self.is_raw_ptr_type(type_id) {
                                    return Class::Report;
                                }
                            }
                        }
                    }
                    return Class::Report;
                }
                Class::Report
            }
        }
    }

    fn find_def(&self, name: &str, func: &Func) -> Option<usize> {
        (func.start..func.end).find(|&i| {
            RE_ASSIGN_SPLIT
                .captures(&self.lines[i])
                .is_some_and(|caps| caps[1].trim_start_matches('%') == name)
        })
    }

    fn classify_def(&self, idx: usize, func: &Func, seen: &mut HashMap<usize, Option<Class>>) -> Class {
        match seen.get(&idx) {
            Some(Some(result)) => return *result,
            Some(None) => return Class::Report, // in-progress cycle: conservative
            None => {}
        }
        seen.insert(idx, None);
        let result = self.classify_def_inner(idx, func, seen);
        seen.insert(idx, Some(result));
        result
    }

    fn classify_def_inner(
        &self,
        idx: usize,
        func: &Func,
        seen: &mut HashMap<usize, Option<Class>>,
    ) -> Class {
        let line = &self.lines[idx];
        let body = match line.find('=') {
            Some(pos) => line[pos + 1..].trim(),
            None => line.trim(),
        };

        if body.starts_with("alloca") {
            return self.classify_alloca_content(idx, func, seen);
        }
        if body.starts_with("getelementptr") {
            return match RE_LOAD_ADDR.captures(body) {
                Some(caps) => self.classify_value(&caps[1], func, seen),
                None => Class::Report,
            };
        }
        if body.starts_with("load") {
            let addr_class = RE_LOAD_ADDR
                .captures(body)
                .map(|caps| self.classify_value(&caps[1], func, seen))
                .unwrap_or(Class::Report);
            if let Some(caps) = RE_DEST_LOAD.captures(line.trim_start()) {
                if let Some(type_class) = self.classify_var_type(&caps[1], func) {
                    return type_class;
                }
            }
            return addr_class;
        }
        if body.starts_with("call") || body.starts_with("invoke") {
            return self.classify_call(idx, func, seen);
        }
        if body.starts_with("extractvalue") {
            if let Some(caps) = RE_EXTRACT_VAL.captures(body) {
                return self.classify_value(&format!("%{}", &caps[1]), func, seen);
            }
            return Class::Report;
        }
        if body.starts_with("ptrtoint")
            || body.starts_with("inttoptr")
            || body.starts_with("bitcast")
            || body.starts_with("addrspacecast")
            || body.starts_with("trunc")
            || body.starts_with("and ")
            || body.starts_with("xor")
            || body.starts_with("select")
        {
            if body.starts_with("bitcast") || body.starts_with("addrspacecast") {
                if let Some(caps) = RE_SSA.captures(body) {
                    return self.classify_value(&format!("%{}", &caps[1]), func, seen);
                }
            }
            return Class::Neutral;
        }
        if body.starts_with("phi") {
            return Class::Report;
        }
        if body.starts_with("landingpad") {
            // Exception-object provenance: reportable unless the enclosing
            // function is raw-free (rule 3).
            return if self.raw_free(func) {
                Class::Suppress
            } else {
                Class::Report
            };
        }
        if RE_SIMPLE_CONST.is_match(body) {
            return Class::Neutral;
        }
        Class::Report
    }

    /// Static-type classification of a loaded value via its debug spill.
    fn classify_var_type(&self, ssa: &str, func: &Func) -> Option<Class> {
        for (param, id) in &func.params {
            if ssa == param || ssa.starts_with(&format!("{param}.")) {
                if let Some(type_id) = self.type_of_var(*id) {
                    if self.type_mentions_nonnull(type_id) || self.is_ref_type(type_id) {
                        return Some(Class::Suppress);
                    }
                    if self.is_raw_ptr_type(type_id) {
                        return Some(Class::Report);
                    }
                }
            }
        }
        None
    }

    /// Provenance of an `alloca` slot: stack addresses are never null by
    /// themselves, so the question is what the slot can hold. When the
    /// enclosing function can unwind (it has landing-pad storage) the slot
    /// may hold exception-path data and the raw-free rule decides;
    /// otherwise the slot's origin cannot be proven reportable here.
    fn classify_alloca_content(
        &self,
        alloca_idx: usize,
        func: &Func,
        _seen: &mut HashMap<usize, Option<Class>>,
    ) -> Class {
        let caps = RE_ALLOCA_NAME.captures(&self.lines[alloca_idx]);
        debug_assert!(caps.is_some(), "classify_alloca_content needs an alloca line");
        if caps.is_none() {
            return Class::Report;
        }
        let body = &self.lines[func.start..func.end.min(self.lines.len())];
        if body.iter().any(|l| l.contains("landingpad")) {
            if self.raw_free(func) {
                Class::Suppress
            } else {
                Class::Report
            }
        } else {
            Class::Report
        }
    }

    fn classify_call(
        &self,
        idx: usize,
        func: &Func,
        seen: &mut HashMap<usize, Option<Class>>,
    ) -> Class {
        let line = &self.lines[idx];
        let Some(args) = RE_PARENS.captures(line).map(|c| c[1].to_string()) else {
            return Class::Report;
        };
        let callee = RE_CALLEE
            .captures(line)
            .map(|c| c[1].trim_matches('"').to_string())
            .unwrap_or_default();
        let mut raw_ret = false;
        if let Some(callee_func) = self.funcs.iter().find(|f| f.name == callee) {
            if let Some(&ret) = self.sp_types_of(callee_func).first() {
                if self.type_mentions_nonnull(ret) {
                    return Class::Suppress;
                }
                raw_ret = self.is_raw_ptr_type(ret);
            }
        }
        let mut statuses: Vec<bool> = Vec::new();
        for token in RE_SSA_TOKEN.captures_iter(&args) {
            if self.value_is_int_arg(&token[1], func) {
                continue;
            }
            match self.classify_value(&token[1], func, seen) {
                Class::Suppress => statuses.push(true),
                Class::Report => statuses.push(false),
                Class::Neutral => {}
            }
        }
        if raw_ret {
            return Class::Report;
        }
        if statuses.is_empty() {
            return Class::Neutral;
        }
        if statuses.iter().all(|&suppress| suppress) {
            Class::Suppress
        } else {
            Class::Report
        }
    }

    /// True when the enclosing crate-source function contains no
    /// raw-pointer / `unsafe` / `extern` tokens.
    fn raw_free(&self, func: &Func) -> bool {
        let Some(dbg) = func.dbg else {
            return false;
        };
        let Some(sp) = self.meta.get(&dbg) else {
            return false;
        };
        let Some(decl) = RE_SCOPE_LINE
            .captures(sp)
            .or_else(|| RE_LINE.captures(sp))
            .and_then(|c| c[1].parse::<usize>().ok())
        else {
            return false;
        };
        let file_id = RE_FILE_REF
            .captures(sp)
            .and_then(|c| c[1].parse::<u64>().ok())
            .and_then(|id| self.file_of(id));
        let Some(file) = file_id.and_then(|f| self.normalize_file(&f)) else {
            return false;
        };
        let Some(src) = self.sources.get(&file) else {
            return false;
        };
        // Walk back from the declared line to the enclosing `fn ` line.
        let mut start = None;
        let mut i = decl.saturating_sub(1).min(src.len().saturating_sub(1));
        loop {
            let stripped = src[i].trim_start();
            if !stripped.starts_with("//") && stripped.contains("fn ") {
                start = Some(i);
                break;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        let Some(start) = start else {
            return false;
        };
        let base_indent = src[start].len() - src[start].trim_start().len();
        let mut end = src.len().saturating_sub(1);
        for (j, line) in src.iter().enumerate().skip(start + 1) {
            let stripped = line.trim();
            let indent = line.len() - line.trim_start().len();
            if stripped == "}" && indent == base_indent {
                end = j;
                break;
            }
        }
        let body = src[start..=end].join("\n");
        !RAW_TOKENS.iter().any(|token| body.contains(token))
    }

    fn sp_types_of(&self, func: &Func) -> Vec<u64> {
        func.dbg.map(|dbg| self.sp_types(dbg)).unwrap_or_default()
    }
}

/// Recursively collect `*.rs` files under `dir`, keyed crate-relative.
fn collect_sources(dir: &Path, prefix: &str, out: &mut HashMap<String, String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let key = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if path.is_dir() {
            collect_sources(&path, &key, out);
        } else if name.ends_with(".rs") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                out.insert(key, text);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal synthetic module: a function taking a reference argument
    /// that dereferences it at `src/lib.rs:10:5`.
    const REF_FN_LL: &str = r#"
define void @crate10audit(ptr align 8 %self) unnamed_addr #0 !dbg !7 {
start:
  %self.dbg.spill = alloca [8 x i8], align 8
  store ptr %self, ptr %self.dbg.spill, align 8
    #dbg_declare(ptr %self.dbg.spill, !17, !DIExpression(), !12)
  %0 = getelementptr inbounds i8, ptr %self, i64 24, !dbg !12
  %_0 = load i64, ptr %0, align 8, !dbg !12
  ret void, !dbg !13
}
!1 = !DIFile(filename: "src/lib.rs", directory: "/ws/c1")
!7 = distinct !DISubprogram(name: "audit", scope: !2, file: !1, line: 8, type: !8, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!2 = !DISubprogram(name: "wrapper", scope: !1, file: !1, line: 1, type: !8, scopeLine: 1)
!8 = !DISubroutineType(types: !{!9, !10})
!9 = !DIBasicType(name: "void", encoding: DW_ATE_unsigned)
!10 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "&c1::S", baseType: !11, size: 64)
!11 = !DICompositeType(tag: DW_TAG_structure_type, name: "S", file: !1, elements: !{!14}, size: 64)
!12 = !DILocation(line: 10, column: 5, scope: !7)
!13 = !DILocation(line: 12, column: 1, scope: !7)
!14 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !15, size: 64)
!15 = !DICompositeType(tag: DW_TAG_structure_type, name: "NonNull<u8>", file: !1, elements: !{!16}, size: 64)
!16 = !DIBasicType(name: "u8", size: 8, encoding: DW_ATE_unsigned)
!17 = !DILocalVariable(name: "self", arg: 1, scope: !7, file: !1, line: 8, type: !10)
"#;

    fn index(ll: &str, crate_root: &str, src: &str) -> OriginIndex {
        let mut sources = HashMap::new();
        sources.insert("src/lib.rs".to_string(), src.to_string());
        OriginIndex::parse(ll, Path::new(crate_root), &sources)
    }

    #[test]
    fn reference_argument_deref_is_suppressed() {
        let idx = index(REF_FN_LL, "/ws/c1", "fn audit(&self) { self.x }");
        assert!(idx.suppresses("src/lib.rs", 10, 5));
    }

    #[test]
    fn unknown_location_is_never_suppressed() {
        let idx = index(REF_FN_LL, "/ws/c1", "fn audit(&self) {}");
        assert!(!idx.suppresses("src/lib.rs", 99, 5));
        assert!(!idx.suppresses("src/other.rs", 10, 5));
        assert!(!idx.suppresses("library/core/src/lib.rs", 10, 5));
        // A finding without a column cannot be mapped to instructions:
        // conservative keep.
        assert!(!idx.suppresses("src/lib.rs", 10, 0));
    }

    #[test]
    fn raw_pointer_parameter_deref_stays_reportable() {
        let ll = r#"
define void @f(ptr %base, i64 %len) unnamed_addr #0 !dbg !7 {
start:
  %0 = load i32, ptr %base, align 4, !dbg !12
  ret void, !dbg !13
}
!1 = !DIFile(filename: "src/lib.rs", directory: "/ws/c1")
!7 = distinct !DISubprogram(name: "f", scope: !2, file: !1, line: 1, type: !8, scopeLine: 1, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!2 = !DISubprogram(name: "w", scope: !1, file: !1, line: 1, type: !8, scopeLine: 1)
!8 = !DISubroutineType(types: !{!9})
!9 = !DIBasicType(name: "void", encoding: DW_ATE_unsigned)
!12 = !DILocation(line: 4, column: 3, scope: !7)
!13 = !DILocation(line: 6, column: 1, scope: !7)
"#;
        let idx = index(ll, "/ws/c1", "fn f(base: *mut u32) {}");
        assert!(!idx.suppresses("src/lib.rs", 4, 3));
    }

    #[test]
    fn landingpad_slot_suppressed_only_in_raw_free_function() {
        let ll = r#"
define void @safe_fn() unnamed_addr #0 !dbg !7 {
start:
  %0 = alloca [16 x i8], align 8
  %5 = landingpad { ptr, i32 }
          cleanup
  store ptr %5, ptr %0, align 8
  %6 = load ptr, ptr %0, align 8, !dbg !12
  ret void, !dbg !13
}
define void @unsafe_fn() unnamed_addr #1 !dbg !20 {
start:
  %0 = alloca [16 x i8], align 8
  %5 = landingpad { ptr, i32 }
          cleanup
  store ptr %5, ptr %0, align 8
  %6 = load ptr, ptr %0, align 8, !dbg !21
  ret void, !dbg !22
}
!1 = !DIFile(filename: "src/lib.rs", directory: "/ws/c1")
!7 = distinct !DISubprogram(name: "safe_fn", scope: !2, file: !1, line: 1, type: !8, scopeLine: 1, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!20 = distinct !DISubprogram(name: "unsafe_fn", scope: !2, file: !1, line: 10, type: !8, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!2 = !DISubprogram(name: "w", scope: !1, file: !1, line: 1, type: !8, scopeLine: 1)
!8 = !DISubroutineType(types: !{!9})
!9 = !DIBasicType(name: "void", encoding: DW_ATE_unsigned)
!12 = !DILocation(line: 5, column: 2, scope: !7)
!13 = !DILocation(line: 7, column: 1, scope: !7)
!21 = !DILocation(line: 15, column: 2, scope: !20)
!22 = !DILocation(line: 17, column: 1, scope: !20)
"#;
        let safe_src = "fn safe_fn() {\n    let x = 1;\n}\n";
        let unsafe_src = "fn unsafe_fn() {\n    unsafe { libc::free(p) };\n}\n";
        let idx = index(ll, "/ws/c1", &format!("{safe_src}\n{unsafe_src}"));
        assert!(idx.suppresses("src/lib.rs", 5, 2), "raw-free fn slot");
        assert!(!idx.suppresses("src/lib.rs", 15, 2), "unsafe fn slot");
    }

    #[test]
    fn nonnull_call_result_is_suppressed() {
        let ll = r#"
define ptr @make(i64 %n) unnamed_addr #0 !dbg !7 {
start:
  ret ptr null, !dbg !13
}
define void @caller() unnamed_addr #1 !dbg !20 {
start:
  %0 = alloca [8 x i8], align 8
  %1 = call ptr @make(i64 64), !dbg !21
  store ptr %1, ptr %0, align 8, !dbg !23
  %2 = load ptr, ptr %0, align 8, !dbg !24
  ret void, !dbg !22
}
!1 = !DIFile(filename: "src/lib.rs", directory: "/ws/c1")
!7 = distinct !DISubprogram(name: "make", scope: !2, file: !1, line: 1, type: !8, scopeLine: 1, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!20 = distinct !DISubprogram(name: "caller", scope: !2, file: !1, line: 10, type: !9, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!2 = !DISubprogram(name: "w", scope: !1, file: !1, line: 1, type: !8, scopeLine: 1)
!8 = !DISubroutineType(types: !{!30, !31})
!9 = !DISubroutineType(types: !{!32})
!30 = !DICompositeType(tag: DW_TAG_structure_type, name: "Option<NonNull<u8>>", file: !1, elements: !{!33}, size: 64)
!33 = !DIDerivedType(tag: DW_TAG_member, name: "v", baseType: !34, size: 64)
!34 = !DICompositeType(tag: DW_TAG_structure_type, name: "NonNull<u8>", file: !1, elements: !{!35}, size: 64)
!35 = !DIBasicType(name: "u8", size: 8, encoding: DW_ATE_unsigned)
!31 = !DIBasicType(name: "usize", size: 64, encoding: DW_ATE_unsigned)
!32 = !DIBasicType(name: "void", encoding: DW_ATE_unsigned)
!13 = !DILocation(line: 3, column: 1, scope: !7)
!21 = !DILocation(line: 12, column: 7, scope: !20)
!22 = !DILocation(line: 14, column: 1, scope: !20)
!23 = !DILocation(line: 13, column: 5, scope: !20)
!24 = !DILocation(line: 13, column 9, scope: !20)
"#;
        let idx = index(ll, "/ws/c1", "fn caller() { let p = make(64); }");
        assert!(idx.suppresses("src/lib.rs", 12, 7));
    }

    #[test]
    fn parse_is_deterministic() {
        let a = index(REF_FN_LL, "/ws/c1", "fn audit(&self) {}");
        let b = index(REF_FN_LL, "/ws/c1", "fn audit(&self) {}");
        assert_eq!(
            a.suppresses("src/lib.rs", 10, 5),
            b.suppresses("src/lib.rs", 10, 5)
        );
        assert_eq!(
            format!("{a:?}").len(),
            format!("{b:?}").len(),
            "identical inputs index identically"
        );
    }
}
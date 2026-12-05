//! `!DILocation` → `src/*.rs:line:col` resolution.
//!
//! SVF embeds LLVM debug locations in its report text as fragments like
//! `{ "ln": 42, "cl": 17, "fl": "src/lib.rs" }` (produced from
//! `!DILocation` metadata by `LLVMUtil::getSourceLoc`). This module parses
//! those fragments and normalizes them against the crate and workspace
//! roots, rejecting locations that belong to `std`/`alloc` sources
//! (`library/...`, `/rustc/...`, absolute paths outside the workspace) so
//! library-internal allocation patterns can never surface as false
//! positives against the user's crate.

use std::path::Path;

use regex::Regex;
use std::sync::LazyLock;

use svf_guard_core::SourceSpan;

static LN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""ln":\s*(\d+)"#).unwrap());
static CL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""cl":\s*(\d+)"#).unwrap());
static FL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""fl":\s*"([^"]*)""#).unwrap());

/// Location fields extracted from one SVF location fragment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedLocation {
    pub file: Option<String>,
    pub line: Option<u32>,
    pub col: Option<u32>,
}

impl ParsedLocation {
    pub fn is_empty(&self) -> bool {
        self.file.is_none() && self.line.is_none()
    }
}

/// One balanced `{ … }` location fragment found in SVF output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationFragment {
    raw: String,
    parsed: ParsedLocation,
}

impl LocationFragment {
    /// Parse the first balanced brace group in `text`. Returns `None` when
    /// no brace group exists (the caller then has no span candidate).
    pub fn parse(text: &str) -> Option<Self> {
        let (start, end) = balanced_group(text)?;
        let raw = text[start..end].to_string();
        let mut parsed = ParsedLocation::default();
        if let Some(captures) = LN_RE.captures(&raw) {
            parsed.line = captures[1].parse().ok();
        }
        if let Some(captures) = CL_RE.captures(&raw) {
            parsed.col = captures[1].parse().ok();
        }
        if let Some(captures) = FL_RE.captures(&raw) {
            parsed.file = Some(captures[1].to_string());
        }
        Some(Self { raw, parsed })
    }

    pub fn parsed(&self) -> &ParsedLocation {
        &self.parsed
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }
}

/// Index and one-past-end of the first balanced `{…}` group in `text`.
/// Brace counting is depth-based; SVF location fragments never nest braces
/// inside their string values in practice (paths and lines don't contain
/// them), and depth counting degrades gracefully if they do.
fn balanced_group(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let start = bytes.iter().position(|b| *b == b'{')?;
    let mut depth = 0usize;
    for (offset, byte) in bytes[start..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((start, start + offset + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// Convert a parsed location into a crate-facing [`SourceSpan`].
///
/// * Absolute paths are made workspace-relative when they live inside the
///   workspace; anything outside is rejected (std/sysroot code).
/// * Relative paths are accepted unless they escape the workspace (`..`)
///   or point into the compiler source tree (`library/…`, `rustc/…`).
/// * Columns default to 1 when SVF only carries a line (allocas publish
///   only `ln`/`fl`).
///
/// Returns `None` when the location is out of crate scope or unusable.
pub fn normalize_span(
    parsed: &ParsedLocation,
    crate_root: &Path,
    workspace_root: &Path,
) -> Option<SourceSpan> {
    let file = parsed.file.as_ref()?;
    let line = parsed.line?;

    let normalized: String = if Path::new(file).is_absolute() {
        let abs = Path::new(file);
        // Crate-relative display for the analyzed crate itself
        // (`src/lib.rs`); workspace-relative for sibling path dependencies.
        abs.strip_prefix(crate_root)
            .or_else(|_| abs.strip_prefix(workspace_root))
            .ok()?
            .to_string_lossy()
            .into_owned()
    } else {
        let rel = Path::new(file);
        if rel.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return None;
        }
        file.clone()
    };

    if normalized.is_empty()
        || normalized.starts_with("library/")
        || normalized.starts_with("rustc/")
        || normalized.starts_with("rustlib/")
    {
        return None;
    }

    Some(SourceSpan::point(normalized, line, parsed.col.unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn roots() -> (PathBuf, PathBuf) {
        (
            PathBuf::from("/ws/case_01_raw_ptr_uaf"),
            PathBuf::from("/ws"),
        )
    }

    #[test]
    fn parses_full_location_fragment() {
        let frag = LocationFragment::parse(r#"noise { "ln": 42, "cl": 17, "fl": "src/lib.rs" } tail"#)
            .expect("fragment");
        assert_eq!(
            frag.parsed(),
            &ParsedLocation {
                file: Some("src/lib.rs".into()),
                line: Some(42),
                col: Some(17),
            }
        );
    }

    #[test]
    fn parses_alloca_fragment_without_column() {
        let frag = LocationFragment::parse(r#"{ "ln": 5, "fl": "src/lib.rs" }"#).unwrap();
        assert_eq!(frag.parsed().line, Some(5));
        assert_eq!(frag.parsed().col, None);
        assert_eq!(frag.parsed().file.as_deref(), Some("src/lib.rs"));
    }

    #[test]
    fn empty_fragment_parses_to_empty_location() {
        let frag = LocationFragment::parse("{ }").unwrap();
        assert!(frag.parsed().is_empty());
        let frag = LocationFragment::parse("{ empty val }").unwrap();
        assert!(frag.parsed().is_empty());
    }

    #[test]
    fn no_braces_yields_none() {
        assert!(LocationFragment::parse("no location here").is_none());
    }

    #[test]
    fn nested_braces_are_balanced() {
        let frag = LocationFragment::parse(
            r#"{ "basic block": bb3, "location": { "ln": 9, "cl": 1, "fl": "src/lib.rs" } }"#,
        )
        .unwrap();
        assert_eq!(frag.parsed().line, Some(9));
        assert_eq!(frag.parsed().file.as_deref(), Some("src/lib.rs"));
    }

    #[test]
    fn normalizes_crate_relative_file() {
        let (crate_root, workspace_root) = roots();
        let span = normalize_span(
            &ParsedLocation {
                file: Some("src/lib.rs".into()),
                line: Some(7),
                col: Some(12),
            },
            &crate_root,
            &workspace_root,
        )
        .unwrap();
        assert_eq!(span.location(), "src/lib.rs:7:12");
    }

    #[test]
    fn normalizes_absolute_path_inside_workspace() {
        let (crate_root, workspace_root) = roots();
        let span = normalize_span(
            &ParsedLocation {
                file: Some("/ws/case_01_raw_ptr_uaf/src/lib.rs".into()),
                line: Some(3),
                col: None,
            },
            &crate_root,
            &workspace_root,
        )
        .unwrap();
        assert_eq!(span.file, "src/lib.rs");
        assert_eq!(span.col_start, 1, "missing column defaults to 1");
    }

    #[test]
    fn rejects_std_library_and_sysroot_locations() {
        let (crate_root, workspace_root) = roots();
        for file in [
            "library/alloc/src/vec/mod.rs",
            "/rustc/abc123/library/std/src/lib.rs",
            "/usr/src/rust/library/core/src/lib.rs",
            "rustlib/x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/core/src/lib.rs",
        ] {
            let parsed = ParsedLocation {
                file: Some(file.into()),
                line: Some(1),
                col: Some(1),
            };
            assert!(
                normalize_span(&parsed, &crate_root, &workspace_root).is_none(),
                "must reject {file}"
            );
        }
    }

    #[test]
    fn rejects_parent_dir_escaping_paths() {
        let (crate_root, workspace_root) = roots();
        let parsed = ParsedLocation {
            file: Some("../other/src/lib.rs".into()),
            line: Some(4),
            col: Some(1),
        };
        assert!(normalize_span(&parsed, &crate_root, &workspace_root).is_none());
    }

    #[test]
    fn rejects_missing_line_or_file() {
        let (crate_root, workspace_root) = roots();
        assert!(
            normalize_span(
                &ParsedLocation {
                    file: Some("src/lib.rs".into()),
                    line: None,
                    col: None
                },
                &crate_root,
                &workspace_root
            )
            .is_none()
        );
        assert!(
            normalize_span(
                &ParsedLocation {
                    file: None,
                    line: Some(1),
                    col: Some(1)
                },
                &crate_root,
                &workspace_root
            )
            .is_none()
        );
    }
}

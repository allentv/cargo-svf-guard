//! Build crates with full debug info, collect their LLVM bitcode, and merge
//! crate + local dependency bitcode into one cached `merged.svf.bc`.
//!
//! Pipeline (all under `<workspace>/target/svf-cache/<key>/`):
//!
//! 1. Hash `Cargo.lock` + `rustc -vV` + the exact rustc flags ⇒ `key`.
//! 2. `cargo build --message-format=json` into `<key>/cargo-target/` with
//!    `CARGO_ENCODED_RUSTFLAGS` forcing
//!    `-C debuginfo=2 -C opt-level=0 -C embed-bitcode=yes --emit=llvm-bc`.
//!    The private target directory isolates the fingerprint (no thrash with
//!    the user's own `cargo check`) while caching every dependency build.
//! 3. Locate each artifact's `<crate>-<metadata>.bc` from the JSON artifact
//!    messages (package id ⇒ local package ⇒ metadata-hash filename).
//! 4. `llvm-link` crate + local (path/workspace) dependency bitcode — sorted
//!    for determinism — into `merged.raw.bc`.
//! 5. `llvm-dis` → [`crate::rename::apply_rename_rules`] → `llvm-as` ⇒
//!    `merged.svf.bc` (the analysis-ready artifact).
//!
//! Steps 4–5 are skipped when a link manifest proves every input bitcode
//! file unchanged, so re-checking an edited `src/lib.rs` costs one
//! incremental compile plus a seconds-fast relink.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context};
use cargo_metadata::{Metadata, MetadataCommand, PackageId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use svf_runner::run_capture;

use crate::rename::apply_rename_rules;

/// The exact rustc flags every crate (including dependencies) is built with.
/// `debuginfo=2` is mandatory: `!DILocation` metadata is what ultimately
/// maps SVF findings back to `src/*.rs` lines and columns.
pub const RUSTC_FLAGS: &[&str] = &[
    "-C",
    "debuginfo=2",
    "-C",
    "opt-level=0",
    "-C",
    "embed-bitcode=yes",
    "--emit=llvm-bc",
];

/// Default timeout for the `cargo build` extraction step (first run compiles
/// every dependency from scratch; subsequent runs are incremental).
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 600;
/// Tolerance when comparing artifact mtimes against the build start.
const MTIME_SKEW: Duration = Duration::from_secs(10);

/// Inputs hashed into the cache key.
#[derive(Debug, Clone)]
pub struct CacheKeyInput<'a> {
    /// Raw bytes of the resolved `Cargo.lock`.
    pub lock_bytes: &'a [u8],
    /// Full `rustc -vV` output (includes the LLVM version — bitcode
    /// format compatibility guard).
    pub rustc_verbose: &'a str,
    /// The rustc flags used for extraction.
    pub flags: &'a [&'a str],
}

/// Deterministic cache key: 32 hex chars derived from the lockfile, the
/// toolchain identity, and the extraction flags.
pub fn cache_key(input: CacheKeyInput<'_>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.lock_bytes);
    hasher.update([0u8]);
    hasher.update(input.rustc_verbose.as_bytes());
    hasher.update([0u8]);
    for flag in input.flags {
        hasher.update(flag.as_bytes());
        hasher.update([0u8]);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

#[derive(Debug, Clone)]
pub struct ExtractConfig {
    /// `Cargo.toml` of the package to analyze.
    pub manifest_path: PathBuf,
    /// Where `svf-cache/` lives. Defaults to `<workspace_root>/target`.
    pub cache_base: Option<PathBuf>,
    /// Directory containing `llvm-link`/`llvm-dis`/`llvm-as`. Defaults to
    /// `$SVF_GUARD_LLVM_DIR`, then bare tool names on `PATH`.
    pub llvm_dir: Option<PathBuf>,
    pub build_timeout: Duration,
}

impl ExtractConfig {
    pub fn new(manifest_path: impl Into<PathBuf>) -> Self {
        Self {
            manifest_path: manifest_path.into(),
            cache_base: None,
            llvm_dir: None,
            build_timeout: Duration::from_secs(DEFAULT_BUILD_TIMEOUT_SECS),
        }
    }

    fn llvm_tool(&self, tool: &str) -> String {
        if let Some(dir) = &self.llvm_dir {
            return dir.join(tool).to_string_lossy().into_owned();
        }
        if let Ok(dir) = std::env::var("SVF_GUARD_LLVM_DIR") {
            return Path::new(&dir).join(tool).to_string_lossy().into_owned();
        }
        tool.to_string()
    }
}

/// Result of a successful extraction.
#[derive(Debug, Clone)]
pub struct ExtractedBitcode {
    /// Package name of the crate under analysis.
    pub crate_name: String,
    /// The analysis-ready module: crate + local deps, allocator symbols
    /// renamed to SVF-known C names.
    pub merged_bc: PathBuf,
    /// The disassembled (renamed) LLVM assembly — kept for debugging and
    /// for the `!DILocation` fallback resolver.
    pub merged_ll: PathBuf,
    /// Every input bitcode file that went into the merge, sorted.
    pub dep_bcs: Vec<PathBuf>,
    /// `<workspace>/target/svf-cache/<key>/`.
    pub cache_dir: PathBuf,
    /// Private cargo target directory used for the build.
    pub cargo_target_dir: PathBuf,
    /// Workspace root of the analyzed package (span-normalization anchor
    /// for absolute `!DILocation` paths).
    pub workspace_root: PathBuf,
    /// `true` when `merged.svf.bc` was reused without relinking.
    pub cache_hit: bool,
    /// Distinct allocator-symbol renames applied to the module.
    pub renamed_symbols: Vec<(String, String)>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct LinkManifest {
    /// `(path, mtime_nanos_since_epoch)` for every input `.bc`, sorted.
    inputs: Vec<(String, u128)>,
    renamed_symbols: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
struct ArtifactMessage {
    reason: String,
    package_id: String,
    target: ArtifactTarget,
    filenames: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ArtifactTarget {
    name: String,
    kind: Vec<String>,
}

fn mtime_nanos(path: &Path) -> anyhow::Result<u128> {
    let modified = fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .modified()
        .with_context(|| format!("mtime {}", path.display()))?;
    let since_epoch = modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .context("mtime before unix epoch")?;
    Ok(u128::from(since_epoch.as_secs()) * 1_000_000_000 + u128::from(since_epoch.subsec_nanos()))
}

/// From an artifact message's output filenames, locate the
/// `<crate>-<metadata>.bc` sibling emitted by `--emit=llvm-bc`.
fn locate_bc(stem: &str, filenames: &[String], build_start: SystemTime) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut hashes: Vec<&str> = Vec::new();
    for name in filenames {
        let path = Path::new(name);
        if let Some(parent) = path.parent() {
            dirs.push(parent.to_path_buf());
            // `target/<profile>/libfoo.rlib` also has a `deps/` sibling.
            if parent.file_name().is_some_and(|n| n != "deps") {
                dirs.push(parent.join("deps"));
            }
        }
        let Some(file_stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some((_, hash)) = file_stem.rsplit_once('-') {
            if hash.len() == 16 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                hashes.push(hash);
            }
        }
    }
    dirs.dedup();

    // Precise lookup: metadata hash from the artifact's own filenames.
    for dir in &dirs {
        for hash in &hashes {
            let candidate = dir.join(format!("{stem}-{hash}.bc"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    // Fallback: any freshly written `<stem>-*.bc` (guards against hash
    // format drift between cargo and rustc output naming).
    let skew_cutoff = build_start
        .checked_sub(MTIME_SKEW)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for dir in &dirs {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        let mut best: Option<(SystemTime, PathBuf)> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !(name.starts_with(&format!("{stem}-")) && name.ends_with(".bc")) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(modified) = meta.modified() else { continue };
            if modified >= skew_cutoff
                && best.as_ref().is_none_or(|(t, _)| modified > *t)
            {
                best = Some((modified, path));
            }
        }
        if let Some((_, path)) = best {
            return Some(path);
        }
    }
    None
}

fn rustc_verbose() -> anyhow::Result<String> {
    // `rustc -vV` is cheap and hermetic: its output pins the exact compiler
    // and bundled LLVM version, both of which define the bitcode format.
    let run = svf_runner::run_capture("rustc", &["-vV"], Duration::from_secs(15), &[], None)?;
    if !run.succeeded() {
        bail!("rustc -vV failed: {}", run.stderr.trim());
    }
    Ok(run.stdout)
}

/// Extract and merge bitcode for the package at `config.manifest_path`.
pub fn extract_bitcode(config: &ExtractConfig) -> anyhow::Result<ExtractedBitcode> {
    let metadata = MetadataCommand::new()
        .manifest_path(&config.manifest_path)
        .exec()
        .context("resolve cargo metadata")?;

    let package = package_under_analysis(&metadata, &config.manifest_path)?;
    let crate_name = package.name.clone();

    let lock_path = metadata.workspace_root.join("Cargo.lock");
    let lock_bytes = match fs::read(&lock_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(err).with_context(|| format!("read {lock_path}")),
    };
    let rustc_verbose = rustc_verbose()?;
    let key = cache_key(CacheKeyInput {
        lock_bytes: &lock_bytes,
        rustc_verbose: &rustc_verbose,
        flags: RUSTC_FLAGS,
    });

    let cache_base = match &config.cache_base {
        Some(base) => base.clone(),
        None => PathBuf::from(metadata.workspace_root.as_std_path()).join("target"),
    };
    let cache_dir = cache_base.join("svf-cache").join(&key);
    let cargo_target_dir = cache_dir.join("cargo-target");
    fs::create_dir_all(&cargo_target_dir)
        .with_context(|| format!("create {}", cargo_target_dir.display()))?;

    // 1. Build everything with the extraction flags in a private target dir.
    let build_start = SystemTime::now();
    let encoded_flags = RUSTC_FLAGS.join("\u{1f}");
    let manifest_str = config
        .manifest_path
        .to_str()
        .ok_or_else(|| anyhow!("manifest path not UTF-8"))?;
    let target_str = cargo_target_dir
        .to_str()
        .ok_or_else(|| anyhow!("cache target path not UTF-8"))?;
    let build = run_capture(
        "cargo",
        &[
            "build",
            "--message-format=json",
            "--manifest-path",
            manifest_str,
            "--package",
            &crate_name,
        ],
        config.build_timeout,
        &[
            ("CARGO_ENCODED_RUSTFLAGS".to_string(), encoded_flags),
            ("CARGO_TARGET_DIR".to_string(), target_str.to_string()),
            ("CARGO_TERM_COLOR".to_string(), "never".to_string()),
        ],
        None,
    )
    .map_err(anyhow::Error::from)?;
    if !build.succeeded() {
        bail!(
            "cargo build for bitcode extraction failed (status {:?}):\n{}",
            build.status_code,
            tail(&build.stderr, 4000)
        );
    }

    // 2. Parse artifact messages; keep local packages only (workspace
    //    members and path dependencies have `source == None`).
    let local_ids: std::collections::HashSet<PackageId> =
        metadata.packages.iter().filter(|p| p.source.is_none()).map(|p| p.id.clone()).collect();

    let mut artifact_lines = Vec::new();
    for line in build.stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(|r| r.as_str()) == Some("compiler-artifact") {
            artifact_lines.push(line.to_string());
        }
    }

    let mut dep_bcs: Vec<PathBuf> = Vec::new();
    let mut crate_bc: Option<PathBuf> = None;
    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    let package_id_by_id: std::collections::HashMap<&str, &cargo_metadata::Package> =
        metadata.packages.iter().map(|p| (p.id.repr.as_str(), p)).collect();

    for line in &artifact_lines {
        let artifact: ArtifactMessage =
            serde_json::from_str(line).context("parse compiler-artifact message")?;
        if artifact.reason != "compiler-artifact" {
            continue;
        }
        let is_local = package_id_by_id
            .get(artifact.package_id.as_str())
            .is_some_and(|pkg| local_ids.contains(&pkg.id));
        if !is_local {
            continue;
        }
        let name = artifact.target.name.replace('-', "_");
        if artifact.target.kind.iter().any(|k| k == "custom-build" || k == "proc-macro") {
            continue;
        }
        let Some(bc) = locate_bc(&name, &artifact.filenames, build_start) else {
            continue;
        };
        if seen.insert(bc.clone()) {
            dep_bcs.push(bc.clone());
        }
        if artifact.package_id == package.id.repr {
            crate_bc = Some(bc);
        }
    }

    if crate_bc.is_none() {
        bail!(
            "no LLVM bitcode found for package {crate_name:?}; extraction flags were not \
             honored (is `--emit=llvm-bc` blocked by a wrapper?). Parsed {} compiler-artifact \
             messages from cargo",
            artifact_lines.len()
        );
    }
    if dep_bcs.is_empty() {
        bail!("extraction produced no bitcode inputs at all");
    }
    dep_bcs.sort();

    // 3. Link + rename, reusing a fresh merged artifact when possible.
    let merged_raw = cache_dir.join("merged.raw.bc");
    let merged_ll = cache_dir.join("merged.ll");
    let merged_bc = cache_dir.join("merged.svf.bc");
    let manifest_path = cache_dir.join("link-manifest.json");

    let mut inputs = Vec::with_capacity(dep_bcs.len());
    for bc in &dep_bcs {
        inputs.push((bc.display().to_string(), mtime_nanos(bc)?));
    }
    inputs.sort();
    let desired = LinkManifest {
        inputs,
        renamed_symbols: Vec::new(),
    };

    let cached = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|text| serde_json::from_str::<LinkManifest>(&text).ok());
    let fresh = cached.as_ref().map(|c| &c.inputs) == Some(&desired.inputs)
        && merged_bc.is_file()
        && merged_ll.is_file();

    let renamed_symbols = if fresh {
        cached.expect("fresh implies cached").renamed_symbols
    } else {
        let renames =
            link_and_rename(config, &dep_bcs, &merged_raw, &merged_ll, &merged_bc)?;
        let manifest = LinkManifest {
            inputs: desired.inputs,
            renamed_symbols: renames.clone(),
        };
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest).context("serialize link manifest")?,
        )
        .with_context(|| format!("write {}", manifest_path.display()))?;
        renames
    };

    Ok(ExtractedBitcode {
        crate_name,
        merged_bc,
        merged_ll,
        dep_bcs,
        cache_dir,
        cargo_target_dir,
        workspace_root: PathBuf::from(metadata.workspace_root.as_std_path()),
        cache_hit: fresh,
        renamed_symbols,
    })
}

fn link_and_rename(
    config: &ExtractConfig,
    dep_bcs: &[PathBuf],
    merged_raw: &Path,
    merged_ll: &Path,
    merged_bc: &Path,
) -> anyhow::Result<Vec<(String, String)>> {
    // llvm-link: deterministic (sorted) input order.
    let llvm_link = config.llvm_tool("llvm-link");
    let mut args: Vec<String> = vec!["-o".into(), merged_raw.display().to_string()];
    args.extend(dep_bcs.iter().map(|p| p.display().to_string()));
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let link = run_capture(&llvm_link, &arg_refs, Duration::from_secs(120), &[], None)
        .map_err(anyhow::Error::from)?;
    if !link.succeeded() {
        bail!(
            "llvm-link failed (status {:?}): {}",
            link.status_code,
            tail(&link.stderr, 2000)
        );
    }

    // llvm-dis → rename → llvm-as.
    let llvm_dis = config.llvm_tool("llvm-dis");
    let dis = run_capture(
        &llvm_dis,
        &[
            merged_raw.to_str().ok_or_else(|| anyhow!("bc path not UTF-8"))?,
            "-o",
            merged_ll.to_str().ok_or_else(|| anyhow!("ll path not UTF-8"))?,
        ],
        Duration::from_secs(120),
        &[],
        None,
    )
    .map_err(anyhow::Error::from)?;
    if !dis.succeeded() {
        bail!(
            "llvm-dis failed (status {:?}): {}",
            dis.status_code,
            tail(&dis.stderr, 2000)
        );
    }

    let original = fs::read_to_string(merged_ll).with_context(|| {
        format!("read disassembled module {}", merged_ll.display())
    })?;

    // 1. Signature-aware allocator rename (falls back to alternate
    //    classified names when a crate declares its own malloc/free).
    let (renamed, mut applied) = apply_rename_rules(&original)
        .map_err(|err| anyhow!("allocator symbol rename failed: {err}"))?;

    // 2. Address-taken roots for the crate's source-declared `pub fn`
    //    entry points so SABER registers their allocation sources
    //    (isUncalledFunction guard).
    let crate_root = config
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("manifest path has no parent"))?;
    let (with_roots, root_count) = crate::roots::inject_root_globals(&renamed, crate_root);
    if root_count > 0 {
        applied.push((
            "@__svf_guard_roots".to_string(),
            format!("address-taken roots for {root_count} crate entry point(s)"),
        ));
    }

    // 3. Loud rejection of arity-inconsistent modules — the failure mode
    //    that previously reached SVF and tripped its getObjectNode assert.
    crate::rename::validate_call_arities(&with_roots)
        .map_err(|err| anyhow!("linked module failed arity validation: {err}"))?;

    fs::write(merged_ll, &with_roots)
        .with_context(|| format!("write {}", merged_ll.display()))?;

    if !applied.is_empty() {
        let llvm_as = config.llvm_tool("llvm-as");
        let assemble = run_capture(
            &llvm_as,
            &[
                merged_ll.to_str().ok_or_else(|| anyhow!("ll path not UTF-8"))?,
                "-o",
                merged_bc.to_str().ok_or_else(|| anyhow!("bc path not UTF-8"))?,
            ],
            Duration::from_secs(120),
            &[],
            None,
        )
        .map_err(anyhow::Error::from)?;
        if !assemble.succeeded() {
            bail!(
                "llvm-as failed after rename (status {:?}): {}",
                assemble.status_code,
                tail(&assemble.stderr, 2000)
            );
        }
    } else {
        // Nothing to rename or root: the raw link is already analysis-ready.
        fs::copy(merged_raw, merged_bc)
            .with_context(|| format!("copy {} to {}", merged_raw.display(), merged_bc.display()))?;
    }
    Ok(applied)
}

fn package_under_analysis<'m>(
    metadata: &'m Metadata,
    manifest_path: &Path,
) -> anyhow::Result<&'m cargo_metadata::Package> {
    let canonical = manifest_path
        .canonicalize()
        .unwrap_or_else(|_| manifest_path.to_path_buf());
    if let Some(pkg) = metadata
        .packages
        .iter()
        .find(|p| p.manifest_path.as_std_path() == canonical)
    {
        return Ok(pkg);
    }
    metadata
        .root_package()
        .ok_or_else(|| anyhow!("no package found for manifest {}", manifest_path.display()))
}

fn tail(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    trimmed
        .chars()
        .skip(trimmed.chars().count() - max_chars)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_is_stable_and_flag_sensitive() {
        let flags = RUSTC_FLAGS;
        let a = cache_key(CacheKeyInput {
            lock_bytes: b"lock-v1",
            rustc_verbose: "rustc 1.98.1\nLLVM version: 22.1.8",
            flags,
        });
        let b = cache_key(CacheKeyInput {
            lock_bytes: b"lock-v1",
            rustc_verbose: "rustc 1.98.1\nLLVM version: 22.1.8",
            flags,
        });
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);

        let different_lock = cache_key(CacheKeyInput {
            lock_bytes: b"lock-v2",
            rustc_verbose: "rustc 1.98.1\nLLVM version: 22.1.8",
            flags,
        });
        let different_toolchain = cache_key(CacheKeyInput {
            lock_bytes: b"lock-v1",
            rustc_verbose: "rustc 1.99.0\nLLVM version: 23.0.0",
            flags,
        });
        let different_flags = cache_key(CacheKeyInput {
            lock_bytes: b"lock-v1",
            rustc_verbose: "rustc 1.98.1\nLLVM version: 22.1.8",
            flags: &["-C", "opt-level=2"],
        });
        assert_ne!(a, different_lock);
        assert_ne!(a, different_toolchain);
        assert_ne!(a, different_flags);
    }

    #[test]
    fn rustc_flags_match_specification() {
        assert_eq!(
            RUSTC_FLAGS,
            &[
                "-C",
                "debuginfo=2",
                "-C",
                "opt-level=0",
                "-C",
                "embed-bitcode=yes",
                "--emit=llvm-bc",
            ]
        );
    }

    #[test]
    fn locate_bc_finds_hash_named_sibling() {
        let dir = std::env::temp_dir().join("svf-guard-locate-bc-test");
        fs::create_dir_all(&dir).unwrap();
        let bc = dir.join("bcfix-a3e60274c8d03c3e.bc");
        fs::write(&bc, b"BC\xc0\xde").unwrap();
        let filenames = vec![
            dir.join("libbcfix.rlib").display().to_string(),
            dir.join("libbcfix-a3e60274c8d03c3e.rmeta").display().to_string(),
        ];
        let found = locate_bc("bcfix", &filenames, SystemTime::UNIX_EPOCH);
        assert_eq!(found, Some(bc.clone()));
        fs::remove_file(&bc).unwrap();
    }

    #[test]
    fn tail_keeps_last_n_chars() {
        assert_eq!(tail("abc", 10), "abc");
        assert_eq!(tail("abcdef", 3), "def");
    }
}

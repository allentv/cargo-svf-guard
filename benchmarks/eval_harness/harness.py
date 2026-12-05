#!/usr/bin/env python3
"""Deterministic driver for `cargo-svf-guard bench` (stdlib only).

Runs the three-condition benchmark, checks the exit code, verifies the
Markdown table has exactly one row per `case_*` directory on disk, then
prints a JSON summary mapping each case to its outcome. Exit status is 0
only when every expectation held AND the table matches disk, else 1.

Usage: harness.py [CASES_DIR [OUTPUT_FILE]]
Defaults: <repo>/benchmarks/cases and <repo>/benchmarks/results.md
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def resolve_command():
    """Binary from CARGO_SVF_GUARD_BIN, else PATH, else `cargo run`."""
    override = os.environ.get("CARGO_SVF_GUARD_BIN")
    if override:
        return [override]
    on_path = shutil.which("cargo-svf-guard")
    if on_path:
        return [on_path]
    return ["cargo", "run", "-q", "-p", "svf-guard-cli", "--"]


def case_names(cases_dir):
    if not cases_dir.is_dir():
        return []
    return sorted(
        p.name for p in cases_dir.iterdir() if p.is_dir() and p.name.startswith("case_")
    )


def parse_rows(text):
    """`| case | check | clippy | svf |` rows as (name, [check, clippy, svf])."""
    rows = []
    for line in text.splitlines():
        if not line.startswith("| case_"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 4:
            rows.append((cells[0], cells[1:]))
    return rows


def expectation_held(name, cells):
    """Mirror of the bench expectation rule: cargo conditions must pass,
    `safe` cases must be clean, buggy cases must be flagged."""
    check, clippy, svf_guard = cells
    if check != "✅ pass" or clippy != "✅ pass":
        return False
    if "safe" in name:
        return svf_guard == "✅ pass"
    return svf_guard.startswith("❌ fail")


def emit(summary, exit_code):
    print(json.dumps(summary, sort_keys=True))
    return exit_code


def main(argv):
    cases_dir = Path(argv[1]) if len(argv) > 1 else REPO_ROOT / "benchmarks" / "cases"
    output = Path(argv[2]) if len(argv) > 2 else REPO_ROOT / "benchmarks" / "results.md"

    cmd = resolve_command() + [
        "bench",
        "--cases-dir",
        str(cases_dir),
        "--output",
        str(output),
    ]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        sys.stderr.write(proc.stderr)
        return emit(
            {"exit_code": proc.returncode, "error": "bench command failed"}, 1
        )

    names = case_names(cases_dir)
    try:
        rows = parse_rows(output.read_text(encoding="utf-8"))
    except OSError as err:
        return emit({"exit_code": proc.returncode, "error": str(err)}, 1)

    table_matches_disk = len(rows) == len(names) and sorted(
        name for name, _ in rows
    ) == names
    by_name = dict(rows)

    cases = {}
    for name in names:
        cells = by_name.get(name)
        cases[name] = {
            "expectation_held": cells is not None
            and expectation_held(name, cells),
            "cargo_check": cells[0] if cells else None,
            "cargo_clippy": cells[1] if cells else None,
            "cargo_svf_guard": cells[2] if cells else None,
        }

    ok = proc.returncode == 0 and table_matches_disk
    return emit(
        {
            "exit_code": proc.returncode,
            "table_matches_disk": table_matches_disk,
            "cases": cases,
        },
        0 if ok else 1,
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""Check the docs' references against the repo itself.

Made this class of rot a failure (stale commit hashes, pointers at
moved code, references to sections/files that are not there — none of
it catchable by any existing gate). Three checks over every markdown
file (top-level + docs/ + selinux/):

1. **Commit hashes** — every backticked token of 7-40 hex chars must
   be a commit in this repo (`git cat-file -e`). Tokens for *other*
   repositories go in EXTERNAL; hex-like false positives go in IGNORE.
   Checked over the markdown files **plus** the code/workflow files
   (`HASH_SCAN_EXTS`), whose comments carry hash cites too
   (quality-sweep-2026-12-b.md #26).
2. **Repo paths** — every backticked token that starts with a known
   top-level directory and ends in a checked extension must exist on
   disk, with or without a trailing `:NNN[:MMM]` line/column anchor
   (the anchor is stripped before the existence check). Globs and
   placeholders (containing `*`, `{`, `<`) are skipped. Historical
   mentions of deleted paths go in IGNORE with a justification.
3. **LESSONS numbers** — every `LESSONS #N` / `LESSON #N` reference
   (incl. `#N-#M`, `#N/#M` ranges and `LESSONS.md #N` spellings) must
   resolve to a numbered entry in LESSONS.md.

Exit status: 0 clean, 1 any violation (each printed as file:line).
Run: `python3 scripts/check_doc_refs.py` — a manual, full-clone tool,
deliberately not a CI step: actions/checkout shallow-clones by default
(fetch-depth 1), so the commit hashes cited in the docs don't exist in
the clone and check 1 can't run. Run it by hand after docs edits.

    python3 scripts/check_doc_refs.py --self-test

--self-test exercises check 2's path logic (the `:NNN` anchor strip, the
TOP_DIRS tier gate) on synthetic lines — in-memory, no repo reads, and
CI-runnable (it needs none of the full-clone machinery checks 1/3 use).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


# Markdown files to scan: top-level, docs/ (recursive), selinux/.
def md_files():
    yield from sorted(ROOT.glob("*.md"))
    yield from sorted((ROOT / "docs").rglob("*.md"))
    yield from sorted((ROOT / "selinux").glob("*.md"))


# Commit-hash citations also live in code comments and workflow docs
# (quality-sweep-2026-12-b.md #26: until now only *.md was scanned, so
# a hash cite in a .rs/.yml file went unchecked). Only check 1 (hashes)
# runs over these — paths and LESSONS refs are markdown-only.
HASH_SCAN_EXTS = (".rs", ".yml", ".yaml", ".py", ".sh", ".toml", ".cil", ".service")


def hash_scan_files():
    """The markdown files plus the code/workflow files whose comments
    carry commit-hash citations."""
    yield from md_files()
    for dir in ("src", "tests", "scripts", ".github", "systemd", "selinux", "protocols"):
        d = ROOT / dir
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix in HASH_SCAN_EXTS:
                yield p


# --- check 1: commit hashes -------------------------------------------------

HASH_RE = re.compile(r"`([0-9a-fA-F]{7,40})`")

# Commits from *other* repositories cited in the docs (verified
# upstream by hand — the script can't check them).
EXTERNAL_COMMITS = {
    "4ac212ad4e8f": "torvalds/linux — SELinux: clear parent death signal on SID transitions (AGENTS.md pdeathsig.rs entry)",
    "98b6cf102b35": "torvalds/linux — namei: test for a negative dentry the way traverse_mounts() does (PLAN.md decision #17; verified via the GitHub API 2026-12-11)",
}

# Hex-like false positives: backticked tokens that are not commit
# citations. Add entries with a justification.
IGNORE_HASHES = {
    "000001ffffffffff": "the CAP_FULL_SET CapEff bitmask value, not a commit (PLAN.md §3.3 mount-phase note)",
}

# --- check 2: repo paths ----------------------------------------------------

TOP_DIRS = (
    "src/",
    "tests/",
    "docs/",
    "scripts/",
    "selinux/",
    "systemd/",
    ".github/",
    "protocols/",
    "assets/",
    "examples/",
)
PATH_EXTS = ("rs", "py", "toml", "cil", "yml", "yaml", "md", "socket",
             "service", "sh", "svg", "json", "lock")
PATH_RE = re.compile(
    r"`([A-Za-z0-9_@./-]+/"  # must start with a top-level dir
    r"[A-Za-z0-9_@./-]*)"  # the rest of the path
    r"\.(" + "|".join(PATH_EXTS) + ")`"
)
# `path.ext:NNN` (optionally `:NNN:MMM`) — the anchor sits inside the
# backticks, after the extension, so PATH_RE (which needs the closing
# backtick right after the extension) cannot see it. Anchored paths are
# checked like the bare ones; the anchor itself is stripped.
ANCHORED_PATH_RE = re.compile(
    r"`([A-Za-z0-9_@./-]+/[A-Za-z0-9_@./-]*)"
    r"\.(" + "|".join(PATH_EXTS) + r"):\d+(?::\d+)?`"
)

# Path references that are historical (the file was deleted/renamed
# long ago and the mention is a dated record) or point outside the
# repo. Add entries with a justification.
IGNORE_PATHS = {
    "src/confinement.rs": "a *proposed* rename in the parked AppArmor design sketch "
    "(docs/apparmor.md §4: 'perhaps renamed') — the file does not exist yet by design",
}

# --- check 3: LESSONS numbers -----------------------------------------------

LESSONS_REF_RE = re.compile(
    r"LESSONS?(?:\.md)? #(\d+)(?:\s*[-–/]\s*#?(\d+))?", re.IGNORECASE
)
LESSONS_ENTRY_RE = re.compile(r"^(\d+)\.\s", re.MULTILINE)


def path_candidates_for(text: str) -> list[str]:
    """The repo-path references one piece of markdown text carries: check
    2's collection logic (bare + anchored PATH_RE matches, the `:NNN`
    anchor strip, the TOP_DIRS gate, the glob skip), extracted so
    --self-test can exercise it in memory."""
    out: list[str] = []
    for m in PATH_RE.finditer(text):
        out.append(f"{m.group(1)}.{m.group(2)}")
    for m in ANCHORED_PATH_RE.finditer(text):
        out.append(f"{m.group(1)}.{m.group(2)}")
    kept = []
    for p in out:
        # strip a trailing :NNN (line[:column]) anchor
        p = re.sub(r":\d+(:\d+)?$", "", p)
        if not p.startswith(TOP_DIRS):
            continue
        if any(c in p for c in "*<>{}"):
            continue  # glob / placeholder
        kept.append(p)
    return kept


def self_test() -> int:
    """Exercise check 2's path logic on synthetic lines: the `:NNN` anchor
    strip and the TOP_DIRS tier gate (the fragile spots the 2026-12 sweep
    found — the missing examples/ tier let paths slip unchecked)."""
    ok = True

    def case(name: str, cond: bool) -> None:
        nonlocal ok
        print(f"  {'PASS' if cond else 'FAIL'}: {name}")
        ok = ok and cond

    case("examples/ is a checked tier (TOP_DIRS regression: the sweep's miss)",
         path_candidates_for("`examples/apps/firefox.toml`")
         == ["examples/apps/firefox.toml"])
    case("a trailing :NNN line anchor is stripped",
         path_candidates_for("see `docs/test-coverage-plan.md:35` for the plan")
         == ["docs/test-coverage-plan.md"])
    case("a :NNN:NNN line:column anchor is stripped",
         path_candidates_for("(`src/fds.rs:42:7`)") == ["src/fds.rs"])
    case("paths under a non-top-level dir are not collected",
         path_candidates_for("(`foo.rs:144`)") == [])
    case("glob/placeholder paths are skipped",
         path_candidates_for("`src/proxy/*.rs`") == [])

    print("SELF-TEST:", "OK" if ok else "FAIL")
    return 0 if ok else 1


def git_existing(hashes: set[str]) -> set[str]:
    """Return the subset of `hashes` that resolve to a git object."""
    if not hashes:
        return set()
    proc = subprocess.run(
        ["git", "cat-file", "--batch-check"],
        input="\n".join(sorted(hashes)) + "\n",
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    if proc.returncode != 0:
        print(f"git cat-file failed: {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    ok = set()
    for h, out in zip(sorted(hashes), proc.stdout.splitlines()):
        # "<sha> <type> <size>" on success; "<input> missing" otherwise
        parts = out.split()
        if len(parts) >= 2 and parts[1] != "missing":
            ok.add(h)
    return ok


def main() -> int:
    violations: list[str] = []

    # Collect everything first (one git call, one file read).
    hash_candidates: dict[str, list[str]] = {}  # hash -> ["file:line", ...]
    path_candidates: dict[str, list[str]] = {}  # path -> ["file:line", ...]
    lessons_candidates: dict[int, list[str]] = {}  # n -> ["file:line", ...]

    for f in hash_scan_files():
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            print(f"{f.relative_to(ROOT)}: cannot read ({e})", file=sys.stderr)
            return 1
        rel = f.relative_to(ROOT)
        is_md = f.suffix == ".md"
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in HASH_RE.finditer(line):
                h = m.group(1).lower()
                hash_candidates.setdefault(h, []).append(f"{rel}:{lineno}")
            if not is_md:
                continue  # paths and LESSONS refs are markdown-only
            for p in path_candidates_for(line):
                path_candidates.setdefault(p, []).append(f"{rel}:{lineno}")
            for m in LESSONS_REF_RE.finditer(line):
                for n in filter(None, (m.group(1), m.group(2))):
                    lessons_candidates.setdefault(int(n), []).append(f"{rel}:{lineno}")

    # 1. hashes must exist in this repo (or be listed external/ignored).
    to_check = {
        h
        for h in hash_candidates
        if h not in EXTERNAL_COMMITS and h not in IGNORE_HASHES
    }
    existing = git_existing(to_check)
    for h in sorted(to_check - existing):
        for loc in hash_candidates[h]:
            violations.append(
                f"{loc}: commit hash `{h}` does not exist in this repo's "
                f"history (git cat-file: missing)"
            )

    # 2. anchored repo paths must exist on disk.
    for p in sorted(path_candidates):
        if p in IGNORE_PATHS:
            continue
        if not (ROOT / p).exists():
            for loc in path_candidates[p]:
                violations.append(f"{loc}: cited path `{p}` does not exist")

    # 3. LESSONS #N must resolve to a numbered entry.
    lessons_text = (ROOT / "LESSONS.md").read_text(encoding="utf-8")
    entries = {int(m) for m in LESSONS_ENTRY_RE.findall(lessons_text)}
    for n in sorted(lessons_candidates):
        if n not in entries:
            for loc in lessons_candidates[n]:
                violations.append(
                    f"{loc}: LESSONS #{n} does not exist (LESSONS.md has no entry {n}.)"
                )

    for v in violations:
        print(v)
    total = len(hash_candidates) + len(path_candidates) + len(lessons_candidates)
    print(
        f"doc refs: {total} references checked "
        f"({len(hash_candidates)} hashes, {len(path_candidates)} paths, "
        f"{len(lessons_candidates)} LESSONS numbers) — "
        + ("clean" if not violations else f"{len(violations)} violation(s)")
    )
    return 1 if violations else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true",
                    help="run check 2's path logic against synthetic "
                         "lines and exit (no repo reads)")
    args = ap.parse_args()
    sys.exit(self_test() if args.self_test else main())

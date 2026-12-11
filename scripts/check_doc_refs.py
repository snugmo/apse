#!/usr/bin/env python3
"""Check the docs' references against the repo itself.

The 2026-12-11 docs sweep found 15 commit hashes that no longer exist
in history, pointers at moved code, and references to sections/files
that are not there — none of it catchable by any existing gate. This
script makes that whole class of rot a failure. Three checks over
every markdown file (top-level + docs/ + selinux/):

1. **Commit hashes** — every backticked token of 7-40 hex chars must
   be a commit in this repo (`git cat-file -e`). Tokens for *other*
   repositories go in EXTERNAL; hex-like false positives go in IGNORE.
2. **Repo paths** — every backticked token that starts with a known
   top-level directory and ends in a checked extension must exist on
   disk. Trailing `:NNN` line numbers are stripped; globs/placeholders
   (containing `*`, `{`, `<`) are skipped. Historical mentions of
   deleted paths go in IGNORE with a justification.
3. **LESSONS numbers** — every `LESSONS #N` / `LESSON #N` reference
   (incl. `#N-#M`, `#N/#M` ranges and `LESSONS.md #N` spellings) must
   resolve to a numbered entry in LESSONS.md.

Exit status: 0 clean, 1 any violation (each printed as file:line).
Run: `python3 scripts/check_doc_refs.py` — a manual, full-clone tool,
deliberately not a CI step: actions/checkout shallow-clones by default
(fetch-depth 1), so the commit hashes cited in the docs don't exist in
the clone and check 1 can't run. Run it by hand after docs edits.
"""

from __future__ import annotations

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
)
PATH_RE = re.compile(
    r"`([A-Za-z0-9_@./-]+/"  # must start with a top-level dir
    r"[A-Za-z0-9_@./-]*)"  # the rest of the path
    r"\.(rs|py|toml|cil|yml|yaml|md|socket|service|sh|svg|json|lock)`"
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

    for md in md_files():
        try:
            text = md.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            print(f"{md.relative_to(ROOT)}: cannot read ({e})", file=sys.stderr)
            return 1
        rel = md.relative_to(ROOT)
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in HASH_RE.finditer(line):
                h = m.group(1).lower()
                hash_candidates.setdefault(h, []).append(f"{rel}:{lineno}")
            for m in PATH_RE.finditer(line):
                p = f"{m.group(1)}.{m.group(2)}"
                # strip a trailing :NNN line/column anchor
                p = re.sub(r":\d+$", "", p)
                if not p.startswith(TOP_DIRS):
                    continue
                if any(c in p for c in "*<>{}"):
                    continue  # glob / placeholder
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
    sys.exit(main())

# AGENTS.md

apse: an unprivileged **in-process sandbox** (namespaces, private
rootfs, landlock+seccomp via `nono`) for GUI apps on a wlroots Wayland
desktop (sway, Fedora). The Rust binary is a subcommand CLI: `run`
(sandboxed execution), `wayland` (tag-and-park and the `--proxy`
relay), `broker`/`decide`/`arm` (clipboard consent, paste-arm,
copy-out release), `dbus-proxy`/`xwayland`/`keyring` (sidecars), `ps`.
The one-paragraph behavior tour and per-file map live in
`docs/repo-layout.md`; the architecture/threat model in README.md.

**Read before non-trivial changes:** PLAN.md is the authoritative plan
and decisions log; LESSONS.md is a short, living record of hard-won
lessons (add a line whenever a change teaches something durable — full
write-ups go to `docs/postmortems/`); README.md is the
architecture/threat-model doc. Per-component operational detail (per-file
maps, per-subsystem facts, the phase status narrative) lives in
`docs/repo-layout.md` and `docs/component-facts.md` — update those
alongside, not this file.

## Working rules

- **Run the test suite single-threaded: `cargo test --locked`**
  (`.cargo/config.toml` sets `RUST_TEST_THREADS=1`, so a bare
  `cargo test` is single-threaded too; CI passes `--test-threads=1`
  explicitly). Several tests mutate the process environment and the
  sandbox tests `fork(2)`; both are unsafe with other test threads
  running — env mutation is UB against any concurrent `getenv`, and a
  multi-thread tokio runtime across a fork deadlocks on `std`'s global
  `thread_info` lock (a hung whole suite). See LESSONS.md #15/#16.
- Gates before committing: `cargo fmt --check`, `cargo clippy
  --locked --all-targets` warning-free (CI denies warnings), and
  `python3 scripts/check_doc_refs.py` when docs changed (it checks
  cited commit hashes, anchored repo paths, and `LESSONS #N`
  references — a manual tool, not a CI step).
- This is a personal WIP repo: the rework is phase-by-phase (PLAN.md),
  each phase committed and working. The current open/parked items live
  in PLAN.md's "Open" list — don't track them here.
- **`unsafe` hygiene convention:** every `unsafe` block whose
  safety rests on something this code does — an fd/file ownership
  handoff (`from_raw_fd`/`borrow_raw`, a close whose pairing must be
  known, a CLOEXEC flag), a fork/exec step, a pointer derived from a
  Rust value, or a state invariant (a set mask, a held lock, a probed
  path) — carries a `// SAFETY:` note stating that invariant. Thin
  wrappers around syscalls that only pass values through, where the
  call's own contract is the safety argument, are exempt — a note
  there would be noise, while a missing one at an ownership site hides
  a real invariant. When in doubt, write the note.
- Rust edition 2024; deps are pinned in Cargo.lock. `nono` is
  Apache-2.0 (compatible with this repo's AGPL-3.0); its docs are
  thin, the crate source is the reference.

## Commit conventions

- Small commits, one per meaningful change, committed as you go.
- Subject: `<emoji> <type>: <summary>` — a conventional type prefix
  (`feat:`, `fix:`, `chore:`, `docs:`, …) and a summary under 72 chars.
  The single emoji is chosen per change to capture what actually
  changed; there is no fixed set of allowed emojis.
- End the message with an `Assisted-by: <agent>:<model>` trailer (no
  "generated with" line).
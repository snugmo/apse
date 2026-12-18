# Test-coverage plan — supervision loops and the gaps behind them

Written 2026-12-18, after the December quality sweep
(`docs/quality-sweep-2026-12.md`). The sweep fixed 18 involved findings;
the coverage gaps below are what let them hide. This plan closes them in
five tasks, ordered by leverage. Each task is independently committable;
the repo's gate throughout is `cargo clippy --locked --all-targets`
(warning-free), `cargo fmt --check`, and
`cargo test --locked -- --test-threads=1`.

## The hole, in one paragraph

Three supervision shapes — `keyringd::supervise` (two raw-fork children,
signalfd + two pidfds), the `dbus_proxy`/`xwayland` satellite loop (one
raw `Child`, signalfd + pidfd), and `run_sandboxed`'s S-side loop — are
fork/namespace-dependent and had **zero behavioral tests**. The one real
bug the sweep found in them (keyringd reaping the wrong child) survived
because no test could reach the loop. The existing test infrastructure
already covers the hard parts: `userns::tests::run_in_child` (forked
child, stdout report), `supervise.rs`'s seccomp-notify probe tests, and
the `SANDBOX_LOCK`/`LISTEN_FD_LOCK` serialisation in `testutil.rs`.

## Task 1 — a fork-based harness for the supervision loops (the big one)

**Goal:** test `keyringd::supervise` (and the same shape in
`dbus_proxy`/`xwayland`) against *fake children* — plain forked
`sleep`/`cat` processes, no namespaces, no dbus, no X.

**Shape:**

- Extract the poll-loop core behind a small seam so it is callable from
  tests without the fork scaffolding: e.g.
  `fn supervise_fds(sigfd, children: &[DaemonChild]) -> i32` (the loop
  body of `supervise`, minus the `setup_signalfd`/`pidfd_open` preamble
  that degrades gracefully today). Keep `supervise` as the wrapper that
  builds the fds and calls it. The seam must not change behavior — the
  degrade paths (no signalfd, no pidfd → `wait_without_signals`) stay
  in the wrapper.
- A test helper `fork_fake(name, script) -> DaemonChild`-shaped handle:
  fork + exec `/bin/sh -c '…'` (or `sleep N`), returning the pid; the
  test then kills/exits the fake and asserts `supervise`'s return code
  and that *the right* child was reaped (`waitpid` on the survivor
  would block — that assertion is the bug-catcher).
- Cases to cover (each a `#[test]` under `SANDBOX_LOCK` where the loop
  touches the process-wide signal mask):
  1. bus pidfd fires first → `supervise` returns the bus's exit code,
     the keyring is torn down, **and the keyring is not reaped** (the
     wrong-child regression test, behaviorally — replaces the
     source-level `include_str!` test as the real guard, which stays as
     a cheap second net);
  2. keyring pidfd fires first → mirror;
  3. stop signal (SIGTERM to self via the signalfd) → both children
     torn down, return 0;
  4. a child killed by a signal → the returned code is the
     signal-derived one, not 0 (the `unwrap_or(0)` bug class);
  5. the no-signalfd/no-pidfd degrade path → `wait_without_signals`
     still returns the first child's code.
- Satellite loops: the same harness works for `dbus_proxy`'s loop if
  its poll core is extracted the same way; do `dbus_proxy` first (its
  child is a plain exec, easiest to fake), then `xwayland` (its child
  needs `-listenfd`/`-displayfd` plumbing — fake with `sh -c 'sleep'`
  and accept the listenfd/displayfd dance, or skip xwayland if the
  plumbing dominates; decide during implementation and note the
  decision here).

**Skip guard:** the loops need `pidfd_open` (kernel ≥ 5.3) and a
permissive signal environment — guard exactly like the existing
seccomp tests (`unprivileged_userns_supported`-style probe); on refusal
skip with a printed reason, never fail.

**Estimate:** the largest task; ~1 day. Risk: the loops block on
`poll` with no timeout in tests — a hung fake child hangs the test.
Mitigation: every test arms a watchdog (a thread that `kill`s the fake
children after N seconds) so a regression fails instead of hanging CI —
the same lesson as the `spawn_lifecycle` read deadline fixed in
`f310daa`.

### Task 1 outcome (2026-12-18, commits `479b3be` + `2b4216d`)

Done, with three deviations worth recording:

- **xwayland: seam NOT extracted** (the plan left the decision open).
  Its child needs the `-listenfd`/`-displayfd` dance, so faking it
  would test the plumbing, not the loop; the loop body is identical to
  `dbus_proxy`'s (same signalfd+pidfd shape, same exit-code mapping),
  which the `dbus_proxy` harness covers. The one xwayland change is
  the shared signalfd-race fix below.
- **Two production bugs found and fixed first** (`479b3be`): the
  signalfd was built without `SFD_NONBLOCK` while every consumer reads
  with nix's *blocking* `read_signal` (a child's SIGCHLD could park the
  loop forever), and the three loops treated a `None` signalfd read as
  "fd closed" — after the nonblocking fix, `None` means the poll/read
  race (the record consumed between poll and read) and must `continue`.
  `keyringd`'s hand-rolled `read_signalfd_record` got the same EAGAIN/
  EINTR → "no record" mapping. LESSONS #127.
- **The harness tests' mask discipline differs from the plan's**: the
  fake children must not inherit the event-loop mask blocked by
  `setup_signalfd`, and a reset in the child's `pre_exec` races the
  exec — so the mask is cleared *before* the fork
  (`testutil::unblock_all`/`restore_mask`), with `MaskGuard` restoring
  the caller's mask and a `Watchdog` (5 s SIGKILL) turning a hung loop
  into a failure. The initial `pre_exec`-reset version hung ~40% of
  runs; the before-fork clear is deterministic (20/20 green after).

Task 2's exit-code cases all fold into the Task 1 harness: the
bus/keyring exit-code tests (which behaviorally catch the wrong-child
reap regression, quality-sweep finding #1), the stop-signal test, and
the signal-killed-child test (`128 + signo`, not 0). The
`wait_without_signals` degrade path is covered too. No standalone Task
2 work was needed.

## Task 2 — child-death exit-code paths for the satellites

**Goal:** cover the `status.code().unwrap_or(1)` fix class: a child
killed by a signal must not be reported as exit 0.

**Shape:** smaller than Task 1 — no harness needed if Task 1's seam
exists; otherwise a focused test on the *exit-code mapping* only:
extract `fn exit_code(status: ExitStatus) -> i32` (or keep the
inline), fork a child that raises SIGSEGV, `wait`, assert the code is
non-zero. One test per satellite (`dbus_proxy`, `xwayland`, `keyring`'s
two `wait()` sites — the keyring sites are inside the loop Task 1
covers, so they may fold into it).

**Estimate:** ~2 h. Low risk.

## Task 3 — script gates get self-tests

**Goal:** `verify_header.py`'s winding check must never again be a
silent no-op, and `gen_interface_table.py`'s parser/lookup must be
covered.

**Shape:**

- `verify_header.py`: add a `--self-test` mode that feeds the checker a synthetic
  glyph with a reversed contour and asserts the check *fires*, plus a
  correct glyph asserting it passes. Wire it into CI as a step next to
  the existing table-sync checks (it runs in seconds, no font needed
  for the winding half — the raster half needs RSVG/FreeType and can
  stay manual like `bake_header.py`'s full pass).
- `gen_interface_table.py`: the CI regenerate-and-diff already covers
  the output; add a `--check` mode that exits non-zero when the table
  is stale (CI currently regenerates and diffs — same effect, but a
  direct check is cheaper to read in a failure log). Optional; the
  existing diff is sufficient if this is low-value during implementation.
- `check_doc_refs.py`: already exercised manually; a `--self-test` for
  the path/anchor stripping (`:NNN` anchors, `examples/` tier) would
  catch the dead-code class found in the sweep. Cheap, do it.

**Estimate:** ~3 h. Low risk.

## Task 4 — negative tests for the remaining fail-closed paths

**Goal:** the sweep's fixes #2/#3/#4 got tests, but two paths still
have none:

- `Relay::pump`'s `Malformed` classification is unit-tested, but the
  *end-to-end* path (a client sending a bogus header over a real
  socketpair and the relay tearing down) is not. Add one
  `proxy_integration.rs` case: connect, write a hand-crafted 4-byte
  declared length, assert the relay closes the connection (the existing
  fake-compositor harness makes this small).
- `handle_arm_request`'s EOF branch (the 2 s spin fix) has no test —
  assert the handler returns "no answer" promptly when the peer closes
  without acking (the harness can close the write end immediately;
  assert the elapsed time is well under `ARM_REPLY_TIMEOUT`).
- The `sendmsg` deny test from `c850dfb` **skips** where the
  environment refuses seccomp/userns — that is correct but means CI
  coverage depends on the AppArmor knob. Add the skip reason to the
  CI log parsing? No — instead, note in `ci.yml`'s header comment that
  this test's coverage is conditional on the knob (the comment already
  explains the knob; one line linking it to the test is enough).

**Estimate:** ~3 h. Low risk.

## Task 5 — wire-format and endianness awareness (documentation, not code)

**Goal:** the `to_ne_bytes` bug was caught by doc/code mismatch, not by
tests — the suite cannot see endianness on an amd64-only target. Do
**not** add cross-endian tests; instead add a one-line comment at each
`to_le_bytes` site in `wire.rs` ("the wire is little-endian by
protocol; a big-endian host would need this changed — no CI target
exists for it") so the next reader knows the tests can't catch a
regression there. Zero behavior change.

**Estimate:** ~15 min.

## Order and dependencies

1. **Task 1** (harness) — everything else that touches a loop gets
   easier once the seam exists. Do `dbus_proxy`'s loop first as the
   pilot; `keyringd` second (its two-child shape is the one that had
   the bug); `xwayland` only if the plumbing is cheap.
2. **Task 2** folds into Task 1 where the seam covers it; standalone
   where it doesn't.
3. **Task 3** (scripts) is independent — can run in parallel with
   Task 1 if two agents are ever used, but this repo's convention is
   one-at-a-time, so: after Task 1.
4. **Task 4** (proxy negatives) is independent of the loops — can be
   done first if Task 1's estimate looks scary; it's the cheapest
   confidence win.
5. **Task 5** anytime.

## What this plan deliberately does NOT cover

- **Field-verified behavior stays field-verified**: the confined-mode
  SELinux paths, the live-compositor tagged-socket path, and the
  real-daemon keyring runs need a real desktop; no unit test can
  replace them (the repo's existing split — PLAN.md §8 — stands).
- **No fuzzing**: the wire parser could take a fuzz target
  (`cargo-fuzz`), but the relay already fails closed on malformed
  input and the target is a personal repo; noted, not planned.
- **No coverage measurement tooling** (tarpaulin/llvm-cov): the repo
  runs single-threaded and forks everywhere; a coverage run would
  fight the existing serialisation. The plan is gap-driven, not
  percentage-driven.
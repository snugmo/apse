# Proposal: `apse enter` — a shell inside a running sandbox

`flatpak enter`-style command: drop a shell (or any command) **inside a
running instance's sandbox** while the app runs — for debugging a
misbehaving app, inspecting the private rootfs, or reproducing a
sandbox-only failure interactively. Written 2026-12-17 as a proposal;
not committed work. If picked up, promote to PLAN.md (a new phase or a
`run` extension) and delete this file.

## Why apse can do this well (and differently from flatpak/podman)

The pieces mostly already exist:

- **A long-lived host process per instance**: `run`'s S side knows the
  app's **host pid** (reported by A over the notify-fd handoff,
  `supervise::recv_app_pid`) and its sub-cgroup. Today it uses it for
  signal forwarding and the `AppKillGuard`; `enter` would reuse it.
- **A stable per-instance scratch dir**: `/var/tmp/.apse/<inst>` holds
  the built rootfs (`root/`), the carried runtime dir, and the state
  tree — decision #63's chroot path translation already treats this as
  the host-side address of the sandbox's filesystem.
- **The debug precedent**: task 8.7 (`--debug` + the
  `apse_app_ptrace` boolean) already answers "I need to debug inside
  the sandbox" — host-side `strace`/`gdb` from unconfined plus an MCS
  `cN`-scoped self-ptrace grant. `enter` is the interactive generalisation
  of that story: instead of reaching *into* the app from outside, get a
  full shell *inside* the namespace set with the app's own identity.

What does **not** exist today: nothing records the app's host pid on
disk (it lives in S's memory), and no code path does `setns(2)` — every
namespace join today happens by *fork + unshare inside the creator*,
never from outside.

## The core mechanic: setns, not nsenter-from-pid

The obvious implementation — read `/proc/<app-pid>/ns/*` and `setns` —
has three apse-specific traps:

1. **The user namespace is single-extent** (decision #9): in-ns `0` is
   *unmapped*, so a process that `setns`es into the app's userns as the
   same real uid gets **no capability** inside it — it cannot mount,
   `mknod`, or write root-owned trees. `flatpak enter` gets around this
   because flatpak's enter target runs as the same uid *and* flatpak
   doesn't need caps inside; apse's rootfs build does.
2. **The mount namespace is private and chrooted** — `setns` into it
   changes the mount table but the *chroot* is per-process and sticky:
   the entering process must `chroot` (or `chdir`+`chroot(".")`) into
   the instance's scratch root exactly as B did, or it sees the host
   root with the sandbox's mounts layered oddly.
3. **The procfs mount inside belongs to the app's pidns** — an
   entering process from the host pidns sees the app's `/proc` as
   *empty-ish/foreign*; debugging tools want a fresh namespaced procfs
   (the rootless-container pattern the build already uses).

**The fix: a helper forked from `run`'s own process (S or a dedicated
"enter broker"), not from the host shell.** A process that is *already
in* the right user namespace (S is — it creates it) can fork a child
that `setns`es into the remaining namespaces and keeps its caps where
it needs them; the child then joins the mount ns, chroots into the
scratch root, mounts a fresh procfs, and execs the shell. This mirrors
the existing A/B split shape rather than inventing a new privilege
story — and it means `enter` needs an **IPC channel to the running
`run`**, which is the one genuinely new component (below).

Alternative (simpler, weaker): `run` writes the app's host pid into the
instance runtime dir at handoff, and `apse enter` is a thin `nsenter`-
shaped CLI that `setns`es directly from the host shell. Works for
read-only inspection (the shell has the app's uid, no caps, host-side
visibility of the pidns pids); does *not* support mounts or anything
needing in-ns capability. Fine as a phase 1.

## Command surface (proposal)

```sh
apse enter <app> <instance>            # interactive shell inside the sandbox
apse enter <app> <instance> -- strace -f -e trace=network buzz
apse ps                                # gains the pid column enter needs
```

- Target resolution reuses `apse arm`'s precedent: `--focus`-style
  resolution is overkill here; `<app> <instance>` positional args match
  the runtime-dir naming (`<app>-<instance>`), and `apse ps` makes the
  names discoverable. A `--ps`-style "only running instance" error
  message should point at `apse ps` (decision #58's collision-pointer
  pattern).
- `--` command form for one-shot debug commands; no args → interactive
  `$SHELL` (fallback `/bin/sh`) with the app's env baseline (the same
  `sandbox_env` map minus the app-specific bits — actually *with* them:
  the whole point is reproducing the app's environment).
- Refuse when the instance is not live (decision #40's probe already
  distinguishes live/stale) with the usual pointer to `apse ps`.

## Security posture (the part that needs a decision)

An `enter` shell **inside** the sandbox runs with the app's uid and
inside its namespaces — but the question is what it runs *with*:

1. **seccomp**: the app's seccomp-notify filter is per-process and
   inherited across fork — a child of the app would be filtered. But an
   `enter` shell is *not* a child of the app (it joins namespaces from
   outside), so it carries **no seccomp filter** unless we attach one.
   Proposal: the shell gets **no seccomp filter of its own** (it's a
   debugging tool; filtering it would defeat the purpose) but **is
   subject to the same Landlock floor + SELinux domain** as the app —
   i.e. it execs into `apse_app_t` at the instance's `cN` (the 8.7
   debugger story, generalized), and the S-side supervisor still
   mediates nothing for it (it's not behind the notify fd). Document
   this asymmetry loudly: *the shell is inside the namespaces and the
   rootfs, but it is not the app's process* — it can read everything
   the app can read, and nothing more (Landlock + rootfs are the wall).
2. **The IPC channel to `run`** is the new attack surface: a socket in
   the instance runtime dir (owner-only, 0600 — the `sockets.rs`
   skeleton applies) that accepts "fork me an enter child". The app
   itself must **not** be able to poke it: the runtime dir is bound
   read-write into the sandbox (`/run/user/<uid>/apse/<inst>`), so the
   channel socket would be reachable from inside. Mitigation options:
   (a) put the enter socket in the **scratch** dir
   (`/var/tmp/.apse/<inst>`) instead — unreachable from inside (the
   build chroots away from it, decision #54's whole point) — and have
   `enter` find it there via the instance name; or (b) accept app-
   reachable-but-harmless: a request only forks a shell *as the same
   uid inside the same sandbox the app already owns* — no privilege
   gain, worst case the app spawns shells it could already spawn via
   fork. Option (a) is cleaner and cheap; recommend (a).
3. **Lifecycle**: the enter child must not outlive its usefulness or
   pin the instance's cgroup/procfs oddly. `run`'s `AppKillGuard`
   (decision #41/#42) sweeps the lineage on exit — the enter child
   should join that lineage (or at least be killed by the same sweep);
   `enter -- <cmd>` one-shots just wait.

## What this unlocks (the UX case)

- **Debugging a sandbox-only failure**: `apse enter buzz 1 -- strace -f
  buzz` — see the actual syscalls/failures *inside* the rootfs, with
  the app's env, without `--debug`'s ptrace dance and without host-
  side path confusion (decision #63's translation stays internal).
- **Reproducing "works on my machine" in reverse**: the shell sees the
  exact whitelist rootfs, the exact binds, the exact env — the
  `fc-conflist`-style checks (decision #60) become one command.
- **Interrogating the keyring micro-sandbox** (6.6): the same shape
  applies to the `keyringd` sidecar's daemon sandbox — a
  `apse enter --keyring` variant would land a shell next to
  `gnome-keyring-daemon` with the daemon's view of `/run` and the
  private bus. (Out of scope for v1; note it so the design doesn't
  preclude it.)
- **Live rootfs inspection**: `ls /usr/share/...` inside what the app
  actually sees, including the overlay/generated files (fonts hook,
  resolv.conf materialization, per-instance `/etc`).

## Implementation sketch (if picked up)

1. **`run` records the app's host pid + sub-cgroup** into a small JSON
   file in the instance runtime dir (or scratch dir, per the security
   decision above) at handoff — S already has both; it's a few lines
   next to the existing `recv_app_pid`. Stale-file hygiene: removed on
   clean exit; `apse ps`'s liveness probe already handles a stale dir.
2. **`enter` CLI**: resolve instance → read the record → probe liveness
   → connect (or: phase-1 direct `setns` from the helper).
3. **The helper**: fork from S (phase 2) or a small `nsenter`-shaped
   subprocess (phase 1): `setns(user, mount, pid, ipc, uts, cgroup,
   net)` → `chdir(scratch_root)` + `chroot(".")` → mount fresh
   procfs → setuid/setgid to the app's uid mapping (no-op for the
   single-extent map, but keep it explicit) → exec the command.
4. **SELinux**: the helper execs into `apse_app_t` (the 8.7
   `application_exec_type` grant already covers debug-shaped execs;
   verify the shell's own exec lands correctly under the transition).
5. **Tests**: the integration shape of `sandbox_integration.rs` —
   spawn `run` with a long-lived app, `enter` a `sleep`, assert the
   namespace inodes match the app's, the rootfs is the whitelist, and
   the shell dies with the run.

## Open questions

- Phase 1 (direct setns from the host shell, read-only-inspection
  posture) vs going straight for the S-forked helper (full
  capability story)? Phase 1 is ~a day and useful; phase 2 is the real
  feature.
- Should `enter` require `--debug`-class opt-in (the `apse_app_ptrace`
  boolean gates *ptrace*; `enter` is a different grant — a new boolean
  `apse_app_enter`? or unconditional since same-uid-in-own-sandbox is
  not an escalation?). Leaning: unconditional, documented; the
  escalation argument is "the shell can do everything the app can
  do, as the app" — which is exactly what debugging requires.
- Interaction with `--keyring`: the enter shell in the app sandbox
  reaches the private bus socket (it's bound in the instance dir) —
  that's *correct* (the app can too), but the keyring **passphrase
  file** lives in the host-side data tree, correctly unreachable.
  Worth a line in the docs so nobody files it as a leak.

## Related reading

- `docs/keyring-ux-proposals.md` — the companion UX proposal set.
- PLAN.md decisions #9/#10 (single-extent uid map), #18 (bind limits),
  #41/#42 (kill guard, pdeathsig cascade), #54 (whitelist rootfs),
  #58 (`apse ps`), #62 (chroot path translation).
- Task 8.7 (`--debug`, `apse_app_ptrace`) — the existing in-sandbox
  debugging story this generalises.
- `src/sandbox/supervise.rs` — the handoff where the app pid becomes
  known; `src/ps.rs` — the liveness probe `enter` reuses.

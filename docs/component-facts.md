# Component facts

*(Moved out of `AGENTS.md` 2026-12-18 — per-component operational facts
live here so the always-loaded `AGENTS.md` stays concise. Canonical
split: README.md is the architecture/behavior doc, PLAN.md is the
decisions log; this file keeps the agent-operational detail and may
restate architecture facts — where they disagree, README.md + PLAN.md
win. Several facts are stated in both places (SIGHUP semantics, the
signal-mask contract, the broker kinds, the MCS story, the copy-out
gate) — duplication pending canonicalization; when editing one, update
the other.)*

## Facts

*(Canonical split: README.md is the architecture/behavior doc. The
facts below keep the agent-operational detail — test commands, CI
quirks, conventions — and may restate architecture facts; where the
two disagree, README.md + PLAN.md win. Several facts are currently
stated in both places (SIGHUP semantics, the signal-mask contract,
the broker kinds, the MCS story, the copy-out gate) — duplication
pending canonicalization; when editing one, update the other.)*

- Target: Fedora 45, user-level systemd, sway/wlroots desktop. No
  containers: the sandbox is created by `apse` itself (namespaces,
  private rootfs, landlock+seccomp via `nono`) — see PLAN.md. The
  container-era deployment is fully deleted; the broker units are
  re-homed to the subcommand CLI (phase 7.1).
- **CI runs on a headless `ubuntu-latest` runner (Ubuntu 26.04), which
  differs from the Fedora 45 dev target in three ways the test suite
  must absorb** (the `ci.yml` header documents the first; the other two
  are handled by skip-guards in the tests themselves): (1) Ubuntu
  enables `kernel.apparmor_restrict_unprivileged_userns=1` by default —
  an unprivileged `unshare(CLONE_NEWUSER)` *succeeds* but the follow-on
  `setgroups` write is denied, so the single-extent `uid_map`/ `gid_map`
  fail with EPERM. `ci.yml` turns the knob off with a **hard** `sudo
  sysctl -w …=0` step (no `|| true` — a future runner that drops it
  should fail loudly, not silently skip the suite); the sandbox tests
  additionally probe the real sequence
  (`sandbox::userns::tests::unprivileged_userns_supported`, cached in a
  one-shot fork) and skip on any machine where the environment refuses,
  so the suite degrades gracefully off-Ubuntu too. (2) The runner is
  **headless** — no `sway`/wlroots compositor — so the tagged-socket
  tests (in-crate
  `sandbox::tests::tagged_socket_is_carried_reachable_and_untagged`,
  integration `wayland_tagged_socket_is_the_only_socket`) skip via a
  three-check predicate (`WAYLAND_DISPLAY` empty, a non-standard
  `XDG_RUNTIME_DIR`, or an absent session socket); full tagged-path
  coverage on CI would need a fake compositor implementing
  `wp_security_context_v1` (PLAN.md §8). (3) The runner's `/bin/sh` is
  **dash**, not bash, so a test that captures `$?` after a *failed
  redirection* must not assert an exact code (dash: 2, bash: 1; POSIX
  only guarantees non-zero) — normalise it in the script (`cmd && a=0 ||
  a=1`, LESSONS #51).
- The app runs as its **real uid** inside the user namespace: the
  `uid_map` is a **single extent `<uid> <uid> 1`**, written **exactly
  once** (decision #9), because that is all an unprivileged creator may
  write (decision #10). In-ns `0` is therefore **unmapped** — the app
  can never be root or another user, and root-owned trees are simply
  unwritable by it. (The old two-entry `0→uid; uid→uid` map was replaced
  in Phase 3.)
- The private rootfs is a **whitelist** (decision #54): a **fresh
  tmpfs root** (mode 755) on the build scratch with a skeleton of the
  standard top-level dirs, carrying **only explicit binds** —
  everything else is *absent*, not empty. The content trees (`/usr`,
  `/etc`, `/opt` and the usrmerge names `bin`/`lib`/`lib64`/`sbin`) are
  `lstat`'d, never followed: a real dir is **bind-mounted** (a
  subpath of `/` — legal unprivileged, decision #18; a *separate*
  mount-root `/usr` would `EINVAL`), a symlink whose target is a
  carried name is **re-created as the same string** (the rpm-ostree
  layout), a symlink pointing elsewhere is **bound at its canonical
  target**; `/usr` and `/etc` are required. `/dev` and `/sys` are
  **fresh tmpfs** with subpath binds of the nodes the app needs,
  because binding the *mount root* of devtmpfs/sysfs/ext4 is `EINVAL`
  unprivileged (decision #18) and `mknod` is `EPERM` (decision #19).
  `MS_BIND|MS_RDONLY` on those foreign-superblock binds silently drops
  the ro flag and `MS_REMOUNT` is `EPERM` (decision #21) — so ro
  semantics come from the app's real uid plus nono's landlock/seccomp
  policy, not from mount flags. The build scratch lives on
  `/var/tmp/.apse/<inst>` (a `0700` dir, decision #28) and carries
  the per-instance runtime dir and the per-instance state tree to the
  side before the rebuild. The build ends with `chdir` + `pivot_root` into
  the new root (the old root moved aside, **not yet detached**): every
  bind was resolved against the host root before the swap. B (PID 1 of
  the new pid ns) mounts the namespaced `/proc` over the plain skeleton
  dir (the rootless-container pattern — permitted only while the old
  root's procfs copy satisfies the kernel's userns visibility rule),
  then `umount2(MNT_DETACH)`es the old root: after that the scratch
  (and `/var`, `/boot`, `/srv`, `/media`, `/mnt`, `/root`, other users'
  homes) is **gone from the mount table**, not merely unreachable by
  path (the `pivot_root` + detach form, S17) — *that* is the isolation. The
  combined seccomp-notify + Landlock floor is applied three-stage in
  B pre-exec (decision #27); B blocks on A's verdict before exec
  (decision #26); S services the listener (auto-deny, decision #25).
- The cgroup ns is rooted at the instance sub-cgroup, which must be
  created and entered **before** `unshare(CLONE_NEWCGROUP)` (decision
  #20); the app then sees `0::/`.
- The app only sees the **tagged** Wayland socket, never the host
  socket; the reference pipe ("close" fd) must stay open for the process
  lifetime (ownership note in `wayland/context.rs`).
- Per-instance runtime dir on the host:
  `$XDG_RUNTIME_DIR/apse/<app>-<instance>/`. Inside the sandbox it
  always appears at the systemd-standard
  `/run/user/<uid>/apse/<app>-<instance>/`, regardless of the host's
  `XDG_RUNTIME_DIR` (decision #28) — and that in-sandbox path is what
  the app's env uses: `run --wayland` sets `XDG_RUNTIME_DIR` to it and
  `WAYLAND_DISPLAY` to the socket name (default `wayland-1`). It also
  holds the per-instance `/etc` sources (task 8.10, decision #61):
  `etc/hosts` and `etc/hostname` (the UTS name `apse-<app>-<instance>`
  resolves on loopback from them) are generated by A into it and the
  build binds them over the new root's `/etc` tree (read-only;
  `apse_etc_t` in confined mode); `etc/resolv.conf` is **materialized**
  there too — the host's effective resolv.conf content (following the
  systemd-resolved symlink host-side) is copied in and bound over the
  new root's `/etc/resolv.conf` without canonicalizing the dangling
  target, keeping `getaddrinfo` working in the sandbox.
- **Per-instance MCS (phase 8.2, `src/mcs.rs`; the pair is decision
  #68 task 13.2):** in confined mode (module installed + binary
  relabeled to `apse_exec_t`), each instance runs in its own **category
  pair** `s0:c{app},c{512+instance}` of the user's `s0-s0:c0.c1023`
  range — a coupled two-half pair over a deterministic `foldhash` (the
  low half is the app dimension, the high half the whole `(app,
  instance)` tuple, so the instance dimension stays alive even at a
  shared static default instance-id; the `run` pipeline and the
  standalone proxy/satellites agree by construction). Every apse process
  narrows to the pair by a `apse_t` self-`dyntransition` re-exec
  **before** it creates or binds anything, so every forked child
  inherits the pair (a process takes its creator's full range); B and
  the satellites carry it into their execs via setexecfilecon. Before
  the narrowing, a **run-time collision backstop** (`check_no_live_pair_
  collision`, task 13.6) refuses if another *live* instance holds the
  same pair (the `apse ps` liveness rule; best-effort). The broker
  narrows to single-level `s0` (`mcs::self_reexec_to_s0`). The isolation
  is **process-level, not object-level** (LESSONS #29): a subject can
  signal/ptrace/transition only a process whose pair it dominates, but
  objects created under the `s0` runtime parent take the parent's low
  level, so the instance dir and everything the app writes are
  reachable from every pair — file/dir separation comes from the
  namespaces + landlock rootfs, not SELinux. The one exception is the
  per-instance **state tree**, which is explicitly relabeled to
  `apse_state_t` at the instance's pair (task 13.4). One known gap: this
  kernel's `signull` (kill 0) is outside the base mlsconstrain and a
  module CIL can't add one, so the `terminate_app` kill -0 probe is not
  category-scoped (LESSONS
  #33). SIGHUP re-execs preserve the range; a failed narrowing
  degrades to a no-MCS run. In unconfined mode every mechanism is a
  no-op. Details: `selinux/README.md` ("Per-instance MCS"), decision
  #38.
- **In-sandbox debugging (task 8.7, v2.33) is a two-layer gate with AND
  semantics:** (1) *per-sandbox, default on* — for every run except
  `--debug`, B stacks a second classic-BPF seccomp filter *after* nono's
  notify filter (newest-first, so it is checked first):
  `SECCOMP_RET_ALLOW` for everything except `ptrace` → `EPERM`
  (`--debug` skips the install: `Seccomp_filters: 2` → `1`; the X32
  guard bit lives in the syscall *number*, not the arch — LESSONS #80).
  (2) *global, default off* — the CIL boolean `apse_app_ptrace`
  (root-only, `setsebool -P`) gates the `apse_app_t` **self**-grant
  `(process (ptrace))` (the debugger execs into `apse_app_t` exactly
  like its target), bounded to the run's own process tree by the MCS
  `cN`. `run --debug` in confined mode reads the boolean unprivileged
  before building and fail-fasts with an actionable message (the read
  itself needed a `security_t` `search`/`read` grant — LESSONS #79).
  Host-side `strace -p`/`gdb -p` from unconfined are unaffected.
  Details: `selinux/README.md` ("In-sandbox debugging").
- GPU: `/dev/dri/renderD*` nodes are bind-mounted into the sandbox's
  `/dev`; the user must be in the `render` group. `/dev` nodes are
  **bind-mounted, not mknod'd**, so the SELinux module (`selinux/`) can
  use the canonical genfs labels.
- **SIGHUP semantics are mode-dependent (merge reconciliation):** `run`
  forwards SIGHUP to the app and exits 129 (decision #33 — there is no
  in-place rebuild of a live sandbox); the `wayland` modes
  (tag-and-park, proxy) treat SIGHUP as a *rebuild*: an in-place re-exec
  in `--listen` mode (`/proc/self/exe`, same pid, fresh compositor
  connection and tag), or a clean exit for a systemd restart when
  socket-activated (the activated fd may not survive an `execve`). See
  `proxy::run_signal_loop` / `proxy::re_exec`.
- **`apse shell` (decision #68 task 13.5):** a shell inside the *same*
  (app, instance) sandbox as the running app — the `run` pipeline
  re-run with a shell payload (route 2), **not** `setns`-into the live
  process (route 1 hits the capability wall: joining a nested mount ns
  needs `CAP_SYS_ADMIN` in the target ns). `ShellArgs` mirrors
  `RunArgs`' flags (a parse test asserts they stay in lockstep); the
  payload is optional, defaulting to `$SHELL`, then `/bin/sh`
  (`shell_command`). It shares the per-instance state tree, rootfs, and
  MCS pair with the app — the `podman exec` analog, the "agent harness /
  sidecar beside the main app" use case. The `run` and `shell` bodies
  share one pipeline (`run_sandbox` in `src/main.rs`).
- **The pdeathsig shim is a build-time artifact (decision #69, S1):**
  the `LD_PRELOAD` `.so` that re-arms `PR_SET_PDEATHSIG` after the
  SID-changing exec is compiled by `build.rs` at apse's build time
  (from `shim/pdeathsig-restore.c`) and embedded with `include_bytes!`
  — a run never invokes a compiler, so a cc-less host (a stock Fedora
  Sway Atomic desktop) still gets the belt. `ensure_shim` writes the
  embedded bytes into `$XDG_RUNTIME_DIR/apse/` (the parent of the
  instance dirs — the arm-socket location class, unreachable by the
  sandbox), **never reusing** an existing file, via a temp name +
  `rename(2)` for atomic publish (the S1 shim-plant fix: an app that
  plants a `.so` is overwritten, not loaded). The rootfs build
  **copies** the host file into the `/var/tmp` scratch and relabels
  the copy to `apse_shim_t` (the bind shares the copy's inode, so
  that is the label the sandbox's loader sees — LESSONS #41), then
  binds it into the sandbox at a dedicated read-only path
  `/run/apse-shim/pdeathsig-restore-<sig>.so` (outside the
  RW-granted instance dir; Landlock `Read`-only grant — the second
  layer behind the module's no-write grant on `apse_shim_t`). No
  committed `.so`, ever.
- The signalfd loops (the proxy relay and the phase-7.2/7.3 satellites;
  the broker has none — it is a `poll(2)` main loop) block **every** signal except the
  seven kernel-generated fatal faults. The mask must be built from
  `SigSet::all()` (sigfillset, all 64 bits) minus those seven — never by
  iterating nix's `Signal` enum, which stops at 31 and would leave the
  real-time range (34-64) at its default-terminate disposition, letting
  a same-uid process kill apse with `kill -34` (the builder is
  `fds::signal_mask`, shared by every loop; the contract tests live
  in `src/fds.rs` and `src/proxy/signals.rs`).
- Every signalfd is built `SFD_NONBLOCK`, so a read that returns
  `Ok(None)` is an `EAGAIN` race, not a closed fd — every consumer must
  treat it as "nothing to act on, re-poll" and `poll(2)` before reading
  (LESSONS #127/#128; the two proxy consumers `handle_signal` and
  `run_signal_loop` were the last hold-outs, fixed in `d01ce88`).
- **`unsafe` hygiene convention:** every `unsafe` block whose
  safety rests on something this code does — an fd/file
  ownership handoff (`from_raw_fd`/`borrow_raw`, a close whose
  pairing must be known, a CLOEXEC flag), a fork/exec step, a
  pointer derived from a Rust value, or a state invariant (a
  set mask, a held lock, a probed path) — carries a `// SAFETY:`
  note stating that invariant; `src/fds.rs`, `src/pdeathsig.rs`
  and the handoff sites in `proxy/` and the satellites are the
  model. Thin wrappers around syscalls that only pass values
  through, where the call's own contract is the safety argument
  (`close`, `kill`, `umask`, `unshare`, `getres*`, …), are
  exempt — a note there would be noise, while a missing one at
  an ownership site hides a real invariant. When in doubt, write
  the note.
- The supervisor services **every** trapped notification on the
  listener: `handle_notif` dispatches by syscall number with no pid
  filter, so children of the app that inherit the seccomp filter are
  served with the same capability set, and a failed verdict answers
  EPERM rather than hanging (decision #32, resolved — the Firefox e2e
  ran a real multi-process GUI app to a clean SIGTERM shutdown). A
  `recv_notif` error is *not* fatal on its own: `ENOENT` (the trapped
  thread died between `poll` and `recv` — routine in signal-heavy
  apps) and `EINTR` just `continue` the loop; only a genuinely broken
  listener ends it (sweep-B #8). Every verdict built from a
  `/proc/<pid>/mem` read (the open path, the connect/bind sockaddr,
  the send destinations) re-checks liveness with nono's
  `notif_id_valid` first (`verdict_valid`): a notification that is no
  longer pending is dropped silently, a failed check fails closed
  with EPERM (sweep-B #7).
- SIGTERM/SIGINT are **forwarded to the app** (SIGTERM, then SIGKILL
  after 2 s, since pidns-init ignores default-action signals, #13/#33);
  SIGHUP also terminates the app and exits 129. S sends `READY=1` to
  systemd after the handoff and untags the Wayland socket on teardown.
- The `--proxy` relay is convention-adaptive: Rust wayland-backend uses
  display=ID 1, client IDs from 2, server IDs from 0xFF00_0000; C
  libwayland uses display=ID 0, client IDs from 1, server IDs from
  0x80000000. The first message of a connection pins the convention for
  both ends (`src/proxy/objects.rs`). Events use the raw 0-based index
  in the interface's event list — not `requests.len()+index`.
- The relay's fd sanity check treats only in-memory channels
  (memfd/pipe/socket, via `/proc/self/fd/<n>` readlink) as valid
  `receive` targets; a path is a fatal protocol error.
- The broker is a **host** user service (`systemd/user/`), not a
  container: it must be able to notify the user.
- The broker speaks N-D-JSON with **three request kinds** (all over the
  same socket, dispatched on the line's `kind` field): `clipboard-read`
  (request/response, the consent prompt — the daemon answers after the
  user decides), `clipboard-arm` (one-shot pre-authorization — the ack
  echoes the scope and effective TTL; the next *matching* read consumes
  the arm and goes through as `via=armed` with no prompt, audited as
  `gate=armed`; the arm is atomic one-shot, key `(app, instance)`,
  expired arms are swept on each operation, and `--auto-decide` mode
  refuses it, decision #53) and `clipboard-write` (one-way, Phase 6 — the
  daemon fires `notify-send` and closes with no reply; the child is
  reaped on a detached thread, so no zombie accumulates — sweep-B #14).
  The write notification
  is fire-and-forget and fails open: the relay's `notify_write` uses a 2
  s deadline and never blocks or alters the write. The notice no longer
  claims the data is "placed" (it says the app "copied" it and names
  `apse arm --out` — the wire note carries no held/released flag). The *user's* answer
  travels over a second, session-scoped socket
  (`$XDG_RUNTIME_DIR/apse/decision.sock`): `apse decide` lists the
  pending prompts (oldest first, each with an id) or resolves the oldest
  — or the one `--prompt <id>` names. A decided prompt leaves the queue
  atomically with its decision; an unbound decision socket degrades the
  broker (prompts deny at once, `no-decision-socket`), and
  `--auto-decide` mode never binds it.
- Rust edition 2024; deps are pinned in Cargo.lock. `nono` is Apache-2.0
  (compatible with this repo's AGPL-3.0); its docs are thin, the crate
  source is the reference.
- **Run the test suite single-threaded: `cargo test --locked --
  --test-threads=1` (CI already does this).** Several tests mutate the
  process environment (`std::env::set_var`/`remove_var`) and the sandbox
  tests `fork(2)`; both are unsafe with other test threads running — the
  env mutation is UB against any concurrent `getenv` (flaky
  socket-activation failures), and a lingering multi-thread tokio
  runtime across the fork deadlocks on `std`'s global `thread_info` lock
  (a hung whole suite). Single-threading removes both at ~no cost (the
  suite is dominated by the `SANDBOX_LOCK`-serialised sandbox tests).
  See LESSONS.md #15/#16.
- **This is a personal WIP repo: the rework is phase-by-phase (PLAN.md),
  each phase committed and working.** Done: 5.5 (the Firefox e2e),
  7.2/7.3 (the `dbus-proxy`/`xwayland` satellites), 6.5.8 (the
  per-instance paste-arm hotkey — `apse arm` pre-authorizes the next
  matching clipboard read into the focused or named instance, one-shot,
  decision #53), 6.5.9 (the per-instance copy-out gate — the
  `--copy-out-gate` hold-and-release in the relay and the `arm --out`
  per-instance arm socket; implemented `c7fd3b9`/`de263d9`/`5038dcf`/
  `4981768`, tested `84287fd` — **field-verified on the dev VM
  2026-12-18, enforcing, zero AVCs**; the confined-mode arm-socket
  labeling needs no new grant (cf. decision #48)), 8.2 (the SELinux
  module — see the "Per-instance MCS" fact above for what it actually
  isolates),
  8.4 (the integration test suite), 8.5 (the threat-model
  review), 8.6 (`--no-selinux` / `APSE_NO_SELINUX` — the per-
  invocation unconfined self re-exec), 8.7 (in-sandbox debugging —
  the `--debug` seccomp gate + the `apse_app_ptrace` boolean),
  8.8 (the dedicated-type exec grant — `application_exec_type`),
  8.10 (the per-instance `/etc` files), 8.11 (the whitelist rootfs —
  decision #54), 9 (the architecture quality sweep — `sidecar.rs`,
  `protocol.rs`, the `proxy/mod.rs` split; decision #55), 11 (instance
  discoverability — `apse ps` + the collision-error pointer; decision
  #58), 8.12 (the per-instance derived `/etc/machine-id` —
  `run --machine-id derived|per-app|host`; decision #59 — dev-VM
  enforcing verification **done** 2026-12-18, zero AVCs; the run
  surfaced and fixed two SELinux gaps: the scratch teardown's
  `chr_file` unlink of the overlay workdir's kernel-made char-device
  node, and `--machine-id host`'s app-side `machineid_t` read), and the
  0.2.0/0.2.1 release round (the SBOM + attestation loop, the
  version-metadata fix — LESSONS #104), and 6.6's private-bus half
  (the segregated Secret Service — `src/keyring.rs`, the
  `apse keyring` subcommand + `run --keyring`: a per-instance private
  `dbus-daemon` bus + auto-provisioned `gnome-keyring-daemon`,
  passphrase sourced host-side and never entering the sandbox; LESSONS
  #109 — **field-verified on the dev VM** (the sidecar stays up, the
  keyring lands in the dedicated `apse-keyring` tree, `run --keyring`
  + `secret-tool` answers from the private bus; the bus-bridge half is
  deferred, PLAN.md 6.6 item 6) plus the first-run passphrase UX
  (the default file auto-created on first run — no manual `openssl
  rand` step) plus the user fonts (decision #60 — the write-immune
  overlay at `/run/host/user-fonts` + the generated fontconfig hook
  in the app's XDG config dir; **field-verified on the dev VM** —
  `fc-conflist` shows the hook loaded from the private config dir)
  plus the AF_UNIX fs-grant fallback (decision #59a —
  `bind(2)` was denied everywhere before it; found by the Goose/
  Chromium field run, LESSONS #110; **field-verified** — Goose renders
  its welcome window through the sandbox, `--no-sandbox` required as
  the standard Chromium-in-a-sandbox workaround) plus the materialized
  `resolv.conf` (decision #61 — the dangling systemd-resolved symlink
  broke every DNS lookup in the sandbox; found by the Goose field run —
  the mechanism is dev-VM verified 2026-12-18: an in-sandbox lookup
  resolves through the materialized file; the field run's original
  canary hostname no longer resolves anywhere) plus the
  `app_dir` profile field (decision #63 — a standalone app dir
  rename-bound read-only at `/opt/apse/<app-id>`, the flatpak `/app`
  idea; **field-verified** on the dev VM enforcing — zero AVCs,
  write-immune; LESSONS #126 — the S/B capability-set view split)
  plus the app-dir **discovery tiers** (decision #64 — `~/.local/share/apse/apps`
  + `/usr/local/share/apse/apps`, configurable via
  `~/.config/apse/config.toml`; **field-verified** on the dev VM
  enforcing — user/system/custom tiers, explicit-wins, and the
  no-app-dir case all run with zero AVCs).
  Verification level: the full chain is verified at probe level
  (a sandboxed `wayland-info` through the `--proxy` relay into live
  sway) and, under **enforcing mode**, with a real GUI app: `foot`
  rendered through the relay with zero denials across the whole
  boot+render cycle (v2.14; the five enforcing-mode gap classes are in
  PLAN.md decisions #39–#40 and LESSONS #34–#36). The decision-#42
  `PR_SET_PDEATHSIG` cascade is field-verified on both legs (v2.17,
  LESSONS #44) — SIGKILL S tears B down, SIGKILL A ends the run with no
  orphans via the `AppKillGuard` sweep. The satellites and the broker
  are **field-verified in confined mode** (enforcing, kernel 7.2.15 —
  LESSONS #45-#46). Next: the dev-VM field verification of 8.12 (6.6
  is done — see above, including its zero-AVC run `30c5819`).
  Parked: 6.4 (the varlink tier, until a released
  systemd ships `PIDs` in `StartTransient` — re-checked 2026-11-04: v263
  is still in development; Fedora 45's 262.1 has no user-bus varlink
  socket), and the AppArmor second layer (`docs/apparmor.md`; the
  `change_profile`-clears-`PR_SET_PDEATHSIG` question is in §2.2).

# Repository layout

*(Moved out of `AGENTS.md` 2026-12-18 — per-file detail lives here so
the always-loaded `AGENTS.md` stays concise. This file documents **where
things are**; behavior lives in README.md, decisions in PLAN.md.)*

## File map

- `src/main.rs` — binary entry: logging, CLI parse, subcommand dispatch
  (`run`/`shell`/`wayland`/`broker`/`decide`/`arm`/`dbus-proxy`/`keyring`/`xwayland`/`ps`). The `run`
  and `shell` bodies share one pipeline (`run_sandbox`: profile →
  config → GPU/Vulkan → wayland → `SandboxConfig` → `run_sandboxed`,
  decision #68 task 13.5); `shell` resolves its payload with
  `shell_command` (`$SHELL`, then `/bin/sh`). SIGHUP
  semantics are mode-dependent: `run` terminates the app and exits 129
  (decision
  #33); the `wayland` modes rebuild (in-place re-exec in `--listen`
  mode, clean exit for a systemd restart when socket-activated)
- `src/cli.rs` — clap subcommand tree: `run` (sandboxed execution),
  `shell` (the `run` pipeline with a shell payload — `ShellArgs`
  mirrors `RunArgs`' flags, `command` optional, defaulting to
  `$SHELL`/`/bin/sh`; `to_run_args()` converts to the shared
  pipeline's argument type),
  `wayland` (tag-and-park or `--proxy`, incl. `--tagged-socket`,
  `--allow-globals`, `--clipboard-policy`, `--copy-out-gate`,
  `--broker-socket`,
  `--notify-copy-out`), `broker` (`--listen`/`--socket-activation`,
  `--auto-decide`, `--broker-timeout-millis`), `decide` (`--decision`,
  `--prompt`), `arm` (`--in` (6.5.8, via the broker; the default) XOR
  `--out` (6.5.9, the target relay's per-instance arm socket),
  `--focus` XOR `--app-id`/`--instance-id`, `--selection`,
  `--mime`, `--ttl-millis`, `--broker-socket`), `dbus-proxy`
  (`--app-id`, `--instance-id`,
  `--bus-address`, `--socket-name`,
  `--see`/`--talk`/`--own`/`--call`/`--broadcast`, `--proxy-bin`),
  `keyring` (`--app-id`, `--instance-id`, `--bus-socket`,
  `--desktop-keyring`, `--passphrase-file`, `--secret-tool-bin`,
  `--keyring-bin`, `--bus-bin`, `--print-address`),
  `xwayland` (`--app-id`, `--instance-id`, `--display` (default 97),
  `--socket-name`, `--auth-name`, `--wayland-display`, `--xwayland-bin`,
  `--rootless` (default true — there is no `--no-rootless` flag),
  `ps` (`--all` — show the stale dirs of dead runs/sidecars too; the
  default view is running instances only);
  cross-field checks live in `validate()`
- `src/lib.rs` — library modules used by the binary:
  - `proxy/` — the `--proxy` relay: wire parser, object bookkeeping
    (convention-adaptive ID layout), interface tables (generated),
    global allowlist policy, the selection receive-gate (detects app
    writes/clears via `ClipboardGate::set_selection` and rate-limits the
    copy-out notification), the copy-out gate (6.5.9, `copy_out_gate.rs`:
    `CopyOutGate` —
    the app's `set_selection` is held per selection, audited
    `gate=held`, replaced/expired (source or device destroy, a clear,
    the 30 s TTL; the release re-checks the device object against the
    connection's tables before replaying), and
    released on a poke over the per-relay release socketpair — the
    event loop serves the per-instance arm socket
    (`$XDG_RUNTIME_DIR/apse/arm-<app>-<inst>.sock`, parent level of
    the instance dir, so the app cannot self-arm) and pokes the
    holding relay through the selection-keyed `ReleaseMap`), the
    broker client, `audit.rs` (one size-only
    `key=value` record per `set`/`read`/`clear`/`serve` under the
    `audit` log target — the app-controlled `mime` percent-escaped so
    it cannot forge fields or records, #5), and the signalfd loop
    (`signals.rs`: `run_signal_loop`/`re_exec`; SIGHUP → rebuild)
  - `broker.rs` — the broker daemon: N-D-JSON, one consent
    `clipboard-read` request/response *and* one one-way
    `clipboard-write` notification *and* one one-shot `clipboard-arm`
    pre-authorization per connection (decision #53); the wire grammar
    — including the 6.5.9 `clipboard-arm-release` request/ack, which
    the relay's event loop serves over its per-instance arm socket
    rather than this daemon — lives in `src/protocol.rs` (task 9.3);
    the daemon keeps the core + loop. In interactive mode a session
    decision socket (`decision.sock`, bound once for the life of the
    session) carries `decide`'s list/decide requests over a poll(2)
    main loop
  - `protocol.rs` — the N-D-JSON consent wire protocol (task 9.3):
    the message structs (`clipboard-read`/`clipboard-write`/
    `clipboard-arm` + the arm-release request/ack + the decision-
    socket grammar), the versioned codec (every decoder runs the
    `v`/`kind` envelope check), and the roundtrip tests; shared by
    the relay's broker client, the broker daemon, the `decide`/`arm`
    CLI, and the relay's arm-socket handler
  - `sidecar.rs` — the helpers the `dbus-proxy` + `xwayland` sidecars
    share (task 9.1): the instance-naming trio, `validate_id`, the
    signal → action map, `terminate_child` (TERM → 2 s → KILL), and
    the lifetime socketpair (`fds::create_socketpair` + the child-end
    CLOEXEC clear). The `poll(signalfd, pidfd)` loops stay in each
    satellite — their readiness gates genuinely differ
  - `focus.rs` — the `apse arm --focus` target resolution: a dual-dialect
    i3-IPC client (sway: 6-byte magic + u32 length + u32 type; classic:
    u32 magic + u32 length + u16 type + u16 zero — 12-byte header) that
    reads the GET_TREE reply by
    its declared length (sway keeps the connection open — a
    `read_to_end` blocks until the read timeout, LESSONS #94) and maps
    the focused window's node/pid to an apse instance via the window
    pid's in-sandbox `XDG_RUNTIME_DIR` (`/proc/<pid>/environ`, with a
    `/proc/net/unix` socket-inode fallback; refusing to guess when it
    isn't an apse process, decision #53). An `--app-id`/`--instance-id`
    pair in the ancestor chain counts only from a **trusted** link —
    running this binary from outside the target's pid namespaces
    (sweep-B #4: argv/environ are the app's to forge)
  - `dbus_proxy.rs` — the Phase-7.2 D-Bus sidecar: owns an
    `xdg-dbus-proxy` child (signalfd + pidfd `poll(2)` loop; stops it on
    TERM/INT/HUP); the child's lifetime is a private socketpair handed
    over as `--fd=3` (**non**-CLOEXEC — `execve` closes CLOEXEC fds), so
    even a SIGKILL'd sidecar tears the proxy down (decision #36);
    sync-byte readiness gate — `fds::poll_readable_until_stop`,
    bounded and stop-wakeable (sweep-B #17, LESSONS #134); public
    `bus.sock` in the per-instance runtime dir, owner-only
- `mcs.rs` — per-instance MCS categories (phase 8.2, confined mode
  only): one **category pair** `s0:c{app},c{512+instance}` of the
  user's `s0-s0:c0.c1023` range per (app-id, instance-id) — a coupled
  two-half pair over a deterministic `foldhash` (decision #68 task
  13.1 replaced the hand-rolled FNV-1a; the low half is the app
  dimension, the high half the whole tuple, so the instance dimension
  stays alive even at a shared static default instance-id); the
  one-time self-narrowing re-exec (`self_reexec_with_category`,
  loop-guarded by range equality, degrading to no-MCS on a failed
  exec-context write), the `setexecfilecon` carry-over into the
  app/`xserver_t` execs (`set_exec_context`), the range-preserving
  re-exec (`preserve_range`, which skips a pending explicit exec
  context so the narrowing is never clobbered), and the **run-time
  collision backstop** (`check_no_live_pair_collision` + `parse_pair`,
  task 13.6: before narrowing, refuse if another *live* instance holds
  the same pair — the `apse ps` liveness rule; best-effort, an
  unreadable apse dir skips the check). No-op when the current label
  is not `apse_t`
- `src/sockets.rs` — the shared Unix-socket bind skeleton: the
  liveness probe (a path a *live* process serves is refused —
  decision #40's probe, decision #50 for X — a stale socket is
  removed) and the owner-only (0600) listener bind, used by the
  tagged socket, the proxy's arm socket, the broker's two sockets,
  and the X socket (the D-Bus bus socket gets the probe; the
  `xdg-dbus-proxy` child binds it)
- `src/fds.rs` — the shared raw-fd plumbing the proxy relay, the run
  pipeline, and the phase-7.2/7.3 satellites all use: `signal_mask`
  (SigSet::all minus the seven kernel fatal faults — built from
  sigfillset, **not** by iterating the `Signal` enum, which stops at
  31 and would leave the real-time range at its default-terminate
  disposition), `setup_signalfd` (block that mask on the calling
  thread, then a `CLOEXEC` signalfd), `pidfd_open` (raw syscall; the
  explicit zero `flags` argument is required — the kernel rejects
  unknown flags — and a `cloexec` parameter: `true` for the
  satellites, whose pidfd stays in the sidecar's fd table, `false`
  for the sandbox pipeline, where A opens it only for the
  `pidfd_getfd` and closes it), and `create_socketpair` (an
  `AF_UNIX` `SOCK_STREAM` pair, both ends `CLOEXEC` — the
  satellites clear the child's end, since the handoff contract
  needs a non-CLOEXEC fd)
- `xwayland.rs` — the Phase-7.3 Xwayland satellite: owns an `Xwayland`
  child (same signalfd + pidfd `poll(2)` shape; TERM→2s→KILL teardown);
  the sidecar creates, binds **and listens** the X socket (the spawner
  must `listen` — Xwayland's `-listenfd` path adopts the fd as-is) and
  hands it over as `-listenfd` (non-CLOEXEC); a socketpair as
  `-displayfd` is the readiness gate (display number cross-checked
  against `--display`; `fds::poll_readable_until_stop`, bounded and
  stop-wakeable — sweep-B #17, LESSONS #134); the X socket and MIT
  auth file live in the
  instance dir's `x/` subdir (decision #47 — `apse_xsocket_t` in
  confined mode; the socket file itself stays `apse_t` via the kernel's
  `selinux_sock_graft`); `-auth` (MIT cookie), `-nolisten tcp`,
  `-rootless` by default. The lifetime backstop for a SIGKILL'd
  satellite is `PR_SET_PDEATHSIG` (set in `pre_exec`, re-armed in the
  child by the shared `pdeathsig` shim — the SELinux transition into
  `xserver_t` clears it on exec; decision #37, LESSONS #19-20)
- `pdeathsig.rs` — the `PR_SET_PDEATHSIG` lifetime backstop shared by
  the run pipeline (decision #42) and the `xwayland` satellite (decision
  #37): `set`/`get` (7.2.11 semantics: `fork` *resets* the value to 0 —
  it is not inherited, so every cascade link arms itself after its own
  fork; `execve` clears it **unconditionally on any SELinux SID change**
  (`selinux_bprm_committing_creds`, `security/selinux/hooks.c:2545`,
  commit `4ac212ad4e8f`) — the confined exec — and via the legacy paths
  (`bprm->secureexec`: setuid/setgid/caps or a *denied* `noatsecure`;
  `commit_creds` on an actual credential change); `PR_GET_PDEATHSIG`
  writes the value to the `arg2` pointer) and `ensure_shim` (the
  `LD_PRELOAD` `.so` whose constructor re-arms the signal after an exec
  — a **build-time artifact**, decision #69: `build.rs` compiles it from
  `shim/pdeathsig-restore.c` at apse's build time and the bytes are
  embedded with `include_bytes!`, so a run never invokes a compiler and
  a cc-less host (a stock Fedora Sway Atomic desktop) still gets the
  belt. `ensure_shim` writes the embedded bytes into
  `$XDG_RUNTIME_DIR/apse/` — the **parent** of the instance dirs, the
  arm-socket location class, unreachable by the sandbox — **never
  reusing** an existing file, via a temp name + `rename(2)` for atomic
  publish (the S1 shim-plant fix); in confined mode it relabels the
  `.so` to the module's `apse_shim_t` — a 7.2 `PROT_EXEC` mapping needs
  `file:execute`, which the confined consumers hold only on that type,
  LESSONS #41 — and the xattr paths go over as `CString` (LESSONS #43).
  The rootfs build copies the host file into the `/var/tmp` scratch and
  relabels the copy to `apse_shim_t` (the bind shares the copy's inode,
  so that is the label the sandbox's loader sees), then binds it into
  the sandbox at a dedicated read-only path
  `/run/apse-shim/pdeathsig-restore-<sig>.so` (outside the
  RW-granted instance dir; Landlock `Read`-only grant — the second
  layer behind the module's no-write grant on `apse_shim_t`); the file
  is signal-suffixed, `pdeathsig-restore-<sig>.so`, so `SIGUSR1` (the
  run pipeline) and `SIGTERM` (the satellite) don't collide)
- `src/wayland/` — the tagged Wayland socket for the `run` pipeline:
  `listener` (socket activation / `--listen`), `roundtrip` (bounded
  sync), `context` (the `wp_security_context_v1` exchange)
- `src/sandbox/` — the in-process sandbox: `userns`, `namespaces`
  (mount/pid/cgroup/ipc/uts/net), `mounts` (private rootfs builder;
  the **split root swap** — `pivot_root` in A, fresh procfs +
  `umount2(MNT_DETACH)` of the old root in B, S17;
  the user-fonts **write-immune overlay** at `/run/host/user-fonts`
  + the generated `$XDG_CONFIG_HOME/fontconfig/fonts.conf` —
  decision #60: the upperdir/workdir live in the scratch, so the
  app's writes never reach the host's fonts dir; the hook lands in
  the app's private config dir (the stock `conf.d/50-user.conf`
  includes it via `prefix="xdg"` — no `/etc` interaction, which the
  host's root-owned `/etc` makes impossible for a user-uid build);
  no fontconfig cache sharing — the cache stays in the private
  `$XDG_CACHE_HOME`), and the `app_dir` **rename bind** (decision
  #63: a standalone app dir bound read-only at the conventional
  `/opt/apse/<app-id>`; `host_trees` skips the host's `/opt` bind so
  the skeleton stays writable for the target),
  `vulkan` (the `--vulkan` ICD/layer wiring — decision #56: the
  host-side scan of `/usr/share/vulkan/icd.d` that produces the
  app's explicit `VK_ICD_FILENAMES`/`VK_LAYER_PATH`, each manifest's
  `library_path` validated inside the mirrored `/usr`),
  `policy` (the nono `CapabilitySet` + three-stage apply, #27),
  `supervise` (notify-fd handoff, app-pid report, verdict pipe, the
  S-side supervisor loop, #23/#25/#26; every verdict built from a
  `/proc/<pid>/mem` read goes through `verdict_valid` (nono's
  `notif_id_valid`) first — a dropped notification is skipped, a
  failed check fails closed, sweep-B #7; `recv_fd` receives with
  `MSG_CMSG_CLOEXEC`; pathname AF_UNIX ops fall back
  to the **fs grants** — `socket_op_allowed`, decision #59a: a socket
  inside a `ReadWrite` grant is the app's own, so bind/connect/send on
  it are allowed; without this every `bind(2)` was denied everywhere),
  `mod` (S→A→B pipeline,
  `run_sandboxed`, the S-side signal forwarder / `terminate_app`, the
  `waitpid_retry` + `AppKillGuard` orphan backstop, #41, the
  supervisor/forwarder threads `stop`+`join` on *every* reap path —
  including the error ones, sweep-B #18 — the
  decision-#42 `PR_SET_PDEATHSIG` cascade — A sets `SIGUSR1` after the
  first fork and installs its handler after the second (B does not
  inherit it); the handler only sets a flag, and the delivery's `EINTR`
  makes `waitpid_retry` escape so A kills B and exits 137; B re-arms its
  own link pre-exec and, in confined mode, an `LD_PRELOAD` shim re-arms
  it across the exec (see `pdeathsig.rs`); B also `chdir`s to the app's
  home before the exec (#43: the private per-app home is the only mode
  since #44) — the inherited CWD is the host's launch dir, which the
  build replaces, and fork+`chdir(cwd)`+exec apps (foot's `slave_spawn`)
  would otherwise die on the vanished path; the state tree itself is
  **per-(app, instance)** since decision #68 task 13.3 —
  `app_state_dir` is `$XDG_STATE_HOME/apse/<app>-<instance>` (the same
  `cgroup_name_for` form as the runtime dir), and `prepare_app_state`
  relabels *this instance's* tree to `apse_state_t` at the instance's
  MCS pair (`relabel_instance_state_tree`, task 13.4; fail-open — a
  failed relabel leaves it at `s0`, logged) — sd-notify, #33)
- `src/profile/` — per-app TOML profiles (`gpu`, `ro_binds`, `rw_binds`,
  `app_dir` (decision #63 — a standalone app dir rename-bound at
  `/opt/apse/<app-id>`), `env` (the app's **whole** environment —
  `exec_app` `env_clear`s and `app_env` builds a curated allow-list
  base from the session env, layers `env` on top, then the apse-set
  vars; `inherit_env` (default `true`) opts the base out — security
  review S5), …; `deny_unknown_fields`; the app's
  home is always the private per-(app, instance) tree — #43/#44,
  #68) — plus the
  optional **global** `~/.config/apse/config.toml` (`Config`, decision
  #64: the `app_dir_tiers` discovery list) and `resolve_app_dir` (the
  app-dir resolution: explicit `app_dir`, else the first tier with
  `<app-id>`, tilde-expanded)
- `src/systemd.rs` — the transient session-bus scope (phase 6.1, #35)
- `src/ps.rs` — the `ps` subcommand's listing (phase 11, decision
  #58): one row per per-instance runtime dir under
  `$XDG_RUNTIME_DIR/apse/`, probed with decision #40's own liveness
  rule (accepted → live, `ECONNREFUSED` → stale, anything else →
  `unknown`; the probe recurses one level into subdirs so a
  sidecar's nested socket — e.g. `x/` — is found, and a `read_dir`
  failure degrades just that row to `probe_failed` instead of
  aborting the listing — sweep-B #16), the STATE/NAME/ROLES/MODIFIED
  table, and the
  `wayland-1` / `arm-<name>.sock` / `other` role split
- `src/keyring.rs` — the task-6.6 private-bus + Secret Service
  sidecar: `dbus-daemon --session --address=… --print-address=1
  --nofork --nopidfile` in the instance dir (`bus-priv.sock`, 0600) +
  `gnome-keyring-daemon --components=secrets --unlock` on it
  (passphrase fed on stdin from the host desktop keyring via
  `secret-tool` or a 0600 file — the **default** file is auto-created
  on first run (32 random bytes hex, atomic via a `<path>.tmp` that is
  self-healed on entry and unlinked on any failure, 0600; an explicit
  `--passphrase-file` that is missing stays an error); the passphrase
  is carried as a `SecretString` (zeroize's `ZeroizeOnDrop`; no
  Debug/Display/Deref) so it zeroizes on drop; never derived,
  never entering the sandbox; the daemon has no `--dir` — it is steered by
  `XDG_DATA_HOME`, and the keyring store lives in a dedicated
  `$XDG_DATA_HOME/apse-keyring/<app>` tree, **not** the per-instance
  state tree the sandbox binds). signalfd + pidfd poll loop; `pre_exec`
  resets the signal mask and arms `PR_SET_PDEATHSIG` (LESSONS #109).
  `run --keyring` points the app's `DBUS_SESSION_BUS_ADDRESS` at the
  instance-dir socket. The micro-sandbox half (`src/sandbox/keyringd.rs`,
  docs/keyring-sandbox-plan.md): the two daemons run in a forked
  A/B-split micro-sandbox (namespace set + whitelist rootfs +
  Landlock-only floor); each daemon is a **manual fork whose child
  writes its own `/proc/self/attr/exec` and applies its own floor
  before exec** — `apse_busd_t` for `dbus-daemon`, `apse_keyringd_t`
  for `gnome-keyring-daemon` (a socket object carries its creator's
  label, so the app's connect is checked against the bus domain —
  LESSONS #120); B stays un-floor'd PID 1, just the supervisor
- `src/testutil.rs` — shared `#[cfg(test)]` helpers (env locking,
  TmpDir, the LISTEN-FD / sandbox locks)
- `tests/proxy_integration.rs` — three-party integration tests (fake
  compositor, real wayland-client, the relay): pass-through, allowlist,
  clipboard (incl. the selection-audit records), primary selection,
  broker consent, copy-out notification, the paste arm (the
  arm→ack handshake plus the `gate=armed` audit record for the read it
  covers), and the copy-out gate (6.5.9: the hold — the compositor
  never sees the set; the release over the per-instance arm socket and
  the echo the app reads back end to end; the source-destroy expiry;
  an arm with nothing pending; a replaced copy keeping only the
  latest; two relays isolated through the release map)
- `tests/broker_integration.rs` — end-to-end tests of the broker daemon
  as a subprocess: multiple pending prompts on the session decision
  socket (list/resolve by id, timeout, refused decides), and the
  paste-arm handshake (arm request → one-shot ack, the TTL/mime/selection
  sweeps, and the `--auto-decide` refusal)
- `tests/ps_collision.rs` — the task-11.2 regression test: a *live*
  socket makes `prepare_bind_path` refuse with `AddrInUse`, and the
  message must carry both pointers (`--instance-id <name>` and
  `apse ps`)
- `tests/phase0_interface_tables.rs` — checks the generated
  interface/wlr tables against the protocol XMLs
- `tests/sandbox_integration.rs` — the phase-8.4 suite: the built `apse
  run` binary spawned as a subprocess with a python3 probe; asserts
  identity (uid map, PID 1, cgroup ns, hostname), the whitelist
  rootfs, the landlock floor, the network modes, the tagged socket,
  and the lifecycle (sd-notify, TERM→KILL escalation)
- `tests/chain_sandboxed.rs` — the 6.5.9 full-chain integration test:
  two sandboxed instances through gate relays and a shared fake
  compositor — source `--out` → destination `--in` end to end, while a
  third instance's read of the same selection still prompts (the
  cross-instance auto-suckup stays closed)
- `protocols/` — the protocol XMLs (source of `wlr_tables.rs` and the
  interface-table generator)
- `scripts/gen_interface_table.py` — generates `src/proxy/interfaces.rs`
  (the name → `&'static Interface` lookup table) from the protocol XMLs.
  `src/proxy/wlr_tables.rs` is a checked-in
  `wayland_scanner::generate_interfaces!` table over `protocols/*.xml`
  that expands at compile time. **Do not hand-edit either file** (CI
  regenerates and diffs them). `scripts/bake_header.py` re-bakes the
  header SVG lettering (one `<path>` per glyph, cubic-only —
  `all_cubic=True`, LESSONS #50) from Open Sans; it is deterministic (a
  re-run is byte-identical) and preserves the logo mark group verbatim.
  `scripts/verify_header.py` checks the result without eyeballing: a
  nesting-aware contour winding check plus a per-group pixel comparison
  of the RSVG render against FreeType at the baker's exact geometry
  (tolerances calibrated against the `all_cubic=False` failure).
  `scripts/check_doc_refs.py` checks the docs' references against the
  repo (cited commit hashes exist, anchored repo paths exist,
  `LESSONS #N` references resolve) — a manual tool, *not* a CI step
  (CI's shallow clone has no history for the hash check); external
  commits and justified false positives go in the script's lists.
  `scripts/diag_vulkan.sh` / `scripts/diag_gpu_ioctl.sh` are the
  in-sandbox GPU diagnostics (run with `apse run --gpu --vulkan
  --debug`): the first probes RADV's device-access legs (card node,
  DRM ioctls, /sys correlation), the second isolates whether the
  failure is the device's ioctl path or RADV's init.
- `.github/workflows/ci.yml` — the full CI gate, run on pushes to `main`
  (plus manual `workflow_dispatch`; single-developer repo, so `main` is
  the merge point and the gate for it): compile + the two table sync-checks (`wlr_tables.rs` is
  rebuilt by the compiler from the vendored protocol XMLs,
  `interfaces.rs` is diffed against the generator output), `rustfmt`,
  `clippy` (deny warnings), `actionlint` (version-pinned
  `go install`, config auto-detected), `cargo-deny`
  (`deny.toml`: license allow-list, RUSTSEC advisories, version bans,
  sources), and the full test suite, run single-threaded — all on the
  `rust-toolchain.toml`-pinned toolchain
  (the pin is what keeps rustfmt/clippy identical across machines,
  LESSONS #102). It runs on `ubuntu-latest` (Ubuntu 26.04), a headless
  runner: the workflow first disables Ubuntu's default AppArmor
  unprivileged-userns restriction so the sandbox tests can map their
  uid/gid, and the header comment is the authoritative explanation of
  that and of the runner quirks the test suite's skip-guards absorb (see
  the "CI runner" Facts note).
- `.github/workflows/release.yml` — the release workflow, run on `v*`
  tag push only: the build job runs on a **native** x86-64 runner
  (`ubuntu-26.04`) — no QEMU, no cross toolchain; the binary links no
  system library, the wayland crates dlopen at runtime, so the runner
  needs only its default C compiler. It builds
  `cargo build --release --locked` with the toolchain pinned by
  `rust-toolchain.toml` (no third-party action — rustup installs the
  pin + rustfmt/clippy); the `rust-version` in `Cargo.toml` (the Rust
  analogue of flue's go.mod `go` directive) is the floor, enforced by
  the build job (which also records the rustup/rustc/cargo versions
  in the log), strips the binary into
  `apse_<version>_linux_<arch>`, smoke-tests it (`--help` — the runner
  is native for that arch), SLSA-attests the binary into GitHub's
  attestation store (`actions/attest`, no predicate — the SLSA v1
  provenance comes from the workflow's OIDC claims), and uploads the
  artifact. The release job then downloads it, workspace-scans the
  checkout for the SPDX SBOM (`anchore/sbom-action`/syft, the
  `rust-cargo-lock` cataloger reads `Cargo.lock`), attests the SBOM
  with the release binary as a second subject (`actions/attest`
  `sbom-path` + `subject-path` — the SBOM↔binary link), Sigstore-
  keyless-signs the binary **and `SHA256SUMS`** (`cosign
  sign-blob`; the `.sigstore.json` bundles — signature, certificate,
  Rekor entry — are release assets), **verifies every signature it
  just made** before publishing (a broken signing setup fails the run,
  not a consumer), writes `SHA256SUMS` (covering the bundles and the
  SBOM), and publishes the GitHub Release with the annotated tag's
  message as the body (falling back to GitHub's auto-notes for a
  lightweight tag). Runners and every
  action are pinned (SHA-pinned, `persist-credentials: false`) for a
  reproducible, auditable release — see the file header for the
  rationale. The build job is a one-entry matrix (amd64 only) on
  purpose: arm64 was removed for now (ARM64 runner capacity is not
  guaranteed for every org) and a second `include` entry re-adds it.
  Adapted from flue's `release.yaml` (a Go/image workflow); the
  signing/provenance pattern (cosign bundles in the release, SLSA
  attestation in the store) follows it.
- `.github/actionlint.yaml` — the actionlint config (CI runs it — the
  "Actionlint" step in `ci.yml`): declares `ubuntu-26.04` as a known
  runner label, since the actionlint release in use predates the
  2026-10-19 `ubuntu-latest` migration and its built-in label table
  does not list it
- `systemd/user/` — the apse-broker socket+service units: the only units
  in the repo. Per-app proxies are documented manual runs (the README),
  and the phase-7.2/7.3 `dbus-proxy`/`xwayland` sidecars would land here
- `selinux/` — the confined-mode SELinux module: `apse.cil` (the single
  source of truth and install artifact — `apse_t`, `apse_app_t`,
  `apse_shim_t`, the `xserver_t` fix, the per-instance MCS categories,
  `;` line comments) and `README.md` (the design: what the MCS actually
  isolates, the enforcing-mode tuning history)
- `build.rs` — the build script: compiles the `pdeathsig` restore shim
  (decision #69) from `shim/pdeathsig-restore.c` into `OUT_DIR`
  (`shim-<sig>.so`, one per signal — SIGUSR1, SIGTERM), embedded by
  `src/pdeathsig.rs` with `include_bytes!`. A build host without a C
  compiler degrades to empty stubs (the documented pre-exec-belt-only
  fallback), never a build failure. No `.so` is committed — the source
  is the artifact's single source of truth.
- `shim/pdeathsig-restore.c` — the pdeathsig shim's C source (decision
  #69): a five-line `prctl(PR_SET_PDEATHSIG, @SIGNAL@)` constructor,
  compiled to an `LD_PRELOAD` `.so` at apse's build time. `@SIGNAL@` is
  the one build-time substitution (the signal number — the only
  system-specific value; everything else is glibc-ABI-stable).
- `PLAN.md` — rework plan: architecture, decisions log, phase/task list
- `LESSONS.md` — a short, living record of hard-won lessons from past
  work; add a line whenever a change teaches something durable, and
  promote long entries to `docs/postmortems/`
- `docs/postmortems/` — full write-ups of significant bugs/fixes (one
  per incident), referenced from `LESSONS.md`; currently the
  fd-misrouting post-mortem
- `docs/verifying.md` — the consumer-side verification recipes for
  release assets (cosign verify-blob with the pinned identity/issuer,
  SHA256SUMS, `gh attestation verify` for the SLSA provenance and the
  SBOM attestation); the release workflow's header points here
- `docs/apparmor.md` — design sketch for an AppArmor confinement layer
  (the no-SELinux analogue of `selinux/`): parked future item; the
  unconfined baseline already works on AppArmor machines (CI's ubuntu
  runner is one), so this is the second layer only — three path-based
  profiles, a `change_profile` exec-transition backend, no MCS
  equivalent; the open question (does a `change_profile` exec clear
  `PR_SET_PDEATHSIG`?) is in §2.2
- `examples/apps/` — example profiles for the discovery convention
  (decision #64): `firefox.toml`, `discord.toml` (the standalone-binary
  shape), `chrome.toml` (a downloaded Chromium build — the 2026-12-18
  field-run shape)
- `assets/` — logos/headers. The header SVG lettering (wordmark and
  tagline) is baked from Open Sans (Bold / Regular) — one `<path>` per
  glyph, no `<text>` anywhere — so regenerate it with
  `scripts/bake_header.py` rather than hand-editing glyph paths
  (`scripts/verify_header.py` checks the result; the `wlsctx`→`apse`
  rename missed exactly this (fixed in `af21ab6`); LESSONS.md #49/#50)

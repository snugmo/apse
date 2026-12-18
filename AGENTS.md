# AGENTS.md

apse: runs GUI apps (JetBrains IDEs, Librewolf) in an unprivileged
**in-process sandbox** (namespaces, private rootfs, landlock+seccomp via
`nono`) on a wlroots Wayland desktop (sway, Fedora) with native Wayland
+ GPU rendering. The Rust binary `apse` is a subcommand CLI: `run`
creates the sandbox and tags the app's Wayland socket with the
`wp_security_context_v1` protocol so the compositor identifies sandboxed
clients; `wayland` is the original tag-and-park mode, which with
`--proxy` additionally runs a transparent protocol relay (an optional
global allowlist, a clipboard/primary-selection receive-gate, a
selection audit log) and, with `--broker-socket`, a host-side broker
(`broker`) that serves a consent prompt (dropped *reads*), a
one-shot paste-arm pre-authorization (`clipboard-arm`, decision
#53), and a fire-and-forget copy-out notification (app *writes*,
`--notify-copy-out`); `decide` lists/resolves the broker's pending
prompts; `arm` pre-authorizes the next matching clipboard read into the
focused (or named) instance, so a paste goes through without a prompt
(`--in`, decision #53), or releases that instance's held copy-out on
the relay's per-instance arm socket (`--out`, the 6.5.9 copy-out
gate); `dbus-proxy` and `xwayland` run the phase-7.2/7.3 sidecars (the
`xdg-dbus-proxy` child, the rootless `Xwayland` satellite); `ps` lists
the running instances (phase 11, decision #58). **PLAN.md is
the authoritative plan and decisions log — read it before non-trivial
changes. LESSONS.md is a short, living record of hard-won lessons — skim
it before non-trivial changes (the full write-ups live in
`docs/postmortems/`). README.md is the architecture/threat-model doc
(rewritten for the in-process world in phase 8.1).**

## Layout

- `src/main.rs` — binary entry: logging, CLI parse, subcommand dispatch
  (`run`/`wayland`/`broker`/`decide`/`arm`/`dbus-proxy`/`keyring`/`xwayland`/`ps`). SIGHUP
  semantics are mode-dependent: `run` terminates the app and exits 129
  (decision
  #33); the `wayland` modes rebuild (in-place re-exec in `--listen`
  mode, clean exit for a systemd restart when socket-activated)
- `src/cli.rs` — clap subcommand tree: `run` (sandboxed execution),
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
    `gate=held`, replaced/expired (source destroy, 30 s TTL), and
    released on a poke over the per-relay release socketpair — the
    event loop serves the per-instance arm socket
    (`$XDG_RUNTIME_DIR/apse/arm-<app>-<inst>.sock`, parent level of
    the instance dir, so the app cannot self-arm) and pokes the
    holding relay through the selection-keyed `ReleaseMap`), the
    broker client, `audit.rs` (one size-only
    `key=value` record per `set`/`read`/`clear`/`serve` under the
    `audit` log target), and the signalfd loop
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
    isn't an apse process, decision #53)
  - `dbus_proxy.rs` — the Phase-7.2 D-Bus sidecar: owns an
    `xdg-dbus-proxy` child (signalfd + pidfd `poll(2)` loop; stops it on
    TERM/INT/HUP); the child's lifetime is a private socketpair handed
    over as `--fd=3` (**non**-CLOEXEC — `execve` closes CLOEXEC fds), so
    even a SIGKILL'd sidecar tears the proxy down (decision #36);
    sync-byte readiness gate; public `bus.sock` in the per-instance
    runtime dir, owner-only
- `mcs.rs` — per-instance MCS categories (phase 8.2, confined mode
  only): one category `cN` of the user's `s0-s0:c0.c1023` range per
  (app-id, instance-id) via a stable FNV-1a hash; the one-time
  self-narrowing re-exec (`self_reexec_with_category`, loop-guarded by
  range equality, degrading to no-MCS on a failed exec-context write),
  the `setexecfilecon` carry-over into the app/`xserver_t` execs
  (`set_exec_context`), and the range-preserving re-exec
  (`preserve_range`, which skips a pending explicit exec context so the
  narrowing is never clobbered). No-op when the current label is not
  `apse_t`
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
  against `--display`); the X socket and MIT auth file live in the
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
  on-demand-compiled `LD_PRELOAD` `.so` whose constructor re-arms the
  signal after an exec; in confined mode it also relabels the `.so` to
  the module's `apse_shim_t` — a 7.2 `PROT_EXEC` mapping needs
  `file:execute`, which the confined consumers hold only on that type,
  LESSONS #41 — and runs the `cc` under a *pinned* exec context, so the
  vforked compiler stays `apse_t` instead of the module's
  `typetransition` dragging it into `apse_app_t`, LESSONS #42; the xattr
  paths go over as `CString` — a raw Rust byte buffer is not
  NUL-terminated and the kernel reads past it (LESSONS #43); the file is
  signal-suffixed, `pdeathsig-restore-<sig>.so`, so `SIGUSR1` (the run
  pipeline) and `SIGTERM` (the satellite) don't collide in the shared
  per-instance runtime dir)
- `src/wayland/` — the tagged Wayland socket for the `run` pipeline:
  `listener` (socket activation / `--listen`), `roundtrip` (bounded
  sync), `context` (the `wp_security_context_v1` exchange)
- `src/sandbox/` — the in-process sandbox: `userns`, `namespaces`
  (mount/pid/cgroup/ipc/uts/net), `mounts` (private rootfs builder;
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
  S-side supervisor loop, #23/#25/#26; pathname AF_UNIX ops fall back
  to the **fs grants** — `socket_op_allowed`, decision #59a: a socket
  inside a `ReadWrite` grant is the app's own, so bind/connect/send on
  it are allowed; without this every `bind(2)` was denied everywhere),
  `mod` (S→A→B pipeline,
  `run_sandboxed`, the S-side signal forwarder / `terminate_app`, the
  `waitpid_retry` + `AppKillGuard` orphan backstop, #41, the
  decision-#42 `PR_SET_PDEATHSIG` cascade — A sets `SIGUSR1` after the
  first fork and installs its handler after the second (B does not
  inherit it); the handler only sets a flag, and the delivery's `EINTR`
  makes `waitpid_retry` escape so A kills B and exits 137; B re-arms its
  own link pre-exec and, in confined mode, an `LD_PRELOAD` shim re-arms
  it across the exec (see `pdeathsig.rs`); B also `chdir`s to the app's
  home before the exec (#43: the private per-app home is the only mode
  since #44) — the inherited CWD is the host's launch dir, which the
  build replaces, and fork+`chdir(cwd)`+exec apps (foot's `slave_spawn`)
  would otherwise die on the vanished path — sd-notify, #33)
- `src/profile/` — per-app TOML profiles (`gpu`, `ro_binds`, `rw_binds`,
  `app_dir` (decision #63 — a standalone app dir rename-bound at
  `/opt/apse/<app-id>`), `env`, …; `deny_unknown_fields`; the app's
  home is always the private per-app tree — #43/#44) — plus the
  optional **global** `~/.config/apse/config.toml` (`Config`, decision
  #64: the `app_dir_tiers` discovery list) and `resolve_app_dir` (the
  app-dir resolution: explicit `app_dir`, else the first tier with
  `<app-id>`, tilde-expanded)
- `src/systemd.rs` — the transient session-bus scope (phase 6.1, #35)
- `src/ps.rs` — the `ps` subcommand's listing (phase 11, decision
  #58): one row per per-instance runtime dir under
  `$XDG_RUNTIME_DIR/apse/`, probed with decision #40's own liveness
  rule (accepted → live, `ECONNREFUSED` → stale, anything else →
  `unknown`), the STATE/NAME/ROLES/MODIFIED table, and the
  `wayland-1` / `arm-<name>.sock` / `other` role split
- `src/keyring.rs` — the task-6.6 private-bus + Secret Service
  sidecar: `dbus-daemon --session --address=… --print-address=1
  --nofork --nopidfile` in the instance dir (`bus-priv.sock`, 0600) +
  `gnome-keyring-daemon --components=secrets --unlock` on it
  (passphrase fed on stdin from the host desktop keyring via
  `secret-tool` or a 0600 file — the **default** file is auto-created
  on first run (32 random bytes hex, atomic, 0600; an explicit
  `--passphrase-file` that is missing stays an error); never derived,
  never entering the sandbox; the daemon has no `--dir` — it is steered by
  `XDG_DATA_HOME`, and the keyring store lives in a dedicated
  `$XDG_DATA_HOME/apse-keyring/<app>` tree, **not** the per-app state
  tree the sandbox binds). signalfd + pidfd poll loop; `pre_exec`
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
  the per-instance runtime dir and the per-app state tree to the side
  before the rebuild. The build ends with `chdir` + `chroot(".")` into
  the new root: every bind was resolved against the host root before
  the swap, and after it the scratch (and `/var`, `/boot`, `/srv`,
  `/media`, `/mnt`, `/root`, other users' homes) is unreachable by
  path — *that* is the isolation. B mounts the namespaced `/proc` over
  the plain skeleton dir (the rootless-container pattern). The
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
- **Per-instance MCS (phase 8.2, `src/mcs.rs`):** in confined mode
  (module installed + binary relabeled to `apse_exec_t`), each instance
  runs in its own category `cN` of the user's `s0-s0:c0.c1023` range (a
  stable hash of app-id+instance-id — the `run` pipeline and the
  standalone proxy/satellites agree by construction). Every apse process
  narrows to single-level `s0:cN` by a `apse_t` self-`dyntransition`
  re-exec **before** it creates or binds anything, so every forked child
  inherits `cN` (a process takes its creator's full range); B and the
  satellites carry it into their execs via setexecfilecon. The broker
  narrows to single-level `s0` (`mcs::self_reexec_to_s0`). The isolation
  is **process-level, not object-level** (LESSONS #29): a `cN` subject
  can signal/ptrace/transition only a *same-`cN`* process (a single
  category is incomparable with any other — *stronger* than podman's
  `cNNN,cMMM`), but objects created under the `s0` runtime parent take
  the parent's low level, so the instance dir and everything the app
  writes are reachable from every `cN` — file/dir separation comes from
  the namespaces + landlock rootfs, not SELinux. One known gap: this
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
- The signalfd loops (the proxy relay and the phase-7.2/7.3 satellites;
  the broker has none — it is a `poll(2)` main loop) block **every** signal except the
  seven kernel-generated fatal faults. The mask must be built from
  `SigSet::all()` (sigfillset, all 64 bits) minus those seven — never by
  iterating nix's `Signal` enum, which stops at 31 and would leave the
  real-time range (34-64) at its default-terminate disposition, letting
  a same-uid process kill apse with `kill -34` (the builder is
  `fds::signal_mask`, shared by every loop; the contract tests live
  in `src/fds.rs` and `src/proxy/signals.rs`).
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
  ran a real multi-process GUI app to a clean SIGTERM shutdown).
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
  daemon fires `notify-send` and closes with no reply). The write
  notification
  is fire-and-forget and fails open: the relay's `notify_write` uses a 2
  s deadline and never blocks or alters the write. The *user's* answer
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
  `4981768`, tested `84287fd` — remaining: live-desktop field
  verification and the confined-mode arm-socket labeling, cf. decision
  #48), 8.2 (the SELinux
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

## Commit conventions

- Small commits, one per meaningful change, committed as you go.
- Subject: `<emoji> <type>: <summary>` — a conventional type prefix
  (`feat:`, `fix:`, `chore:`, `docs:`, …) and a summary under 72 chars.
  The single emoji is chosen per change to capture what actually
  changed; there is no fixed set of allowed emojis.
- End the message with an `Assisted-by: <agent>:<model>` trailer (no
  "generated with" line).

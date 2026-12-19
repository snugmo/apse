# Keyring sandboxing — plan (implemented, 2026-12-16)

Status: **implemented** (`src/sandbox/keyringd.rs`, commit `46fe03f`;
the SELinux closure `apse_keyringd_t` in `8b34bbf`). The module
**installs on the enforcing box** (`semodule -i` succeeded 2026-12-16,
after the `machine_id_etc_t` → `machineid_t` repoint `dab72d2`).
The zero-AVC *run* is **done** (2026-12-17, commit `30c5819`: the
denial-driven closure loop — `setsid`/`dup2`/relabel/bus-path fixes
plus the daemon-domain CIL grants — took a live `apse run --keyring`
to zero AVCs across startup, runtime and teardown, field-verified
under enforcing). Decision recorded 2026-12-16
(revised twice the same day): the bus socket **stays in the instance
dir**, under a stable `<inst>/bus` subdir, and reaches both sandboxes
as a **directory bind** of that dir (§4). The first cut's *single-file*
bind was killed by field evidence (`dbus-daemon` **creates** the socket
at its `--address` path — unlink + rebind, replacing the inode — so a
file bound pre-fork is never seen by it and cannot be bound at all;
ENOENT on the enforcing box); the second cut's per-run scratch dir as
the bind source was killed by the restart-independence requirement (the
daemon and the app restart independently; a source that dies with the
daemon pins one inode — LESSONS #118). The stable shape: the sidecar's
`provision()` creates `<inst>/bus` (0700, run-surviving); the daemon
sandbox and the app's sandbox each bind it at the identical in-sandbox
path; `dbus-daemon` creates the socket inside it, and the churn is
invisible to both binds. gnome-keyring-daemon has no fd passing for
the bus (it connects by path from `DBUS_SESSION_BUS_ADDRESS`,
confirmed in `gkd-main.c` — no listen-fd, no socket activation; stdin
carries only the passphrase), so a path bind is the minimal mechanism.
Supersedes the "follow-up idea" note under PLAN.md 6.6 (the micro-sandbox
for the keyring daemon) and absorbs PLAN.md 6.6 item 5's still-open
SELinux treatment (the denial-driven loop's first harvest, 2026-12-16:
the `unconfined_dbusd_t` AVC wave from the Goose/Buzz field runs).

## 1. Why

Two converging reasons:

1. **The denial sweep's biggest missing piece.** The 2026-12-16 field runs
   (`apse run --wayland --gpu --debug --vulkan --keyring` with Goose and
   Buzz) produced the `unconfined_dbusd_t` AVC wave: the private bus
   daemon and the keyring daemon currently exec into
   `unconfined_dbusd_t` — a **stock base-policy type we do not define**.
   Every rule they need is therefore an allow rule to a non-apse type,
   which the project rule ("no allow rules to types we do not define")
   forbids. The fix is not more rules but **our own types** for the two
   daemons, with module→module rules only.
2. **Defense-in-depth for a compromised daemon.** `gnome-keyring-daemon`
   parses untrusted Secret Service traffic from the app (PLAN.md 6.6's
   follow-up idea). It runs **host-side, unconfined, with the user's full
   file access** today — a compromised daemon can read everything the
   user can read, including the *host's* `~/.local/share/keyrings` and
   the desktop session. Sandboxing it shrinks the blast radius to: the
   private bus socket, the keyring store, and nothing else.

## 2. Current shape (what changes vs. what stays)

Stays (all field-verified on the dev VM, 2026-12-14):

- The `apse keyring` sidecar's lifecycle: MCS narrowing → signalfd →
  `sockets::prepare_bind_path` → host-side passphrase resolution →
  `spawn_bus`/`spawn_keyring` → `poll(signalfd, bus pidfd, keyring
  pidfd)` with TERM→2 s→KILL teardown and the `PR_SET_PDEATHSIG`
  backstop — since 2026-12-19 the sidecar-death leg is decision #42's
  (sidecar arms `SIGUSR1` on A; A's handler sets a flag; on `EINTR`
  A explicitly `kill(B, SIGKILL)` — a `pdeathsig` cannot reach B,
  pid-ns init; decision #66, LESSONS #132).
- The per-instance private bus socket in the instance runtime dir
  (`bus-priv.sock`, 0600), the app's `DBUS_SESSION_BUS_ADDRESS`
  redirect, the `run --keyring` env wiring — all now under the
  instance dir's stable `bus/` subdir (§4, revised 2026-12-16).
- The keyring store at `$XDG_DATA_HOME/apse-keyring/<app>/` and its
  new `apse_keyring_t` label (committed `b17c991`): filetrans +
  sidecar relabel walk + filecon. **No `apse_app_t` rule** — that
  absence is the MAC-enforced "use but cannot extract" boundary.

Changes:

- The two daemons get **dedicated module types** (replacing the
  `unconfined_dbusd_t` exec-context carry-over in `src/keyring.rs`):
  - `apse_keyringd_t` — the domain for **both** children (the bus and
    the keyring daemon run in one micro-sandbox; see §3 for why one
    domain, not two).
  - The bus socket's file label: a named filetrans on the instance dir
    (`typetransition apse_t user_tmp_t sock_file "bus-priv.sock"
    apse_keyring_t`-adjacent — decided in §4, candidate: keep it on
    `user_tmp_t` with the connect landing on the existing
    `apse_app_t → apse_t` socket rules, or a dedicated
    `apse_bussock_t`; the denial sweep's `session_dbusd_tmp_t` rules
    suggest the socket currently carries the *desktop's* label from
    the session conf's `<listen>` stanza — **verify with
    `ls -lZ` on the dev VM before deciding**).
- The daemons run **inside a micro-sandbox**: their own mount ns with
  a minimal rootfs (the `dbus-daemon`/`gnome-keyring-daemon` binaries
  and their libs, `/dev/null`, `/dev/urandom`, a fresh `/tmp`), a
  fresh pid ns, and — the crux — **no network ns of their own is
  needed** (they talk to the app over the bus socket, which is bound
  into the rootfs as its directory's bind — §4's decision).

## 3. One domain or two?

> **Superseded 2026-12-16 (the `apse_busd_t` split):** the answer
> became **two** — `apse_busd_t` for `dbus-daemon`, `apse_keyringd_t`
> for `gnome-keyring-daemon`. The driver is the socket-object context:
> SELinux labels a socket object with its **creator's** label (not the
> filetrans label), so the app's `connectto` is checked against
> `apse_keyringd_t` — and the quick fix (`allow apse_app_t
> apse_keyringd_t connectto`) was rejected: the bus will grow
> portals/services, so it must not carry a `keyringd` label. See §7
> decision 6. The original argument below is kept for the record.

**One (`apse_keyringd_t`)**, for both children. Reasons:

- The bus daemon and the keyring daemon are a single trust unit: the
  keyring daemon is *only* reachable via the private bus, and the bus
  is *only* there to serve it. Splitting them buys nothing — a
  compromise of either compromises the pair.
- Two domains would double the transition rules (`apse_t → X` for each
  exec), the fd/socket rules, and the teardown signal rules, for no
  isolation gain (they share the bus socket's directory).
- Precedent: the module already keeps one domain per *satellite*
  (`xserver_t` for the whole Xwayland satellite). The keyring sidecar
  is one satellite with two children.

Counter-argument considered and rejected: the bus daemon is a much
smaller attack surface than the keyring daemon (no secret parsing), so
a separate domain *could* let the bus stay broader… but the bus only
forwards to the keyring daemon anyway, so the broad surface is the
keyring daemon's either way.

## 4. The socket-location problem (the blocker PLAN.md already named)

PLAN.md 6.6's follow-up note states it: **the rootfs build binds the
per-instance runtime dir into the new root**, so a sandboxed daemon
that needs the bus socket *and* the keyring dir would need both
reachable — and the instance dir is the app's in-sandbox
`XDG_RUNTIME_DIR` (decision #28), i.e. reachable by the app. Putting
the bus socket there and then sandboxing the daemon re-opens the leak
the keyring-store move (`29aecca`) closed.

**Decision (2026-12-16, revised twice same day after field evidence
and the restart-independence requirement): directory bind — the bus
socket stays in the instance dir** at
`$XDG_RUNTIME_DIR/apse/<app>-<inst>/bus/bus-priv.sock` and reaches
both sandboxes as a bind of the socket's **stable directory** —
`<instance dir>/bus`, created owner-only by the sidecar's
`provision()` and surviving every run — *not* the host instance dir
(see the leak note below), *not* a per-run scratch dir (see the
restart note below). The daemon sandbox and the app's sandbox each
bind it at the identical in-sandbox path `<inst>/bus` the app's env
resolves through.

The first cut of this decision was a **single-file bind** of the socket
itself; the second was a **per-run scratch dir** as the bind source.
Field evidence killed both (enforcing box, 2026-12-16):

1. *Single-file:* `dbus-daemon` **creates** the socket at its
   `--address` path — it unlinks and rebinds, replacing the inode. The
   socket file does not exist when the rootfs build runs (the sidecar's
   `prepare_bind_path` only probes for a *stale* socket, it never
   binds), so the build failed ENOENT; and even a pre-bound file would
   point at a dead dentry the moment the daemon replaced it.
2. *Per-run scratch dir:* the bind source died with the daemon's
   scratch (wiped on exit), and — the requirement that forced this
   revision — **the keyring daemon and the app restart independently**:
   a daemon crash/restart must NOT require an app restart. A bind
   source that does not outlive every restart pins one inode and
   invalidates the other side's view. LESSONS #118.

Why the directory bind, and why it is safe:

- **The daemon connects by path, full stop.** `gnome-keyring-daemon`
  resolves its bus from `DBUS_SESSION_BUS_ADDRESS` via GLib
  `g_bus_get_sync` (`gkd-main.c`); there is no fd-passing/listen-fd
  option, so "give the sandbox the socket" can only ever mean "make
  the path resolve inside the sandbox". Binding the socket's
  *directory* at the same path is therefore the *minimal* mechanism
  that actually works — no path relocation, no env divergence.
- **The instance dir itself is NOT the bind source.** Binding the host
  instance dir wholesale would leak `wayland-1`, `dconf/`, `etc/` and
  the pdeathsig source into the daemon's reach — exactly the leak the
  single-file decision existed to avoid. Instead the bind source is
  the socket's own subdir `<instance dir>/bus` — a stable dir the
  sidecar's `provision()` creates owner-only (0700) and never removes,
  carrying nothing but the socket's namespace. A *directory* bind
  shares the dentry, so dbus-daemon's unlink+rebind churn (crash →
  restart → stale-socket cleanup) is invisible to both sides: that is
  what makes the daemon restartable without an app restart. The
  stale-socket liveness probe (`prepare_bind_path`, decision #40)
  still runs on the socket path host-side first, so a live socket is
  refused before the fork.
- **The app never gets this reach for free.** The app's sandbox binds
  the instance dir *from the host side of the rootfs build*, and the
  app's nono/landlock grants cover the instance dir — but the daemon's
  micro-sandbox is a *separate* rootfs build whose only runtime-dir
  entry is this one file. The app's own sandbox does not gain the
  socket file: the app connects to it over the host-side path (as
  today, unchanged), not through the daemon's sandbox.
- **The leak the keyring-store move closed stays closed** because the
  file's *content* is a socket, not data: an app that can `connect(2)`
  to it is the app talking to its own bus, which is the intended
  Secret Service path (the app's connect lands on the existing
  `apse_app_t → apse_t` socket rules, §6) — not on the keyring
  *store*, which stays `apse_keyring_t` with no `apse_app_t` rule.

Mechanics:

- The daemon's rootfs build binds `<instance dir>/bus` (the sidecar's
  stable dir) over the identical sandbox-side path
  `<inst>/bus` — decision #28's standard string; the daemon's
  `DBUS_SESSION_BUS_ADDRESS` points at
  `<inst>/bus/bus-priv.sock` inside it, zero translation.
  `dbus-daemon` creates the socket inside the bound dir; the unlink +
  rebind replaces nothing pre-bound (there is nothing to replace).
- The app's side mirrors it: `rebuild_run` binds the **same host
  `<inst>/bus` dir** (through the step-1 carry — the host path would
  resolve to the fresh `/run` tmpfs's empty stand-in after the tmpfs
  mount) over the sandbox's `<inst>/bus`, and
  `DBUS_SESSION_BUS_ADDRESS` goes through `apse::keyring::bus_address`
  (the `bus/` subdir, no longer the instance-dir root + hardcoded
  default name). Landlock: the instance-dir subtree grant in
  `policy.rs` already covers the nested `bus/` — Landlock matches the
  inode chain of the resolved path, no new grant.
- The socket file's label is whatever the bind dir's label gives it
  when dbus-daemon creates it (the §7 decision-3 question — field
  answer: born `apse_bussock_t:s0`, the named filetrans on the
  `user_tmp_t` parent; verified in the 2026-12-17 zero-AVC run).
- The `--bus-socket` custom-name flag keeps working unchanged (the
  socket is created *inside* the bound dir under whatever name the
  config carries; the env wiring honours it too — the previous
  hardcoded-default-name limitation is gone).

Alternative considered and rejected: the **sibling path**
(`$XDG_RUNTIME_DIR/apse/bus-<app>-<inst>.sock`, the 6.5.9 arm-socket
precedent — parent level, app cannot reach it). Rejected because it
buys isolation the socket does not need (the app is *supposed* to
connect to this socket; hiding the path from it would break the
Secret Service path) at the cost of relocating every reference
(`bus_socket_path`, the env wiring, `ps`'s role split, the cleanup
walk). The arm-socket precedent differs exactly here: the arm socket
must be *unreachable* by the app; the bus socket must be reachable.

## 5. The micro-sandbox shape

Reuse the existing sandbox machinery rather than a new one:

- **Namespaces:** mount + pid + ipc + uts + cgroup (the same set the
  app's sandbox uses, minus net — the daemons need no network; a
  fresh netns would actually *break* nothing since they never touch
  the network, but it costs loopback setup for no gain — keep the
  host netns, the bus socket is a file).
- **Rootfs:** a fresh tmpfs (the whitelist pattern, decision #54)
  carrying: the two binaries (`dbus-daemon`, `gnome-keyring-daemon`)
  and their dependency closure (the `/usr` tree bind, read-only —
  the same `host_trees` machinery), `/dev/null` + `/dev/urandom`
  (the `DEV_NODES` subset), a fresh `/tmp` (`apse_tmp_t` — already
  labeled, `b17c991`), and the two host paths the daemons need: the
  bus socket's **directory** (dir bind, §4) and the keyring dir.
- **No `/etc` tree bind** — source-verified 2026-12-16: the
  keyring daemon reads **zero configuration files** (no `/etc`, no
  gsettings/dconf, no p11-kit module configs — it has its own
  built-in PKCS#11 stack, `gkd-pkcs11.c`). Everything it touches is
  env-derived: `$XDG_DATA_HOME/keyrings` (the secret store,
  `gkm_util_locate_keyrings_directory`), `$XDG_DATA_HOME/keystore`
  (certs), `$XDG_RUNTIME_DIR/keyring` (its control directory), and
  the stdin passphrase. The sweep's `pkcs11_modules_conf_t` denials
  were the *app's* p11-kit client reads, never the daemon's.
  The only `/etc` file that could matter in the chain belongs to the
  **bus** child: `dbus-daemon --session` reads
  `/etc/dbus-1/session.conf` (optional — built-in defaults exist,
  but we keep the standard session conf deliberately), so if a
  denial ever says so, bind that one file (the `bind_etc` pattern),
  not the tree.
- **No `/etc/passwd` needed either** — source-verified: every
  identity check in the daemon is **numeric**, not name-based.
  `gkd-capability.c` uses `getuid()`/`getgid()` (syscalls) via
  cap-ng; `gkd-control-server.c` compares the `SCM_CREDENTIALS`
  peer uid against `getuid()`; the store directories resolve from
  **env** (`XDG_DATA_HOME`/`HOME`/`XDG_RUNTIME_DIR`), never from
  NSS. The only passwd path is GLib's `g_get_home_dir()` fallback
  to `getpwuid()` when `HOME` is unset — which our sidecar never
  hits. **The one requirement: `HOME` must be set in the daemon's
  env** (today inherited; the sandbox build must carry it
  explicitly), or `g_get_home_dir()` would fall through to the
  absent passwd database. `syslog`/`openlog` log by pid and do not
  require a passwd entry.
- **`XDG_RUNTIME_DIR` must be set inside the sandbox** — the
  daemon's control directory defaults to `$XDG_RUNTIME_DIR/keyring`
  (`gkd_util_init_master_directory`; 0700, validated, `mkdtemp`
  fallback). Today's sidecar does **not** set it on the keyring
  child, so it inherits the host's — and if the desktop's
  gnome-keyring-daemon is running, ours would use the *desktop's*
  `$XDG_RUNTIME_DIR/keyring` directory (latent collision; the field
  runs worked, worth checking on the dev VM). The sandbox fixes it
  for free: point `XDG_RUNTIME_DIR` at a path inside the rootfs (the
  instance dir or a dedicated runtime dir) so the daemon never
  touches the desktop's directory.
- **Landlock/seccomp:** the nono capability set is arbitrary (PLAN.md
  already notes this) — grants: the bus socket path (RW), the keyring
  dir (RW), `/dev/null`+`/dev/urandom` (RW), the binaries (R/X).
  Everything else absent. The seccomp floor is nono's default deny.
- **MCS:** the daemons run at the instance's `cN` (the sidecar
  already narrows before spawning) — so a compromised daemon is
  MCS-isolated from every other instance's processes *and* from its
  own app's files (the keyring dir is `apse_keyring_t:s0`, readable
  by `cN` via the target-low rule — **verify**: a single-level `s0`
  object is readable by a `cN` subject, yes, but a `cN` subject must
  not be able to *write* it if we want the app's writes excluded —
  the module's grants decide this; proposed: the daemon gets write,
  the app gets nothing, as today).

## 6. SELinux rules (the module→module closure)

With `apse_keyringd_t` defined, the 2026-12-16 sweep's `unconfined_dbusd_t`
rules are **replaced**, not added to:

- `apse_t → apse_keyringd_t (process (transition noatsecure rlimitinh
  siginh))` — the sidecar's exec of both children (the same trio as
  every other confined exec; the `--no-selinux`/MCS precedent).
- `apse_keyringd_t → apse_keyring_t (dir/file lifecycle)` — the
  keyring store (create/read/write the keyring file, the passphrase
  file's dir).
- `apse_keyringd_t → apse_t (fd (use))` — the sidecar's fds handed to
  the daemon (the `dbus-proxy` pattern's `fd:use` half). **The
  `unix_stream_socket`/`dbus` rules the draft proposed here were found
  unnecessary at implementation** (`8b34bbf`): the daemons *own* the
  bus socket file (they bind it), and the app connects to that file via
  the existing socket rules — there is no daemon↔app dbus socket class
  to grant, and the project rule is "no allow rules to types we do not
  define" (a `dbus` class would reach base-policy types). Only the
  `apse_t`-side transition trio + `fd:use` were added.
- `apse_keyringd_t → apse_tmp_t` — the daemon's own `/tmp` (the
  `b17c991` type; the daemons stage temp files there).
- `apse_keyringd_t → self` — the standard self-grant mirror (the
  `apse_app_t` self-set, minus the app-specific classes).
- **Removed:** the four `unconfined_dbusd_t` rule pairs
  (`apse.cil:982-985`, `1252-1255`) and the two `set_exec_context
  ("unconfined_dbusd_t")` calls in `src/keyring.rs`.
- **Not granted:** `apse_app_t → apse_keyringd_t` *process* rules
  (the app must never signal/ptrace the daemon — MCS `cN` already
  bounds it, but the module rule stays absent by design), and
  `apse_app_t → apse_keyring_t` (the boundary, unchanged).

The `dbus-daemon`-reads-`/proc/<pid>/cmdline` denials from the sweep
(the bus daemon probing its clients) **stay denied** — they were
`unconfined_dbusd_t → apse_app_t` rules; under the new rule they
become `apse_keyringd_t → apse_app_t (file (open read))` on the
proc pid dirs, *if* the bus daemon genuinely needs them (verify on
the dev VM — dbus-daemon's `--session` conf may not need it at all;
the denials may have been the *desktop's* bus daemon, not ours).

## 7. Decisions (settled at implementation, 2026-12-16)

1. ~~**Socket location**~~ — **decided 2026-12-16: directory bind in
   the instance dir** (§4, revised twice same day — the single-file
   bind was killed by field evidence: dbus-daemon creates the socket,
   so a file cannot be pre-bound; the per-run scratch dir as the bind
   source was killed by the restart-independence requirement: the
   daemon and the app restart independently, and a source that dies
   with the daemon pins one inode — LESSONS #118. The stable shape:
   the sidecar's `<inst>/bus` dir, bound by both sides at the identical
   path). gnome-keyring-daemon has no bus fd passing (`gkd-main.c`:
   path-only connection via `DBUS_SESSION_BUS_ADDRESS`), so a path
   bind is the minimal mechanism; the sibling-path alternative is
   rejected.
2. ~~**One domain vs. two**~~ — **decided: one** (`apse_keyringd_t`
   for both children, §3; committed `8b34bbf`). The two daemons are a
   single trust unit: the keyring daemon is reachable only via the
   private bus, and the bus exists only to serve it.
3. ~~**The bus socket's file label**~~ — **decided 2026-12-16: a
   dedicated `apse_bussock_t`**, and **field-verified 2026-12-16**.
   The socket's parent is the sidecar's stable `<inst>/bus` dir under
   `$XDG_RUNTIME_DIR/apse/` — a `user_tmp_t` tree, dir-bound into the
   daemon rootfs at the identical path (so the bind shares the dentry
   and the socket's parent is `user_tmp_t`, *not* a fresh tmpfs as the
   first cut assumed). The named filetrans is therefore keyed on the
   `user_tmp_t` parent (`apse_t` and `apse_keyringd_t` both, the plain
   sidecar path and the micro-sandbox path). **Field result:** the
   socket is born `apse_bussock_t:s0` (target-low — the `user_tmp_t`
   parent is `s0`, and a level is not recoverable by remove+recreate;
   the `s0` is dominated by every `s0:cN`, so the app's `cN` connect
   still passes the MLS constraint). The no-foreign-types rule holds:
   every socket rule lands on `apse_bussock_t`, never `tmp_t`/
   `tmpfs_t`/`user_tmp_t` sock_file rules. The filetrans is keyed on
   the *name* — a `--bus-socket`-renamed socket falls back to the
   parent default (debug escape hatch; the default name is what the
   env carries).
   **Domain (field-verified 2026-12-16):** both daemons run as
   `unconfined_u:unconfined_r:apse_keyringd_t:s0:cN` — the dedicated
   domain, at the instance's MCS category. The path that got there:
   the exec-context write (`/proc/self/attr/exec`) died with `EINVAL`
   — *not* an AVC, so permissive did not absorb it — because the
   context string `unconfined_u:unconfined_r:apse_keyringd_t:s0:cN`
   has no `(user, role, type)` roletype mapping; the kernel validates
   the triple in `security_context_to_sid` (`string_to_context_struct`
   → `policydb_context_isvalid`) and rejects it outright. The fix was
   the missing `(roletype unconfined_r apse_keyringd_t)` in
   `selinux/apse.cil` — the same trap already documented for
   `apse_tmp_t`; `apse_t`/`apse_app_t` carry the roletype too, which
   is why their transitions always landed (commit `9a98ac1`, LESSONS
   #119). With the roletype in place the write succeeds on the first
   try and the exec-context path pins the type + range directly (no
   typetransition lookup). The *socket* label and the *daemon domain*
   are both settled.
4. ~~**Does the daemon's sandbox need `/etc`**~~ — **decided: no `/etc`
   tree.** Source-verified (§5): the keyring daemon reads zero config;
   `dbus-daemon`'s `session.conf` include is `ignore_missing="yes"`
   (optional). The implementation carries only a **derived
   `/etc/machine-id`** (the `dbus-daemon` machine-id check; the same
   per-instance derivation as the app's, decision #59). If a denial
   ever names `/etc/dbus-1/session.conf`, bind that one file then.
6. ~~**One domain for both daemons**~~ — **decided 2026-12-16: split**
   — `apse_busd_t` for `dbus-daemon`, `apse_keyringd_t` for
   `gnome-keyring-daemon` (the §3 question, re-asked by field evidence).
   The driver: SELinux labels a socket object with its **creator's**
   label, not the filetrans label, so the app's `connectto` to
   `bus-priv.sock` is checked against the creator — `apse_keyringd_t`
   under the one-domain shape. Under enforcing the Secret Service
   connect would be denied, and the quick fix (`allow apse_app_t
   apse_keyringd_t connectto`) was rejected: the bus will grow
   portals/services, so it must not carry a `keyringd` label. The
   split shape (user-confirmed, "Option 3"): each daemon is spawned by
   a **manual `fork()` whose child runs real code before exec** — *not*
   a `pre_exec` closure (async-signal-safe, raw syscalls only): the
   child writes **its own** `/proc/self/attr/exec` (`apse_busd_t` /
   `apse_keyringd_t`) while `/proc` is still writable (the floor is
   not applied yet), applies **its own** Landlock floor (the
   capability set is split into bus/keyring variants), resets the
   signal mask, dups the pipe ends onto stdio, and execs. B (pidns
   PID 1) stays un-floor'd — just the supervisor (pidfds + `waitpid`);
   the process tree stays flat. The option-(i) shape (floor after
   both spawns) was rejected for the un-floor'd window; the
   shared-pending-exec-SID shape (B writes the context once, children
   inherit it via their cred copies) cannot give the two daemons
   different domains. The bus is **no-activation by default** — that
   is a conf-level choice (the minimal `BUS_CONF`, commit `fd29838`),
   not architectural; reversible by adding `<servicedir>` back.
   CIL: `(type apse_busd_t)` + the **mandatory** `(roletype
   unconfined_r apse_busd_t)` (the EINVAL trap, LESSONS #119),
   `mcs_constrained_type` member, the `apse_t → apse_busd_t`
   transition trio + `fd:use` mirror, the filetrans re-keyed to
   `apse_busd_t` (the creator), the bind trio moved to `apse_busd_t`
   (the keyring daemon keeps only the connect side), and the app's
   connect rules landing on `apse_busd_t` (sock_file +
   unix_stream_socket `connectto`) — the rule that makes enforcing
   work. All grants on module types (the no-foreign-types rule).
7. **The `--bus-socket` custom-name flag** — **keep working unchanged.**
   The socket is created inside the bound dir under the name the config
   carries (which honours the custom name), so the flag works through
   the new path with no change; the `run --keyring` env now goes through
   `apse::keyring::bus_address` (the `bus/` subdir, the config's name)
   instead of hardcoding the default at the instance-dir root — the
   PLAN.md 6.6 limitation is resolved by the §4 revision.

## 7a. Implementation notes (deviations from the draft)

Three points where the implementation diverged from the draft above,
each for a reason the draft could not have known:

- **Landlock-only, no seccomp-notify supervisor** (§5's "Landlock/
  seccomp" line). The draft assumed nono's full `apply` (notify filter
  + supervisor). The daemons open `/proc` paths (`/proc/sys/kernel/*`,
  `/proc/machine-id`, …) that a rootfs without a namespaced `/proc`
  cannot resolve — and nono's notify filter traps `openat` *before* it
  resolves the path, so an un-granted `/proc` open would deadlock
  against a supervisor that cannot answer it (LESSONS #113's cascade).
  The floor is therefore `policy::apply_landlock_only` (the
  `prepare_landlock` half + the ptrace-deny filter): Landlock resolves
  paths itself and denies everything not granted, which is exactly the
  path-confined floor the daemons need. No supervisor thread, no fd
  handoff.
- ~~**No `/proc` in the daemon rootfs**~~ — **superseded 2026-12-16**
  (commit `065a712`): the daemon rootfs **does** carry a namespaced
  `/proc`, mounted by B after the chroot at the absolute `/proc` (the
  rootless-container pattern — the member of the new pid ns mounts its
  own view; the pre-chroot subdir mount EPERM'd). Two drivers: the
  exec-context write needs `/proc/self/attr/*` to exist (the silent
  no-op that left the daemons `apse_t`), and dbus reads
  `/proc/sys/kernel/*`. The Landlock-only floor stays — the deadlock
  argument was about the *notify* filter, which is still not installed;
  a plain procfs mount adds no notify surface.
- **cgroup ns degrades gracefully** (§5's ns list). The run pipeline
  hard-exits 126 on an `enter_cgroupns` failure (the dev box's
  read-only `/sys/fs/cgroup`); the daemon sandbox logs a warning and
  continues without it — the cgroup ns is hygiene, not isolation (the
  plan's ns set minus net), and a hard failure would break the dev box
  and CI for no security gain.

## 8. Test plan

- **Unit:** the directory bind (the socket's stable `<inst>/bus` dir
  resolves inside the daemon's rootfs at the identical path, the
  rootfs build does *not* bind the whole instance dir — the source is
  the sidecar's stable dir, never the scratch; a stale socket at the
  host path is not probed); the
  `apse_keyringd_t` exec-context carry-over
  (the `set_exec_context` target changes); the migration walk's
  no-op when already labeled.
- **Integration (the existing `keyring` tests + new):** the sidecar
  comes up with both children in the micro-sandbox (the sandbox's
  mount ns is verifiable from the child's `/proc/self/mountinfo`);
  the app's Secret Service round-trip still answers from the private
  bus; the desktop's bus/keyring untouched; the passphrase never in
  the sandbox's env/fds/rootfs (the existing probe).
- **Confined mode (the dev VM, enforcing):** the zero-denial run —
  the sweep's `unconfined_dbusd_t` wave is *gone* (replaced by
  module→module rules), and a `--keyring` run with Goose/Buzz
  produces no new AVCs. The `ls -lZ` checks: the bus socket, the
  keyring tree, the daemons' `/proc/<pid>/attr/current`.
- **Regression:** the two-sibling-instance case (instance A's daemon
  cannot reach instance B's bus socket or keyring dir — the MCS `cN`
  + the per-instance directory binds; each daemon's rootfs carries
  only its own socket's dir).

## 9. Out of scope (unchanged)

- The bridge (PLAN.md 6.6 item 6) — still explicitly not started.
- The keyring store's label/migration (done, `b17c991`).
- The app-side `apse_app_t → apse_keyring_t` boundary (stays absent).

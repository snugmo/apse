# Keyring sandboxing — plan (draft, 2026-12-16)

Status: **draft for review** — not started. Supersedes the "follow-up idea"
note under PLAN.md 6.6 (the micro-sandbox for the keyring daemon) and
absorbs PLAN.md 6.6 item 5's still-open SELinux treatment (the
denial-driven loop's first harvest, 2026-12-16: the `unconfined_dbusd_t`
AVC wave from the Goose/Buzz field runs).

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
  backstop.
- The per-instance private bus socket in the instance runtime dir
  (`bus-priv.sock`, 0600), the app's `DBUS_SESSION_BUS_ADDRESS`
  redirect, the `run --keyring` env wiring.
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
  needed** (they talk to the app over the bus socket, which is a
  *host-side* file; the sandbox's `/run` bind carries it).

## 3. One domain or two?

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

**Resolution (proposal):** move the bus socket **out of the instance
dir** to a sibling path the app has no grant on:

- New path: `$XDG_RUNTIME_DIR/apse/bus-<app>-<inst>.sock` — the
  *parent* of the instance dir, the same trick the 6.5.9 copy-out arm
  socket uses (decision: the arm socket lives at the parent level so
  the app cannot self-arm; same principle, same mechanism).
- The app's `DBUS_SESSION_BUS_ADDRESS` still points at it (the env is
  set by `run --keyring`; the path resolves host-side for the daemon
  and the in-sandbox path for the app — the app connects by *path*,
  and the sandbox's `/run` bind carries only the instance dir, so the
  sibling socket must be **bound in explicitly** as a single-file bind
  (the `bind_etc` machinery, task 8.10) — a bind of the *socket file*
  itself, not the dir).
- The daemon's micro-sandbox gets the socket's **directory** (or the
  socket file) as its only runtime-dir reach, plus the keyring dir.
- `run --keyring`'s env wiring and `keyring.rs`'s `bus_socket_path`
  follow the new location; the `--bus-socket` custom-name flag keeps
  working (the name is the file's basename).

Alternative considered: keep the socket in the instance dir and give
the daemon's sandbox a bind of *just the socket file* (not the dir).
Works, but the instance dir is the app's runtime dir — a file there
is one `restorecon`/path-confusion away from the app reaching it; the
sibling path is structurally cleaner and matches the arm-socket
precedent. **Decision needed: sibling path (proposed) vs.
single-file bind in the instance dir.**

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
  labeled, `b17c991`), and the two host paths the daemons need:
  the bus socket's dir (or file) and the keyring dir.
- **No `/etc` tree bind** — the daemons don't need it (dbus-daemon
  reads its session conf from `/usr/share/dbus-1`; gnome-keyring
  reads nothing from `/etc`). Verify on the dev VM; if either wants
  `/etc`, bind the specific files (the `bind_etc` pattern), not the
  tree.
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
- `apse_keyringd_t ↔ apse_t (unix_stream_socket, dbus)` — the bus
  socket and the sidecar's fd handoff (the `dbus-proxy` pattern,
  decision #36's fd contract: `fd:use` + the socket's own
  read/write, both checked against the *creator's* type).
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

## 7. Open decisions (for review)

1. **Socket location:** sibling path `bus-<app>-<inst>.sock` at the
   instance-dir parent (proposed) vs. single-file bind in the
   instance dir (§4).
2. **One domain vs. two** (§3) — proposed: one.
3. **The bus socket's file label** — keep `user_tmp_t` (the connect
   lands on existing rules) vs. a dedicated `apse_bussock_t` (§6).
   Leaning keep `user_tmp_t` — fewer moving parts, and the socket is
   created by `apse_t` in the instance dir, which is already
   `user_tmp_t`-labeled; a dedicated type would need a filetrans on a
   *filename* the user can rename via `--bus-socket`.
4. **Does the daemon's sandbox need `/etc` at all** (§5) — verify on
   the dev VM; proposed: no, bind specific files if a denial says so.
5. **The `--bus-socket` custom-name flag** — keep working through the
   new path scheme (the basename is the file name), or deprecate in
   favour of the default (the `run --keyring` env hardcodes the
   default name today — PLAN.md 6.6's known limitation).

## 8. Test plan

- **Unit:** the socket-path relocation (the sibling path resolves,
  the `run --keyring` env points at it, a stale socket at the old
  path is not probed); the `apse_keyringd_t` exec-context carry-over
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
  + the sibling-path isolation).

## 9. Out of scope (unchanged)

- The bridge (PLAN.md 6.6 item 6) — still explicitly not started.
- The keyring store's label/migration (done, `b17c991`).
- The app-side `apse_app_t → apse_keyring_t` boundary (stays absent).
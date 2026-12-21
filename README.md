<p align="center">
  <img src="assets/apse-header-tagline.svg" alt="apse — unprivileged in-process sandbox for Wayland" width="587">
</p>

# apse

Run GUI applications (JetBrains IDEs, LibreWolf, …) in an **unprivileged
in-process sandbox** on a **Wayland desktop** (sway on Fedora is the
reference target; the actual requirement is that the compositor
advertises `wp_security_context_manager_v1` — see
[compositor requirements](#compositor-requirements--verify-your-setup))
while keeping the UX as close to unconfined as possible: windows are
**native Wayland clients** with **GPU rendering** — no VNC, no RDP, no
screen re-encoding, no blurry text. There are no containers: a single
Rust binary (`apse`) creates the sandbox itself — Linux
**user/mount/pid/ipc/uts/cgroup/net namespaces**, a **whitelist
private rootfs** (decision #54), and a **Landlock + seccomp** policy
via the
[`nono`](https://crates.io/crates/nono) crate, applied by the binary
itself. The app runs as **your real uid** (never root, never another
user), looking and feeling like a normal local app. The threat model is
a supply-chain-compromised IDE extension (or a compromised browser
download): the sandbox must not reach host secrets, other users' files,
or privileged Wayland/D-Bus interfaces. This is a work in progress
(personal-laptop target: 1–2 human users).

## Why `wp_security_context_v1`

[wp_security_context_v1](https://wayland.app/protocols/security-context-v1)
is a Wayland *staging* protocol (from the wayland-protocols staging set;
wlroots implements it, and KWin does too, independently), intended for
an app to give a *child process* its own tagged Wayland socket. apse
repurposes it in the other direction: a **host-side** process tags a
listening socket so the *compositor* can identify the clients that
connect to it. How: `apse` connects to the host compositor, calls
`wp_security_context_manager_v1.create_listener()` on a listening socket
(setting the context's `sandbox_engine` — default `apse` — `app_id`,
`instance_id`), and holds the protocol's **reference pipe** (the
`close_fd`) open for the process's whole lifetime, so the tagged socket
stays valid; it is then the only Wayland socket the app is pointed at.
Because the tag travels *over the socket*, the compositor can apply
**per-context policy** to the client without any opt-out: hide
privileged globals from sandboxed clients, and it **must not** expose
`wp_security_context_manager_v1` to an already-tagged client — the
*nesting guard*, so a tagged client cannot stamp another socket (the
compositor side is checked in [verify your
setup](#compositor-requirements--verify-your-setup)). Three usage modes
use the tagged socket — **`run --wayland`** (default), **`wayland`**
(tag-and-park, the original mode kept as a fallback), **`wayland
--proxy`** (the transparent relay); details under [the Wayland
side](#the-wayland-side). In all three, the security context is how the
*compositor* discriminates; the sandbox (namespaces + rootfs + nono) is
how *filesystem, D-Bus and network* are discriminated. Containment is
layered:

- **Unprivileged user namespace** — the app is its **real uid** — never root, never another user. The single-extent self-map (`<uid> <uid> 1`) leaves in-ns `0` *unmapped*, so no `setuid`/`setgid` to a privileged id is possible and there is no privilege escalation path
- **Private rootfs (mount namespace)** — a **whitelist**: a fresh tmpfs root carrying only explicit binds (decision #54) — the app's content trees (`/usr`, `/etc`, …) read-only, its `$HOME` and XDG dirs a **private per-(app, instance) state tree** (decisions #43/#68); everything else (`/root`, `/boot`, `/var`, `/srv`, `/media`, `/mnt`, other users' homes) is simply *absent*
- **Landlock (nono)** — a **default-deny** filesystem floor: even paths the rootfs *shows* (e.g. `/etc`) cannot be opened or written outside the grants; AF_UNIX sockets: connect/send need a socket grant (per-instance dir, profile sockets) **or** a `ReadWrite` fs grant (the app's own socket — decision #59a), bind needs the fs grant
- **seccomp-notify (nono)** — `openat`, `connect`, `bind`, … are routed to the supervisor and **auto-denied** by default — the choke point for both file and network
- **cgroup + cgroup namespace** — the app lives in its own per-instance sub-cgroup and sees only `0::/`; scoped under systemd (via D-Bus) for visibility/accounting, or a raw-cgroup fallback
- **pid namespace** — the app is **PID 1** of a fresh pidns; it cannot see or signal host processes (signal mode `isolated` by default)
- **ipc namespace** — POSIX shared memory only by default (no semaphores)
- **net namespace** — the shared host netns by default (**egress is allowed** — see [threat model](#threat-model)) or a bare loopback-only netns with network blocked (`--network=none`)
- **Compositor policy (security context)** — privileged Wayland globals/operations for sandboxed clients (see [verify your setup](#compositor-requirements--verify-your-setup))
- **Wayland relay (`--proxy`, optional)** — a **global allowlist** (hide non-allowlisted globals, reject their binds) on top of a **built-in hard deny-set** of privileged globals (S8), the **selection receive-gate** (drop clipboard/primary-selection reads of data the app did not itself copy, optionally after a host-side consent prompt), a **copy-out** desktop notification, the **copy-out gate** (`--copy-out-gate`, hold-and-release of the app's *publication* of a selection — 6.5.9), and the **selection audit log** (see [the relay](#the-transparent-relay-wayland---proxy))

## Architecture

### The sandbox: `S → A → B`

`apse run` builds the sandbox with a three-process pipeline (decisions
#12, #23–#26 in [PLAN.md](PLAN.md)):

```text
S  apse (the supervisor — outside every namespace)
   │   • GPU precheck; creates the per-instance runtime dir
   │   • optional: registers a transient systemd user SCOPE via D-Bus
   │     (StartTransientUnit, PIDs=[self]) — or a raw-cgroup fallback
   │   • builds the tagged Wayland socket (if --wayland)
   │   • creates the handoff channels; forks A
   │   • receives B's seccomp-notify listener (pidfd_getfd + SCM_RIGHTS)
   │   • forwards SIGTERM/SIGINT/SIGHUP to the app; sd-notifies; waits
   │
   └─fork─► A  the intermediate child
            │   unshare user → mount → pid → cgroup
            │   builds the rootfs (as ns-"root" of its own mountns)
            │   forks B; reaps B; exits with B's status by choice
            │
            └─fork─► B  the app
                      unshare ipc → uts → net (per mode) → fresh /proc
                      nono: prepare landlock → install seccomp-notify →
                            apply the floor (all pre-exec)
                      execve (B is PID 1 of its pid namespace)
```

The supervisor stays *outside* the namespaces on purpose: it needs host
access (the compositor socket, the session bus, the cgroup files) and it
is the process the seccomp-notify fd belongs to. When `B` (PID 1) dies
the kernel's pidns teardown does *not* kill `A` on this kernel, so `A`
reaps `B` and exits with `B`'s status by choice — no orphans; the exit
code (or `128+signal`) propagates through both forks to `S`.

### What the sandboxed app sees

The **rootfs is a whitelist** (decision #54): a **fresh tmpfs root**
carrying *only* the binds below — everything not explicitly brought in
simply does not exist. Working as the mount namespace's root, `A`
assembles:

1. A **build scratch** on `/var/tmp/.apse/<app>-<instance>` (a `0700`
   dir, decision #28) — the only place outside the new root. It carries
   the pieces the rebuild would destroy — the `/dev` nodes, the
   `sys/devices`, `sys/class` and `sys/dev` trees, the per-instance runtime dir
   (item 6), the per-instance state tree (item 8), and the
   pdeathsig shim (item 10c) — out to the side first; the per-instance
   `etc/` files (item 9) are written into the runtime dir here.
2. The **new root**: a fresh tmpfs (mode `755`) on the scratch's
   `root/` dir, with a skeleton of the standard top-level dirs
   (`usr`, `etc`, `opt`, `proc`, `dev`, `sys`, `run`, `tmp`, `var`,
   `home`). The host's `/var/run` symlink is mirrored as the *same
   string* (it resolves into the fresh `/run`).
3. The **content trees**: each of `/usr`, `/etc`, `/opt`, `/bin`,
   `/lib`, `/lib64`, `/sbin` is `lstat`'d on the host — the build never
   follows a link. A real dir is **bind-mounted** into the skeleton
   (a subpath of `/`, legal unprivileged — decision #18); a symlink
   whose target is one of the carried names is **re-created as the same
   string** (the rpm-ostree layout's `/opt` → `/usr`, … — the content
   comes through the tree it points to, which is already carried); a
   symlink that points elsewhere is **bound at its canonical target**
   (the app sees the real tree where the link pointed). An absent name
   leaves no entry behind (or an empty skeleton dir, for the names the
   skeleton pre-creates); `/usr` and `/etc` are *required* — a missing
   one fails the build. (No `ro` flag on any bind: it is silently
   dropped on a bind of a foreign superblock and `MS_REMOUNT` is
   `EPERM` unprivileged — decision #21; read-only behaviour comes from
   the app's real uid plus the nono policy, as before.) In enforcing
   mode, even *reading* these layout links during the build needs the
   module's `lnk_file` grants (`selinux/README.md`, "Symlinked
   top-level trees").
4. `/dev` — a **fresh tmpfs** with the standard nodes (`null`, `zero`,
   `full`, `urandom`, `random`, `tty`) **bind-mounted** (not `mknod`'d,
   so they keep their canonical genfs SELinux labels — what the SELinux
   module in `selinux/` needs for plain `open`/`read` rules), a **fresh
   `devpts` instance** isolated from the host's pts (`/dev/ptmx` is a
   symlink into it — binding the host's would hand the app the host's
   pty master), a **fresh private `/dev/shm`** (a `tmpfs`, mode 1777 —
   the `wl_shm` shared-memory path), and — with GPU on — `/dev/dri`
   bound from the host.
5. `/sys` — a fresh tmpfs with binds of `devices/`, `class/` and `dev/`
   (the sysfs *mount root* cannot be bound unprivileged — decision #18):
   what a GUI app needs for PCI/DRM discovery. `dev/` is the char/block
   major:minor tree libdrm's device matching uses to map a `/dev/dri`
   node back to its DRM device (`/sys/dev/char/<major>:<minor>/device/drm`)
   — without it a Vulkan ICD finds no physical device (decision #56).
6. `/run` — a fresh tmpfs carrying **only** the per-instance dir
   (`/run/user/<uid>/apse/<app>-<instance>`), whose contents arrive from
   the build scratch (item 1, decision #28): the tagged Wayland
   socket and the per-instance `etc/` dir (item 9). The host's own
   Wayland sockets sit directly under `$XDG_RUNTIME_DIR` and are
   deliberately *invisible* here — the app can reach only the tagged
   socket.
7. `/tmp` — a fresh tmpfs, sized by the profile (`tmp_size_mib`).
8. The app's **home and XDG dirs** (decisions #43/#44, per-
   (app, instance) since decision #68): a **private per-instance state
   tree** under `$XDG_STATE_HOME/apse/<app>-<instance>/` (home, config,
   cache, data, state subdirs — persistent across runs, disconnected
   from the real home and the host desktop) is bound over `$HOME` and
   the XDG locations. The per-instance key is the same `<app>-<instance>`
   form the runtime dir uses; two instances of one app get **separate**
   trees (the podman `podman run` analog — separate writable layers), and
   `apse shell` lands in the *same* tree as the app (one environment).
   A pre-instance tree (an older per-app one) is left in place, not
   auto-moved.
9. **Per-instance `/etc` files** (task 8.10, decision #61): `hosts`
   and `hostname` are generated into the per-instance runtime dir
   (`$XDG_RUNTIME_DIR/apse/<app>-<instance>/etc/`) and bound over the
   new root's `/etc` tree, so the sandbox's UTS name
   (`apse-<app>-<inst>`) resolves on loopback from `files` (`127.0.0.1`)
   — no DNS fallback or lookup timeouts. `resolv.conf` is **materialized
   too** (decision #61): on a systemd-resolved host `/etc/resolv.conf`
   is a symlink into `/run/systemd/resolve/`, whose target is missing
   from the sandbox's fresh `/run` — so the host's effective
   resolv.conf content is copied host-side into the runtime dir and
   bound over the new root's `/etc/resolv.conf` (without canonicalizing
   the symlinked target), keeping `getaddrinfo` working. A host without
   a `resolv.conf` skips the file. Static for the instance's lifetime:
   an in-sandbox `hostname <new>` changes the UTS name without touching
   these files (a known limitation); they are read-only for the app
   (Landlock grants `Read` only; in confined mode `apse_etc_t` is
   read-only).
10. The profile's **explicit binds** (`ro_binds` read-only, `rw_binds`
    writable): each becomes a real entry of the new root at the same
    absolute path — this is how the app's install dir (e.g.
    `/opt/rustrover`, or an app you extracted under `~/apps/`) gets
    in. A bind under the app's home shadows the private-home bind for
    that subpath (the private tree stays reachable at its own path),
    so it is the mechanism for reaching a host tree the app needs.
10a. **User fonts** (decision #60, profile `fonts`, default on): the
    host's `~/.local/share/fonts` (+ `~/.fonts`) are exposed at
    `/run/host/user-fonts` (+ `-legacy`) as **write-immune overlays**
    (the app's writes are captured in the scratch and discarded — the
    host's fonts dir is never touched), plus a generated
    `$XDG_CONFIG_HOME/fontconfig/fonts.conf` (in the app's private
    config dir, picked up by the stock `conf.d/50-user.conf`)
    pointing fontconfig at them. The app's fontconfig *cache* is
    **not** shared — it stays in the private `$XDG_CACHE_HOME` (a
    shared writable cache would be a cross-boundary write).
10b. The run's **app dir** (decisions #63/#64): a standalone app
    (downloaded and extracted, not installed) is bound read-only at
    the conventional in-sandbox path `/opt/apse/<app-id>` — the
    flatpak `/app` idea, apse-shaped. The app is then launched from
    that fixed path regardless of where its files live on the host,
    so a profile is portable (no personal paths). This is the
    **rename** bind the plain binds never do (host source ≠ target);
    step 3 therefore *skips* the host's `/opt` bind so the skeleton
    `/opt` stays a writable dir the target can be created in (the
    trade-off: the host's `/opt` content is invisible to that app).
    The source is the profile's `app_dir` if set, else the first
    **discovery tier** that contains `<app-id>` (decision #64): by
    default `~/.local/share/apse/apps` (the user tier), then
    `/usr/local/share/apse/apps` (the system tier) — configurable via
    `app_dir_tiers` in `~/.config/apse/config.toml`. So an app
    extracted to the convention needs **no `app_dir` at all**.
10c. The **pdeathsig shim** (decision #69): the `LD_PRELOAD` `.so` that
    re-arms the parent-death signal after the SID-changing exec (the
    kernel clears it on any confined exec). Its bytes are compiled at
    **apse's build time** and embedded — a run never invokes a compiler,
    so a cc-less host (a stock Fedora Sway Atomic desktop) still gets
    the belt. The source of truth is `$XDG_RUNTIME_DIR/apse/` (the
    parent of the instance dirs — unreachable by the sandbox, so an
    app cannot plant a shim there); the build copies it into the
    `/var/tmp` scratch, relabels the copy to the module's
    `apse_shim_t`, and binds it into the sandbox at a dedicated
    **read-only** path `/run/apse-shim/pdeathsig-restore-10.so`
    (outside the read-write-granted instance dir; Landlock grants it
    `Read` only). The app's `LD_PRELOAD` names that path.
11. **The swap**: `A` `chdir`s into the new root and `pivot_root`s on
    it (the old root is moved aside, **not yet detached**); `B` — PID 1
    of the new pid ns — mounts the fresh namespaced `/proc` over the
    plain skeleton dir (the rootless-container pattern; the mount is
    permitted only while the old root's procfs copy still satisfies the
    kernel's userns visibility rule), then `umount2(MNT_DETACH)`es the
    old root. Every bind was resolved against the host's root before
    this step; after it, the scratch — and `/var`, `/boot`, `/srv`,
    `/media`, `/mnt`, `/root`, every other user's home — is gone from
    the namespace's mount table, not merely unreachable by path (the
    `pivot_root` + detach form, security review S17 — the classic chroot
    escape has nothing to walk back to). *That* is the isolation the old
    mask step used to provide, only the protected trees are now
    **absent** rather than empty.

On top of the filesystem view, the **nono policy** (built identically in
`S` and re-run in `B` from one pure function, so the two cannot
disagree) is a default-deny `CapabilitySet`: **Read** on `/`, `/usr`,
`/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`, `/proc`, `/sys` (all dirs of
the whitelist root — the usrmerge names are redundant with `/` but
harmless: the rules are inode-based), and on `/opt` when the layout
gives it its own tree (item 3's lstat rule) or the run has a resolved
app dir (item 10b — the app reads its code from `/opt/apse/<app-id>`);
**read-write** on `/dev`, `/tmp`, the per-instance dir, and `$HOME`;
**read** on the pdeathsig shim's dedicated path (item 10c — outside the
read-write-granted instance dir, so the app can map it but not write
it); the profile's `ro_binds` (read), `rw_binds` (read-write),
`unix_sockets` (connect). The host netns stays shared by default (`--network=none` adds
`block_network()`); **signal mode** `isolated` (the app may only signal
itself and its descendants — Landlock V6) or `all`; **IPC mode** `shm`
(POSIX shared memory only) or `full`. Applied in three stages pre-exec
(decisions #22/#27): `prepare_landlock` (rule paths opened *before* any
filter exists) → install the combined seccomp-notify filter →
`apply_raw` (build the Landlock ruleset from the pre-opened fds,
re-assert `no_new_privs`, lock the single-extent identity); `B` blocks
on the verdict pipe before `execve`, so the handoff is deterministic —
the supervisor services the listener and **auto-denies** (decision #25).

### The Wayland side

- **Tagged socket** — created by `S` in the per-instance runtime dir
  (default socket name `wayland-1`); the app's `XDG_RUNTIME_DIR` is the
  *in-sandbox* instance dir and `WAYLAND_DISPLAY` the socket name.
- **Tag-and-park** (`wayland`, no `--proxy`) — bind, tag, sd-notify,
  park; the compositor accepts connections on the tagged listener
  directly. The third mode, **`wayland --proxy`** (the transparent
  relay, next section), forwards each connection to the compositor over
  a fresh tagged connection, re-parsing the protocol and applying
  optional policies on the way in.
- **Signal semantics are mode-dependent.** In `run`, `S` forwards
  `SIGTERM`/`SIGINT` to the app (then `SIGKILL` after 2 s — pidns-init
  ignores default-action signals) and `SIGHUP` terminates the app and
  exits **129** (decision #33 — no in-place rebuild of a live sandbox).
  In the `wayland` modes (tag-and-park, proxy) `SIGHUP` is a *rebuild*:
  an in-place re-exec of `/proc/self/exe` in `--listen` mode (same pid,
  fresh compositor connection and tag), or a clean exit for a systemd
  restart when socket-activated.

### The transparent relay (`wayland --proxy`)

The relay owns two sockets: a **public** socket the app connects to
(`--listen`) and a **tagged** socket held upstream (`--tagged-socket`),
which must be **unreachable from the app** (the [path
constraints](#running-the-relay-per-app) below). Every connection on the
public socket is relayed to the compositor over a fresh security-context
connection to the tagged socket, so the compositor applies per-context
policy while the app believes it is talking to an ordinary compositor.
It is a protocol *interpreter*, not a byte pipe: it re-parses the
messages it relays (interface tables generated from the protocol XML in
`protocols/`) and is **convention-adaptive** — Rust `wayland-backend`
uses display=ID 1 / client IDs from 2 / server IDs from `0xFF000000`,
while C `libwayland` uses display=ID 0 / client IDs from 1 / server IDs
from `0x80000000`; the first message of a connection pins the convention
for both ends. On the way *in* from the app it can apply:

- **`--allow-globals=<iface,…>`** — hide every other global from the
  registry and reject a bind of any name the app was never shown
  (`wl_display.error` `invalid_object`). Unset: pass-through, the
  non-denied globals shown; an explicitly *empty* value
  (`--allow-globals=`, no entries) is the opposite — an active
  allowlist that shows **no** globals, since an active-but-empty set
  allows nothing.
- **The built-in hard deny-set** (S8) — regardless of
  `--allow-globals`, the relay never shows a privileged global:
  screen capture (`zwlr_screencopy_*`, `ext_image_copy_capture_*`,
  `zwlr_export_dmabuf_*`, output-image-capture sources), data
  control (`zwlr_data_control_*`, `ext_data_control_*` — a clipboard
  bypass past the receive-gate), virtual input, input method / text
  input (keylogging), foreign-toplevel and workspace management (fake
  lock screens, window steering), layer-shell, session-lock,
  shortcuts-inhibit, output/power/gamma management (the display
  itself), drm-lease (hardware hand-off), transient-seat, and the
  security-context protocol (nesting guard — apse's own tagging uses a
  direct connection to the compositor, so this does not break it). A
  denied interface is never shown and its bind fails, even if
  `--allow-globals` names it. This is apse's own second layer: the
  allowlist rests on the *compositor's* privileged-globals check,
  which fails open for any privileged protocol it adds later.
- **`--clipboard-policy=deny`** (the **default**, S6; `allow` is the
  explicit pass-through opt-out) — the **selection receive-gate**: a
  `receive` is forwarded only if the selection behind it was put on by
  the app itself (an own `set_selection`/`start_drag` is attributed to
  the next echoed offer, independently for the clipboard and the
  primary selection). A foreign read is dropped (the app's fd stays
  empty — it sees an empty clipboard) or, with
  `--broker-socket=…`, *asked about* by the broker and forwarded if the
  user approves (opening a 1500 ms intent window **scoped to the
  approved read** — its selection, mime, and offer; a different mime or
  a new copy elsewhere is a new prompt, S16b); every failure path
  (broker down, timeout) is a drop. `--broker-socket` also **defaults**
  to `$XDG_RUNTIME_DIR/apse-broker` in proxy mode (the socket the
  `apse broker` unit binds and `apse arm --in` defaults to), so a
  denied read is asked about by default; a missing broker only fails
  closed (the read stays dropped). A `receive` whose fd is not an
  in-memory channel (memfd/pipe/socket) is a **fatal protocol error** in
  both policies — compositors do not inspect the fd they are handed, so
  this check stops an app steering clipboard data into a file.
- **`--notify-copy-out`** (requires `--broker-socket`) — a one-way
  desktop notification to the broker each time the app *writes* to the
  clipboard or primary selection (`set_selection`) or *starts a drag*
  (`start_drag`): the copy-*out* signal, that data now being reachable
  by every client on the desktop. Rate-limited to at most one per second
  **per selection** (three independent one-second windows — clipboard,
  primary, drag; every write still lands in the audit log).
  Fire-and-forget/fail-open, independent of the policy above: a missing
  broker only loses the notice; the write is never blocked or altered.
  (With `--copy-out-gate` on, the tripwire fires on the *hold*.)
- **`--copy-out-gate`** (6.5.9 — the opposite direction of the
  receive-gate) — the app's *publication* of the clipboard or primary
  selection is **held** by the relay instead of forwarded: the
  `set_selection` is stored per selection (a new copy **replaces** the
  pending one, a **clear** cancels it, the app **destroying** its source
  or its device **expires** it, and a
  30 s TTL bounds it — the hold is never auto-released, and a release
  re-checks the device object still exists before replaying) and audited
  `gate=held`, so the host selection stays what it was and the data
  never leaves the sandbox. The copy-out tripwire still fires. The hold
  is released by `apse arm --out`, which connects to the relay's
  **per-instance arm socket** (`$XDG_RUNTIME_DIR/apse/arm-<app>-<inst>.sock`,
  deliberately *outside* the instance dir — that dir is the app's
  in-sandbox `XDG_RUNTIME_DIR`, so a socket in it would be reachable
  from inside the sandbox and the app could self-arm; at the parent
  level the path does not resolve inside the sandbox at all): the relay
  forwards the stored request (audited `gate=released`) and the socket
  answers with a one-line N-D-JSON ack (`released`, `selection`); an
  expiry audits `gate=expired` and re-notifies. `start_drag` is out of
  scope and stays pass-through.
- **The selection audit log** (always on, no flag) writes one structured
  `key=value` line per selection event the relay is on the path of:
  `set` (the app places data — the copy-out declaration), `read` (a
  `receive`, with the gate's decision — `forward` / `approved` through
  the broker / `dropped`), `clear` (a NULL `set_selection`), `serve` (a
  `send` on one of the app's source objects — the per-mime byte flow
  behind a write). The `selection` label is `clipboard` or `primary` by
  protocol, except a `serve` on the client's **active drag source** (a
  `start_drag` that has not yet ended) is labelled `drag` — the
  `wl_data_source` is shared by the clipboard and the drag and the wire
  does not say which (6.5.5). Fields: `app`, `instance`, `selection`,
  `action`, `origin`, `mime`, `gate`, `fd_kind`, `payload_bytes`, under
  the `audit` log target; **sizes, never content** (the relay only
  `fstat`s the fd it already holds; a pipe/socket reports no size, a
  dropped read records 0). The one app-controlled field (`mime`) is
  percent-escaped on render, so a hostile mime cannot forge extra
  `key=value` fields or whole records. Under `--copy-out-gate` a gated `set` is
  audited `gate=held` when the relay stores it, and again `gate=released`
  (forwarded by an `arm --out`) or `gate=expired` (the TTL, the
  source's or the device's destroy, or a clear), so the hold's whole
  life is in the log.

In deployment the relay's stderr reaches the **host** journal
(`StandardError=journal` / `LogDriver=passthrough` in whatever unit you
run it under), so `journalctl -u <unit>` shows one line per event;
`RUST_LOG=warn` silences the stream (the records are then simply not
retained).

### The prompt broker and the decider

The broker is a **host-side user service** (not in the sandbox — it must
reach the session bus for `notify-send`, and it is the thing that waits
for *you*). It speaks **N-D-JSON** with three request kinds, all over its
one socket (`$XDG_RUNTIME_DIR/apse-broker`):

- **`clipboard-read`** — request/response: the relay's gate dropped a
  foreign read and is asking for consent. The broker announces it with a
  desktop notification (carrying the prompt id and a ready-made reply
  command) and waits — default 30 s (`--broker-timeout-millis`); a
  timeout is a deny. Several prompts can be pending at once — but at
  most **one per instance**: a second dropped read from the same
  (app, instance) replaces that instance's pending prompt (the stale
  one is denied and leaves the listing), so a stale notification can
  never approve the wrong read (S16b).
- **`clipboard-write`** — one-way: the relay fired it because the app
  wrote to a selection; the broker runs `notify-send` and closes with no
  reply. Fire-and-forget; a lost notification never affects the write.
- **`clipboard-arm`** — request/response: a host-side pre-authorization
  (sent by `apse arm`, never by the relay) of **one** selection read
  for **one** instance. The broker records a one-shot, TTL-bounded
  token (default 10 s; a re-arm replaces it) and answers with an ack
  carrying the effective token. When the relay's gate later drops a
  read whose identity matches the token (its `(app, instance)`, plus
  the armed `selection`/`mime` when one was armed), it consumes the
  token and answers allow **without a prompt**; the relay audits that
  read as `gate=armed` (a prompted consent stays `gate=approved`). A
  global (instance-less) arm is refused — it would match every relay's
  dropped reads — and so is an arm against an `--auto-decide` broker.

The *user's* answer travels over a **second, session-scoped socket**
(`$XDG_RUNTIME_DIR/apse/decision.sock`, bound once at broker startup):

```sh
apse decide                       # list the pending prompts (oldest first, each with an id)
apse decide --prompt 3 --decision allow   # resolve a named one (=deny)
```text

A decision **must** name its prompt (`--prompt <ID>`): an untargeted
decision would resolve the *oldest* pending prompt, which may be a
different app's — the keybinding meant for app B's prompt would then
approve app A's stale one.

If the decision socket cannot be bound, the broker degrades: interactive
prompts are denied at once (`no-decision-socket`) instead of waited on;
`--auto-decide` mode never binds the socket at all (it answers every
request automatically — a test hook). The third kind is the
per-instance paste arm: `apse arm --in` sends one `clipboard-arm`
request and prints the effective token. (`--out` is not a broker kind —
it connects to the *relay's* per-instance arm socket instead; see the
relay section above.) The intended use is a keybinding you
hit *before* pasting into a sandboxed app — arm, then paste (the app's
ordinary paste gesture fires the read the token lets through):

```sh
apse arm --focus                      # the keyboard-focused window (the keybinding form)
apse arm --app-id foot --instance-id 1 # the explicit form (any selection, any mime, 10 s)
```

In sway: `bindsym Control+Shift+v exec apse arm --focus`. `--focus`
resolves the focused window through the compositor's i3-IPC tree (by
the node's pid, never its self-reported app-id) to the apse instance
and **refuses to guess**: a window that is not a live apse instance is
an error, not a best effort (a wrong instance would be the exact
cross-instance leak the prompt exists to close).

## The `apse` binary

Ten subcommands (the relay logic lives in `src/proxy/`, the broker in
`src/broker.rs`, the wire protocol in `src/protocol.rs`, the `--focus`
resolution in `src/focus.rs`, the instance listing in `src/ps.rs`, the
sandbox in `src/sandbox/`):

1. **`run`** — run a command inside the sandbox (the `S → A → B`
   pipeline above). Options: `--app-id` / `--instance-id` (default `app`
   / `1`; feed the UTS hostname (`apse-<app>-<instance>`) and the
   per-instance cgroup name (`<app>-<instance>`); only
   `[A-Za-z0-9._-]`); `--network shared|none` (default `shared`);
   `--gpu` / `--no-gpu` (override the profile's GPU setting);
   `--vulkan` / `--no-vulkan` (override the profile's Vulkan
   setting; `--vulkan` implies `--gpu` and wires the Vulkan
   loader's ICD/layer search explicitly — decision #56);
   `--wayland` (tagged socket for the app — see the Wayland side);
   `--listen <path>` (absolute as given, relative in the per-instance
   dir; implies `--wayland`) or `--socket-activation` (adopt the tagged
   socket from `LISTEN_FDS`); `--sandbox-engine` (default `apse`);
   `--debug` (allow this run's process tree to `ptrace(2)` — gdb /
   strace in-sandbox; default off, and in confined mode it
   additionally requires the module's `apse_app_ptrace` boolean);
   `--no-selinux` (run this invocation outside the apse SELinux
   module — a one-time self re-exec to the binary's stock label;
   env `APSE_NO_SELINUX`; every other confinement stays);
   `--machine-id derived|per-app|host` (the sandbox's
   `/etc/machine-id`: `derived` (default) — a per-instance id
   derived host-side from the host's, so the host's id never
   reaches the sandbox; `per-app` — one id per app across
   instances, for machine-id-keyed commercial licenses that must
   not count each instance as a new seat; `host` — the host's real
   id bound through, an explicit exposure; the
   `/var/lib/dbus/machine-id → /etc/machine-id` symlink is
   re-created either way so dbus and systemd agree);
   `--keyring` (task 6.6 — requires a `apse keyring` sidecar running
   for this instance; the app's `DBUS_SESSION_BUS_ADDRESS` is set to
   the private bus socket in the instance dir, so an app that
   hard-requires `org.freedesktop.secrets` finds its own keyring and
   never the desktop's);
   everything after `--` is the command, e.g. `apse run -- /bin/sh -c
   'id'`.
2. **`shell`** — a shell inside the *same* (app, instance) sandbox as
   the running app (decision #68 route 2: the `run` pipeline re-run
   with a shell payload — **not** `setns`-into the live process, which
   hits the capability wall: joining a nested mount ns needs
   `CAP_SYS_ADMIN` in the target ns). It shares the per-instance state
   tree, rootfs, and MCS pair with the app — the "agent harness /
   sidecar beside the main app" use case, the `podman exec` analog.
   Same flags as `run` (they stay in lockstep — a parse test asserts
   it); the payload is optional and defaults to `$SHELL`, then
   `/bin/sh`: `apse shell --app-id ff` opens a shell in ff's sandbox,
   `apse shell -- /bin/bash -l` runs a specific one. A run-time
   collision check refuses if another *live* instance already holds
   the same (app, instance) (the `apse ps` liveness rule).
3. **`wayland`** — set up a tagged Wayland socket (tag-and-park), or
   with `--proxy` run the transparent relay. Options: `--app-id` /
   `--instance-id` / `--sandbox-engine` (required, non-empty; `APSE_*`
   env vars honoured); `--listen <path>` (required unless
   `--socket-activation`) or `--socket-activation`; `--proxy` +
   `--tagged-socket <path>` (relay mode — the tagged socket must be
   unreachable from the app); `--allow-globals`, `--clipboard-policy
   allow|deny` (default `deny`), `--copy-out-gate`, `--broker-socket
   <path>` (default `$XDG_RUNTIME_DIR/apse-broker` in proxy mode),
   `--notify-copy-out` (the relay's policies, all proxy-only).
4. **`broker`** — the clipboard prompt broker (host user service):
   `--listen <path>` (required unless `--socket-activation`; the
   `APSE_SOCKET_PATH` environment variable is honoured) /
   `--socket-activation`, `--auto-decide <allow|deny>` (test hook),
   `--broker-timeout-millis` (default 30000,
   `APSE_BROKER_TIMEOUT_MILLIS` honoured).
5. **`decide`** — one-shot client of the broker's decision socket:
   `--decision allow|deny` (without it, lists the pending prompts) and
   `--prompt <id>` (omit: the oldest). Intended for a keybinding or a
   notification action.
6. **`arm`** — one-shot client, in two directions: **`--in`**
   (6.5.8, the default when neither flag is given) is the broker's
   `clipboard-arm` kind (the per-instance paste arm; see the broker
   section above) — pre-authorize one clipboard *read* for one apse
   instance; **`--out`** (6.5.9) releases the instance's *held*
   copy-out (the relay's `--copy-out-gate` hold): the CLI connects
   directly to the target relay's per-instance arm socket
   (`$XDG_RUNTIME_DIR/apse/arm-<app>-<inst>.sock`, no broker in the
   middle — the pending write exists only on that relay) and prints
   the relay's ack. Both directions take `--focus` (resolve the
   keyboard-focused window; XOR with the explicit pair) /
   `--app-id <APP>` + `--instance-id <INSTANCE>`; `--selection
   clipboard|primary` (omitted: either), `--mime <TYPE>` (omitted:
   any) and `--ttl-millis <MS>` (default 10000) apply to `--in` only,
   and `--broker-socket <path>` (default `$XDG_RUNTIME_DIR/apse-broker`;
   `APSE_BROKER_SOCKET` honoured) is used by `--in` only.
7. **`dbus-proxy`** — a host sidecar wrapping `xdg-dbus-proxy` that
   bridges the session bus to a per-instance public D-Bus socket (the
   app's `DBUS_SESSION_BUS_ADDRESS` points at it): `--app-id` /
   `--instance-id` (default `app` / `1`), `--bus-address` (default the
   `DBUS_SESSION_BUS_ADDRESS` environment variable), `--socket-name`
   (default `bus.sock`), repeatable `--see` / `--talk` / `--own`
   (bus-name rules) and `--call` / `--broadcast` (`NAME=RULE` rules),
   `--proxy-bin` (default `xdg-dbus-proxy` on `PATH`).
8. **`xwayland`** — the optional host-side satellite giving the
   sandboxed app a per-instance X display (a host-side Xwayland client
   of the desktop compositor; the X socket and the MIT auth file live in
   the instance runtime dir's `x/` subdir — decision #47 — and the app's
   `DISPLAY` / `XAUTHORITY` point at them): `--app-id` / `--instance-id`
   (default `app` / `1`), `--display` (default `97`), `--socket-name`
   (default `xwayland.sock`), `--auth-name` (default `xwayland-auth`),
   `--wayland-display` (default the `WAYLAND_DISPLAY` environment
   variable), `--xwayland-bin` (default `Xwayland`), `--rootless`
   (default true — there is no `--no-rootless` flag).
9. **`ps`** — list the instances on this host (like `docker ps` /
   `flatpak ps`): one row per per-instance runtime dir under
   `$XDG_RUNTIME_DIR/apse/`, each probed with the same liveness rule
   the bind skeleton uses (a socket that refuses connections is
   stale). Columns: `STATE` (`running` / `stale` / `unknown`), `NAME`
   (the `<app>-<instance>` dir name), `ROLES` (what the live
   listeners say the instance is — `wayland` for a `run` supervisor
   or `--proxy` relay, `copy-out-gate` for a relay holding a
   copy-out, `other` for a sidecar socket), and `MODIFIED` (the dir's
   mtime, UTC). Default view shows running instances only; `--all`
   adds the stale ones (leftover dirs of dead runs/sidecars — kept
   because they hold the app's persistent state). A duplicate
   `--instance-id` now fails with a pointer to `ps` and the fix
   (`--instance-id <name>`).
10. **`keyring`** — the segregated Secret Service sidecar (task 6.6):
   owns a **private `dbus-daemon` session bus** in the instance runtime
   dir (`bus-priv.sock`, owner-only) and a `gnome-keyring-daemon` on
   it, so a sandboxed app that hard-requires `org.freedesktop.secrets`
   gets its **own** keyring — the desktop's keyring is never on this
   bus. Options: `--app-id` / `--instance-id` (default `app` / `1`),
   `--bus-socket` (default `bus-priv.sock`), and the passphrase source,
   two mutually-exclusive flags: `--desktop-keyring <SERVICE>` (look
   the passphrase up in the *host* desktop keyring via `secret-tool` —
   works whenever PAM auto-unlocked the login keyring) or
   `--passphrase-file <PATH>` (a `0600` file in the keyring root,
   default `<keyring-root>/keyring-passphrase` — derivation from the
   machine-id is rejected: obfuscation, not secrecy). The **default**
   file is created on first run (32 random bytes hex, atomically,
   owner-only) — the sidecar provisions itself; an explicit
   `--passphrase-file` that is missing stays a hard error.
   `--print-address`
   prints the app-facing profile env line. The passphrase is fed to the
   daemon on stdin host-side and **never enters the sandbox**; the
   sandbox can *use* the unlocked keyring for the run's lifetime but
   cannot extract the passphrase (the pipe's write end lives here).
   The keyring *files* live in a dedicated host-side tree —
   `$XDG_DATA_HOME/apse-keyring/<app-id>/` (keyring files under
   `keyrings/`, persistent across runs) — **deliberately not the
   per-instance state tree**, whose subdirs the sandbox binds over its
   home and XDG dirs (decision #43): a keyring file (or the plaintext
   passphrase) inside a tree the sandbox can reach would defeat the
   whole boundary. Pair it with `run --keyring`.

## Install

**Or from a release.** The [releases page](https://github.com/snugmo/apse/releases)
carries, per release: a pre-built `apse_<ver>_linux_<arch>` binary per
architecture (x86-64 for now), a `.sigstore.json` Sigstore bundle next
to it, the SPDX SBOM (`sbom.spdx.json`, the Cargo.lock dependency
graph), a `SHA256SUMS` covering all of them — and a second bundle
signing `SHA256SUMS` itself, so the whole asset set verifies from one
signature. A downloaded binary verifies fully offline — signature,
certificate (Fulcio), and the Rekor tlog entry all live in the bundle:

```console
$ cosign verify-blob apse_0.4.0_linux_amd64 \
    --bundle apse_0.4.0_linux_amd64.sigstore.json \
    --certificate-identity "https://github.com/snugmo/apse/.github/workflows/release.yml@refs/tags/v0.4.0" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
Verified OK
```text

The identity is the workflow's source URI — the cert's subject is bound
to the exact workflow file *and* tag ref, so a signature minted by any
other workflow (or a forged one) will not match. The build job
additionally SLSA-attests the binary into GitHub's attestation store,
and the SBOM is attested with the binary as a second subject (queryable
with `gh attestation` — the full recipes live in `docs/verifying.md`).

**Or build from source:** one binary and (optionally) one user unit:

1. **Build.** `cargo build --release` → `target/release/apse`. Install
   it wherever you like; the broker unit below expects
   `/usr/local/bin/apse` (override `ExecStart` in a drop-in if yours
   lives elsewhere).
2. **Install the broker unit.** Copy
   `systemd/user/apse-broker.{socket,service}` to
   `~/.config/systemd/user/`.
3. `systemctl --user daemon-reload`
4. **(Optional) enable the broker.** `systemctl --user enable --now
   apse-broker.socket` — socket-activated, dormant until something asks
   it. Three things need it: the relay (a dropped read's consent prompt,
   a copy-out notification) and the `apse arm` CLI (`--in` sends its
   one-shot pre-authorization through the broker). Tag-and-park and
   plain `run` do not touch it.
5. **Add your app profile(s)** (next section) and run.

You need to be in the **`render` group** for GPU access (the `/dev/dri`
nodes are bind-mounted into the sandbox); without it, pass `--no-gpu`.

## Adding an app

An app is described by a **TOML profile** at
`~/.config/apse/apps/<app-id>.toml` (the replacement for the old quadlet
drop-ins). The file is optional: built-in defaults cover the known apps
(`rustrover` → `/opt/rustrover`, `librewolf` → `/usr/lib64/librewolf`);
a profile-less `run` (an ad-hoc command) falls back to an ad-hoc default
(no GPU). A malformed file is a **hard error**. All path fields are
absolute (`~` is not expanded — profiles are data, not shell).

```toml
# ~/.config/apse/apps/rustrover.toml

gpu = true                 # build /dev/dri in the sandbox (CLI --no-gpu overrides)
vulkan = false             # wire the Vulkan loader's ICD/layer search (CLI --vulkan overrides; implies gpu)
tmp_size_mib = 2048        # size of the fresh /tmp (0 = kernel default)

# Explicit read-only binds into the whitelist root (decision #54):
# each becomes a real entry of the new root at the same absolute
# path — here, the app's install dir. (An app you extracted under
# ~/apps/ binds the same way: ro_binds = ["/home/you/apps/foo"].)
ro_binds = ["/opt/rustrover"]

# Extra writable binds, on top of the app's private
# per-instance home/XDG tree (decisions #43/#68).
rw_binds = []

# A standalone app you downloaded and extracted (not installed):
# the dir is bound read-only at the conventional in-sandbox path
# /opt/apse/<app-id> and the app is launched from there (decision
# #63) — portable profiles, no personal paths. For an *installed*
# app's dir, use ro_binds instead. Usually you can omit this: an
# app extracted to a discovery tier (~/.local/share/apse/apps/<id>,
# or /usr/local/share/apse/apps/<id> — decision #64, configurable
# via app_dir_tiers in ~/.config/apse/config.toml) is found by
# app-id alone.
# app_dir = "/home/you/apps/foo"

# Environment variables for the app — its WHOLE environment (the app
# no longer inherits the launcher's; security review S5). apse starts
# from a curated allow-list base (PATH, the locale vars, TERM, HOME,
# the XDG/display set), layers this map on top, then adds the apse-set
# vars. A variable the launcher exported only reaches the app if it is
# listed here (or handed over with --env / APSE_PROFILE_ENV).
[env]
# JAVA_TOOL_OPTIONS = "-Dawt.toolkit.name=WLToolkit"
# SSH_AUTH_SOCK = "/run/user/1000/ssh-agent.sock"   # by name, if the app needs it

# AF_UNIX socket paths the app may use, on top of the per-instance dir
# (the tagged wayland socket).
unix_sockets = []

ipc = "shm"                # "shm" (POSIX shm only; default) or "full" (also semaphores)
signals = "isolated"       # "isolated" (default; app signals only itself/descendants) or "all"
fonts = true               # expose the host's user fonts (default true; decision #60 —
                           # a write-immune overlay at /run/host/user-fonts + a generated
                           # fontconfig hook in the app's config dir; the app's fontconfig
                           # cache stays private)
```

Then run it:

```sh
# a plain command (ad-hoc, no app profile, no Wayland) — the whitelist
# root has no /root, so the ls fails:
apse run -- /bin/sh -c 'id && ls /root'

# a GUI app with a tagged Wayland socket:
apse run --app-id rustrover --instance-id 1 --wayland -- /opt/rustrover/bin/rover

# cut the network:
apse run --app-id rustrover --wayland --network none -- /opt/rustrover/bin/rover
```text

### Standalone apps: the discovery convention (decision #64)

An app you **download and extract** (not install) can live in an
opinionated default location and be found **by app-id alone** — the
profile then carries no path at all. Two default tiers, searched in
order:

| Tier | Path | Who |
|---|---|---|
| user | `~/.local/share/apse/apps/<app-id>` (`$XDG_DATA_HOME/apse/apps/`) | your own extractions |
| system | `/usr/local/share/apse/apps/<app-id>` | admin-shared installs |

Extract the app to `<tier>/<app-id>` and run
`apse run --app-id <app-id> ... -- /opt/apse/<app-id>/<binary>` — no
`app_dir` needed. The tiers are configurable in the optional global
`~/.config/apse/config.toml` (a list, first match wins; a leading `~`
is expanded here — the one place apse expands it):

```toml
# ~/.config/apse/config.toml — optional
app_dir_tiers = ["~/.local/share/apse/apps", "/usr/local/share/apse/apps"]
```

The profile's `app_dir` (if set) still wins over discovery — the
escape hatch for an app that lives outside the convention.

## Running the relay (per-app)

Per-app proxies are **documented manual runs, not a systemd template
unit** (decision, [PLAN.md](PLAN.md) task 7.1): the public socket's path
must match the socket the app's environment points at (`XDG_RUNTIME_DIR`
+ `WAYLAND_DISPLAY`) — per-instance coordination a template instance
cannot derive. Two constraints on the paths:

- the **public** socket must land *inside* the per-instance runtime dir
  (that dir is what the app sees as its `$XDG_RUNTIME_DIR`), so the app
  can reach it;
- the **tagged** socket must sit *outside* the per-instance dir (e.g. as
  a sibling under `$XDG_RUNTIME_DIR/apse/`), so the app cannot reach it
  — a socket the app can reach that is also a valid tagged socket would
  let it bypass the relay.

```sh
# from a terminal, or a one-off `systemd-run --user --scope`:
apse wayland \
  --app-id rustrover --instance-id 1 --sandbox-engine apse \
  --listen "$XDG_RUNTIME_DIR/apse/rustrover-1/wayland-1" \
  --tagged-socket "$XDG_RUNTIME_DIR/apse/rustrover-1.tagged" \
  --notify-copy-out
# `--clipboard-policy deny` is the default and `--broker-socket`
# defaults to $XDG_RUNTIME_DIR/apse-broker (run `apse broker` to
# answer the prompts); only the copy-out notification is opt-in here.
```text

**Copy-out gate (6.5.9).** Add `--copy-out-gate` to the relay command
to flip the write side from pass-through to hold-and-release: the app's
`set_selection` is held (audited `gate=held`, the host selection stays
what it was) until you release it from the host —

```sh
apse arm --out --app-id rustrover --instance-id 1   # or: --out --focus
```

— which forwards the stored `set_selection` (audited `gate=released`)
and answers with the ack. The arm socket lives under
`$XDG_RUNTIME_DIR/apse/`, deliberately *outside* the instance dir so
the sandboxed app cannot reach it — the full hold/release mechanics
and the self-arm rationale are in the copy-out-gate bullet above.

Then point the app at the public socket from its profile and start it
**without** `--wayland` (the relay owns the tagged socket — `run` must
not create a second one). The profile's `[env]` section sets both
variables to the *in-sandbox* instance dir, whose location is fixed at
`/run/user/<uid>/apse/<app>-<instance>` regardless of the host's
`XDG_RUNTIME_DIR`:

```toml
# ~/.config/apse/apps/rustrover.toml — routing the app through the relay
[env]
XDG_RUNTIME_DIR = "/run/user/1000/apse/rustrover-1"
WAYLAND_DISPLAY = "wayland-1"
```text

```sh
apse run --app-id rustrover --instance-id 1 -- /opt/rustrover/bin/rover
```

The chain works end-to-end: a sandboxed Wayland client is driven through
the relay into the live compositor (verified with `wayland-info`
enumerating sway's globals and exiting 0) — the public socket sits in
the per-instance runtime dir, which the rootfs build carries into the
sandbox (item 4 above), so the app's `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`
resolves to it without any `run --wayland` tag of its own.

**Audit sink.** Run the relay under a unit (or `systemd-run --user`)
that sends its stderr to the host journal, so the selection audit log is
persistent and greppable:

```ini
[Service]
ExecStart=/usr/local/bin/apse wayland --proxy …
StandardError=journal
LogDriver=passthrough
```text

`journalctl -u <unit>` then shows one `audit:` line per selection event.

## Compositor requirements & verify your setup

- The compositor must provide the staging global
  `wp_security_context_manager_v1`. Every **wlroots**-based compositor
  that exposes it qualifies (sway, wayfire, river), and KWin has an
  independent implementation — but GNOME/mutter has none (its privileged
  operations are only on D-Bus-originated connections), so it is not a
  target. If it is absent, `apse` exits with an actionable error
  pointing at the check below.
- The compositor must be willing to enforce per-context policy on
  security-context clients (that is what makes this more than
  labelling), and must not re-expose the manager to a tagged client (the
  nesting guard).

**Verify:** install a Wayland inspector (`wayland-info` from
`wayland-utils`) and diff what a sandboxed client sees against the
host:

```sh
# on the host:
wayland-info          # globals the unconfined client sees
                      # wp_security_context_manager_v1 must be present
                      # here (a staging global — enable the inspector's
                      # staging-globals flag if its build has one)

# the sandboxed view (a `run` of the inspector against the tagged socket):
apse run --app-id probe --instance-id 1 --wayland -- /usr/bin/wayland-info
```

Diff the two global lists. Privileged globals **should be absent** from
the sandboxed view — notably screencopy (`zwlr_screencopy_manager_v1`),
data control / screen capture (`zxdg_data_control_v1`), virtual keyboard
/ pointer (`zwp_virtual_keyboard_v1`, `zwp_virtual_pointer_v1`),
foreign-toplevel management (`zwp_foreign_toplevel_manager_v1`), and
input method (`zwp_input_method_manager_v1`).

Exactly which globals your compositor hides for a security-context
client is *its* policy, not apse's — treat the diff as your own
acceptance checklist, and file upstream if the set is wider than you
expected. On sway on this desktop the host shows 56 globals, the tagged
socket 35, and `wp_security_context_manager_v1` is present on the host
(name 34) but absent on the tagged socket.

The relay has a second layer of its own (S8): a **built-in hard
deny-set** checked before any allowlist, so the privileged globals
above are never shown to a sandboxed client even when the compositor's
check would have shown them, and even if `--allow-globals` names one.
(The probe above runs tag-and-park, not the relay; the relay's view is
the compositor's set minus the deny-set.)

## Threat model

**What apse protects:** everything the layered table above provides —
plus, beyond the table: the host session bus (unreachable by default —
its socket is not in the rootfs and AF_UNIX is Landlock-restricted to
the per-instance dir); the host desktop's clipboard and primary
selection from sandboxed reads under the relay (its **selection
receive-gate** is on by default since S6 — `--clipboard-policy deny`
with the broker asked by default; `--clipboard-policy allow` opts out);
the host's `machine-id` from the sandbox (a **derived** per-instance
id replaces it — decision #59; but the id is stable per instance, so
it is *not* anonymity: a vendor can still correlate one instance
across its own runs, and `--machine-id host` re-exposes the real id
by choice); the host desktop's keyring from a sandboxed app that
hard-requires a Secret Service (`run --keyring` gives it a **private
bus + keyring daemon** of its own — the desktop's is never on that
bus, and the passphrase that unlocks the app's keyring stays
host-side and never enters the sandbox);
and — optionally, where the local `apse` SELinux module is installed
(phase 8.2) — a **type-confinement layer**: the stack runs `apse_t`
(supervisor/pipeline/sidecars), the sandboxed app `apse_app_t` (a
compromised app is confined to its allow-set), each instance in its own
**MCS category pair** `s0:c{app},c{512+instance}` — a coupled two-half
pair (decision #68): the low half is the app dimension, the high half
the full `(app, instance)` tuple, both over a deterministic
`foldhash` (base MLS constrain: a subject may only
signal/ptrace/transition a process whose pair it dominates — the same
two-category shape podman uses, `container_file_t:s0:c123,c234`). In
every mode, filesystem containment comes from the namespaces + landlock
rootfs — the MCS layer is process-level, not file-level (see below).

**What it does NOT protect (residual risk, by design or by necessity):**

- **Outbound network access.** By default the app shares the host netns
  and egress is *allowed* (the IDE needs it); nothing here blocks it,
  nor guarantees the host's own services (local SOCKS/proxy listeners,
  the host's address) are unreachable. `--network=none` gives a bare
  loopback-only netns with network blocked; a finer-grained egress
  filter (Landlock v4 network rules / the seccomp `connect` trap) is a
  later phase.
- **Copy-out via the clipboard.** The receive-gate only protects *reads
  of* host data: the app can still put its own data on the clipboard or
  primary selection (`set_selection`/`start_drag` are relayed), and the
  host desktop can then read it — an exfiltration channel anyone on the
  host can see. Blocking it would break the app's own copy-and-paste, so
  the write is **not blocked**; it is made *visible* instead — the
  `--notify-copy-out` tripwire (opt-in, fail-open, rate-limited; [the
  relay](#the-transparent-relay-wayland---proxy)) and the always-on
  selection audit log in the host journal. The clipboard is shared
  scratch space, not a secret boundary.
- **GPU render-node access.** With GPU on, the app gets raw
  `/dev/dri/renderD*` nodes (bind-mounted) for native rendering; a bug
  in the GPU stack (driver/firmware) is an escape path this project does
  not mitigate — the price of "no VNC, no re-encoding".
- **Your own home directory.** The app is your real uid, so the files it
  creates are yours on the host; (decision #43, per-(app, instance)
  since decision #68) its `$HOME` and XDG dirs are a **private
  per-instance state tree** (`$XDG_STATE_HOME/apse/<app>-<instance>/`),
  so a compromised app can tamper only with its own persistent state —
  and two instances of one app cannot clobber each other's state.
- **Portal attribution.** When the `apse dbus-proxy` sidecar (Phase 7.2)
  sits in front of the session bus, portal calls are proxied to the
  *host's* portal, which attributes them to the **host** desktop, not
  the sandbox — the `sandbox_engine`/`app_id`/`instance_id` context
  travels only over Wayland, not over D-Bus (without the sidecar there
  is no D-Bus path at all; the session bus is simply unreachable).
- **Cross-run correlation within one instance.** The derived
  machine-id is stable per `(app-id, instance-id)` (that is the point
  — apps that persist against their own identity keep working), so an
  app or vendor watching that id sees the same machine every run. The
  id is also *not a secret derivation*: it is keyed by public names,
  never use it (or anything derived from it) as a credential source.
  Machine-id-keyed commercial licensing may still miscount instances
  (`derived` = N ids = N seats); `--machine-id per-app` collapses the
  count to one per app.
- **Within one app.** All processes of *one* app instance share its
  namespaces — isolated from *other* instances, not from each other; the
  supervisor nonetheless services the app's *children* as well (decision
  #32), so a multi-process app does not deadlock.
- **SELinux MCS is process-level, not file-level.** The per-instance
  category pair `s0:c{app},c{512+instance}` isolates the instances'
  **processes** (a subject can only reach a process whose pair it
  dominates), but not the **objects** they create: under the live
  policy's `default_range … target low` rule, a `dir`/`file`/`sock_file`
  created under the `s0` runtime parent takes the *parent's* low level —
  `s0` — and any pair dominates plain `s0`, so every instance (and the
  `s0` broker) can read and write them; file/dir separation between
  instances comes from the namespaces + landlock rootfs (LESSONS #29).
  The one exception is the per-instance **state tree**, which decision
  #68 (task 13.4) explicitly relabels to `apse_state_t` at the
  instance's pair — so the state trees *are* MCS-separated (a failed
  relabel degrades to `s0`, fail-open, logged). Relatedly, this kernel's process class
  splits `signal` into `signull` (kill 0), `sigkill` and `signal`, and
  the base MLS constrain does **not** cover `signull`; a module CIL
  cannot add one, so the supervisor's kill -0 liveness probe is not
  category-scoped — practical impact minimal (kill -0 only reveals a
  process's existence, which `/proc` already does; LESSONS
  #33).

**SSH / git:** do not mount private keys into the sandbox. Use
`ssh-agent` forwarding instead: keep the agent on the host, run `ssh-add
--constrain usage=sign,confirm=yes <key>` (so even a compromised agent
client cannot ask the key for decryption or use it without
confirmation), and let the app reach the agent's socket: list the host's
`$SSH_AUTH_SOCK` in the profile's `unix_sockets` (the Landlock connect
grant), with the socket's path also bound into the rootfs (the fresh
`/run` carries only the per-instance dir).

## Known gaps / WIP

- **Multi-process apps work (decision #32).** The supervisor services
  *every* trapped notification on the listener — no pid filter — so a
  child that inherits the seccomp filter is served with the same
  capability set, and a failed verdict answers `EPERM` rather than
  hanging; the Phase 5.5 Firefox e2e (browser + gecko/socket children)
  ran and exited cleanly.
- **FOOT/PTY works (decision #39).** The fresh `devpts` instance is
  mounted `MS_NOSUID` only — never `MS_NODEV` — so a terminal that
  allocates a fresh PTY inside the userns works (the earlier `EACCES`
  was apse's own `MS_NODEV` on that mount — the VFS `may_open_dev` gate,
  decided before any LSM hook — not a kernel/userns restriction; `foot`
  runs clean through the relay, v2.14).
- **A `read` during a drag is labelled by its protocol, not its drag.**
  The `set` of a `start_drag` and the `serve` records on the active drag
  source are labelled `selection=drag` (the relay tracks the active drag
  — Phase 6.5.5), but the `read` on the stable-protocol data offer that
  a drag creates is labelled `selection=clipboard` — the protocol never
  says which selection a `receive` belongs to, so the stable-protocol
  offer can only carry the stable-selection label.
- **The sidecars are opt-in, not on by default.** `apse dbus-proxy`
  (Phase 7.2) and the optional `apse xwayland` satellite (Phase 7.3) run
  per instance; a plain `run` starts neither, so out of the box the host
  session bus is simply unreachable and there is no in-sandbox X server.
- **SELinux: local module built, installed and tuned (enforcing-mode
  tuning loop done, 2026-10-29).** `selinux/` ships a local module
  (`apse`) defining `apse_t` (supervisor/pipeline/sidecars) and
  `apse_app_t` (the sandboxed app), plus the `xserver_t` rules found
  missing in reconnaissance and the per-instance MCS mechanics
  (`src/mcs.rs`). The policy is written **directly in CIL** —
  `selinux/apse.cil` is the single source of truth *and* the install
  artifact (`sudo semodule -i selinux/apse.cil`, then `sudo restorecon
  -v /usr/local/bin/apse` for confined mode; no `.te`/`checkmodule`, no
  `build.sh`); installed, the stack is confined, and the tuning loop
  (audit2allow against a confined run, iterated until a confined
  `echo`+`cat`+`ls` produced zero denials) closed the known allow gaps.
  A first confined **GPU/Vulkan** run (task 10.1) added two more grant
  sets (decision #57): four app oversights (`lock`/`map`/`setsched`/
  `/dev` read) and the supervisor's **glibc NSS** path — the
  render-group precheck resolves through Fedora's `nsswitch.conf`
  (`group: files systemd`), so the confined supervisor reaches the
  systemd user-identity services (userdbd/homed/machined/nsresourced)
  transitively. The module deliberately does *not* join the base
  `domain` attribute (v2.25's rejection stands — the wave was oversights
  + NSS, not the escape surface). It deliberately does *not* do
  **file-level** separation (created objects are `s0`, not the instance's
  pair) — with the per-instance **state tree** as the one explicit
  exception (task 13.4) — nor the `signull` (kill -0) category gap,
  both unfixable in a module CIL (see the residual-risk bullets).
  Uninstalled, the stack runs unconfined exactly as before: the module
  is a second containment layer on top of the namespaces + nono, not a
  replacement.

## Relationship to flatpak (and other sandboxes)

The `/app` convention (decision #63) and the discovery tiers
(#64) borrow flatpak's *vocabulary*, which invites the question of
whether apse is drifting towards a flatpak clone. It is not, and the
convergences are worth separating from the divergences so the
comparison is on the record.

**Where it genuinely overlaps flatpak:**

- the `/app` idea — a conventional in-sandbox home for an app's files;
- the discovery tiers — a convention for where standalone apps live,
  like flatpak's `~/.local/share/flatpak` / `/var/lib/flatpak`;
- the `--no-sandbox` workaround for Chromium/Electron — the same one
  flatpak documents;
- dedicated SELinux types — flatpak ships its own policy module too.

These are surface convergences of *problem shape*, not of design.

**Where it diverges — and this is the whole point:**

| | flatpak | apse |
|---|---|---|
| **What it is** | A **packaging/distribution system** — build, install, version, update, remove apps | A **confinement runtime** — run *existing* binaries sandboxed |
| **The app** | Built *for* flatpak (a runtime + an extension format, OSTree commits) | Whatever the user already has — a downloaded tarball, an installed binary |
| **Install** | `flatpak install` pulls a commit into a repo | None — you point it at a dir or a binary |
| **The wall** | Namespaces + bubblewrap, *plus* its own sandboxing layer, *plus* portals for the desktop integration it has to mediate | namespaces + Landlock/seccomp + SELinux, **in-process**, no portal layer — the app talks Wayland directly through the relay |
| **Desktop integration** | Extensive (portals, xdg-desktop-portal, its own DBus surface) | Deliberately minimal — the relay + broker are the *only* desktop touchpoints, and they're policy gates, not integration |
| **State** | A repo you manage (`flatpak remotes`, updates) | A per-app private tree; no package management at all |

The deepest difference: **flatpak solves "how do I ship and run an app
I don't have"; apse solves "how do I run an app I already have,
confined."** Flatpak's center of gravity is the *repository*; apse's is
the *sandbox*. The `/app` and tier conventions are apse borrowing
flatpak's vocabulary for a problem flatpak happened to solve first —
not adopting flatpak's model.

**The tell:** if apse were becoming a flatpak clone it would be
growing a build step, a repo format, versioning, an install command, a
portal integration layer. None of that is on the roadmap — the plan
([PLAN.md](PLAN.md)) is all about the *sandbox* (namespaces, Landlock,
the relay, the broker, SELinux, MCS). The `app_dir`/discovery work is
explicitly framed as "the flatpak `/app` idea, **apse-shaped**" — the
shaping is the divergence. Convergent vocabulary, divergent
architecture: a sandbox that borrowed flatpak's best naming
conventions, not a packaging system in denial.

**And a container runtime?** The `(app, instance)` tuple is exactly
the *container-instance* key Docker/podman use — the app is the image
and configuration, the instance is what separates two parallel `podman
run`s of the same arguments (decision #68). apse deliberately adopts
that *semantics* — the per-instance runtime dir, cgroup, hostname,
keyring bus, MCS category pair, and now the per-instance state tree —
and `apse shell` is the `podman exec` analog. What it does **not**
adopt is the runtime *product*: no image registry, no `--rm`, no
lifecycle/ports/compose, no redistribution story. The focus differs:
Docker/podman make backend services **redistributable and
instantiatable across machines**; apse sandboxes **desktop apps without
losing the features they need** — clipboard between windows, hardware
accelerated rendering, persistent user state across reboots — and it
**borrows the host's read-only libraries** rather than shipping a
Flatpak-style runtime. The container analogy is a *naming* convergence
that makes the instance semantics coherent, not a product roadmap.

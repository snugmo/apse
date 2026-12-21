# Security review — reaching the user's files from inside the sandbox

**Status: open — S1 fixed (`dccb22d`, decision #69 — the shim is a
build-time artifact), S2 fixed (`20adf53`), S3 fixed (`bbd2093`), S6
fixed (`a91d7ed`), S7 fixed (`c4818e2`), S8 fixed (`40b842b`), S12
fixed (`6bd9ca0`), S13 fixed (`bbd2093`), S16 fixed (a) (`56cccde` (a)
and `5a3c0d5` (b)), S17 fixed (`73afba7`, proposal C —
quality-sweep-B #3), S18 fixed (scoped, same commit), S19 fixed part 1
(`4f3c932` state tree, `99d19a1` relabel, `f73c7b6` collision
backstop — parts 2 and 3 remain), S4 fixed (`bc1b811`), S5 fixed
(`87904dd`); the rest remain.**
Started 2026-12-18 as a
static review (the container it ran in has no compositor, no session bus
and a read-only cgroupfs, so `apse run` cannot start there). Continues in a
VM with a full sway session, where every "live" item below gets probed.

**Threat model.** A malicious process inside the sandbox wants the user's
*other* data: real `$HOME` documents, `~/.ssh`, other apps' private state
(`$XDG_STATE_HOME/apse/<other-app>/`), secrets (keyrings, tokens), or other
apps' screen/clipboard content. The app's own files are meant to be
reachable. The goal is that every other asset sits behind **multiple
independent layers**, so this review also maps where only one layer (or
none) stands.

**Method.** Code reading by hand plus four read-only review passes:
kernel layers (seccomp, supervisor, Landlock, namespaces), host-side code
operating on app-writable paths, desktop IPC (Wayland, Xwayland, D-Bus,
keyring, broker), and the SELinux module. Verification state per finding:

- **✔ code** — re-checked against the source by hand in this session.
- **traced** — a reviewer traced it in the source; not re-checked by hand.
- **live** — depends on runtime/compositor/kernel behaviour; needs the VM.

Related: `docs/quality-sweep-2026-12-b.md` (#1 is S1 below; #2 is S12;
#3's chroot-escape chain is revised by S17; #4 is the `--focus` trust bug;
#5 is the audit mime escaping).

## Layer map per asset (as of this review)

| Asset | Mount ns / chroot | Landlock | Supervisor | SELinux (confined only) | Known bypasses |
|---|---|---|---|---|---|
| Real `$HOME` docs | absent from rootfs | no grant | **none for reads** (S14) | no file read on `user_home_t` ✔ | S1, S2, S3, S9 (S4 ✔, S5 ✔) |
| `~/.ssh` | absent | no grant | none for reads | no read on `ssh_home_t` ✔ | as above (`SSH_AUTH_SOCK` in env: S5 ✔) |
| Another app's state | absent | no grant | none for reads | per-(app, instance) tree at the instance's MCS pair (S19 part 1 ✔) | S12 removes mount + Landlock at once |
| Host session bus / Secret Service | socket absent | no pathname-connect mediation (Landlock ≤ V6) | AF_UNIX check, racy (S15) | — | S2 (dbus-proxy pass-through), S15 (S4 ✔ killed the dir-fd half) |
| Other apps' clipboard/screen | — | — | — | — | S6 ✔, S7 ✔, S8 ✔ (deny-set; Xwayland's untagged connection still open — S9) |

Landlock itself held up: filesystem rules use `HardRequirement` (no silent
loss of read rules), rules sit on the new root's inodes, magic links in the
fresh procfs resolve to real dentries that Landlock judges. Only the
abstract-socket scope, Truncate and IoctlDev degrade on old kernels.

## Critical / high

### S1 — App can plant the pdeathsig shim that host Xwayland preloads (code exec on host) — ✔ code — **fixed** (`dccb22d`, decision #69)
`src/pdeathsig.rs:83` reuses an existing `pdeathsig-restore-15.so` in
`$XDG_RUNTIME_DIR/apse/<app>-<inst>/`; that host dir is bind-carried into
the sandbox read-write (`src/sandbox/mounts.rs:914` → `:1228`, Landlock RW
at `src/sandbox/policy.rs:179`); `src/xwayland.rs:323,340-347` puts it in
Xwayland's `LD_PRELOAD`. The `.c` can also be swapped before `cc` runs.
Defeats every layer (host process, user's full privileges; in confined
mode it runs as `xserver_t`). Confined mode does **not** stop it either:
`relabel_if_needed` relabels the planted file *to* `apse_shim_t`, which is
exactly what makes it mappable. Works within one session if the xwayland
sidecar restarts, otherwise on the next run that reuses the dir. (The
supervisor's own shim, `src/sandbox/mod.rs:318`, is preloaded only into
the app — harmless.) **Fix:** never reuse; compile into a dir the app
cannot reach (`$XDG_RUNTIME_DIR/apse/`, or the `/var/tmp/.apse/<inst>`
scratch) with `O_NOFOLLOW`, or embed the shim at build time. **Live:**
from inside, `cc -shared -fPIC -o $XDG_RUNTIME_DIR/pdeathsig-restore-15.so`
a constructor that writes a marker file, then restart the xwayland sidecar.

**Status (2026-12-21).** Fixed by decision #69 (`dccb22d`): the shim is
now a **build-time artifact** — compiled by `build.rs` at apse's build
time and embedded with `include_bytes!`, so a run never invokes a
compiler and there is nothing to plant. `ensure_shim` writes the
embedded bytes into `$XDG_RUNTIME_DIR/apse/` (the parent of the
instance dirs — the arm-socket location class, unreachable by the
sandbox), **never reusing** an existing file, via a temp name +
`rename(2)` for atomic publish; a planted file is overwritten, not
loaded. The app's copy is bound into the sandbox at a dedicated
read-only path (`/run/apse-shim/...`, outside the RW-granted instance
dir) with a Landlock `Read`-only grant — the second layer behind the
module's no-write grant on `apse_shim_t`. This also closes the
cc-less-host functional gap (a stock Fedora Sway Atomic desktop has no
`cc`, so the belt used to degrade silently; now it is baked in). No
committed `.so` — the C source stays in the repo (`shim/pdeathsig-restore.c`),
the artifact is produced fresh per build and per arch.

### S2 — `apse dbus-proxy` defaults to a full pass-through of the host session bus — ✔ code — **fixed**
`src/dbus_proxy.rs:125-139`: `--filter` is only passed when rules exist;
with no `--see/--talk/...` the app talks to every host service:
`org.freedesktop.secrets` (every stored secret), the systemd user manager
(`StartTransientUnit` → arbitrary host process → everything), file
indexers, portals (attributed to the host, per the README). Opt-in sidecar,
but its default is the unsafe one. **Fix:** always `--filter`; ship a
default rule set (`--talk=org.freedesktop.portal.*` and similar), make
pass-through an explicit `--unfiltered`. **Live:** `busctl --user list`,
`busctl --user call org.freedesktop.secrets ...` through the proxy socket.

*(Fixed in `20adf53`: `--unfiltered` flag added; without it, a default
rule set (portals, file manager, DBus service) is shipped and `--filter`
is always passed.)*

### S3 — The app keeps the launcher's controlling terminal (TIOCSTI injection) — ✔ code — **fixed**
No `setsid` before exec (only `keyringd.rs` calls it); `/dev/tty` is a bind
of the host node (`src/sandbox/mounts.rs:32`); no seccomp argument filter
on `ioctl`. Where `dev.tty.legacy_tiocsti=1`, `ioctl(0, TIOCSTI, …)` types
commands into the parent shell, which runs them outside the sandbox.
Without TIOCSTI, escape-sequence/answerback tricks remain. **Fix:**
`setsid()` in B before exec; seccomp `ERRNO` for `TIOCSTI`/`TIOCLINUX`
(bwrap does both). **Live:** `cat /proc/sys/dev/tty/legacy_tiocsti`;
`python3 -c 'import fcntl,termios;fcntl.ioctl(0,termios.TIOCSTI,b"#")'`.

*(Fixed in `bbd2093`: libseccomp filter denies `ioctl(fd=0, TIOCSTI)` and
`ioctl(fd=0, TIOCLINUX)` with EPERM. The `setsid` half is deferred — the
seccomp filter is the structural fix; `setsid` changes session semantics
and needs more careful testing.)*

### S4 — No fd sweep before exec — ✔ code, live — **fixed** (`bc1b811`)
`exec_app` (`src/sandbox/mod.rs:1530`) has no `close_range`/CLOEXEC sweep;
any non-CLOEXEC fd apse inherits reaches the app. An open *file* fd is
readable with no layer in the way (Landlock checks at open time). An
inherited *dir* fd allows `fchdir` + `..` out of the chroot (Landlock still
denies opens), and from there a relative pathname `connect()` to e.g.
`run/user/1000/bus` meets only the racy supervisor (S15). **Fix:**
`close_range(3, ~0U, 0)` in B right before exec. **Live:**
`ls -l /proc/self/fd` when launched from sway's `exec`, a terminal, a
systemd unit, and a launcher like fuzzel/wofi.
*(Fixed in `bc1b811`: `apse::fds::close_range_from(3)` — a raw
`close_range(2)` syscall (kernel ≥ 5.9), called in `b_branch` right
after the pdeathsig arm and before `app_env`/`exec_app`, so stdio
(0/1/2) survives and every descriptor ≥ 3 (CLOEXEC or not) dies at
the exec. Placement is after the seccomp-notify filter and the
Landlock floors are installed (`close_range` is not trapped — only
`openat`/`AF_UNIX` are), after the handoff ack (decision #26), and
after the handoff fds (`pw`, `ar`) were dropped — both were
`O_CLOEXEC` anyway. A pre-5.9 kernel returns `ENOSYS`: the run logs a
warn and continues without the sweep (graceful degradation, not
failure). Unit test in `src/fds.rs` plants a non-CLOEXEC pipe fd and
asserts the sweep kills it and spares stdio. Live on the enforcing VM:
a parent-planted non-CLOEXEC fd pair never reaches the app —
`ls -l /proc/self/fd` shows only 0/1/2 — and zero AVCs from the run.)*

### S5 — The app inherits the whole host environment — ✔ code — **fixed** (`87904dd`)
`exec_app` uses `Command` without `env_clear`; `app_env`
(`src/sandbox/mod.rs:1493`) only *adds* variables. Tokens and API keys
exported in a shell rc or the systemd user manager, `SSH_AUTH_SOCK`,
`KRB5CCNAME`, `GNOME_KEYRING_CONTROL` and similar all reach the app.
**Fix:** start from an allow-list (`PATH`, `LANG`/`LC_*`, `TERM`, `HOME`,
`USER`, display vars, the XDG vars apse sets) plus the profile's `env`.
**Live:** `apse run -- env` from a normal session.
*(Fixed in `87904dd`: the app's environment is now the **whole**
environment — `exec_app` `env_clear`s first. `app_env` builds a
curated allow-list base carried from the session environment
(`PATH`, `LANG`/`LC_*`/`LANGUAGE`, `TERM`, `HOME`/`USER`/`LOGNAME`/
`SHELL`, the XDG set), layers the profile's `env` on top (a user
override wins), then adds the apse-set vars (XDG_RUNTIME_DIR,
WAYLAND_DISPLAY, the Vulkan pair, DBUS_SESSION_BUS_ADDRESS,
LD_PRELOAD) last so neither clobbers them. A new profile field
`inherit_env` (default `true`) opts the base out entirely — the app's
env is then the profile's `env` + the apse-set vars only. A caller
that must hand a variable over (the integration suite's probe harness,
a wrapper script) uses the sanctioned channel: `--env KEY=VALUE`
(repeatable) or the `APSE_PROFILE_ENV` variable (same shape); a
malformed entry is a hard error, the same stance as a malformed
profile. Unit tests in `src/sandbox/mod.rs` cover the allow-list, the
profile layering and the opt-out; the integration suite's probes now
take their variables through `APSE_PROFILE_ENV`. Live on the enforcing
VM: a launcher exporting `SSH_AUTH_SOCK`/`KRB5CCNAME`/`GITHUB_TOKEN`/
a fake secret — none reach the app; `apse run -- env` shows only the
allow-list base + the apse-set vars; the profile `[env]`, `--env` and
`APSE_PROFILE_ENV` channels all work; zero AVCs from the runs.)*

### S6 — Clipboard: the default gives any focused sandboxed app the clipboard — ✔ code *(fixed `a91d7ed`)*
`ClipboardPolicy::Allow` is the default (`src/proxy/clipboard.rs:53-60`);
plain `run --wayland` (tagged socket, no relay) has no gate at all, and
wlroots sends clipboard and primary selection to whichever client has
focus. So a password copied from a password manager, or any highlighted
text, is readable by a sandboxed app as soon as it gets focus. The README
threat model says the clipboard is protected "from sandboxed reads", which
holds only for the relay with `--clipboard-policy deny`. **Fix:** make
relay + `deny` + broker the default GUI path, or correct the threat model.
*(fixed `a91d7ed`: the proxy's `--clipboard-policy` default is now
`deny`, and `--broker-socket` defaults to `$XDG_RUNTIME_DIR/apse-broker`
so a denied read is asked about by default — a missing broker only fails
closed. The threat model now holds for the relay by default. Tag-and-park
(`run --wayland` / plain `apse wayland`) still has no gate — there is no
relay to filter — so the default is accepted as inert there; that mode
remains the documented escape hatch.)*

### S7 — Clipboard `deny` gate: a rejected `set_selection` leaves `pending` set, and the next foreign offer counts as the app's own — ✔ code (apse side), live (compositor side)
`src/proxy/clipboard.rs:388-418`: any `set_selection`/`start_drag` naming
an own source sets `pending`; the next `data_offer` is put in `own_offers`
regardless of whose it is; only `selection`/`enter` (or the copy-out
hold path, `:307-317`, whose own comment calls a stale `pending` "a
read-gate bypass") clear it. If the compositor silently drops the request
(bad or stale serial, unfocused client), the next foreign offer is
forwarded under `deny` (`:572`). Same for primary via `pending_psel`.
**Fix:** answer read-backs of the app's own data in the relay (inject
`wl_data_source.send`) instead of forwarding them; failing that, match the
echo to the request and clear `pending` on `cancelled` and on a timeout.
**Live:** in the relay under `deny`, `set_selection(own, serial=0)`, then
copy in another app, then `receive` — does data arrive? Also a unit test
feeding that event sequence (today it returns `Forward`).
*(fixed `c4818e2`: the pending attribution is now tied to its source
object — the gate records the id of the pending `set_selection`/
`start_drag`'s source and clears it when *that* source is destroyed
(`wl_data_source.destroy` /
`zwp_primary_selection_source_v1.destroy`), so a rejected request can
never mis-attribute the next foreign offer. A destroy of a *different*
source keeps the pending (an app may hold several). The copy-out
release path hands the held write's source back so the re-armed
pending keeps the same protection. Both protocols are covered; three
new unit tests feed the destroy sequences. The review's
inject-`wl_data_source.send` / match-the-echo alternatives were not
needed — the destroy event is a deterministic proof.)*

### S8 — Wayland global filtering is a single deny-list layer — traced, live
Relay default policy is `Policy::all()` (`src/proxy/policy.rs:45-54`,
`src/main.rs:201-215`), so it forwards whatever sway shows a tagged client;
protection rests on sway's hard-coded privileged-globals check, which fails
open for any privileged protocol sway adds later. The relay's interface
table already knows `ext/zwlr_data_control_*`, `ext_image_copy_capture_*`,
session-lock, transient-seat, drm-lease. `receive` is gated only on
`wl_data_offer` and `zwp_primary_selection_offer_v1`
(`src/proxy/mod.rs:1195-1199`), not on the data-control offers. Possibly
still exposed to a tagged client: `xdg_activation_v1`,
`ext_idle_notifier_v1`, fullscreen toplevels (fake lock/password
screens). **Fix:** a built-in hard deny-set in the relay (capture, data
control, virtual input, input-method, foreign-toplevel, layer-shell,
session-lock, shortcuts-inhibit, output/gamma management, drm-lease,
security-context), then a default allow-list; make every `*offer*.receive`
fail closed; sway `for_window [sandbox_engine="apse"] title_format
"[apse] %title"`. **Live:** `wayland-info` inside the sandbox, both modes.
*(fixed (deny-set part), `40b842b`: the relay gained a built-in hard
deny-set (`HARD_DENY` in `src/proxy/policy.rs`) checked by
`Policy::allows()` *before* the allowlist, so a denied interface is
never shown and its bind fails even under an explicit `--allow-globals`.
Categories covered: capture (screencopy, image-copy, dmabuf export),
data control (`zwlr/ext_data_control_*` — the clipboard bypass),
virtual input, input method / text input / input panel, foreign
toplevel + workspace management, layer-shell, session-lock,
shortcuts-inhibit, output manager/power/gamma, drm-lease
(device/connector/request/lease), transient-seat, and
`wp_security_context_*` (nesting guard; apse's own tagging connects
directly to the compositor, so it is unaffected). No relay code change
was needed — `intercept_registry` already routes every global through
`allows()`. A unit test asserts every deny-set entry resolves in the
interface table, so a protocol rename cannot silently drop an entry.
The deny-set rests on apse's own list, not the compositor's — the
review's remaining suggestions (default allow-list, fail-closed
`*offer*.receive` beyond the two gated offers, sway title_format) are
unimplemented follow-ups; note tag-and-park has no relay at all.)*

### S9 — Xwayland sidecar: the app speaks X11 to an unsandboxed host process with an untagged Wayland connection — traced
`src/xwayland.rs:155` points Xwayland at the host's raw Wayland socket;
the spawn (`:333-338`) keeps the host env. Xwayland has no namespaces, no
Landlock, and in unconfined mode no SELinux. Any X server memory-safety bug
(the steady XKB/Render/XI CVE stream) reached via crafted requests gives
host code exec with the whole home and an *untagged* Wayland client
(screencopy, data-control, virtual keyboard). **Fix:** point Xwayland at
the instance's tagged/relay socket, run it in a keyringd-style micro
sandbox, clear its env. **Live:** `ss -xlp | grep -i x11`;
`tr '\0' '\n' < /proc/$(pgrep -f 'Xwayland :')/environ`.

### S10 — Shared netns: host and other-app loopback services — traced
Only `--network=none` restricts anything (`src/sandbox/policy.rs:246-249`).
Reachable: Chrome/Electron `--remote-debugging-port` (cookies, sessions),
Jupyter (often tokenless → host exec), JetBrains' built-in server
(63342), Syncthing, ollama, CUPS, LSP/debug adapters, other sandboxes'
listeners; `/proc/net/{tcp,unix}` is the host's (recon). The README lists
egress as residual risk but not *loopback into the user's own services*.
**Fix:** nono already supports Landlock V4 `tcp_connect_ports`/ProxyOnly
(`sandbox/linux.rs:1476-1560` in the nono crate); default to 80/443 only or a host
proxy that refuses loopback/RFC1918; better, a private netns via
`pasta --no-map-gw`. **Live:** `curl -s localhost:9222/json`,
`bash -c 'echo >/dev/tcp/127.0.0.1/63342'`.

### S11 — Host-side writes follow symlinks the app plants — ✔ code (full audit done)
Host-side code with the user's full privileges writes into app-writable
dirs through `std::fs::write`/`set_permissions`, which follow symlinks.
The two app-writable host sinks are the per-app state tree (persistent,
and **shared by every instance-id of the app-id**, so a still-running
instance can plant and a sibling instance's start triggers it, all in one
session) and the per-instance runtime dir:
- `write_fontconfig_hook` → `write_etc_file`
  (`src/sandbox/mounts.rs:700-712`, `:532`) on
  `<state>/config/fontconfig/fonts.conf`; the app plants
  `~/.config/fontconfig/fonts.conf -> /home/you/Documents/x` and the next
  run overwrites that file with fixed XML and chmods it 0644.
- `write_etc_files` (`:560-580`) into the runtime dir's `etc/` (persists
  between runs while a sidecar socket keeps the dir alive).
- `prepare_app_state` (`:122-147`) `create_dir_all` + chmod 0700 under
  `<state>/home/<.config, .local/...>`.

- `relabel_to` (`src/sandbox/mounts.rs:190`, used by `relabel_state_tree`
  over all apps' trees) and the keyring tree relabel in `src/keyring.rs`
  use `setxattr`/`getxattr` (follow symlinks), not `lsetxattr`. The walk
  skips symlink entries and only ever writes the correct label, so the
  residual is a dir→symlink swap race. Confined mode only; low.

Content is fixed, so this is destruction/chmod of arbitrary user files
(integrity, and 0644 on a private key exposes it to other local users),
not direct read-exfil. `write_etc_file`'s EACCES self-heal unlinks the
link and rewrites, so the clobber lands only when the target is already
user-writable. Confined mode blocks the state-tree writes/chmods (`apse_t`
can't write `user_home_t`/`ssh_home_t`); unconfined runs have nothing.
**Fix:** resolve every state-tree/runtime-dir path fd-relative from an
`O_PATH` handle on its root with
`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`, `fchmod` on the opened fd,
`lsetxattr`. **Live:** plant `~/.config/fontconfig/fonts.conf -> ~/marker`
inside, run the app-id again, check `stat ~/marker`.

Ruled out by the audit (all host-side, verified by reading): app_dir
discovery (resolved against the real home, which the app cannot write);
keyring passphrase and dirs (bound only into the daemon sandbox;
`ensure_default_passphrase` uses an lstat guard + `O_EXCL`); scratch
teardown under `/var/tmp/.apse/<inst>` (not app-reachable);
`sweep_runtime_dir`/teardown (lstat + non-following `remove_file`); the
dbus-proxy/xwayland socket and auth chmods (target files the sidecar just
created; worst case a benign chmod); `ensure_xdir`'s `remove_dir_all`
(std refuses a top-level symlink); `focus.rs`/`ps.rs` (read-only).

Functional side note: the user-fonts overlay (`bind_user_fonts`) runs
*after* the step-5 home bind, so `$HOME/.fonts`/`$XDG_DATA_HOME/fonts`
resolve into the **private** tree — it overlays the app's own fonts, not
the host's, contrary to its doc comment and README item 10a. Not a leak;
probably a feature bug. **Live:** compare `fc-list` inside and outside.

### S12 — App id `.` / `..` aliases the state root — ✔ code — **fixed**
`src/sidecar.rs:54` `validate_id` accepts `.` and `..`;
`app_state_dir` (`src/sandbox/mounts.rs:107-111`) then yields the apse
state root (`.`) or its parent (`..`): every app's private home,
read-write. This removes the mount-ns *and* Landlock layers at once
(both derive from the app id), and SELinux does not separate apps (S19).
Needs the user (or a profile/launcher) to pass such an id, so it's a
footgun, not an in-sandbox attack. **Fix:** reject `.`, `..`, leading `.`.
*(Fixed in `6bd9ca0`: `validate_id` rejects `.`, `..` and leading `.`,
in `src/sidecar.rs` and the `src/sandbox/namespaces.rs` copy; tests
assert it.)*

## Medium

### S13 — Host session keyring reachable — ✔ code — **fixed**
No `KEYCTL_JOIN_SESSION_KEYRING` anywhere; `keyctl`/`add_key`/
`request_key` unfiltered. The session keyring comes with the inherited
credentials (pam_keyinit usually links the user keyring into it) and the
app holds it as possessor: Kerberos KEYRING ccaches, fscrypt, NFS/CIFS
credentials. **Fix:** join a fresh anonymous session keyring in B; seccomp
deny the three syscalls. **Live:** `keyctl show @s` inside the sandbox.

*(Fixed in `bbd2093`: libseccomp filter denies `keyctl`, `add_key`, and
`request_key` with EPERM. The `KEYCTL_JOIN_SESSION_KEYRING` half is
deferred — the app has its own private keyring via the keyringd sidecar,
so denying the syscalls is sufficient.)*

### S14 — The seccomp supervisor is not a read layer — ✔ code
`BASE_READ` grants `/` Read (`src/sandbox/policy.rs:27`) and nono's
`path_covered_with_access` is a component-wise `starts_with`
(`capability.rs:2044` in the nono 0.83 crate), so every read-mode open passes; paths
aren't normalized. Traced: only `openat`/`openat2` are trapped (legacy
`open`, `creat`, `execve` never), and `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
(`src/sandbox/supervise.rs:484`) makes every check a TOCTOU. README lists
the supervisor as a layer; for reads it is none. **Fix:** treat `/` as
traverse-only in the supervisor; resolve with `openat2(RESOLVE_IN_ROOT)`
against `/proc/<pid>/root`; trap or EPERM `open`/`creat`. Or document it
as AF_UNIX-only.

### S15 — AF_UNIX connect/bind/send checks are racy; abstract scope silently dropped with `ipc="full"` or Landlock ABI < 6 — traced, live
The supervisor checks the sockaddr then `CONTINUE`s
(`src/sandbox/supervise.rs:540-570`); a second thread swaps `sun_path` to
an abstract name before the kernel's own copy. Under the default
`ipc="shm"` on ABI ≥ 6, Landlock's abstract scope still blocks it.
`ipc="full"` (or an older kernel) drops the scope with no warning
(`sandbox/linux.rs:1078` in the nono crate), leaving the racy check alone in front of the
host's abstract sockets in the shared netns: sway's own Xwayland
(`@/tmp/.X11-unix/X0`, typically no Xauthority → keylog/screenshots of all
X clients), D-Bus, ibus. **Fix:** require ABI ≥ 6 or fail; always request
the abstract scope (handle SysV IPC separately); private netns option.
**Live:** `grep ' @' /proc/net/unix`; a two-thread connect-swap program;
`xdpyinfo -display :0` under `ipc="full"`.

### S16 — `apse decide` without `--prompt` resolves the *oldest* prompt — ✔ code — **fixed**
`src/broker.rs:216-228`: app A keeps a dropped read pending; the user
presses their `decide --decision allow` keybinding meaning to paste into
app B; A gets the approval. An approval also opens a 1500 ms window
covering both selections and every offer (`src/proxy/mod.rs:1266-1268`).
**Fix:** require `--prompt` (or `--focus`) for `allow`; one pending prompt
per instance; scope the window to the approved selection and mime.

*(Fixed (a) this round: `Cli::validate` rejects `--decision` without
`--prompt` — the CLI can no longer resolve the oldest prompt at all;
the id comes from the listing. The broker core keeps its
oldest-by-default protocol behavior (the integration tests exercise it
directly).*

*(Fixed (b), `5a3c0d5`: the broker keeps **at most one pending prompt per
(app, instance)** — `BrokerCore::add_prompt` replaces a same-instance
pending prompt (the stale one is woken with a deny and leaves the
queue; its id becomes an `unknown-prompt` like any resolved one), so
the listing never shows two prompts from one instance and a stale
notification can never approve the wrong read. And the relay's 1500 ms
intent window is **scoped** (`ClipboardGate::unlock` takes the
selection, the approved mime, and the offer id; `window_covers` checks
all three before a foreign read goes through): an approval covers that
read and its re-reads only — a different selection, mime, or a new
copy elsewhere on the desktop is a new prompt. The app's own write
closes the window (the paste is done). New unit tests on both sides.)*

### S17 — Root swap via `chroot`: revised assessment — ✔ FIXED
Quality sweep B #3 assumed a nested userns gives `CAP_SYS_CHROOT` and a
chroot escape. The kernel's `create_user_ns()` returns `EPERM` when
`current_chrooted()`, so that chain should fail as built (and switching to
`pivot_root` would make nested userns creatable again — weigh that). The
open question was whether the app keeps capabilities after exec:
`userns.rs:18` and PLAN §3.1 say "the full ns cap set is held at exec",
and the code only checked pre-exec (`src/sandbox/userns.rs:157-179`). If
`CapEff` is non-zero, the classic `mkdir x; chroot x; cd ../..; chroot .`
escape works with no userns. Landlock still holds after a chroot escape.

*(fixed, proposal C — quality-sweep-2026-12-b.md #3: the swap is now
`pivot_root` + `umount2(MNT_DETACH)`, **split** across A and B. A does
`pivot_root` only; B (PID 1 of the new pid ns) mounts the fresh procfs
— the old root is still mounted, so the kernel's userns procfs visibility
rule (`mount_too_revealing`/`mnt_already_visible`) is satisfied — then
detaches the old root. The split is forced by that rule: detaching the
old root before the fresh procfs mount makes the mount EPERM (probed),
and `subset=pid` — the kernel's restricted-variant escape — hides
`/proc/mounts`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/sys`, which
apps and `dbus-daemon` need, so it is not viable. The nested-userns
trade is covered by the `policy.rs` deny filter (S18). **Live:** the
app's mount table shows no old-root mount, `/proc` fully functional,
`unshare -U true` → EPERM, `chroot /` → EPERM. The post-exec `CapEff`
question is now moot for the escape: there is no old root to walk back
to, by construction.)*

### S18 — No seccomp deny-list (kernel attack surface) — ✔ FIXED (scoped)
Installed: arch guard; notify on `openat/openat2/connect/bind/sendto/
sendmsg/sendmmsg`; EPERM on `io_uring_*`; `ptrace` EPERM unless `--debug`.
Everything else was allowed: `unshare`, `clone/clone3` NEWUSER, `setns`,
`keyctl`, `perf_event_open`, `userfaultfd`, `bpf`, `fsopen/open_tree/
move_mount`, `open_by_handle_at`, `process_vm_readv`, `pidfd_getfd`. Most
are blocked elsewhere (caps, Landlock's mount denial, pid ns), so this is
kernel-exploit surface, not a direct read path. **Fix:** a
bwrap/flatpak-style deny list.

*(fixed — `policy.rs` stacks a deny filter (evaluated first) over
`ptrace` + the **userns-creating** syscalls: `unshare`/`clone` with
`CLONE_NEWUSER` (jset bit test on the flags arg) and a conservative
`clone3` check (flags live in a userspace struct; the low word is
tested). This is the S17 nested-userns trade's countermeasure — with the
old root detached, `current_chrooted()` no longer blocks
`create_user_ns()`. A full bwrap-style deny list for the *other* entries
(`setns`, `keyctl`, `bpf`, …) remains open kernel-exploit surface; this
fix scopes to the userns-creating syscalls the S17 swap re-enables.)*

### S19 — SELinux layer gaps — ✔ code — **fixed part 1** (`4f3c932`, `99d19a1`, `f73c7b6`; decision #68 / Phase 13)
In confined mode `apse_app_t` has no file read on `user_home_t`/
`ssh_home_t` (good — a real third layer for home and `~/.ssh`). But:
`relabel_state_tree` labels **all** apps' trees `apse_state_t:s0`
(`src/sandbox/mounts.rs:149-190`) and `apse_app_t` has full RW on that
type (`selinux/apse.cil:2031-2032`): no per-app separation.
`apse_app_t` also has broad RW on `user_tmp_t` (`apse.cil:1649-1662`), the
type of most `$XDG_RUNTIME_DIR` and `/tmp` content. And confined mode is
optional; unconfined runs have no SELinux layer at all. **Fix idea:**
per-app MCS categories on the state tree (needs file-level MCS, which the
README says the module can't do today) or per-app types.

**Status (2026-12-20).** Three parts, tracked separately:

1. **State-tree separation — FIXED.** The state tree is per-(app,
   instance) (`$XDG_STATE_HOME/apse/<app>-<instance>`, `4f3c932`) and
   `prepare_app_state` relabels it at the instance's MCS pair
   `s0:c{app},c{512+instance}` (`99d19a1`) — the MCS category itself is
   now the coupled two-half pair (`017ba94`, `5925ccd`), so file-level
   separation falls out of the stock `mlsconstrain file { read } ( h1
   dom h2 )` on the `mcs_constrained_type` apse types. A run-time
   collision backstop (`f73c7b6`) refuses a `run` whose (app, instance)
   pair is already held by a live instance, so two live processes never
   share a pair. The README's "the module can't do file-level MCS" note
   was wrong and is corrected there.
2. **`user_tmp_t` breadth — OPEN, deferred to PLAN task 13.7** (note-only
   investigation): `apse_app_t`'s broad RW on `user_tmp_t` — the type of
   most `$XDG_RUNTIME_DIR` and `/tmp` content — is not separated by the
   per-instance pair; whether it can be narrowed or moved to the
   supervisor side is the open question.
3. **Confined mode optional — OPEN.** Unconfined runs still have no
   SELinux layer at all.

## Low / information leaks

- `/proc/net/unix` (and `tcp`) is the host netns's: host socket paths are
  visible. `/proc/self/mountinfo` shows host mount points (`$HOME`,
  `$XDG_STATE_HOME/apse/<app>`, the scratch dir). `/sys/{devices,class,dev}`
  expose hardware ids.
- Foreign selections' and drags' **mime lists** reach the app before any
  gate decision (`src/proxy/clipboard.rs:~338`); e.g.
  `x-kde-passwordManagerHint` reveals a password was copied.
- `--tagged-socket` placement inside the instance dir is documented, not
  enforced (`src/main.rs:342`): it would let the app bypass the relay.
- The `--focus` trust bug and unescaped audit mime strings: quality sweep
  B #4/#5.

## Checked and held

- Broker/decide/arm sockets: not in the rootfs (fresh `/run` carries only
  the instance dir), not granted.
- Keyring sidecar: private bus per instance, keyring dir per app at
  `$XDG_DATA_HOME/apse-keyring/<app>` (outside every bind), daemons in a
  micro-sandbox, passphrase host-side; no route to the host keyring or
  another app's bus found.
- A relay bind of a hidden global fails closed (`src/proxy/mod.rs:1448-1475`).
- Abstract sockets under the default `ipc="shm"` on ABI ≥ 6: two layers
  (supervisor deny + Landlock scope).
- `/proc` is a fresh procfs in the new pid ns (S, sidecars, host processes
  invisible); devpts is a fresh instance; `/tmp`, `/dev/shm` fresh tmpfs.
- apse's own handoff fds (notify fd, pipes, socketpair) are CLOEXEC or
  closed before exec.
- Landlock is `HardRequirement` for filesystem rules.

## Suggested VM test plan (order)

1. `env`, `ls -l /proc/self/fd`, `grep Cap /proc/self/status`,
   `unshare -U true`, `keyctl show @s`, `cat /proc/sys/dev/tty/legacy_tiocsti`
   + the TIOCSTI one-liner — inside `apse run` launched from a terminal and
   from sway `exec` (S3, S4, S5, S13, S17).
2. `wayland-info` inside the sandbox, tagged mode and relay mode (S8).
3. Clipboard: focus-read under the default policy; the S7 stale-serial
   sequence under `deny` (S6, S7).
4. `apse dbus-proxy` with no rules: `busctl --user list`, a Secret Service
   `SearchItems`/`GetSecrets`, `systemd-run --user` (S2).
5. Loopback: `curl localhost:<port>` for services running in the VM (S10).
6. Shim plant + xwayland sidecar restart (S1); fonts.conf symlink + second
   run (S11).
7. `ipc="full"` profile: `grep ' @' /proc/net/unix`, `xdpyinfo -display :0`,
   the connect-swap race (S15).

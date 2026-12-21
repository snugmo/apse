# apse rework: in-process sandboxing, no containers

## Status

Current: **v2.39** (proposed 2026-12-14). The latest landed work is **task 8.12** — the per-instance derived `/etc/machine-id` (decision #59): `run --machine-id derived|per-app|host` (default `derived`); the host's `/etc/machine-id` is no longer bound into the sandbox (A derives a per-instance id host-side and binds it over `/etc/machine-id` read-only). The SELinux module installs on the enforcing box (`semodule -i selinux/apse.cil`, after the `machineid_t` repoint — `dab72d2`) and now carries the `apse_keyringd_t` keyring-daemon domain (`8b34bbf`). The dev-VM verification of 8.12 is **done** (2026-12-18, enforcing): the integration case passes in the full suite on this box, and the live confined run verified all three `--machine-id` modes at zero AVCs — surfacing and fixing two SELinux gaps (the scratch teardown's `chr_file` unlink/getattr — the overlay workdir's kernel-made char-device node; and `--machine-id host`'s app-side `machineid_t` read, which the derived mode's filetrans never covered). The keyring zero-AVC *run* is **done** (2026-12-17, `30c5819` — see task 6.6 and `docs/keyring-sandbox-plan.md`).

*(Version history lives in git; the per-task implementation records live in §7, the design rationale in §6's decisions log. The retired per-version change log that used to sit here was removed 2026-12-17 — it duplicated §7 and git.)*

**Open:**

- **10.1** (Vulkan support — `run --vulkan`: **done and field-verified 2026-12-13**, `0d812bf`+`951d79f`+`34896b7`; `vkcube` renders with the AMD Radeon through `--gpu --vulkan --wayland`. The field run's real blocker was a missing `/sys/dev` bind — LESSONS #105. The confined-mode enforcing run is verified too (2026-12-13, after decision #57's grants — `497124e`): `--gpu --vulkan --wayland vkcube` under enforcing, **zero AVCs**. Task 10.1 complete).
- **Phase 9** (the architecture quality sweep — complete 2026-12-11: `21b659d`, `766470e`+`7605d1d`, `9ba02e0`, `b9e61da`+`abd6386`, `527a63b` (9.5, decision #55), docs follow-through; the `proxy_integration.rs` test-file split parked; see §7).
- **6.4** (the varlink tier) — parked until a released systemd ships `PIDs` in scope contexts (re-checked 2026-11-04: v263 still in development; Fedora 45's 262.1 has no user-bus varlink socket).
- **6.5.9** (the per-instance copy-out gate) — **complete** (v2.38; field-verified on the dev VM 2026-12-18, enforcing): the core hold/release chain — a sandboxed `wl-copy` through the `--copy-out-gate` relay is held (audit `gate=held`, the host clipboard unchanged), `apse arm --out --app-id/--instance-id` releases it (audit `gate=released`, the copy lands on the host clipboard), a never-armed hold lapses on the 30 s TTL (audit `gate=expired`, app alive, host clipboard untouched), and the app's exit expires the hold ("nothing pending" on a later arm) — **zero AVCs**; the `--focus` leg (sandboxed window resolved and released, host window refused — the `--proxy`-mode node-pid case) and the notification UX (the d-bus `Notify` call observed via `dbus-monitor`; no notification daemon installed on this box) are field-verified too, and the two-sandboxed-instance full chain (source `--out` → destination `--in`, a third instance's read still prompting) is an integration test (`tests/chain_sandboxed.rs`). The confined-mode arm-socket labeling (cf. decision #48) needs **no new grant**: the socket is born `user_tmp_t` under the `user_tmp_t` runtime parent (the kernel's default label), which the module already grants the relay. Deferred denial classes (user's call, accepted — not sandbox use cases): fish's completion *executing* the enumerated *daemon/init* admin tools (the v2.32 `application_exec_type` grant covers the dedicated user-tool types, so only the excluded daemon/init remainder stays denied), the `find /` class, the metadata sweeps (`getfattr -R`; the python3 man readlink sweep), and the `ping`/`traceroute` raw/ICMP socket class (a sniffing capability in a shared netns — a separate policy decision if it ever becomes a use case).
- **Phase 12** (device passthrough — WebAuthn/FIDO2 keys and conditional-access camera/mic) — parked feature idea recorded 2026-12-18 in §7 (Phase 12); not scheduled, no decisions made yet.
- **Phase 13** (per-instance state, the coupled two-half MCS category over `foldhash`, and `apse shell`) — **complete 2026-12-20** (decision #68): `5925ccd` (13.1 foldhash), `017ba94` (13.2 the pair), `4f3c932`+`99d19a1` (13.3/13.4 the per-instance state tree and its relabel — closes S19 part 1), `65a12e0` (13.5 `apse shell`), `f73c7b6` (13.6 the collision backstop). 13.7 (the `user_tmp_t` breadth question — S19 part 2) stays a note-only investigation. See §7 Phase 13.
- **Revisit later:** splitting `README.md` (now ~1000 lines / 10 sections) into multiple files — parked until a few more tasks land; the reasoning (one coherent architecture/threat-model doc, the `docs/` layer already absorbs depth, the split cost is anchor/link breakage) and the likely first candidates (the procedural "Running the relay" / "Adding an app" sections, and the opinion-essay flatpak comparison) are recorded in the 2026-12-17 conversation — re-assess size and section roles once the next batch of tasks is in.

The podman/quadlet layer is deleted (`9a909ec`); the remaining container-era artifacts (`docker-bake.hcl`, `systemd/`, `selinux/`) are deleted in the same rework. Containment moves into the `apse` binary itself: it becomes a CLI tool that, per app, creates Linux namespaces, builds a private rootfs, applies landlock + seccomp via the [`nono`](https://docs.rs/nono) library, and `exec()`s the app — with `apse` itself staying on the host as the **supervisor** (tagged Wayland socket, seccomp-notify handler, signal forwarding, systemd integration). systemd integration and SELinux policy are written **from scratch** in later phases.

---

## 1. Target architecture

```text
host user session (uid 1000, sway)
│
├── apse run --app-id rustrover -- <cmd>  ← supervisor, unsandboxed, host namespaces
│   │   - optional: registers itself in a systemd user SCOPE via D-Bus
│   │     (StartTransientUnit, PIDs=[self] — decision #35) — or plain
│   │     cgroup fallback
│   │   - tagged Wayland socket   (wp_security_context_v1, as today)
│   │   - services the app's seccomp-notify fd (decisions #22–#25)
│   │   - sd-notify, signal forwarding, waits on child
│   │
│   └── fork ──► app process      ← the sandbox, runs as UID 1000 (not root)
│       unshare user   (single-extent map: identity stays 1000, full
│                       ns cap set, 0 unmapped — decision #10)
│       unshare mount  → build the rootfs (ns-local CAP_SYS_ADMIN)
│       unshare pid → ipc → uts → cgroup → net
│       nono: landlock + seccomp
│       execve  (app is PID 1 of its pidns)
└── apse dbus-proxy / apse xwayland — host sidecars (Phases 7.2/7.3)
```

Compared to the container era:

- **Gone:** pods, containers, quadlets, Containerfiles, image layers, pod networks, SELinux CIL for `container_t` sidecars, MCS, `systemd-run` shell-outs.
- **Same in spirit:** unprivileged user namespace; private filesystem view; per-instance runtime dir under `$XDG_RUNTIME_DIR/apse/<instance>/`; tagged Wayland socket + compositor policy; GPU render nodes by direct device access; (later) filtered session bus.
- **Different:** the app runs as **uid 1000, not root**, inside the namespace (see §3.2) — stronger than rootless podman, and friendly to apps that refuse to run as root; landlock + seccomp via `nono`; cgroup ns under a systemd *scope* created over D-Bus (no `systemd-run`).

The supervisor stays *outside* the namespaces deliberately: it needs host access (compositor socket, session bus, cgroup files) and it is the process the seccomp-notify fd belongs to.

## 2. nono 0.80.0 — verified API surface

Checked against the published crate source before writing this plan.

- **Linux backend = Landlock LSM** (ABI detection via `Sandbox::detect_abi()`; network rules need ABI ≥ v4 → kernel ≥ 6.7; Fedora 45 is fine). Older kernels fall back to seccomp-based network filtering (`apply_auto()` returns the fallback state).
- **`CapabilitySet`** is the policy object:
  - fs: `allow_path/allow_file(path, Read|ReadWrite|…)`, deny-by-default
  - unix sockets: `allow_unix_socket(_dir/_subtree)` — tagged wayland socket, (later) dbus-proxy sockets, ssh-agent, X11
  - network: `block_network()`, `set_network_mode(Blocked|AllowAll|ProxyOnly)`, `allow_tcp_connect/bind`, `allow_localhost_port(_range)`, `allow_https()`
  - further knobs: `set_signal_mode()`, `set_process_info_mode()`, `set_ipc_mode()`, `with_resource_limits()`
- **`Sandbox::apply_auto(&caps)`** applies to the *calling process* (irreversible; inherited across `execve`). `prepare_*`/`install_*`/`apply_external()` primitives also support post-fork choreography (supervisor prepares the BPF, child installs) — verify which pattern to use in Phase 4.
- **seccomp** is built by nono itself (raw BPF, no libseccomp): a static filter (network block, arch guard) plus a **SECCOMP_RET_USER_NOTIF** filter routing `openat/openat2`, `bind/connect/sendto/sendmsg/sendmmsg` to a supervising process.
- **Supervisor IPC** (`nono::supervisor`): length-prefixed messages over a Unix socket, `SO_PEERCRED` auth, `SCM_RIGHTS` fd injection; pluggable `ApprovalBackend` (we start with an auto-deny `PolicyApproval`).
- License: Apache-2.0 — compatible with this repo's AGPL-3.0.

## 3. Sandbox construction (what the child does)

### 3.1 User namespace + the non-root credential model

Two kernel rules fix the shape of the map (verified in the v7.2.11 source — `kernel/user_namespace.c` — and empirically on this machine):

- `uid_map`/`gid_map` accept **exactly one successful write** (decision #9).
- An **unprivileged** creator may write **only a single extent of count 1 whose in-ns id equals its own uid/gid**: `new_idmap_permitted()`'s fast path requires exactly that (the ns owner is the creator's euid, set by `create_user_ns()`); anything larger needs `CAP_SETUID`/`CAP_SETGID` in the *parent* ns, which we don't have. Two extents sharing a parent id would in any case be rejected by `mappings_overlap()` — so the old two-entry `0 → self; self → self` map is **EINVAL** on modern kernels (decision #10). bwrap reaches multi-extent maps through the setuid `newuidmap`/`newgidmap` helpers; we deliberately don't.

So the map is the single extent `<real uid> → <real uid>` (and the same for gid), and `setgroups=deny` is written first, before the maps:

```text
<real uid> → <real uid>   (the app's identity — the in-ns uid from the
                             start; 0 is simply not in the map)
```

Sequence (in the forked child — apse itself stays outside the ns):

1. `unshare(CLONE_NEWUSER)`; write `setgroups=deny`; **one write** of `uid_map`/`gid_map` (the single extent above).
2. **Mount phase**: unshare the mount ns and build the whole rootfs (§3.3). We hold **the full ns capability set** throughout: `set_cred_user_ns()` grants the creator CAP_FULL_SET in the new ns and nothing on this path clears it (the 7.0 credential rework moved the setuid cap-clearing; empirically CapEff is still `000001ffffffffff` after the map write and after a no-op `setresuid(self)`). That is safe *by construction of the map*: every ns-local capability (dac, kill, ptrace, mount, …) only has effect on objects and processes inside our namespaces — and the only identity mapped into them is ours — so at exec time we hold no privilege beyond running the same command unconfined as the same user. The hard privilege boundary is nono's landlock + seccomp filter (Phase 4), which additionally denies the `setuid`/`setgid`/`setres*`/`sete*` family.
3. The remaining namespaces (§3.2).
4. **nono apply** (landlock + seccomp), then **`execve()` the app**.

The identity is locked **by the map itself**: the in-ns id is the real uid from the start, in-ns `0` is unmapped, so no `set*uid` call can ever move it (`setresuid(0)` is EINVAL; the only other mapped value is the same one), and a second map write is impossible (write-once). `verify_locked()` asserts exactly this before the exec and aborts (exit 126) if anything is off.

A subuid range for file *ownership* would need a second extent and hence a setuid helper (`newuidmap`); deferred (decision #10). Files the app writes are owned by its real uid on the host — identical to running unconfined. The app sees itself as its real uid (1000): no root-in-ns behaviour.

### 3.2 Remaining namespaces (order after the mount phase)

- **PID ns** — the intermediate fork A unshares the pidns, then forks once more: the app (B) is **PID 1**. A stays in the *parent* pidns, reaps B, and exits with B's status — the teardown we actually rely on (7.2's zap is a no-op for surviving members, #13/#14). `apse` stays outside both and sees A as a normal child for signalling/reaping.
- **IPC ns** — fresh (private System V + shm view).
- **UTS ns** — `sethostname("apse-<app>-<instance>")`.
- **Cgroup ns** — created and entered **before** unsharing: the instance sub-cgroup is `mkdir`'ed at the full path and entered via `cgroup.procs`, *then* `unshare(CLONE_NEWCGROUP)` — so the ns root **is** the instance cgroup and the app sees `0::/` (#20). The membership must be in place before the unshare takes its snapshot. (The order used to be even stricter — the self-bind of `/` made cgroup2 read-only mid-build; that reason is gone with the whitelist root, which never touches cgroup2, and the app's `/sys` carries none of it.) The supervisor rmdirs the empty sub-cgroup on exit. The cgroup2 fs itself is not re-rooted on 7.2 (#12); `/sys/fs` is left empty.
- **Network ns** — per-app mode, decided in §5 (default: *shared* host netns + nono filtering; `--network=none` = bare new netns).

### 3.3 Rootfs construction (mount phase, as ns-root)

The rootfs is a **whitelist** (decision #54): a **fresh tmpfs root**
carrying *only* the binds below — everything else is absent.

- **build scratch** — a `0700` dir at `/var/tmp/.apse/<inst>` (step 1) — carries the `/dev` nodes, the `sys/devices`/`sys/class` trees, the per-instance runtime dir, and the per-app state tree to the side of the build; the new root's tmpfs is mounted at its `root/` subdir — a plain subpath of `/`, so every bind source stays resolvable against the host root until the swap (decision #28)
- **`/` (the new root)** — fresh tmpfs (mode 755) at `{scratch}/root` — a skeleton of the standard top-level dirs (`usr` `etc` `opt` `proc` `dev` `sys` `run` `tmp` `var` `home`); the host's `/var/run` symlink is mirrored as the same string (it resolves into the fresh `/run`); read-only *semantics* for the app come from its real uid + nono (the `ro` flag on a bind of a foreign superblock is unattainable — #21)
- **`/usr` `/etc` `/opt` `/bin` `/lib` `/lib64` `/sbin`** — **`lstat`, never followed**: a real dir → a bind; a symlink whose target is a carried name → the same symlink re-created (the rpm-ostree layout); a symlink elsewhere → a bind of its canonical target; an absent name → no entry (or an empty skeleton dir); `/usr` and `/etc` are *required* — subpath binds — legal unprivileged (#18; a separate mount-root `/usr` would `EINVAL`); bind targets created *at bind time* (a later tree bind clobbers a pre-created subdir); passwd/group map consistently through the uid/gid maps; in enforcing mode even *reading* the layout links needs the #99 `lnk_file` grants
- **`/dev`** — fresh tmpfs + **bind-mount** of the host nodes `null`, `zero`, `full`, `urandom`, `random`, `tty`; `/dev/ptmx` is a **symlink** into the fresh `devpts` instance (a host bind would hand the app the host's pty master); a fresh private `/dev/shm` tmpfs (mode 1777 — the `wl_shm` path) — bind-mount, not mknod: the nodes keep their canonical genfs SELinux labels (`null_t`, `urandom_t`, …), so the confined domains need plain standard `open/read/write` rules (matches rootless-runc). Clear error if a host node is missing.
- **`/dev/pts`** — `mount devpts -o newinstance` — fresh instance, isolated from host pts
- **`/dev/dri`** — bind from host — GPU; user must be in `render` group (same requirement as rootless podman); `--no-gpu` skips
- **`/proc`** — a plain skeleton dir; **B** mounts the fresh procfs over it — the rootless-container pattern: B is the pidns PID 1; mounted *before* the capability set, so the Landlock `/proc` rule lands on the procfs inode
- **`/sys`** — fresh tmpfs + binds of `devices/`, `class/` — only the sysfs *mount root* is unbindable (#18); these subpaths cover DRM/PCI discovery; the cgroup view is the namespaced `/proc` (`0::/`) — `/sys/fs` stays absent
- **`/run`** — fresh tmpfs — per-instance dir (tagged wayland socket, supervisor socket, (later) the dbus-proxy socket, (optionally) ssh-agent): its *content* is the host's per-instance runtime dir, **carried into the step-1 scratch** and bound in from there — binding the host path directly would silently hit this fresh tmpfs's own empty stand-in dir (#28)
- **`/tmp`** — fresh tmpfs — `size=` from profile
- **`/etc/hosts`, `/etc/hostname`** — single-file `MS_BIND` from the per-instance runtime dir (`<runtime-dir>/etc/`) — task 8.10: the generated files carry the UTS name `apse-<app>-<inst>` (`127.0.0.1`), so it resolves on loopback from `files` with no DNS fallback. A single-file bind does not put the inode under the `/etc` dentry tree, so the `/etc` *dir* grants do not reach it: the file-level Landlock grants (`Read`) and `apse_etc_t` (read-only) mediate. Static for the instance's lifetime, removed with the runtime dir at teardown
- **`/etc/machine-id`** — single-file `MS_BIND` from the per-instance runtime dir — a **derived** id, not the host's (decision #59) — task 8.12: A derives a per-instance (`derived`, default) or per-app (`per-app` — the licensing-friendly mode) 32-hex id host-side before the swap and binds it read-only; `--machine-id host` is the explicit pass-through of the real file. `/var/lib/dbus/machine-id → /etc/machine-id` is re-created in the new root (the tmpfiles.d invariant) so dbus and systemd-facing consumers agree. Same mediation as the 8.10 files (file-level Landlock `Read`, `apse_etc_t`, `machineid_t` `getattr`+`mounton` on the bind target)
- **app home and XDG dirs** — binds of the per-app state tree over the standard locations — **decision #43** (decision #44: the private home is the only mode): a **private per-app** tree at `$XDG_STATE_HOME/apse/<app-id>/` bound over `$HOME` and the XDG locations (the container-era per-app home volume, re-implemented as binds; carried into the step-1 scratch — #28's trap; binds go home → config → cache → data → **state last**; the app's env is unchanged — the redirect is invisible; B `chdir`s to the app's home before the exec). Targets are new-root paths, never canonicalized.
- **profile `ro_binds` / `rw_binds`** — explicit binds into the new root — a target under the home or a carried tree lands where that tree already lands (a no-op); a target outside every carried tree becomes a real entry of the new root (e.g. the app's install dir `/opt/rustrover`) — the whitelist's explicit additions
- **`/var` `/boot` `/srv` `/media` `/mnt` `/root`** — **absent** (no entry) — the isolation: after the swap they are unreachable by path — stronger than the old masks (empty tmpfs); `/var` keeps a skeleton with `run/` only; other users' homes likewise absent (`/home` holds the app's user only)
Then **the swap** (decision #67): `A` `chdir`s into the new root and
`pivot_root`s on it (every bind source was resolved against the host's
root before it); `B` mounts the fresh namespaced `/proc` and then
`umount2(MNT_DETACH)`es the old root. Afterwards the scratch — and with
it everything unmounted — is **gone from the mount table**, not merely
unreachable *by path*: that is the isolation the masks used to provide
(stronger — the classic chroot escape has nothing to walk back to). The
**host** Wayland socket is deliberately *not* visible to the app — only
the tagged one — so the app cannot bypass the security context.

All of this happens **before** nono is applied, so seccomp never needs to permit `mount`/`mknod`/`unshare` for the app.

## 4. systemd integration (least-intrusive: one in-process call, no `systemd-run`)

**Revised 2026-10-23 after hands-on verification on the Fedora 45 target (#35):** the varlink-first plan is *inverted*. Every released systemd (≤ v261) lacks a varlink path that can attach PIDs to a scope, so **D-Bus on the session bus is the primary tier** — and it works on all distros that have a user systemd, old and new.

`apse run` attempts, in order, and logs which tier it landed on:

1. **D-Bus to the user systemd** (`org.freedesktop.systemd1.Manager` `StartTransientUnit` over the session bus; `zbus`, driven on a fresh local tokio runtime per call — see `src/systemd.rs`): unit `apse-<app>-<instance>.scope`, mode `replace`, properties `{ PIDs: [self] }` (**type `au`**, property name `PIDs` — that has been the name since scopes exist, v252). `systemd` moves **apse itself** into the new scope's cgroup. Then the existing #12/#20 flow is unchanged: A captures *its* current cgroup before unsharing (now the scope's) and mkdirs the instance sub-cgroup below it. **Verified on target:** the scope dir is *user-owned* (the user-session subtree `user.slice/user-<uid>.slice/user@<uid>.service/` is delegated to the user — all dirs/files uid-owned, so no `Delegate=` is needed and the user can `mkdir`/write inside the scope freely); the scope lands in `app.slice`; a child cgroup created by the user inside it accepts the app's pid; the scope **auto-stops and is removed recursively** (scope + children) when the last member (the supervisor, which exits last) leaves. Deliberately **no `StopWhenUnneeded`**: in v261 it is actively harmful for scopes (`unit_is_unneeded` stops any active jobless scope immediately — verified: scope vanished in the same second, member still alive). The empty-cgroup auto-stop already gives the desired "dies with the instance" lifecycle, and that has been stable forever. Stale-unit handling: on `UnitExists` (a loaded unit of the same name) → `StopUnit` best-effort → retry once.
2. **Raw-cgroup fallback (no session bus / no user systemd / call failed):** no unit at all. The instance sub-cgroup is created under the cgroup apse is currently in (user-slice leaves are writable by the user; creating child cgroups under a populated cgroup is legal in cgroup v2 — the no-internal-process rule only blocks enabling *controllers* there, which we don't need for a cgroup ns), and proceed. Documented degradation: no unit visibility/accounting.
3. **Future — varlink (when it can do this):** `io.systemd.Unit.StartTransient` exists since v261 but only for *services* (`ID`/`Description`/`Service{Type,ExecStart,RemainAfterExit}`); `SetUnitProperties` takes `Markers` only. A scope *without* PIDs cannot even start ("Scope has no PIDs. Refusing" — verified on target). A scope context with `PIDs` exists only on `main` (commit abde7e80d0, 2026-10-16; after v262 — will land in a future release). Revisit the tier order then: varlink needs no session bus at all.

`cgroup.subtree_control` writes (resource limits for the `app` sub-cgroup) are a later optional extension, not required for namespacing to work. The user-session delegation chain on Fedora 45 permits enabling `cpu`/`memory`/`pids` in user-owned cgroups (the user manager's `user@<uid>.service` has them in its `subtree_control`); `io` is not delegated, so no `io` limits from inside the session.

## 5. CLI design & network decision

```text
apse run      [OPTIONS] -- <command> [ARGS...]  # full pipeline, execs the app
                                                 # (--app-id selects the profile)
apse wayland  [OPTIONS]                        # tagged socket only
                                                 # (tag-and-park), or
                                                 # --proxy: the mode A relay
apse broker   [OPTIONS]                        # the prompt broker daemon
apse decide   [OPTIONS]                        # list / resolve pending
                                                 # prompts
apse dbus-proxy [OPTIONS]                      # host D-Bus sidecar (7.2)
apse xwayland   [OPTIONS]                      # host X satellite (7.3)
# later phases: profile show, status/stop
```

Key options: `--app-id`, `--instance-id`,
`--network={shared|none}`, `--gpu/--no-gpu`, `--wayland` with
`--listen <path>` / `--socket-activation`. There is no `--config` flag
(profiles are a fixed path) and no verbosity flag — logging is
`RUST_LOG` via `env_logger`.

**Network (decided):** `shared` (default) = the *shared* host netns,
currently **unfiltered** (egress allowed, no bind — matches the old
"egress allowed" behaviour at zero plumbing cost; nono's network
filtering would cover it but is a later phase — see the `cli.rs`
comment). `none` = a bare netns with only loopback, brought up.
Private-netns options (veth, pasta/slirp4netns) are a later hardening
phase, out of scope for now.

**App profiles** replace the quadlet drop-ins: TOML in
`~/.config/apse/apps/<app-id>.toml` (ro binds, rw binds, env vars,
network mode, gpu, tmp size). The app's home is
always the private per-app state tree (decisions #43/#44). New
deps: `nono` (pinned), `toml`, `serde`, and `zbus` (Phase 6, D-Bus
tier).

## 6. Decisions log

### Decision #1: Network default

Shared host netns + nono filter; `--network=none` for air-gapped; veth/pasta later

### Decision #2: UID inside ns

**Non-root (1000)** via a mapping that includes the real uid (§3.1, revised by #9, #10); subuid range deferred (#10)

### Decision #3: D-Bus proxy

**Deferred** to a later phase (after namespacing works)

### Decision #4: Xwayland

**Deferred** to a later phase

### Decision #5: App distribution

*Open* — run host-installed apps (`/opt/<app>` ro-bind) for now; GPG/fetch story undecided

### Decision #6: `apse wayland` subcommand

Keep (already tested; no unit file in repo anymore)

### Decision #7: Cleanup

Delete `docker-bake.hcl`, `systemd/`, `selinux/` (done this round). **`Dockerfile` still to decide** — it only existed to build the container image; propose deleting it in favour of a plain static build recipe.

### Decision #8: systemd integration

In-process unit-start call: **D-Bus session-bus `StartTransientUnit` primary** (`PIDs=[self]`), raw-cgroup last resort, varlink a future tier — §4, #34/#35

### Decision #9: `uid_map` write-once

**Confirmed.** Modern kernels permit exactly one write to `uid_map`/`gid_map` (verified in the v7.2 stable source and current master). The original design (single write of `0 self` + `self self`) turned out to be invalid — superseded by #10, which keeps write-once but makes the map a single extent.

### Decision #10: Map shape: single extent

**`<self> <self> 1`** (one extent, uid and gid). Kernel constraints: write-once (#9); an unprivileged creator may only write one extent of count 1 equal to its own uid/gid (`new_idmap_permitted()` fast path); two extents sharing a parent id are rejected by `mappings_overlap()` — so the two-entry `0 self; self self` map is EINVAL (bwrap uses the setuid `newuidmap` helper for more; we don't). Consequences: the identity is the real uid from the start, 0 is unmapped (`setresuid(0)` is EINVAL), the full ns cap set is held at exec — safe by construction of the map (§3.1) — and locked by nono in Phase 4. Subuid range for file ownership deferred (needs a setuid helper). Verified on 7.2.11-300.fc45; §3.1 rewritten; Phase 1 done.

### Decision #11: Target release

**Fedora 45** (machine upgraded; running 7.2.11-300.fc45). Kernel series 7.x; Landlock ABI ≥ v4 and unprivileged userns — verified on this machine (Phase 1.4).

### Decision #12: Cgroup ns view on 7.2

The **cgroup2 filesystem is not re-rooted** by the cgroup ns — only `/proc/*/cgroup` is namespaced. So the child captures its full cgroup path *before* unshare, unshares, then `mkdir`s the instance sub-cgroup at that full path and moves in via `cgroup.procs`. The supervisor `rmdir`s the empty sub-cgroup when the instance dies (best-effort). `/proc/self/cgroup` inside shows the clean relative path.

### Decision #13: pidns-init is unkillable

The first process of a pidns carries `SIGNAL_UNKILLABLE`: default-action signals are ignored, *except* SIGKILL/SIGSTOP from an ancestor pidns. Our app **is** pidns-init, so the shutdown protocol (Phase 5.4) is **SIGTERM, then SIGKILL fallback** — never wait for a TERM.

### Decision #14: pidns teardown on 7.2

When the ns leader exits, `zap_pid_ns_processes()` **does run** (`disable_pid_allocation()` proven), but on 7.2.11 the SIGKILL to surviving members is empirically a **no-op** — strays reparent, they don't die. We therefore don't rely on it: A (ns leader, in the *parent* pidns) reaps B and **exits by choice**, so nothing is left behind; exit codes propagate through A reliably (verified 5/5 for 0/42/137, incl. `128+sig` for signals).

### Decision #15: `/sys/class/net` is global

On 7.2 it lists interfaces of **all** netns (a global sysfs tree) — `unshare --net` still shows the host's. Per-netns verification uses `/proc/net/dev` (per-reader view) and netlink (`ip link`); the network tests do exactly that.

### Decision #16: Mount-ns naming/propagation quirks

The mount-ns symlink is `ns/mnt` (not `ns/mount`); `/proc/self/ns/` also contains `pid_for_children`/`time_for_children` entries. In mountinfo the word `private` is **omitted** (it's the default; only `shared:`/`slave:`/`unbindable:` tokens appear — host `/` shows `shared:1`). "View is private" is therefore asserted by *absence* of propagation tokens, gated on a host precondition that `/` is shared.

### Decision #17: The mount-ENOENT "flake"

**Not a kernel bug.** The mount test passed a non-NUL-terminated Rust `&str` to `mount()`/`umount()`; the kernel over-reads until a NUL, and the byte after the heap buffer is usually zero (worked) but occasionally not (garbage-suffixed path → ENOENT, sticky, invisible to `stat()`, stale dir left behind). v7.2 dcache/namei audited and exonerated (incl. the 98b6cf102b35 negative-dentry fix — a real but different bug). Fixed `a34ca6b`. Rule: **every path handed to a C interface is NUL-terminated** (the `cstr` helper in `src/sandbox/mounts.rs`).

### Decision #18: Binding mount roots

Binding the **mount root** of devtmpfs/sysfs/ext4 (e.g. `/dev`, `/sys` themselves) is EINVAL unprivileged on 7.2.11; any **subpath** or file binds fine. Hence `/dev`/`/sys` are rebuilt as fresh tmpfs + subpath binds (the scratch dir carries the node files out of the tree before the self-bind).

### Decision #19: `mknod` unprivileged

Unprivileged `mknod` of device nodes is EPERM on 7.2.11 (SELinux enforcing). `/dev` nodes and `/dev/dri` are therefore **bind-mounted** (canonical genfs SELinux labels preserved), never mknod'd.

### Decision #20: Cgroup ns root

The ns root is the unsharing task's cgroup **at unshare time**, so the instance sub-cgroup must be entered *before* `unshare(CLONE_NEWCGROUP)`: the app sees `0::/` (its own cgroup is the root; 7.2 renders it with a trailing slash). The Phase-2 order (unshare → move) rooted the ns at the session cgroup (`0::/app-N`) and is corrected; it must still precede the rootfs build (cgroup2 goes ro with the self-bind).

### Decision #21: ro-binds are unattainable

On 7.2.11 `MS_BIND\|MS_RDONLY` **silently drops the ro flag** on a bind of a foreign superblock (probed on `/`, on files, and in both one-shot and make-private variants); the two-step bind → `MS_REMOUNT\|MS_RDONLY` is EPERM (the sb's `s_user_ns` is init — we can remount only our *own* fs). §3.3 corrected: `/` and the `/sys` subpaths are plain binds; read-only *semantics* for the app come from its real uid (root-owned trees unwritable) plus the nono landlock/seccomp policy (Phase 4).

### Decision #22: One notify listener per thread

Linux allows a single `SECCOMP_FILTER_FLAG_NEW_LISTENER` filter per thread, so nono's AF_UNIX mediation filter (traps all `connect`/`bind`/`sendto`/`sendmsg`/`sendmmsg` — the family is checked in userspace, BPF cannot dereference) and the openat-logging filter must be one combined program (`PreparedSeccompNotifyFilter::with_openat_notifications`). Consequence: every `sendmsg` of the app (incl. all wayland/TCP traffic) is a supervisor round-trip — the supervisor must stay a tight, responsive loop or the app stalls. The filter is installed **before** `apply_landlock` (nono's requirement: the supervisor must see paths Landlock would block).

### Decision #23: Notify-fd handoff without SCM_RIGHTS from B

B's `sendmsg` is trapped by its own filter, so B cannot hand the listener fd to S via `SCM_RIGHTS` after install. Handoff: B writes the listener's *fd number* to a pre-made B→A pipe; A (unfiltered, B's parent, same uid) does `pidfd_open(B)`+`pidfd_getfd(num)` to take its own copy, then sends it to S over a pre-made S↔A socketpair. All three channels are created in S **before** the first fork and distributed at the forks (A closes the S-side copies, B closes the A-side copies). A dead B (zombie has no fd table) → handoff fails → S falls back to plain `waitpid` (landlock still enforced).

### Decision #24: Landlock needs explicit ancestor grants on Linux

A landlock rule is a default-deny floor: to reach a granted subtree the app also needs refer/traverse on every ancestor. nono's `path_metadata_dirs` (ancestor metadata grants) is macOS-only — on Linux the policy itself must grant `/` Read (and any other ancestor chains). Consistent with the current rootfs: the self-bind of `/` already shows the app every top-level directory, so Read-on-`/` adds no visibility.

### Decision #25: Supervisor decides (auto-deny), never expands

The supervisor's role in Phase 4 is mediation+logging, not expansion: openat/AF_UNIX notifications are answered `continue` (allowlisted) or `EACCES` (denied + logged); there is no fd injection, no approval flow. Abstract/unnamed AF_UNIX sockets are denied (nono's default for pathname mediation) — GUI apps that use abstract-socket IPC (e.g. Chromium-style) may need a per-profile relaxation, to be added if Phase 5's E2E hits it.

### Decision #26: Deterministic handoff: the verdict pipe

B blocks on an A→B verdict pipe before exec (`1` = exec, `0` = exit 126 — never an unsupervised exec): the seccomp listener is allocated `O_CLOEXEC` by the kernel, and `pidfd_getfd` on B succeeds only while B is still dumpable — *pre*-exec (an exec started mid-extract would pile the loader's `openat`s on the dying listener, and `seccomp_notify_free` completes every pending notification with `-ENOSYS`). A sends the verdict only after the extract + `SCM_RIGHTS` to S have completed. Two close-order invariants: B *inherits* the verdict read end (A closes its copy only *after* the second fork — closing it before the fork left B polling a dangling fd number), and A ignores `SIGPIPE` after the fork (a failure-path verdict can hit a pipe whose reader is already gone and must not kill A before it reaps B).

### Decision #27: nono's three-stage prepare/apply — the filter must never precede landlock's *prepare*

nono's `apply_landlock` calls `open_path_rule` → `open(O_PATH)` for every rule path; installing the seccomp-notify filter *first* traps those opens — B blocks in a notification wait with no supervisor running yet, a hard deadlock. The working order is nono's prepare/apply split: `prepare_landlock_with_abi` (opens all rule paths, while unfiltered) → install the combined filter → `apply_raw` (consumes the prepared fds; opens nothing). #22's constraint survives as *the filter must precede landlock's **apply***.

### Decision #28: The rootfs scratch lives on `/var/tmp`; the runtime dir is carried before the `/run` mask

The scratch must stay resolvable through every build step, so it cannot sit under any masked tree. The old location (inside the per-instance runtime dir) is under `/run` for the default `XDG_RUNTIME_DIR=/run/user/<uid>` — and a bind *source* resolved after the fresh-`/run` mask hits the fresh tmpfs's empty stand-in directory: a **silent self-bind no-op** that never crosses to the host (writes "succeed" into the throwaway tmpfs; the app-side socket is invisible). New layout: the scratch is `/var/tmp/.apse/<inst>` (mode 0700, hidden by the `/var` mask *and* the Landlock floor), and the per-instance runtime dir is carried into it in step 1 — the only point where its host path is still resolvable — then bound onto the fresh `/run`'s instance dir in step 5. S removes the scratch (and its parent) on exit.

### Decision #29: Raw pidfd syscalls: explicit zero flags; the *host* pid is the right argument

`libc` 0.2 (gnu x86_64) exposes `SYS_pidfd_open`/`SYS_pidfd_getfd` as numbers only, so they are called via `syscall(2)`. The kernel does `if (flags) return -EINVAL` for both, and a short `syscall(2)` call leaves the flags register uninitialised → spurious `EINVAL`; pass `0` explicitly. Also, `pidfd_open` resolves the pid *globally* (the init-namespace hash), so A — inside the fresh pidns — must pass B's **host** pid, which is exactly what `fork()` returns (`clone` returns `pid_vnr` = `level[0].nr`, never the caller-namespace-local pid; B's local pid `1` would be the wrong argument).

### Decision #30: The selinuxfs attr strings are NUL-terminated, and `trim` will not strip that

The MCS self-narrowing re-exec guard compared the read-back `/proc/self/attr/current` range to its target with `str::trim` — which does not strip the NUL the kernel appends — so the guard never matched and apse re-execed itself ~260k times. Fix: truncate at the first NUL before parsing (`mcs::parse_label`), and write the guard's target in the single-level form `mls_sid_to_context` returns (a low==high range collapses on read-back; LESSONS #30).

### Decision #31: Open `/proc/self/attr/exec` without `O_CREAT`

`std::fs::write` opens `O_CREAT\|O_TRUNC`; on a freshly mounted in-sandbox procfs that first open races a negative dentry and runs `may_o_create` — SELinux answers with an `add_name` denial on the `attr/` directory. Non-fatal (the kernel clears the flag and the open succeeds) but it logs a denial every run, and granting the full chain does *not* fix it (the open then proceeds to an `i_op->create` the procfs attr dir has no handler for → `-EACCES`). The fix is `OpenOptions::write(true).truncate(true)` — the file always exists, so no creation is asked for (LESSONS #31).

### Decision #32: The supervisor services *every* trapped notification, with no pid filter

`handle_notif` dispatches by syscall number only: the seccomp filter is inherited by the app's children, so the supervisor must service *every* trapped notification with the same capability set — a pid filter deadlocks multi-process apps (a child's notification is never answered). A failed verdict answers `EPERM`, never hangs. Confirmed by the Phase-5.5 Firefox e2e (a real multi-process GUI app to a clean SIGTERM shutdown).

### Decision #33: Signal semantics are mode-dependent (merge reconciliation)

`run` forwards SIGHUP to the app and exits **129** (there is no in-place rebuild of a live sandbox); the `wayland` modes treat SIGHUP as a *rebuild* (in-place re-exec in `--listen` mode, clean exit for a systemd restart when socket-activated). SIGTERM/SIGINT are always forwarded to the app (SIGKILL after 2 s — the pidns-init ignores default-action signals, #13). S sends `READY=1` to systemd after the handoff and untags the Wayland socket on teardown.

### Decision #34: Varlink first, D-Bus as fallback

(Superseded by #35.) `apse run` starts the scope via **Varlink** `io.systemd.Unit.StartTransient` on the *user* manager socket (`/run/user/<uid>/systemd/io.systemd.Manager`) — JSON over a unix socket, one request/response, no polkit, hand-rolled (~60 lines, no dep on the primary path). Requires **systemd ≥ 261** (`StartTransient` from commit 913b81735e; the `io.systemd.Unit`/`io.systemd.Manager` skeletons from 258); older stacks fall back to **D-Bus** `org.freedesktop.systemd1.Manager.StartTransientUnit` on the session bus (`zbus` — chosen over `dbus` 0.9: the maintained, stable, widely-used crate). Tier order at runtime: varlink → D-Bus → raw-cgroup; the outcome is logged.

### Decision #35: D-Bus primary, varlink deferred (supersedes #34)

Hands-on verification on the Fedora 45 target (systemd 261 at the time; the target has since moved to 262.1 — see the Open block's re-check) overturned the varlink-first plan. (a) `io.systemd.Unit.StartTransient` is **service-only**: a scope created without PIDs **refuses to start**, and a scope context with `PIDs` landed on `main` only after v262 (abde7e80d0, 2026-10-16) — no *released* systemd can do the operation via varlink (that is why 6.4 is parked). (b) D-Bus `StartTransientUnit` works on every user-systemd stack (scopes since v252; no polkit on the session bus): unit `*.scope`, mode `replace`, `{ PIDs: <au> [self] }` (array of uint32; reply type `(o)`, not `(uo)`). (c) `StopWhenUnneeded=true` is **harmful** on v261 scopes (verified: stopped immediately, member alive) and is not needed anyway — a scope auto-stops and is removed **recursively** when its last member leaves. (d) `Delegate=` is unnecessary (the user-session cgroup subtree is **user-owned**); the manager also lands transient scopes in `app.slice` — the instance sub-cgroup's parent is read from `/proc/self/cgroup` after the call, never assumed. D-Bus (`zbus`, `src/systemd.rs` — driven on a fresh local tokio runtime per call; the process-global one is dead in a forked child) is the primary tier for all distros; varlink is a future tier (6.4); the raw-cgroup path remains the last resort.

### Decision #36: The D-Bus sidecar's lifetime is a *fd*, and that fd must be *non*-CLOEXEC

`apse dbus-proxy` owns an `xdg-dbus-proxy` child (signalfd + pidfd `poll(2)`) and hands the proxy one end of a private **socketpair** as `--fd=3`. The fd must reach the child **without** CLOEXEC: `execve(2)` *closes* CLOEXEC descriptors (the inverse of the usual "protect the fd" reflex) — `pre_exec` dups the end onto 3, *clears* the flag, and closes the original. The proxy writes one `x` byte on startup (the sidecar's readiness gate) and exits when its fd sees the peer close — so even a SIGKILL'd sidecar tears the proxy down. Socketpair, not pipe: the installed GLib 2.90 does **not** fire that watch on pipe EOF, but does on a socket peer close (the same thing flatpak passes), and it masks `G_IO_ERR\|G_IO_HUP\|G_IO_NVAL` out of the events it hands `ppoll(2)` (an IRIX-era workaround) — so the watch fires on the kernel's unrequested `POLLHUP`. `pre_exec` also resets the child's signal mask (a proxy orphaned with every signal blocked would be killable only by SIGKILL). (The Phase-7.2 fd-misrouting incident — a rewrite dropped `--fd=3` from the *argv*; full write-up: `docs/postmortems/`.)

### Decision #37: Xwayland runs *host-side*, not inside the sandbox; the satellite owns a bound socket and a chosen display number

`apse xwayland` (7.3) gives a sandboxed app an X server by running Xwayland on the host as an ordinary Wayland *client* of the compositor, sharing only its X socket into the sandbox through the per-instance runtime dir. The in-sandbox alternative was rejected: the X server is the least-trusted component of the X stack (it can read every client's pixels and inject input) — a host-side satellite is the same documented trust tier as the dbus sidecar and the relay, not a new hole — and the private rootfs would need the entire X/GL stack for a rarely-used feature. The spawn mirrors sway's own: the sidecar creates and binds the socket itself (`-listenfd`, non-CLOEXEC — the #36 fd contract) and **must `listen(2)` it before the handoff** (Xwayland's `SocketReopen` adopts the fd *as-is* and never listens — an unlistened fd makes `accept(2)` fail `EINVAL` on every poll wake: a 100%-CPU hot spin; sway's spawn listens first). `-displayfd` is the readiness gate (the display number in use is written when Xwayland can take clients; a mismatch against `--display` is a hard error — it does not renumber, so the profile must name a stable display); `-rootless` by default, `-nolisten tcp` always. The originally-planned `-once` was XDMCP *session* semantics (a no-op for a non-XDMCP rootless Xwayland, which does **not** exit when its last X client disconnects) — dropped. The lifetime backstop for a SIGKILL'd satellite is the #42 `PR_SET_PDEATHSIG` belt — the `xserver_t` exec *clears* pdeathsig (a security-credential change), so it must be *re-armed inside the child* by an on-demand-compiled `LD_PRELOAD` shim (the full mechanism: #42). Given `-listenfd`, Xwayland does **not** create the conventional `/tmp/.X11-unix/X<N>` — the instance socket is the *only* host-visible X path.

### Decision #38: A custom SELinux module, or reuse of container-selinux?

**The module stays custom** — `apse_t` + `apse_app_t` (+ the `xserver_t` fix, later `apse_shim_t`), defined directly in CIL: `selinux/apse.cil` is the policy source *and* the install artifact (`sudo semodule -i`, one command for rules *and* file contexts; LESSONS #24-28). Reusing podman's types was rejected (2026-10-28, amended): it would leave the app in the more-privileged `container_runtime_t` domain, the label is third-party owned, and losing it degrades silently. **Per-instance MCS categories** (`src/mcs.rs`): one `cN` per (app-id, instance-id) via a stable FNV-1a hash; every confined apse process self-narrows via a `dyntransition` re-exec before creating or binding anything; B and the satellites carry the range into their execs; the broker narrows to single-level `s0`. The category isolates the instance's *processes* (the base mlsconstrain), not its *objects* (created objects are `s0` — file separation is the namespaces + landlock rootfs; LESSONS #29/#33). Details: `selinux/README.md` (the "Per-instance MCS" section).

### Decision #39: devpts must not be mounted `MS_NODEV`

The VFS `may_open_dev` (`fs/namei.c`) denies `open(2)` of **device files underneath an `MNT_NODEV` mount** (or a superblock with `SB_I_NODEV`) — an EACCES decided in the open-path permission check, *before* any LSM hook, and *never* audit-logged. Effect: the app could never open `/dev/pts/ptmx` (or any allocated pty slave) — every pty consumer in the sandbox failed at the first `open(2)` with EACCES regardless of DAC (0666), Landlock, or SELinux. A pure VFS gate on *device* files only, so it masquerades as a MAC problem (the pts *directory* opens fine). Fix: devpts mounts `MS_NOSUID` only (`src/sandbox/mounts.rs`); the fresh `/proc` keeps NOSUID/NODEV/NOEXEC (no device files under proc).

### Decision #40: The `run` teardown must not destroy a sidecar socket sharing the instance dir

The per-instance runtime dir (decision #28) is **shared**: the `--proxy` relay, the `dbus-proxy` sidecar, and the `xwayland` satellite all bind their public socket there, and a sidecar's listener outlives every `run` that shares the instance. The historical teardown was a blind `remove_dir_all` on every exit: the sidecar's listener fd survives the unlink, but its path is gone — the next `run`'s carry hands the sandbox an *empty* dir and the app finds no compositor. The fix is both halves of the lifecycle: (a) **teardown** (`remove_runtime_dir`/`sweep_runtime_dir`): the dir is swept level by level; each **socket** is liveness-probed with `connect(2)` (the same test `bind_socket` uses when refusing to steal a live socket) and kept while served (the probe connection is dropped immediately), stale ones are removed, **its own** tagged socket is unlinked by path without probing, and the dir is `rmdir`'d only when nothing live is left — the cleanup is **lazy**, so the sidecar never has to clean up after itself; (b) **sidecar (re)start** (`bind_socket`): `bind(2)` needs the parent dir, which the last teardown may have removed, so the bind recreates it first (owner-only 0700, tightened only when *we* just created it — a pre-existing dir keeps its mode, so an ad-hoc `--listen /tmp/x` must not re-mode `/tmp`); this also fixes the SIGHUP in-place re-exec. All teardown steps are best-effort: a failure loses only hygiene, never the run's result. (Verified e2e v2.14: a relay bound before a `run` survives the teardown, and the next `run` reaches the compositor through it.)

### Decision #41: A run must not orphan the app's namespace when the pipeline dies mid-run

**Run #1**: S died silently mid-run (no core, no journal event, no error line), A died shortly after, and the app's pidns (B is its PID 1 — #13: immune to default-action signals from outside) ran on forever; the only trace was the sub-cgroup `rmdir` failing `ENOTEMPTY`. Two holes can produce that cascade; both are closed (v2.15, LESSONS #37). (a) **`EINTR` was fatal in both reapers' blocking `waitpid`s** (S's through `?`, A's through a 126 exit): both block *exactly* the three signals they forward (the signalfd is their sole consumer), so every other signal is at default disposition and *delivered* — and a delivered signal interrupts `wait4`; `waitpid_retry` loops on `EINTR` in both (a dead A reaps nothing; a dead S takes the 2 s KILL escalation — the only thing keeping B finite). (b) **No backstop for any other S exit with the app alive** (an error `?`, a panic, a dead A reaped by S): the `AppKillGuard` is armed when the handoff completes and dropped at run's end; its `Drop` reads the instance sub-cgroup's `cgroup.procs` (recursive on cgroup2 — A + B + every descendant) and SIGKILLs whatever is alive. It does *not* rely on the kernel's zap of a dying pidns init (#14: on 7.2.11 strays reparent and survive); on the normal path the sweep is an empty no-op, and it fires — loudly — only when a live process is found. **Field-verified** by SIGKILL-ing A (old code: B+child immortal, `rmdir` `ENOTEMPTY`; new code: no process left). **Remaining boundary:** a *default-terminate* signal **to S itself** kills the guard with it (`Drop` runs only on unwinding exits, not on a fatal-signal death) — the actual run-#1 shape; closed by the `PR_SET_PDEATHSIG` cascade (#42).

### Decision #42: A S-death the `AppKillGuard` cannot intercept (a default-terminate signal to S itself) must still end the app (the run-#1 boundary left by #41)

The guard dies with S, so this needs a kernel-level `PR_SET_PDEATHSIG` cascade where each process's death propagates to the process it supervises (`src/pdeathsig.rs`; v2.16).
**A←S:** A sets `pdeathsig = SIGUSR1` right after its first fork (before the unshare; A never execs, so it survives).
Deliberately USR1, not TERM: A keeps the pre-fork TERM/INT/HUP block (it must survive a group-wide Ctrl-C until it reaps B), a pdeathsig that lands in a block stays *pending* forever, and nothing else in the pipeline sends USR1 — so the signal means exactly "S is gone".
The handler is installed *after* the second fork (B does not inherit it — B's USR1 stays at its default-kill disposition, the pre-exec answer to "A is gone") and only stores a flag; the delivery `EINTR`s A's blocking `waitpid`, `waitpid_retry` reports it *unwrapped*, and A kills B and exits 137.
**B←A:** 7.2 `fork` *resets* `pdeath_signal` to 0 (not inherited), so B re-arms USR1 itself right before its exec; a confined exec changes the process's SID, and `selinux_bprm_committing_creds` **unconditionally** zeros pdeathsig on *any* SID change (`security/selinux/hooks.c:2545`, `4ac212ad4e8f`) — so an `LD_PRELOAD` shim re-arms it after the exec. Of the 7.2.11 clearing paths (a *denied* `noatsecure` — granted on `apse_t → apse_app_t` but not on the `xserver_t` transition; an actual credential change — does not fire, same uid; the unconditional SID-change clear) none fire on a *same-domain* exec, so the belt survives: the shim is built only in confined mode (field-verified necessary, LESSONS #19-#20), where `ensure_shim` also relabels the `.so` to `apse_shim_t` and compiles it under a *pinned* exec context (LESSONS #41-#42).
The same module serves the `xwayland` satellite (`SIGTERM`); the shim file is signal-suffixed.
**Field-verified on both legs (2026-11-03, v2.17, LESSONS #44):** SIGKILL S → the belt's USR1, A's handler tears B down; SIGKILL A → the belt's USR1 observed in B (strace `si_code=SI_USER`, `si_pid=0` — the cross-pidns pdeathsig marker, a kernel-internal delivery invisible to the audit exit filter), and the `AppKillGuard` sweep ends the run, no orphans. The one piece not cleanly isolated (not load-bearing while the guard exists): B's own USR1-terminate disposition (B resumed via `restart_syscall` — an `SA_RESTART` action is suspected — and died on the guard's KILL, not the belt's).

### Decision #43: The app's `$HOME` and XDG dirs: the real home, or a private per-app state?

**Default: a private per-app state tree** (2026-11-11; the container-era per-app home volume, re-implemented as binds). The profile's `home` mode defaults to `"private"`: S creates, before the first fork, a **per-app (not per-instance)** tree at `$XDG_STATE_HOME/apse/<app-id>/` (home/config/cache/data/state subdirs, all 0700 — with the default state dir, `$HOME/.local/state/apse/<app-id>/`) and never removes it — it *is* the app's persistent state; the rootfs build (step 7) binds its subdirs over `$HOME` and the XDG locations.
Order and traps: the tree is carried into the step-1 scratch *before* the real home is replaced (a source resolved after that bind would hit the private copy — #28's trap); the binds go home → config → cache → data → **state last** (a state dir may nest under the data dir, and each target must resolve after the binds beneath it); targets under the home are pre-created by S, a custom XDG outside the home only when it exists. The app's environment keeps its historical XDG strings — the redirect is invisible.
**CWD:** in private mode B `chdir`s to the app's home before the exec — the inherited CWD is the host's launch dir, which disappears when the real home is replaced, and an app that forks and `chdir(cwd)`s before its exec (foot's `slave_spawn`) dies on the bad chdir. Landlock: one ReadWrite grant per existing target (the same strings in S and B resolve through the binds to the state-tree inodes); the mode is validated before the fork.
**Confined mode** (refined v2.21): the tree is the module's dedicated `apse_state_t` — the `apse` root that `apse_t` creates under `~/.local/state` (`gconf_home_t`) is *born* `apse_state_t` via a named filetrans (the five-field `typetransition` in this module store's CIL dialect — no `filetrans` keyword; on this kernel `filecon` does not label created inodes), and the no-rule default makes the whole subtree inherit it; S's setxattr walk does the one-time migration of a pre-module (gconf-labelled) tree and self-heals stragglers.
S gains the dir create/setattr/`mounton`/relabel grants; the app gains the full file lifecycle on the tree (incl. fish's `lock`/`watch`) plus `entrypoint`/`execute`/`execute_no_trans` on `apse_state_t` files (B's exec-context exec, and its own children) and the `apse_t → apse_app_t` fallback transition; `unconfined_t` gains the user's inspection lifecycle (full grant list: `selinux/README.md`). **Tests:** the rootfs reference test asserts a `$HOME` write lands in the per-app state tree, never the real home; the integration suite adds a hermeticity marker and a private-home write to the Landlock probe.

### Decision #44: The `home = "host"` profile mode (the legacy half of #43)

**Dropped** (2026-11-13, task 8.9): since v2.20 the private home has been the default and the only mode in use; `"host"` was pre-8.3 compatibility. Its costs — 14 module rules (the app-side `*_home_t` dir/file grants, the `apse_t → {user_home_t, gconf_home_t}` app transitions and their `process` mirrors, none of which a private-home sandbox can reach), mode branching in `policy.rs` / `mounts.rs` / `mod.rs`, and doc spread over four files — outweigh a convenience mode the threat model describes as "the isolation is from *other* users and the *system*, not from you". The profile's `home` field is removed entirely: `deny_unknown_fields` makes a `home = "…"` line a hard parse error, which is the migration signal (no built-in profile sets the field). The private home becomes unconditional: `prepare_app_state` always runs, the step-1 carry and the step-7 binds have no branch, and B's pre-exec `chdir` is unconditional. **Kept, because mode-independent:** the supervisor-side home rules (profile lookup and traversal, the state-tree creation, the one-time relabel migration walk) and the app-side *path-traversal* grants (`home_root_t` / `user_home_dir_t` — the bind target still sits at the real `/home/<user>` path). An app wanting specific *non-home* host paths still has `rw_binds`; home-subtree paths stay unreachable by design (that is the isolation).

### Decision #45: Toolchain definition: a curated set→packages table, or a build contract?

**A build contract** (2026-11-15; `docs/toolchains.md` §10): a toolchain is defined by a user **build script or Dockerfile** — the script auto-wraps into a three-line Dockerfile over the **release base image** (one OCI snapshot of the host OS per release, §9.3: the same `/usr` layout as the live system, so the built layer's paths align with what the runtime overlays onto). Built by `buildah bud --isolation chroot` as the user (child userns + chroot — no kernel mount features required; the §9.2 boundary holds: apse never spawns or links it; the build's network is gated by `--network`, on by default). Output: an OCI dir image + expanded root under `/var/tmp/.apse/toolchains/<N>/` (the §28 scratch convention); cache key `sha256(definition bytes ‖ base digest ‖ arch)`; built into a scratch dir and the store entry replaced only on success (a failed build leaves the previous artifact in place — the deployment-style integrity of §3.5); `apse toolchain build|list|rm` + the profile's `toolchain` field + ad-hoc `run --toolchain` (resolves the toolchains doc's §8#2). Runtime: a **read-only overlay** — no upper, no workdir: the target shape is `lowerdir=<store>/N/root:/` over the step-2 self-bind (toolchain files shadow same-path live files, everything else passes through, `/opt` and any prefix covered — §8#4 closes), and the verified §3.2 shape (per-target `/usr`+`/etc` overlays: scratch-bind lower, toolchain-subtree upper, per-instance workdir) stands as the fallback if the two-lower form fails the unprivileged clone on this kernel (LESSONS #83). Setuid content inside a toolchain is inert in the app (LESSONS #82). The §3.1 set table is superseded as the definition surface (it becomes what a script installs — the pure-RPM reference case); the §3.5 dnf-managed installroot remains the live-evolution variant and re-enters the system re-packed.

### Decision #46: The per-app state tree is invisible to `matchpathcon`/`restorecon` — a broader filecon drags it off `apse_state_t`

`matchpathcon`/`restorecon` compute an existing path's *expected* label from the filecon table alone; the named filetrans that labels the tree's inodes at creation is invisible to them. Without a matching filecon the nearest match for everything under `~/.local/state/apse` is the gnome module's broader `HOME_DIR/\.local(/.*)?` → `gconf_home_t`, so a `restorecon -R` drags the whole tree back off `apse_state_t` (the reverse of S's one-time migration walk). The fix is a third filecon in the module (2026-11-15): `HOME_DIR/\.local/state/apse(/.*)?` → `any (system_u object_r apse_state_t ((s0) (s0)))`. The 3.11 store routes `HOME_DIR`-prefixed filecons to the separate `file_contexts.homedirs` template (expanded by `genhomedircon` to `/home/[^/]+/…`, `system_u` → the user's selinux user — exactly the label S's relabel walk writes), and the file backend consults both `file_contexts.bin` and `file_contexts.homedirs.bin`, descending to the **deepest literal match** — so the deeper path beats the broader catch-all, as with the gnome module's own `.local/share` vs `.local`. `any` covers the tree's dirs, files, symlinks, sockets and fifos. A *custom* `XDG_STATE_HOME` outside the default location is out of reach of any filecon; that case is S's relabel walk. (Verified: `restorecon -nvR ~/.local/state/apse/` silent; `matchpathcon` on a deep file → `apse_state_t`; sibling `~/.local/state/other` → `gconf_home_t`. LESSONS #85.)

### Decision #47: The X socket and MIT auth file sit in the shared instance runtime dir as `user_tmp_t`, so the module must grant `xserver_t → user_tmp_t` (base→base) for them

**A structural `x/` subdir and a dedicated `apse_xsocket_t` type** (2026-11-15; the module's fourth filecon, LESSONS #86). The `xwayland` satellite creates `x/` in the instance runtime dir and places both the X socket and the MIT auth file there.
Labeling is the same mechanics as `apse_state_t`: the named filetrans `(typetransition apse_t user_tmp_t dir "x" apse_xsocket_t)` (the satellite is `apse_t` in confined mode) makes the subdir born the module's type, and the no-rule default of `security_compute_sid` (the parent's own type) makes the MIT auth file — created and written under it by `xserver_t` — inherit it.
The *socket file* is the exception: on `bind(2)` the kernel's `selinux_sock_graft` (PF_UNIX) copies the socket object's SID (the creator's — `apse_t`) onto the bound inode and it stays for the socket's life, so the file and every socket-class check on it land on `apse_t`; `xserver_t` holds the listener purely by fd (`fd:use` on `apse_t`, an existing rule) and never opens it by path, so the new type needs no `sock_file`/`unix_stream_socket` grant at all.
The three `xserver_t → user_tmp_t` base→base rules (auth-file `file`, socket `sock_file` + `unix_stream_socket`) are **removed**; the replacement is a single module→module grant on `apse_xsocket_t` (dir `add_name`/`getattr`/`search`, file create/write on the auth file). `apse_t` gets the creation/teardown set (incl. the stale-dir remove+recreate self-heal — no `relabelto` grant needed), `apse_app_t` is read-only (dir traversal + reading the auth file; the app reaches the socket by path — `connectto` on the existing `apse_app_t → apse_t`), `unconfined_t` gets inspection/cleanup.
The fourth filecon `/run/user/%{USERID}/apse/[^/]+/x(/.*)?` → `any (system_u object_r apse_xsocket_t ((s0) (s0)))` registers the expected label for `matchpathcon`/`restorecon` (`%{USERID}` → `[0-9]+` in 3.11's `file_contexts.homedirs`, the same route as the dbus/gnome modules) — without it these contents are context-less under the `<<none>>` catch-all, and a broader `/run/user` entry from any module could drag the subtree off the type (verified: `matchpathcon` on the `x/` dir and auth file → the type).
The `xserver_t` leg is not yet enforcing-verified (the satellite has not run in enforcing mode).

### Decision #48: The `x/` subdir should be per-instance (MCS `cN`), not `s0`

**The satellite relabels the `x/` dir to the instance's `cN`** (2026-11-18; the `xsocket_level` + `set_label` helpers in `xwayland.rs`/`pdeathsig.rs`). The `default_range` rule (`dir_file_class_set target low`) means a child object takes the *parent's* low level: the `x/` dir is born at `s0` (the runtime dir's level), and everything created inside it (the socket file, the auth file) inherits `s0`.
The fix is a post-creation `setxattr` of the `x/` dir to `{user}:object_r:apse_xsocket_t:s0:cN` (the satellite's own MCS category). Because the `relabelto`/`relabelfrom` grants are on the `apse_t → apse_xsocket_t` rule, the level-only change (same type, new level) passes the MLS constraint (`h1 dom h2`: `cN` dominates `s0`).
Once the dir is at `cN`, every child object created inside it inherits `cN` for free — the MIT auth file (the X11 authentication credential) becomes per-instance: a `cM` subject cannot read a `cN` object (incomparable categories). The `xserver_t` process itself runs at `cN` (typetransition from the satellite's `cN` range), so the X server can read its own auth file. **7.3 kernel correction:** on this kernel `unix_bind_bsd` does *not* call `selinux_sock_graft` (that is only in the accept path, `af_unix.c:1881`), so the bound socket file keeps the type-fallback label (`apse_xsocket_t:cN`) rather than being grafted to `apse_t` — actually better for #48: the socket is already at `cN` without a separate relabel.
The 7.3 VFS `dentry_create`→`may_o_create` adds a `dir:write` check (via `inode_permission(MAY_WRITE|MAY_EXEC)`) that the 7.2 `may_create` path did not have, so the `apse_t → apse_xsocket_t dir` grant gains `write` (and `create`/`setattr` for the dir lifecycle, `setattr` on `sock_file`/`file` for the socket and auth-file chmods). **Self-heal:** on restart the satellite checks the `x/` dir's label; if it has been dragged off `cN` (e.g. by a `restorecon`), it relabels it back.
If a live satellite is still bound to a stale dir, the satellite refuses to start (the liveness probe). `filecon` pins only the *type*; the runtime level is not expressible in a static filecon (the `((s0) (s0))` range in the filecon degrades to `s0` under `restorecon` — the satellite self-heals). **Known gap (accepted, base-policy scope):** `xserver_t` is *not* a member of `mcs_constrained_type`, so the stock MLS constraints do not apply to it — a compromised Xwayland of another instance could still read the auth file via the type grant.
Closing this requires adding `xserver_t` to `mcs_constrained_type` in the base policy, which the user declined. Details: `selinux/README.md` (the "Per-instance MCS" section).

### Decision #49: A failed *pre-fork* must not destroy an instance dir it does not own

**Non-destroying cleanup, and only when this run created the dir** (2026-11-19, v2.36). Incident: a duplicate `apse run --wayland foot` against a live instance was refused by the tagged-socket liveness probe, and the error path swept the whole per-instance runtime dir — the live run's `pdeathsig-restore-<sig>.{c,so}` and its `etc/` carry (task 8.10) were destroyed; the live socket alone survived (the sweep's liveness probe kept it), which is how the app kept running. The prepare path now records whether the dir pre-existed its `create_dir_all` and, on a preparation failure, cleans up only when it created the dir; the form is `remove_owned_runtime_dir` — the run's own named artifacts (the shim `.c`/`.so`, the intermediate `--listen` dirs walked up to the instance dir) removed, then `rmdir`. The `rmdir` fails harmlessly (`DirectoryNotEmpty`) if a sidecar sharing the dir arrived concurrently — its files stay, so the cleanup cannot lose anything it does not own. A pre-existing dir is left byte-identical.

### Decision #50: A failed *satellite* start must not destroy a live satellite's X socket

**Probe before the bind; a failed bind removes nothing** (2026-11-19, v2.36; #49's twin on the Phase 7.3 satellite). `xwayland::create_listen_socket` used to unlink the path after a failed `bind(2)` — for a duplicate satellite that path is the *live* satellite's X socket: the listener fd survives the unlink, but every new X client (and the compositor's respawn) finds no socket, orphaning a running X server from its clients. The path is now checked **before** binding, with the three-way test `wayland::listener::bind_socket` uses (decision #40's probe, applied to X): served by a live process (a `connect` succeeds) → bail, naming the live process; a refused connect → a stale socket of a dead server — remove it and proceed; a non-socket file → bail. A failed bind after that check cannot race into a file the old path assumed (the path was verified absent or its stale socket removed) and creates no file of its own, so the failure path removes nothing.

### Decision #51: A run that found the instance dir **pre-existing** must leave it at teardown

**Teardown routes by ownership** (2026-11-19, v2.36; #49's sibling on the *post-run* path). The 5.4 teardown swept the whole dir (decision #40 spares only *live sockets*): a run that found the dir already there — a duplicate of a live instance, or a `--wayland`-less run sharing an instance with a sidecar — destroyed the owner's plain files at exit whenever it died in setup (incident: the test suite's hardcoded `app/1..3` instances colliding with live verification instances — the live socket survived on the liveness probe, the `etc/` carry did not; the audit log records the denials). `teardown_runtime_dir`: a dir this run created gets the #40 sweep; a pre-existing dir is left in place, with only this run's **own** tagged socket unlinked by path (it created the file, or re-bound it over a stale one whose owner is provably dead — the preparation's probe refused to continue otherwise).

### Decision #52: The per-instance `/etc` files are written by runs in two confinement modes that label them differently

**Self-heal by recreation** (2026-11-19, v2.36). The module's named filetrans `(typetransition apse_t user_tmp_t file "hosts"|"hostname" apse_etc_t)` is *creator-type-scoped*: a confined run (the relabeled installed binary) births the files `apse_etc_t`; the label sticks to the inode across modes. A later run against the same instance in **unconfined** mode (a dev build, the test suite) opens them as `unconfined_t` — which the module grants only `getattr`/`unlink` on `apse_etc_t` (the deliberate "an unconfined run may clean confined residue" grant — no `write`) — and the truncate fails EACCES, killing the whole run in setup. This was the long-unexplained `the_rootfs_matches_the_reference` failure (first audit denial 2026-11-13, recurred 2026-11-19; DAC and every namespace combination were exonerated — the audit trail was the only record, LESSONS #91). A write-denied *pre-existing* file is removed and rewritten: a fresh inode takes the filetrans result for whichever mode creates it (`apse_etc_t` again in confined — the label is restored by construction; the parent's `user_tmp_t` in unconfined, which unconfined already has the full lifecycle of), and a concurrent reader is unaffected (the sandbox binds the file **by inode** at step 7.5; an unlinked inode outlives its path under the mount). A file that is neither writable nor removable is reported with both errors and a manual-removal hint.

### Decision #53: How the host pre-authorizes one paste for one instance without reopening the cross-instance hole (6.5.8)

**One-shot, TTL-bounded, per-instance tokens on the broker, consumed before the prompt** (2026-11-23, v2.37). An arm is a request/response on the existing N-D-JSON broker socket (`clipboard-arm` → `clipboard-arm-ack`) that only the host CLI can send — never the relay.
A token is keyed by `(app, instance)` (one per instance; a re-arm replaces it), one-shot, and TTL-bounded (default 10 s — shorter than the 30 s prompt timeout, so a standing pre-authorization and a stale arm can never silently permit a later paste); consumption is atomic with the prompt queue (the same lock) and happens *before* the interactive prompt, so an armed read never prompts; a non-matching `selection`/`mime` neither consumes nor covers, and an expired token is dropped (not covered). The allow for a consumed arm carries `via=armed` (the only known value; an unknown future value reads as an ordinary approval), which is what lets the relay's audit log distinguish the two consent paths that both deliver data: `gate=armed` vs `gate=approved`.
**`--focus` resolution refuses to guess** (a wrong pair is exactly the hole the prompt closes): the focused node's pid (dual-dialect i3-IPC — sway 1.12's 6-byte magic/14-byte header, classic's 4-byte/12-byte; the reply is read by its declared length because the compositor keeps the connection open) yields the instance from the in-sandbox `XDG_RUNTIME_DIR` in `/proc/<pid>/environ` (the path's *final* component) or from the `/proc/net/unix` socket-inode map (the *first* component after `apse/`); a candidate is adopted only when the pid itself or an `apse` ancestor names the same pair via `--app-id`/`--instance-id` (a uniquely splittable name is adopted without an ancestor — the `--proxy` relay is itself the `apse` process carrying both flags). A global (instance-less) arm is refused by design: it would match *every* relay's dropped reads.
`--auto-decide` brokers refuse arms (`error/auto-decide` — that mode answers prompts itself, so an arm would be inert). The `--in`/`--out` direction flags are deliberately deferred to 6.5.9 (the copy-out gate): a 6.5.8 arm is inherently paste-into.

### Decision #54: The sandbox root: a self-bind of `/` + masks (blacklist), or a fresh tmpfs root + explicit binds (whitelist)

**Whitelist** (2026-12-03; task 8.11). After the build, the only content the self-bind layer still carries is `/usr` (and the usrmerge entries), `/etc`, `/opt` (the app's own tree), and the root-level entries themselves — everything else is rebuilt (fresh `/dev` `/sys` `/run` `/tmp`, B's `/proc`) or masked. The self-bind exists purely to carry four trees, and its cost is an O(host-tree) recursive bind plus a mask subsystem that must *know* every path that should be hidden (enumerating `/home` and `/opt`, demoting protected-holding trees, the #99 follow-read class on layout links). The whitelist makes hiding the default: a fresh tmpfs root with explicit binds of `/usr` `/etc` `/opt` (layout-dependent: a symlink into an already-mounted tree is re-created as a symlink — lstat+readlink only, never followed — a real dir is bound), the per-app home tree, and the profile binds; the volatile trees land inside it. The whole mask subsystem (`mask_paths`/`mask_plan`/`demote`/`REBUILT` + enumeration + tests) is deleted, and the ostree `/root` `/srv` `/media` `/mnt` `/boot` paths are never walked during the build. Trade-off (accepted): paths under unmounted trees (`/var`, `/boot`, `/srv`, `/media`, `/mnt`, `/root`, other users' homes) go from *empty writable tmpfs* (today) to *absent* — an app writing `/var/log` today gets `ENOENT` (usually falls back to stderr; opt-in via profile `rw_binds`). Scope: this changes the world the app sees → the 0.2.0 line, not 0.1.1.

### Decision #55: A relay thread panicking on one of its own guarded invariants poisons the shared release-map lock — and `handle_arm_request` runs on the **event-loop thread**, so its `lock().unwrap()` would take the whole proxy down

**Recover from poison — the map is a routing table, not an invariant** (2026-12-11; task 9.5, the architecture sweep's one behaviour change). `ReleaseMap` (selection → the holding relay's poke end) guards nothing later code depends on: a stale or missing entry is already handled end to end — the poke finds no live holder, the arm reply is `released: false`, and the caller (`apse arm --out`) re-copies and re-arms. So the four production lock sites (`clear_release_map_entry`, the held-write insert in `observe_selection_write`, the two lookups in `handle_arm_request`) go through one `lock_release_map` helper: `unwrap_or_else` + a `warn!` + `into_inner()`. A poisoned lock therefore costs one warning and a possibly-stale routing entry, never the event loop. Test sites keep the plain `unwrap()` — a poisoned lock in a test is a test bug, fail loudly. Considered and **not** addressed (scope — the sweep's concrete finding): the broker's queue mutex has the same shape (connection threads and the decider thread share it); revisit only if a broker thread ever panics on a guarded invariant.

### Decision #56: How does a sandboxed app get **Vulkan** rendering when `/dev/dri` is already bind-mounted (the render node answers `DRM_IOCTL_VERSION` with major 64 — the node is alive), yet `vkcube` fails?

**Explicit ICD wiring, not device work** (2026-12-13; task 10.1, proposed). The blocker is *not* the device nodes: the whole-`/dev/dri` bind already carries `card*` (the logind `uaccess` ACL grants the desktop user rw on the card nodes, and a bind carries the inode — ACL + `dri_device_t` label intact), and the whitelist root's `/usr` mirror already carries `libvulkan.so.1`, the Mesa ICD JSONs and the DRI drivers. What is missing is the **loader's search configuration**, and the fix must not open a hole: the app's private home is *writable*, so the loader's default discovery (`$HOME/.config/vulkan/icd/`, `~/.config/vulkan/implicit_layer.d/`) would let a sandboxed app inject its own "driver". So `--vulkan` sets `VK_ICD_FILENAMES` to an apse-curated list of the host's `/usr/share/vulkan/icd.d/*.json` (explicit, host-side-scanned at run start; each JSON's `library_path` validated to resolve inside the mirrored `/usr` — an out-of-tree lib is bound alongside or the run errors with the offending path) and `VK_LAYER_PATH` to the mirrored `/usr/share/vulkan/implicit_layer.d`. The JSONs themselves need no bind (they are *in* the `/usr` mirror); only a non-`/usr` `library_path` would add a bind. `--vulkan` implies `--gpu` (error without `/dev/dri`); a precheck mirrors `precheck_gpu`'s shape (ICDs exist on the host; a card-or-render node openable — the ACL probe is a *test*, not a hard gate, since a headless machine legitimately has no card nodes but render-node compute still works). Presentation rides the existing `--wayland` path (the foot-through-relay verification is the precedent); surfaceless compute (`vulkaninfo --summary`) works without it. Confined-mode expectation: zero new module rules — the ICD JSONs/lib live in the `/usr` mirror (`usr_t`/`lib_t`, already granted read), the card nodes keep the canonical `dri_device_t` genfs label the module already handles, and the Landlock floor sees no new path (no bind outside the mirror).

### Decision #57: The first confined `--gpu --vulkan --wayland vkcube` run produced an AVC wave — should `apse_app_t` join the base `domain` attribute (reversing v2.25's rejection) to stop the denials?

**No — v2.25 stands; the wave was two unrelated causes** (2026-12-13). The AVC list decomposes by source, and neither cause is the `domain` question: **(a)** the *app* (`apse_app_t`) produced only **four** denials, all ordinary oversights (a `lock` on its own state files, a `read` of `/dev`, `setsched` on itself, a `map` of the GPU device) — **none escape-direction** (no `module_request`, no `setrans_t`, no `unconfined_domain_type` receive, no `process` probes to `init_t`), so the v2.25 "disarm the backstop" fear (the 121-rule `domain → X` escape surface) is *not* what generates AVCs; the explicit mirror is working, it just hadn't seen a confined GPU run. **(b)** the bulk is the *supervisor* (`apse_t`) — and `apse_t` was never what the `domain` decision was about. Its wave is **glibc NSS**: the render-group precheck (`getgrnam("render")`, run in S before the fork) resolves through Fedora's `nsswitch.conf` (`group: files systemd`), so the `files` backend reads the group/passwd files and the `systemd` backend reaches userdbd/homed/machined/nsresourced over the session bus. apse itself never names those services (its only D-Bus peer is `org.freedesktop.systemd1`, the transient scope) — they are glibc NSS connections on the confined supervisor's behalf, surfaced only because the supervisor now runs confined. **Fix:** the four app oversights granted explicitly; the supervisor's NSS path (file reads + the `connectto`/runtime-socket grants, the six systemd identity types + `init_var_run_t` declared in `cil_gen_require`) granted as a deliberate, commented set — *not* an audit2allow dump, and *not* by joining `domain`. The `domain` rejection's reasoning (the escape asymmetry, the missing uid-isolation safety net, base drift) is untouched by this wave and stays. **Field-verified (2026-12-13):** after `sudo semodule -i selinux/apse.cil`, the confined `--gpu --vulkan --wayland vkcube` run under enforcing mode produces **zero AVCs**.

### Decision #59: The host's `/etc/machine-id` is visible in the sandbox today (the `/etc` tree is bound wholesale) — it identifies the physical machine to every app, and machine-id-keyed licensing makes an N-instance sandbox look like N seats on one machine (or worse, N *machines*).

**Derive a per-sandbox machine-id host-side; never bind the host's** (2026-12-14; task 8.12, proposed). `run --machine-id derived|per-app|host` (default `derived`): A derives a 32-hex-char id **before the root swap** (host-side, `namespaces::derive_machine_id`) — two FNV-1a passes over a mode-keyed input (the same hash family as the MCS category, `instance_category`) — and writes it as `/etc/machine-id` in the per-instance runtime dir, bound over the host's like the task-8.10 `hosts`/`hostname` files (read-only; Landlock `Read` file grant; `machineid_t` `getattr`+`mounton` for the bind target).
`derived` keys `(app-id, instance-id)` — each instance a distinct identity, cross-instance correlation closed; `per-app` keys `(app-id)` only — one identity per app across instances, because **licensing**: an app keyed to machine-id (e.g. JetBrains) would otherwise count each instance as a new seat, and rapid re-activations of one key from many ids can get the *vendor account* flagged; `host` is the explicit pass-through escape hatch (the host's id bound through, documented as the residual it is).
The tmpfiles.d invariant is re-created in the new root — `/var/lib/dbus/machine-id → /etc/machine-id` symlink + `/var/lib/dbus` dir — so dbus and systemd-facing consumers agree on the sandbox identity. Fallback: a host with no readable `/etc/machine-id` gets a random `getrandom` id (the derivation input, not the output, is the secret — a random input is fine).
**Rejected:** random-per-run (breaks anything that persists against its own identity); deriving *from* the host id via the app (same exposure); `sd_id128_get_machine_app_specific` as the primitive (needs a valid sd-id128 *key* UUID — an app UUID would have to be invented and stored anyway; the FNV path reuses the repo's existing hash conventions and needs no new secret). **What this does NOT do:** it is not anonymity — the id is stable per instance and a vendor can still correlate an instance across runs; and it must not be used as a source of *secrets* (the derivation is not keyed by anything secret).

### Decision #59a: The supervisor's AF_UNIX mediation consulted **only the socket grants**, and every grant apse creates is `Connect`-mode (nono's `permits_bind()` is false for it) — so `bind(2)` of a pathname AF_UNIX socket was denied **everywhere, unconditionally**, and any app that offers a service at a socket (Chromium's SingletonSocket: bind, then connect from a sibling process) could never start inside the sandbox, no matter how writable its dirs were. The fs grants (`/tmp` RW, the private home/XDG tree, the instance dir) and the socket mediation never intersected. Found by the Goose (Electron/Chromium) field run 2026-12-14 — the python probe confirmed bind failing in every granted dir.

**Pathname AF_UNIX falls back to the filesystem grants** (2026-12-14, `socket_op_allowed` in `src/sandbox/supervise.rs`): a socket op on a path inside a `ReadWrite` fs grant is allowed (bind creates the file — the app must be able to write the path; connect/send follow the same write test). This is *not* an expansion (decision #25): Landlock already enforces the write side of the same grants, so the fallback only stops the supervisor from contradicting the floor — a path the floor denies the write to is denied here too. The explicit socket grants stay first (they are the *connect-only* grants for foreign sockets like the tagged Wayland one). The old `connect_to_ungranted_unix_socket_is_denied` test's premise died with decision #43 (the real home became a granted subtree — the fallback allows it by design); the regression is re-anchored outside every grant (`connect_outside_every_grant_is_denied`), plus `bind_inside_a_granted_dir_is_allowed` for the new path. Decision #25's "abstract/unnamed AF_UNIX may need a per-profile relaxation" stays open (Chromium uses abstract sockets too — the next Chromium/Electron gap if this one is fixed but the app still fails). **Field-verified 2026-12-14:** Goose (the Electron/Chromium desktop app) renders its welcome window through `apse run --keyring --wayland --gpu --vulkan -- goose --no-sandbox` — the SingletonSocket bind+connect chain works end to end; `--no-sandbox` remains required (Chromium's own sandbox needs its setuid helper, which the whitelist rootfs cannot provide — the standard Flatpak-style workaround).

### Decision #60: The app's `$HOME` is a private per-app tree (decision #43), so the host's `~/.local/share/fonts` was invisible — every app rendered without the user's fonts. Exposing them naively is a problem: a plain `MS_BIND` of the host's fonts dir cannot be read-only (decision #21 — the ro flag is silently dropped on a foreign superblock, `MS_REMOUNT` is `EPERM` unprivileged) and the app runs as its real uid, so it could modify the host's fonts; and sharing the host's fontconfig **cache** dir (Flatpak's model) would be a cross-boundary *write* — cache poisoning injects content into every host app that reads the cache.

**Write-immune overlay + a generated fontconfig hook; no cache sharing** (2026-12-14). Profile field `fonts` (default **true** — fonts are the most benign bind there is, and an app that renders text without the user's fonts looks broken): the host's `~/.local/share/fonts` (+ `~/.fonts`) are exposed at the Flatpak-style `/run/host/user-fonts` (+ `-legacy`) as **overlay mounts** whose `upperdir`/`workdir` live in the scratch (carried like the runtime dir, discarded at teardown) — every write the app makes is captured there and never reaches the host's fonts dir.
Linux has **no lower-only read-only overlay** (verified on this kernel: lower-only is rejected, `remount,ro` on a live overlay is refused, and a ro-bound lower still copies up), so redirection is the mechanism — the merged view looks rw, a determined app cannot tell, and a careless one cannot do harm. The lowerdir is the host's real dir, resolved **host-side** at mount time (no copy, no carry of the font data — the overlay keeps serving its inodes after the swap; mixed-fs lowers are fine, nested overlay lowers too).
A generated `$XDG_CONFIG_HOME/fontconfig/fonts.conf` points fontconfig at both paths — **no cachedir entries**: the app's fontconfig cache lands in its private `$XDG_CACHE_HOME` automatically (the stock `prefix="xdg"` entry), which is the safe shape. The hook lands in the app's **private XDG config dir** (the private state tree's `config/` subdir, bound over `$XDG_CONFIG_HOME` in step 5) — the location the stock `conf.d/50-user.conf` includes via `prefix="xdg"` — **not** `/etc/fonts/local.conf`: the task-8.10 per-instance /etc carry would have needed a bind target in the host's root-owned `/etc`, which the user-uid build cannot create on stock Fedora (three dev-VM failures, 2026-12-14).
The XDG dir is the app's own, so there is no bind of its own and no file-level Landlock grant — the home/config grants cover it, and in confined mode the file is `apse_state_t` (the state tree's label), which the app already has full grants on. Landlock: `Read` on `/run/host` only. **Rejected:** Flatpak's shared writable cache (cross-boundary write); a plain bind (uid-writable by the real-uid residual); identity binds at `$HOME/.local/share/fonts` (works, but mixes host-provided content into the private state tree — `/run/host` is the cleaner, ecosystem-standard surface); the `/etc/fonts/local.conf` hook (needs a target in the host's root-owned `/etc`).
**Field-verified** on the dev VM: `fc-conflist` shows the hook loaded from the app's private config dir.

### Decision #61: On a systemd-resolved host `/etc/resolv.conf` is a symlink into `/run/systemd/resolve/` — the sandbox's `/etc` tree bind carries that symlink as-is, but the sandbox's `/run` is a fresh tmpfs, so the target is missing and `getaddrinfo` finds no nameservers: every hostname lookup fails. Found by the Goose field run 2026-12-14 (`curl https://…` → "Could not resolve host", the only denial being the `io.systemd.Resolve` socket connect — Chromium's D-Bus resolver path, which the fallback to glibc then hits the dangling `resolv.conf` on).

**Materialize the host's effective `resolv.conf` host-side; bind it over the new root's** (2026-12-14). `write_etc_files` copies the host's `/etc/resolv.conf` content (following the symlink — the stub exists on the host, only the sandbox's `/run` lacks it) into the per-instance runtime dir; `bind_etc` single-file-binds it over the new root's `/etc/resolv.conf`. The bind target is a possibly-**dangling symlink**, so it is bound **without canonicalizing** (`canonicalize` fails on a dangling link; the kernel covers the symlink dentry — verified the host's own `/etc/resolv.conf` is untouched). The stub's `nameserver 127.0.0.53` keeps working under the default shared netns (the sandbox shares the host's loopback → reaches the host's resolved stub); under `--network=none` DNS is expected to be unavailable anyway. A host without a `resolv.conf` is skipped. Mediation: file-level Landlock `Read` (granted iff `/etc/resolv.conf` exists — `exists()` is false for a dangling symlink, so it matches the bind's own condition), `apse_etc_t` named filetrans (same set as `hosts`/`hostname`/`machine-id`). **Open:** the confined-mode `mounton` check on the bind target (a symlink target's label is host-dependent — the denial-driven loop would catch it; the unconfined path is verified).

### Decision #62: The supervisor's open mediation saw the app's *relative* openat paths as host-side scratch paths (`{scratch}/root/...` via `/proc/<pid>/...`) — strings no grant contains — and false-denied paths the inode-based Landlock floor allowed (found by the Goose field run: the `llm_request` log writes failed on a send syscall, field-confirmed 2026-12-15).

**Strip the scratch-root prefix before the coverage check** (`strip_scratch_root`, 2026-12-15, `1db658b`). The app runs chrooted into the new root, so a relative openat resolves through `/proc` to the scratch path of the new root; the supervisor translates it back to the sandbox-side path (component-aligned prefix removal) before `path_covered_with_access`. The translation can only **narrow** — a suffix outside every grant is still denied — and the Landlock floor (inode-based) is unchanged by it. (The entry was missing from this log when the fix landed; the code comments and `docs/enter-proposal.md` cite the number.)

### Decision #63: A standalone app (downloaded and extracted, not installed — Discord, BitWarden, the many Electron apps that ship no package) lived in the profile as a plain `ro_binds` of the user's extraction dir: the profile carried a personal path, the app found its binary at a different path on every host, and the bind's target shadowed the private-home bind in a way that only *worked* because the extracted dir happened to live under `$HOME`. There was no conventional in-sandbox home for user-installed code.

**Profile field `app_dir` → a rename bind at `/opt/apse/<app-id>`** (2026-12-17).
The flatpak `/app` idea, apse-shaped: the profile declares the host extraction dir (`app_dir = "/home/you/apps/discord"`), the build binds it read-only at the **conventional** in-sandbox path `/opt/apse/<app-id>` — the app is then launched from that fixed path regardless of where its files live on the host, so a profile is portable (no personal paths) and the app's world has one predictable home for user-installed binaries.
This is the **rename** bind the plain `ro_binds`/`rw_binds` never do (host source ≠ in-sandbox target). Two consequences it drives: (1) `host_trees` gains a `skip` list — with an `app_dir` the host's `/opt` bind is skipped so the skeleton `/opt` stays a plain writable tmpfs dir the target can be created in (a root-owned host `/opt` bind could never host it — the first build failed EACCES); the trade-off is that the host's `/opt` content is invisible to that app, defensible for a standalone app's own dir.
(2) The capability set's mount-point grant keys on a **per-view existence guard** (`app_dir_mount_point_exists`, the `user_fonts_target_exists` shape): the path exists only in B's view after the build, and nono's `allow_path` hard-fails on a missing path — S skips the grant, B makes it (LESSONS #113; an unguarded grant disabled the supervisor and cascaded into a `libtinfo.so.6` loader failure). The `/opt` subtree grant goes unconditional with an `app_dir` so S's supervisor string check covers the app's reads even on an rpm-ostree layout (`opt_is_bind()` false); the Landlock floor is inode-based and correct either way.
Read-only (an app dir is the app's *code*, never its data — data lives in the private per-app tree or an explicit `rw_binds`); a missing source dir is a hard error (same stance as a bad `ro_binds` entry). **Field-verified** on the dev VM (enforcing): a fake standalone app runs from `/opt/apse/<app-id>` with zero AVCs and the bind stays write-immune.
**Rejected:** top-level `/apse/<app-id>` (a new top-level tree; `/opt/apse` keeps the existing `/opt` semantics and the user's chosen short path); reusing `ro_binds` (path-preserving, personal-path-carrying); a symlink stand-in under `/opt` (binds follow it but the rename is cleaner than a link chain for a dir the app execs out of).

### Decision #64: Decision #63's `app_dir` removed the personal path from the *sandbox*, but the profile still carried one on the *host* (`app_dir = "/home/you/apps/discord"`) — every profile was machine-specific, and there was no conventional place to *put* a standalone app so that app-id alone found it. A system-shared tier was also missing (admins staging app dirs for all users).

**Opinionated discovery tiers, configurable via `~/.config/apse/config.toml`** (implemented 2026-12-17, `43f43d8`).
A standalone app extracted to the convention is found **by app-id alone**: the profile needs no `app_dir` at all. Two default tiers, in order — **user**: `$XDG_DATA_HOME/apse/apps/<app-id>` (`~/.local/share/apse/apps/`), **system**: `/usr/local/share/apse/apps/<app-id>` (the FHS local-admin location; note the XDG Base Directory spec has **no system-wide data variable** — `XDG_DATA_DIRS` is a search-path list whose default happens to start at `/usr/local/share`, and Flatpak deliberately used its own tiers instead; `/usr/local/share` is the honest system-data analog).
The in-sandbox mount point stays `/opt/apse/<app-id>` (decision #63) — discovery only changes where the source comes from. The tiers are **configurable**: an optional global `~/.config/apse/config.toml` (new, non-per-app; same `serde`/`deny_unknown_fields` discipline as profiles; a parse error is a hard error) carries `app_dir_tiers = [...]`, a list of directories with `<app-id>` appended, first match wins; the defaults are just the built-in list when the file or field is absent — one mechanism, no special-casing.
A leading `~` **is expanded** in this file — the one deliberate exception to the repo's "absolute paths only, `~` is not expanded" stance (profiles keep the strict rule): this is apse's *own* config, read by apse itself, and "the user's home" is exactly what the user tier must be to stay portable across machines. `app_id` is validated with `validate_id` (`[A-Za-z0-9._-]`) before any path join — the dir name carries no traversal.
Resolution: explicit profile `app_dir` wins (escape hatch, unchanged), else the tiers in order, else no app dir; a missing *tier* dir is skipped silently, a missing *explicit* `app_dir` stays a hard error (decision #63's stance). User tier before system tier falls out of the default list order; a config may reorder or drop tiers — that's the point. SELinux: nothing new needed (the source label follows the discovered dir — `user_home_t` for `~/.local/share`, `usr_t` for `/usr/local/share`, both already granted to `apse_app_t`).
**Field-verified** on the dev VM (enforcing): the user tier, the system tier, a custom tier via `config.toml`, the explicit-wins escape hatch, and the no-app-dir case all run with zero AVCs. **Rejected:** `XDG_DATA_DIRS` as the tier source (a search-path list, not a tier config; its default would hardcode the tiers anyway); `/opt/apse/apps` for the system tier (collides conceptually with the in-sandbox `/opt/apse`); Flatpak's `/var/lib/...` (state-shaped, not data-shaped); requiring absolute paths in `config.toml` (the user tier would stop being portable — the user explicitly chose `~` expansion here).

### Decision #65 (PARKED — follow-up hardening): a dedicated SELinux type for the apse app dirs, in the shape of libvirt's `virt_content_t`.

**Not implemented; recorded so the reasoning survives the conversation** (raised 2026-12-17, after decision #64 landed). The app dirs are the one input a sandboxed app *reads its code from* but must **never write** — the same relationship libvirt has to firmware images and installation ISOs, which it labels `virt_content_t`: readable by the qemu processes and the rest of the runtime, **read-only by construction**, never a write target. apse's equivalent is a dedicated type (say `apse_appdir_t`) for the discovery tiers' content.

**Why the discovery convention (#64) is the prerequisite.** Before #64 the mount point inherited whatever label the *source* happened to carry (`user_home_t`, `usr_t`, …) — different per app, not something a policy could target, and the inherited-label gap (flagged under #64) meant an exotic source label relied on whatever grant that label had. With the convention, **every** app dir arrives through the same two tiers, so a single static `filecon` can label them deterministically: `HOME_DIR/.local/share/apse/apps(/.*)?` and `/usr/local/share/apse/apps(/.*)?` → `apse_appdir_t` (the module already ships filecons — `selinux/README.md` §file contexts; `restorecon`/`matchpathcon` compute them, no relabel-by-apse needed). The bind at `/opt/apse/<app-id>` preserves the source inode's label, so the app's read is checked against a single narrow `apse_app_t → apse_appdir_t` grant instead of riding the broad `user_home_t`/`usr_t` grants that exist for other reasons — a real confinement improvement, the same shape as the existing `apse_state_t`/`apse_etc_t`/`apse_keyring_t` dedicated types.

**Constraints that shape it.** (1) apse runs as the real uid and **cannot relabel the source** (`setxattr` on a `user_home_t`/`usr_t` dir to a new type needs `relabelfrom`/`relabelto` on the source label, which apse's domain lacks over the user's home — and relabeling a chunk of the home would be invasive anyway); the labeling is **static via filecon**, opt-in per box (fires once the module is reinstalled + `restorecon` has run), so it can't regress a box that hasn't adopted it. (2) The system tier is root-owned — the admin provisioning it `restorecon`s it, same as any `/usr/local` content. (3) The `virt_content_t` analogy is the *policy intent*: read-only content the runtime consumes, never writes — which matches the app_dir bind's read-only stance (#63) exactly.

**Rejected for now:** doing it as part of #64 (it's a SELinux-module change — `selinux/apse.cil` + `selinux/README.md` — with its own field-verification pass; #64 is already field-verified and committed); a generic "dedicated type" without the `virt_content_t` read-only framing (the framing is what makes the grant narrow and the intent legible).

### Decision #66: A `pdeathsig` cannot kill a pid-ns init — the keyringd sidecar-death backstop is decision #42's A←S leg plus an explicit SIGKILL of B (2026-12-19).

`apse keyring` (the `keyringd` micro-sandbox, `src/sandbox/keyringd.rs`) armed **no** lifetime backstop, so a SIGTERM (or SIGKILL) to the sidecar orphaned **B** (the pid-ns init) and both daemons: B is sealed in its own pid namespace and ignores default-action signals from outside it (decision #13), and nothing signalled it. Field-confirmed: sidecar dies, A survives stuck in `waitpid` (reparented), B survives, the bus + keyring daemons survive.

**The first fix attempt — a `pdeathsig` SIGKILL cascade sidecar→A→B — was field-disproved live.** A C harness (and the live tree) showed a `pdeathsig` **is** delivered across the pidns boundary (decision #42's own strace note: `si_code=SI_USER`, `si_pid=0`) but **does not kill B**: B is pid-ns init, so the default-action SIGKILL/SIGTERM queued at it is ignored (decision #13). Live: SIGTERM to the sidecar killed A but **B survived**. A `pdeathsig` reaching a process is not the same as a `pdeathsig` being *able to kill* it — the delivery and the killable-action are two different kernel steps, and pid-ns-init breaks the second.

**The fix ports decision #42's proven A←S leg** (which the run pipeline already field-verified) and supplies the explicit kill that #42 gets from the `AppKillGuard` (keyringd has no guard):
- the sidecar arms `pdeathsig = SIGUSR1` on A right after its fork (SIGUSR1 = "sidecar is gone"; nothing else sends it, and it `EINTR`s A's blocking `waitpid`);
- A installs a **flag-only** SIGUSR1 handler *after* the second fork (B does not inherit it) and, on `EINTR` with the flag set, **explicitly `kill(B, SIGKILL)`** — a SIGKILL from an ancestor namespace *is* delivered to a pid-ns init (decision #13), and B's two daemons die with the pidns (`zap_pid_ns_processes`);
- the daemons keep their own `pdeathsig = SIGTERM` (armed in `daemon_child_pre_exec`): they are B's **ordinary** children, not pid-ns inits, so a `pdeathsig` SIGTERM *is* delivered and kills them when B dies — the last belt.

Field-verified live: SIGTERM **and** SIGKILL to the sidecar both tear the whole tree down (log: `A: the sidecar is gone (pdeathsig) — killing the daemon host … and exiting`); the normal lifecycle is unchanged. The durable rule: **a `pdeathsig` is a wake-up, not a guarantee of death, for a pid-ns init — pair it with an explicit SIGKILL from the ancestor namespace** (the run pipeline does this via `AppKillGuard` + `a_tear_down`; keyringd now does it via `keyring_a_tear_down`).

### Decision #67: The root swap is `pivot_root` + `MNT_DETACH`, **split** across A and B — the detach must follow the fresh procfs mount (2026-12-20).

Quality-sweep-2026-12-b.md #3 / security review S17: the root swap was `chdir` + `chroot(".")`, which left the host root **mounted** in the namespace — the classic `mkdir x; chroot x; cd ../../..; chroot .` escape works for any process holding `CAP_SYS_CHROOT` (the userns creator holds the full ns cap set at exec; `NO_NEW_PRIVS` does not clear `CapEff`). The fix is the bwrap/flatpak form — `pivot_root` + `umount2(old, MNT_DETACH)` — which **removes** the old root from the namespace's mount table, so the escape has nothing to walk back to, by construction.

**The split is forced by the kernel's userns procfs visibility rule** (`mount_too_revealing` / `mnt_already_visible`, fs/namespace.c): in a non-init user ns, a fresh procfs may only be mounted while a *fully-visible* procfs already exists in the namespace — and the old root's copy (the copied host `/proc`, with its `binfmt_misc` child chain) is the only one that satisfies the check. Probed live: detaching the old root **before** the fresh procfs mount makes the mount `EPERM`; `subset=pid` (the kernel's restricted-variant escape, `SB_I_RESTRICTED_VARIANT`) bypasses the check but hides `/proc/mounts`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/sys` — which apps and `dbus-daemon` need, so it is **not viable**.

**The arrangement that keeps both invariants:**
- **A** (still in the *init* pid ns — `unshare(CLONE_NEWPID)` only affects the *next* fork): build the rootfs, `chdir`, `pivot_root(root, .pivot-old)` — **no detach**.
- **B** (PID 1 of the **new** pid ns): mount the fresh namespaced `/proc` — the old root is still mounted, so the visibility check passes, and the mount is keyed on B's active pid ns (`fs/proc/root.c`), so the view is the new pid ns — **then** `umount2("/.pivot-old", MNT_DETACH)` the old root.

After B's detach the old root is gone from the mount table (verified live: the app's mount table shows no `pivot-old` mount, `/proc` fully functional, the host-tree binds carry their own references and still resolve). The **nested-userns trade** (with the old root detached, `current_chrooted()` no longer blocks `create_user_ns()`) is covered by the `policy.rs` deny filter (`unshare`/`clone`/`clone3` with `CLONE_NEWUSER` → `EPERM`), verified live (`unshare -U true` → EPERM, `chroot /` → EPERM). The same split swap is applied to the keyringd micro-sandbox (`keyringd.rs` steps 9–11).

### Decision #69: The pdeathsig shim becomes a **build-time artifact** — embedded bytes, written never-reused into `$XDG_RUNTIME_DIR/apse/` (2026-12-21).

*(Surfaced by the S1 shim-plant escape (security review, quality-sweep-B #1) and the functional gap it exposed: on a locked-down host — a Fedora Sway Atomic desktop without a layered `gcc` — the on-demand `cc` compile fails and the post-exec belt silently degrades to belt-only. Both problems have one fix: stop compiling at run time.)*

**What the shim is.** A five-line C source compiled to a tiny `LD_PRELOAD` `.so` whose ELF constructor calls `prctl(PR_SET_PDEATHSIG, sig)`. Its only job: re-arm the parent-death signal **inside the post-exec process image**, because the kernel unconditionally clears `pdeathsig` on any SID-changing exec (`selinux_bprm_committing_creds`) — every confined exec (`apse_t` → `apse_app_t`/`xserver_t`) is one, so the pre-exec belt is wiped by the very exec that starts the app or X server. There is no syscall to set another process's pdeathsig, so the re-arm must run in the new image; the dynamic loader's `.init_array` hook (run for preloaded libraries before `main`) is the standard mechanism. The artifact is signal-parameterised — one `.so` per signal (SIGUSR1 for the run pipeline, SIGTERM for xwayland) — because the two consumers want *different* signals and a single both-signals shim would arm the wrong one for each. (A future unified shim reading the signal from an apse-set env var is noted as a possible later simplification; not now.)

**Portability (why embedding is safe).** Nothing beyond the signal number is system-specific: the `.so` is a glibc-dynamic PIE with one `.init_array` entry and a single imported symbol (`prctl`, a raw syscall wrapper, uapi-stable since 2.4). glibc guarantees backward symbol versioning, so a `.so` built on one distro loads on another; the signal numbers (10, 15) are POSIX-fixed; hardening flags don't affect loading; SELinux is orthogonal (the relabel stays a runtime step). The only non-goal is a non-glibc target (musl), which apse does not support anyway — and the failure mode is the same clean degradation the no-`cc` path has today.

**The design:**
1. **Build-time compilation.** `build.rs` compiles the shim per signal via the `cc` crate; the bytes are embedded with `include_bytes!`. The C source stays in the repo (visible, reviewable — no committed binary blob: that was explicitly rejected for its opacity, rot risk, and the fact that a repo-write attacker could swap an unauditable artifact with no build step to catch it). The compiler is guaranteed wherever apse is built (rustc there implies a toolchain; the release runner has gcc). No committed `.so`, ever.
2. **Runtime: write-only, never reuse.** `ensure_shim` writes the embedded bytes to `$XDG_RUNTIME_DIR/apse/shim-<sig>.so` — the **parent** of the per-instance dirs, the same location class as the arm socket (decision #6.5.9: "never inside the instance dir, so a sandboxed app cannot self-arm"). The instance dir is bind-carried into the sandbox read-write (scratch carry → step-4 bind, Landlock RW); the parent is not carried and not granted, so the app cannot reach it. Write via a unique temp name + `rename(2)` (atomic publish — a host consumer never sees a partial or a swapped-in file). **Never reuse an existing file** — this closes the plant, the `.c` swap, and the "file left by an older build" path in one move.
3. **No `cc` at run time, ever.** The runtime compile path, the `.c` file, and the `pin_self_exec_context`/`clear_exec_context` machinery (which existed only to keep the vforked compiler in `apse_t`) are deleted. The confined-mode relabel to `apse_shim_t` **stays** (a confined consumer needs `file:execute` on it — LESSONS #41).
4. **This closes S1 and the cc-less-host gap in one change.** The escape (app plants a `.so` the host Xwayland `LD_PRELOAD`s) is gone because there is nothing to plant and nothing to compile; the functional gap (belt silently missing on a stock atomic desktop) is gone because the belt is baked in.

**What this does NOT do.** It does not replace the pid-ns init / signal-forwarding story — that is orthogonal (a bare init like catatonit reaps and forwards signals; it cannot re-arm pdeathsig, which is a per-process kernel property no init can set for another process). apse's existing supervisor + S→A→B pipeline already covers the init role.

### Decision #68: The MCS category is a *coupled two-half* pair over a folded hash — `s0:c{app},c{512+instance}` — and the app state tree becomes per-(app, instance) (2026-12-20).

*(Surfaced by the S19 SELinux-gap discussion and the "are we building a container runtime?" introspection. The `(app, instance)` tuple is the container-instance key — the same role `(app, instance)` plays for the per-instance runtime dir, the cgroup, the hostname, and the keyring bus. This decision extends that key to the two remaining shared-scope assets — the MCS category and the state tree — and records the hash scheme that maps the tuple onto the 1024-category MCS space.)*

**The category: coupled two-half, not a single concatenated hash.** Today `instance_category(app, instance)` is one FNV-1a hash of `"{app}\0{instance}"` mod 1024 — a single category `cN` per instance. That has two weaknesses: (1) a single hash is a single point of failure — one collision poisons both the app and the instance dimension at once; (2) an *independent* split (`hash(app)`, `hash(instance)`) would make the instance dimension **dead** whenever apps share a static default `instance-id` (the common case — every app at `1`), because `hash("1")` is identical for all of them. The fix is the **coupled** pair, the shape podman uses for its container labels (`container_file_t:s0:c123,c234`):

- **Low half** `c{a}` = `foldhash(app_id)` mod 512 — the *app* dimension.
- **High half** `c{512+b}` = `foldhash("{app}\0{instance}")` mod 512 — the *full-instance* dimension (a function of the whole tuple, so it differs per app even at a shared default instance-id).
- Label: `s0:c{a},c{512+b}`. MCS dominance is per-category, so a subject dominates an object iff both halves match: same app + same instance → allowed; same app + different instance → high half differs → denied; different app → low half differs → denied. **Both** separations come from one label, and they are *independent* — an app-half collision does not corrupt the instance-half and vice versa.
- **Why coupled beats independent:** for two different apps to fully collide they must hit *two independent hashes at once* (`hash(app₁)==hash(app₂)` AND `hash(app₁‖inst₁)==hash(app₂‖inst₂)`), probability ≈ the product of the two birthday bounds, vs a single hash's `n²/1024`. The default-`instance-id=1` case (the realistic one) is exactly where the coupling pays: the instance-halves differ per app even though every app uses `"1"`.
- **Adversarial choice is out of scope** (documented, not an oversight): the app/instance ids are the *user's own* profile/CLI strings, not untrusted input; a user who names two apps identically has already lost in every other layer. The scheme defends *unintentional* collisions only.
- **Hash: `foldhash` 0.2**, a direct dep. Zero dependencies (empty `[dependencies]`; only dev-deps), already compiled into the binary via `hashbrown` ← `serde_json` (so no new transitive surface — the same justification as the pinned `zeroize`), pure Rust / `no_std`-capable (no C bindings), and `FixedState::with_seed` is **deterministic across processes** (verified by PoC: three separate invocations of the same input/seed → identical category; the requirement is stability across `S`, the satellites, and later runs — unlike `std::hash::DefaultHasher`, randomly seeded per process). foldhash's `finish()` is avalanche-complete, so the "low bits of simple hashes are weak" concern dissolves — no separate mixer needed. This replaces the hand-rolled FNV-1a in `src/mcs.rs` (hand-rolling a hash is a code smell a thorough review flags).
- **Collision backstop:** the category is "a stable hash, collision-checked at run time," not a pure function. Before a run narrows to its pair, verify no *other live* instance (against `apse ps`'s instance-dir enumeration, decision #58's liveness rule) holds the same pair; on collision, refuse or deterministically pick the next free category. The check is now two independent, smaller checks (one per half). The module doc's standing caveat holds: the category isolates **processes**, not **objects** (files under an `s0` parent take the parent's low level) — so a collision costs *process* isolation (signal/ptrace/transition between two same-pair instances), not file isolation; the check makes that rare event loud, not silent.

**The state tree becomes per-(app, instance).** Decision #43 made the state tree per-**app** (`$XDG_STATE_HOME/apse/<app-id>/`), shared across the app's instances — "the container-era per-app home volume." That sharing has no synchronization story: two instances bind-mount the same tree, both write profiles/configs/cache, neither can see the other (separate pid ns, MCS-isolated), last-writer-wins is the only semantics — the same clobber the keyring's per-app root has. The container analogy settles it: in podman, two `podman run`s of one image get **separate** writable layers by default; state does not follow across instances unless you bind-mount a shared volume. So per-(app, instance) state (`$XDG_STATE_HOME/apse/<app>-<instance>/`) is the container-consistent choice, it removes the clobber, and it gives S19 a clean unit: each instance's tree is labeled at that instance's `c{a},c{512+b}` pair (the `apse_tmp_t` pattern), so app-to-app *and* instance-to-instance separation both fall out of the existing `mcs_constrained` machinery — no per-app types, no range gymnastics. The cost (an app's state no longer follows it across instances) is the documented trade; the "loss" is mostly a non-issue or arguably correct (each instance is its own workspace).

**`apse shell` (exec into the running instance).** Per-instance state is what makes "work inside the sandbox" coherent: a shell and the app share one environment (the same state tree), which is the use case for an agent harness or a sidecar service beside the main app. The unprivileged-feasible shape is **route 2** — re-run the pipeline with a shell payload against the same `(app, instance)` (same rootfs/mounts/policy/state tree, a shell instead of the app) — *not* `setns`-into-the-live-process (route 1 hits the capability wall: joining a *nested* mount ns needs `CAP_SYS_ADMIN` in the target ns, which a same-uid unprivileged process does not hold across namespaces). This is the `podman exec` analog, framed as "adopting the container-instance semantics that fit," with the explicit note that we are **not** adopting the runtime *product* (no image registry, no `--rm`, no lifecycle/ports/compose — the product boundary stays "a user-session GUI sandbox"; see the README framing: Docker/podman optimize redistribution of backend services across machines, apse optimizes keeping a desktop app's useful features — clipboard, GPU rendering, persistent state — while isolating it, and borrows the host's read-only libraries rather than shipping a Flatpak-style runtime).

### Decision #58: Should the instance-id default (`1`) become random or the host PID, to avoid accidental duplicate-instance collisions?

**No — keep the fixed default; fix discoverability and the collision error instead** (2026-12-14). A PID- or random-named instance breaks the by-construction agreement between `run` and its sidecars (`dbus-proxy`/`xwayland` take the same `--instance-id` and share the runtime dir and the MCS category `instance_category(app, inst)`), leaks volatile names into the hostname/cgroup/audit records, and PID reuse still collides. The real wart was the *silent* duplicate failure: the liveness probe's `AddrInUse` now names the fix (`--instance-id <name>`, see `apse ps`). The discovery gap is closed by **`apse ps`** (like `docker ps`/`flatpak ps`): one row per per-instance runtime dir under `$XDG_RUNTIME_DIR/apse/`, probed with decision #40's own liveness rule (so what `ps` calls live is exactly what a new `run` would collide with), STATE/NAME/ROLES/MODIFIED columns, stale dirs listed under `--all` (they outlive the run — they hold the app's state). A live socket `ps` cannot name (a sidecar's, a custom `--listen`) is reported as `other`, never hidden.

## 7. Phases & task list

> Each phase ends with a working, committed state. "Verify" items run on
> the target machine (Fedora 45, sway, unprivileged user).

### Phase 0 — Cleanup & skeleton

- [x] 0.1 Delete `containers/` (`9a909ec`)
- [x] 0.2 Delete `docker-bake.hcl`, `systemd/`, `selinux/` (`2aaa9c4`); `Dockerfile` deleted (`2e75014`)
- [x] 0.3 Restructure `src/` into a binary crate with modules: `cli.rs`, `wayland/{mod,listener,context,signals}.rs` (move current code + all its tests, no behaviour change; the `wayland` modules have since been reorganised: `signals.rs` is gone, `roundtrip.rs` added), `sandbox/`, `profile/`
- [x] 0.4 Add deps: `nono` (pinned at 0.80.0, default-features off to drop `keyring`), `toml`, `serde`

### Phase 1 — User namespace, non-root mapping

- [x] 1.1 `sandbox/userns.rs`: fork + `CLONE_NEWUSER`; `setgroups=deny`; **single write** of `uid_map`/`gid_map` — one extent each, `<self> <self> 1` (decision #10; the old two-entry form is EINVAL on modern kernels)
- [x] 1.2 Credential verification (`verify_locked`): ruid/euid/suid = the real uid; CapEff is the full ns set (nothing is dropped — the map locks the identity); `setresuid(0)`/`setresgid(0)` are EINVAL (decision #10)
- [x] 1.3 `apse run -- <cmd>` ad-hoc path to observe results (CLI becomes a subcommand tree: `run`, `wayland`)
- [x] 1.4 Verified on this machine (Fedora 45, kernel 7.2.11-300.fc45, from the dev container's level-2 user ns — the *stricter* case; the plain level-1 session on the same kernel is a subset of the permission checks): `id` inside shows the real uid; the write-once probe passes (second write EPERM, map unchanged); the full ns cap set is held at exec; a rejected map is a hard test fail, not a skip

### Phase 2 — Remaining namespaces

- [x] 2.1 Mount ns (unshare right after user ns; rootfs build lands in Phase 3 but the unshare slot is here)
- [x] 2.2 PID ns: extra fork so the app is PID 1; death semantics (kill app → whole ns gone) — see #14 for the real teardown story
- [x] 2.3 IPC ns + UTS ns (hostname `apse-<app>-<instance>`)
- [x] 2.4 Cgroup ns: enter the `app` sub-cgroup **before** `unshare(CLONE_NEWCGROUP)` (the original unshare-then-move order rooted the ns at the session cgroup and is corrected — #20); verify the `/proc/self/cgroup` view — #12 for the 7.2 dance
- [x] 2.5 Network ns per mode (`none` = bare netns + `lo up`)
- [x] 2.6 Verify full set against a reference (`the_full_ns_set_is_fresh`: all 7 ns kinds fresh, `/proc/self/ns` names incl. the 7.2 quirks of #16)

### Phase 3 — Rootfs

- [x] 3.1 `sandbox/mounts.rs`: the §3.3 table as code: `/dev` tmpfs + node bind-mounts + `devpts -o newinstance`; fresh `/proc`; `/sys` ro-binds; `/run`+`/tmp` tmpfs; ro/rw binds; masks; `chroot`
- [x] 3.2 `profile/`: TOML app profiles; defaults for rustrover/librewolf
- [x] 3.3 `/dev/dri` bind + GPU check (render group), `--no-gpu`
- [x] 3.4 Verify: mount table matches the reference; `ls /` minimal; host Wayland socket absent; `/dev` nodes openable by the app

### Phase 4 — nono: landlock + seccomp

**Design** (verified against the nono 0.80.0 source, 2026-10-22) —
**B, pre-exec (three-stage apply, #27):** (1) *prepare* the Landlock policy (`prepare_landlock_with_abi`) — it opens every rule path, so it must run before the filter exists (a filter installed first would trap its own `open(O_PATH)`s → deadlock); (2) install the *combined* seccomp-notify filter — `prepare_seccomp_af_unix_filter().with_openat_notifications()` (Linux allows one `NEW_LISTENER` filter per thread, so the AF_UNIX mediation (traps `connect`/`bind`/`sendto`/`sendmsg`/`sendmmsg`) and the openat logging (traps `openat`/`openat2`) share one listener, #22); (3) *apply* the Landlock floor (`apply_raw` — default-deny fs, signal scoping (V6), `no_new_privs` (locks the single-extent identity, #10); uses the prepared fds, no new opens); (4) hand the notify-fd *number* to A over a pre-made B→A pipe (#23); (5) block on A's *verdict* over a pre-made A→B pipe — `1` = the listener is in S's hands, exec now; `0` = the handoff failed, exit 126, never an unsupervised exec (#26). **A:** reads the number, extracts its own listener fd from B's fd table via `pidfd_open`+`pidfd_getfd` (A is B's parent, same uid — ptrace-permitted; the pid resolves *globally*, so the host pid returned by `fork()` is the right argument even from inside A's pidns — #29), sends it to S via `SCM_RIGHTS` over a pre-made S↔A socketpair, then sends B the verdict (#26). Close ordering: A drops its copy of the verdict read end only *after* the second fork (B must inherit it), and ignores `SIGPIPE` after the fork (a failure-path verdict can hit a pipe whose reader (B) is already gone, and that must not kill A before it reaps B and propagates B's status). Direct SCM_RIGHTS from B is impossible: its `sendmsg` is already trapped (#23). If the handoff fails (B died early) S falls back to a plain `waitpid` — landlock still applies.
**S (the supervisor):** a `poll(2)` loop directly over the seccomp-notify listener fd (handed off per #23 — there is no separate supervisor socket: the notify fd is the only seccomp channel, #22). Dispatch by syscall number: openat → resolve the path from `/proc/<pid>/mem` (`read_notif_path`/`resolve_notif_path`, `read_open_how` for openat2), check the capability allowlist → continue or EACCES+log; socket syscalls → read the sockaddr, *pathname* AF_UNIX must match a granted socket (abstract/unnamed denied — #25), non-UNIX families pass through (shared netns is the network default). The supervisor never *expands* access in this phase (no fd injection); landlock remains the floor. Loop ends when A dies (B's death tears down the whole pidns, #14).
**CapabilitySet** (`policy.rs`): base "app essentials" — `/` Read (refer/traverse — required, nono grants no ancestor metadata on Linux, #24), `/usr /lib /lib64 /bin /sbin /etc /proc /sys` Read, `/dev` RW, `/tmp` RW, the per-instance `/run` dir RW, the app's home and XDG dirs RW — one ReadWrite grant per existing home/XDG target (decision #43: the private per-app tree — the only mode since #44); plus profile `ro_binds`→Read, `rw_binds`→ReadWrite, `mask`→no grant, `unix_sockets`→`allow_unix_socket`, the instance-dir subtree (home of the Phase-5 tagged wayland socket), network shared→AllowAll / none→Blocked, `signals`/`ipc` per profile. Built identically in S and B from the same pure function (B inherits nothing but re-runs it).

- [x] 4.1 Build `CapabilitySet` from profile: fs paths + modes, unix socket caps (tagged wayland, later dbus/ssh), network mode, signal / process-info / ipc modes (`policy.rs`; the same pure function runs in S and B)
- [x] 4.2 Apply after the credential sequence, before `execve` in the child; the install path is nono's three-stage `prepare_landlock_with_abi` → install combined filter → `apply_raw`, plus the notify-fd handoff to the supervisor (#23, #26, #27)
- [x] 4.3 Supervisor side: hold the seccomp-notify fd (received by `SCM_RIGHTS` from A), a poll loop that mediates openat/openat2 (against the same `CapabilitySet` that built the floor) and the AF_UNIX socket syscalls (granted pathname sockets allowed, abstract/unnamed denied — #25), auto-deny with `EACCES`, denials logged; exits when the notification queue drains (the app died) or on the stop flag
- [x] 4.4 Verify (the four Phase-4 tests in `supervise::tests`): openat write outside every granted subtree → `EACCES` while the write into the granted instance subtree crosses the bind to the host; read of a base-granted path returns the host file verbatim; `connect` to an ungranted AF_UNIX socket → `EACCES`; `connect` to a socket in the instance subtree is mediated *allow* — the payload reaches the host-side listener. Network-per-mode and "a normal GUI app runs" remain with 5.5 (strace-driven tuning of the filter, if needed, happens there).

### Phase 5 — Wayland + full pipeline

- [x] 5.1 Tagged-socket creation moves ahead of the fork (supervisor side, reusing the existing listener/roundtrip/context code)
- [x] 5.2 Reference pipe handed to the app (socket lives while the app lives; app death invalidates it — clean lifecycle)
- [x] 5.3 `apse run <app-id>`: profile → env → `execve`
- [x] 5.4 sd-notify (READY on child spawn), signal forwarding (TERM/INT to app; keep SIGHUP→129 semantics), exit-status propagation, `/run` dir cleanup
- [x] 5.5 E2E on target: a real GUI app runs through the full S→A→B pipeline on this desktop — done with **Firefox** (2026-10-24, `--no-gpu`, profile `~/.config/apse/apps/firefox.toml`): the window reached the compositor (`org.mozilla.firefox` in sway's tree), network egress worked (neqo/Glean uploads in the log), and the supervisor forwarded SIGTERM and reaped the app cleanly (exit 15). The in-sandbox identity probe (same pipeline, ad-hoc `sh`) verified real uid 1000, hostname `apse-probe-1`, `0::/` cgroup view, the app as PID 1, and the rebuilt rootfs with the expected masks.

**Phase 5 decisions.** (32 and 33 later promoted to §6 #32/#33; 30 and 31 survive only here — note §6's rows #30/#31 are *different* SELinux decisions; the numbers were reused after this text was written.)

- **30 — In-sandbox path grants.** The `CapabilitySet` and the app's env are built from the *in-sandbox* path (`/run/user/<uid>/apse/<inst>`, decision #28's carry), not the host path: the app presents sandbox-side strings to its trapped syscalls, so the grants must match those strings. The wayland socket is granted by its tagged path. CLI: `run` gains `--wayland/--listen/--socket-activation/--sandbox-engine`.
- **31 — `open` ≠ `connect` on a unix socket.** `open(2)` on a unix socket returns `ENXIO` (bash `exec 3<>` does `open`); the app must `connect(2)`.
- **32 — The supervisor services every trapped notification** (original per-pid arming resolved, 2026-10-24): B's pid alone was armed, and a *child* of the pidns-init app issuing a trapped syscall was never serviced → handoff deadlock (observed: the openat-write test hung with the subshell stuck in `unix_stream_data_wait`); now `handle_notif` dispatches by syscall number with no pid filter and a failed verdict answers EPERM rather than hanging, so children that inherit the seccomp filter are served with the same capability set. The Firefox e2e (5.5) confirms a real multi-process GUI app (browser + gecko/socket children) runs and exits cleanly; the remaining caveat is app-internal pipe behaviour, not a supervisor gap. (Decision #32.)
- **33 — Signal forwarding & shutdown.** S blocks `SIGTERM/SIGINT/SIGHUP` before spawning any thread (all threads inherit the block); the A forwarder reads them from a `signalfd`: TERM/INT → `kill(SIGTERM)` to the app then `SIGKILL` after a 2 s grace (decision #13 — pidns-init ignores default-action signals); HUP → same, exit status 129. The app's host pid is reported A→S over the S↔A socketpair (A is in the parent pidns). After the handoff S sends `READY=1` (no-op without `$NOTIFY_SOCKET`). Teardown joins both threads, drops the tagged socket (untag), and `remove_dir_all`s the per-instance runtime dir (still at its host path — the step-1 carry is a bind). (Decision #33.)

### Phase 6 — systemd integration (revised #35: D-Bus primary)

- [x] 6.1 D-Bus session-bus `StartTransientUnit` scope via `zbus` driven on a **fresh local tokio runtime per call** — never `zbus::blocking` (v5), whose wrapper hides a *process-global* `OnceLock` runtime that is dead in a `fork(2)`-ed child (worker threads don't survive the fork; `block_on` on it hangs — the test harness forks this path, so the parallel suite deadlocked until the call was made runtime-local; the async API is the same one 6.0.0 is built on, so the later migration is small): `PIDs=[self]` only (no StopWhenUnneeded/Delegate). On `UnitExists` the unit is **adopted, not blindly stopped** — `StopUnit` on a scope *kills its members* (`scope_enter_dead` → `unit_kill_context`, v261 source): already a member → keep; empty (`Tasks==0`) → stop, refresh `PIDs`, start; busy (foreign tasks) → never touched, the run degrades. The call is async (the job is only queued): a ≤3 s poll of `/proc/self/cgroup` confirms the move. After the call A's pre-unshare cgroup capture lands the instance sub-cgroup inside the scope (no A/B change); tier logged. The local runtime's worker threads are spawned from the calling thread and inherit its mask, so the forwardable-signal block (5.4) stays *ahead of the call*: the forwarder stays the sole consumer; A unblocks again before forking B, so the app keeps its historical (unblocked) signal behavior. Unit test: with a session bus — attach self, assert moved + child accepts a pid + recursive removal; without — assert raw tier (never a silent skip)
- [x] 6.2 Raw-cgroup fallback (no session bus / no user systemd / call failed): the #12/#20 path; the degradation's user-visible semantics are documented on `ScopeTier::Unavailable` (sandbox unchanged; only unit visibility/accounting lost; the instance sub-cgroup still created under `S`'s current cgroup and cleaned up on exit)
- [x] 6.3 `apse wayland` remains usable standalone (per-app proxy / socket-activation units are up to the user; the repo ships only the broker units, re-homed in 7.1). Verified on this desktop 2026-10-23: both the tag-and-park and `--proxy` modes run with `--listen` with no units at all (the e2e of the merge session); the socket-activation path is unit-tested
- [x] 6.6 Segregated Secret Service: a per-instance private session bus + keyring daemon (2026-12-14, **private-bus half implemented** — `src/keyring.rs`, the `apse keyring` subcommand, `run --keyring`; the bridge half is deferred, see item 6)

  **Motivation:** a desktop app the user sandboxed refuses to run (or to accept login/configuration) without `org.freedesktop.secrets` reachable — the keyring is a hard dependency, not a convenience. The desktop's own keyring must *not* be opened to the app (it holds every credential the user has; the app only needs its own API key), and the session bus is unreachable by default anyway (8.5). So the sandbox gets its **own bus** and its **own keyring daemon**, provisioned automatically — no password typed inside the sandbox, and the passphrase never enters the sandbox at all.

  **Shape (host-side only — no sandbox changes, no protocol changes):**

  1. **Private session bus per instance.** `dbus-daemon --session --print-address=1 --fork --print-address` (dbus-daemon's private-bus mode — the one standalone-capable broker; dbus-broker needs a controller fd + socket activation and has no standalone mode). Bound in the per-instance runtime dir (`<runtime-dir>/bus-priv.sock` — owner-only 0600 via the `sockets.rs` skeleton), address handed to the app as `DBUS_SESSION_BUS_ADDRESS`. **Scope decision (open):** per-instance (every instance its own bus + keyring — cleanest isolation, N keyrings) vs. per-app (one bus/keyring shared by the app's instances — fewer daemons, but instances then share a keyring; the licensing-style argument cuts the other way here). Leaning **per-instance** for symmetry with everything else in the repo; revisit if the daemon count hurts.
  2. **The keyring daemon on that bus.** `gnome-keyring-daemon --components=secrets` (not `--replace` — it must not touch the desktop's daemon; its `Secret Service` name lands on the *private* bus, and Secret Service discovery is by bus name, so the app is redirected by construction). Its keyring file lives in the per-app state tree (`$XDG_STATE_HOME/apse/<app-id>/keyring/` — the private home, decision #43/#44: persists across runs, dies with the state tree, never the desktop's `~/.local/share/keyrings`).
  3. **Automatic provisioning — the passphrase never crosses into the sandbox.** The daemon reads the passphrase on **stdin** (the same channel `pam_gnome_keyring` uses) and `--unlock` opens an existing keyring. The passphrase source, ranked: **(a) the host desktop keyring** via `secret-tool lookup` — works whenever PAM auto-unlocked the login keyring (the normal case; the host keyring is opened *by the host side*, the sandbox sees only the bytes flowing through the pipe); **(b) a 0600 file** in the per-app state tree as fallback (created on first run — the user sets it once with a CLI prompt or `secret-tool store` into the *app's* keyring after first unlock); **(c) rejected: deriving it** (from the machine-id or anything else) — that is obfuscation, not secrecy, and a machine-id-keyed derivation would leak the host id back into the sandbox (decision #59's territory). **Boundary (state it in the README):** the sandbox can *use* the unlocked keyring for the run's lifetime; it cannot extract the passphrase — the pipe's write end lives host-side, and the keyring file itself is outside the rootfs (the state tree is bind-mounted, but the *daemon* reads it; the app's read grant on its own keyring file is a follow-up decision — see below).
  4. **Lifetime.** The bus + daemon are owned by a host-side supervisor (the `dbus-proxy` sidecar's shape: signalfd + pidfd `poll(2)` loop, TERM→2 s→KILL teardown, the socketpair lifetime backstop — decision #36's pattern). A `keyring` subcommand (or a flag on `dbus-proxy`? — decide at implementation; leaning a distinct verb, since the lifecycle differs: the sidecar *wraps* an external binary, this one *is* the provisioning + supervision) starts both, tears both down with the run. The instance dir's teardown already removes the bus socket; the daemon's own socket lives in the runtime dir and goes with it.
  5. **SELinux (confined mode).** The private bus socket and the daemon's process need module treatment: the socket is born `user_tmp_t`-adjacent (named filetrans candidate — it lives in the instance dir under the /run tmpfs); the daemon (`gnome-keyring-daemon`, host binary) runs **host-side, unconfined or in its own small domain** — it is a host service the sandbox merely *uses*, so the app-side grants are the connectto on the bus socket (the `dbus-proxy` pattern, decision #36's fd contract) and nothing else. The keyring *file* in the state tree: the app should probably **not** read it directly (the whole point is the daemon mediates) — the state-tree bind stays, but a Landlock/SELinux decision on whether the app's own uid can read its keyring file is an open item (DAC says yes — it's the user's uid; the question is whether the module should deny it to catch a compromised app dumping the encrypted keyring — leaning **deny in confined mode**, allow the daemon only).
  6. **The bridge (follow-up, explicitly out of this task).** Once the private bus exists, bridging *other* host services onto it (portals, notifications, …) is the next decision: a small host-side daemon (zbus is already a dependency) owning proxy names on the private bus, forwarding method calls to the host service and re-emitting its signals with the sender rewritten — an explicit per-service allowlist, never the whole bus, audited per crossed call like the clipboard audit. The identity question (what uid/pid the host service sees for a bridged call — the app's real uid is honest but instance-indistinguishable) is a decision in its own right; the keyring task deliberately avoids it (the keyring lives *on* the private bus, nothing crosses).

  **Test plan:** integration — the private bus comes up with an owner-only socket the app's address resolves to; `gnome-keyring-daemon` provisioned from a host-side source (the test plants a fake "host keyring" value) and `org.freedesktop.secrets` answers `GetSecret`/`SetSecret` round-trip *on the private bus*; the desktop's bus is untouched (the test asserts the desktop keyring is still locked/absent from the sandbox's view); the passphrase never appears in the sandbox's env, fds, or the rootfs (probe). Confined mode: the enforcing run is zero-denial (the denial-driven loop names the socket/daemon grants); the app's direct read of the keyring file is denied if the deny decision lands.

  **Open items (decide at implementation):** per-instance vs. per-app bus; the subcommand name (`keyring` vs. a `dbus-proxy` flag); the keyring-file read policy (item 5); the passphrase-source fallback UX (first-run creation flow); whether the daemon should be a repo-shipped systemd unit template (the broker units' pattern) or purely a `run`-lifecycle child (leaning the latter — the keyring's life is the run's life).

  **As implemented (2026-12-14, commits `ed4ee5f`/`d465754`/`26a2db2`/`45a8ee1`/`a67c88b`/`0ea0d35`/`d2ac08e`/`29aecca`):**
  - **Per-instance bus chosen** (symmetry with every other per-instance mechanism; N keyrings accepted). Subcommand is a distinct verb, **`apse keyring`** (the lifecycle differs from `dbus-proxy`: it *is* the provisioning + supervision, not a wrapper). `run --keyring` sets the app's `DBUS_SESSION_BUS_ADDRESS` to `unix:path=<instance-dir>/bus-priv.sock` (the in-sandbox systemd-standard path, decision #28) — the Landlock socket-subtree grant on the instance dir already covers the connect; a missing socket leaves the env alone (the app falls back to its own logic). Known limitation: `app_env` hardcodes `bus-priv.sock`, so a sidecar started with a custom `--bus-socket` does not match `run --keyring` (use the default name for the pair, or wire the name through later).
  - **Lifetime shape:** `mcs::self_reexec_with_category` → signalfd → `sockets::prepare_bind_path` on the socket (decision #40's probe; the socket is `chmod 0600` after the spawn) → passphrase read **host-side, fatal before any spawn** → `dbus-daemon --session --print-address=1 --fork` (address read from stdout to EOF — `--fork` prints it before the daemonise) → `gnome-keyring-daemon --components=secrets --replace --unlock` with `DBUS_SESSION_BUS_ADDRESS` pointing at the private bus and the passphrase fed on **stdin** → `poll(signalfd, bus pidfd, keyring pidfd)`; a dead child tears the whole sidecar down. `spawn_bus`/`spawn_keyring` reset the signal mask in `pre_exec` and arm `PR_SET_PDEATHSIG` (the `45a8ee1` fix — the first cut inherited the blocked mask and the doc claimed a backstop the code did not set; no `LD_PRELOAD` shim needed: a parent-death signal fires at exec time, before any constructor). The MCS exec-context carry-over goes in with the label left to the denial-driven loop (item 5 still open).
  - **Decisions made beyond the sketch:** `--replace` dropped from the keyring daemon (it replaces a daemon found via `GNOME_KEYRING_CONTROL` — on a private bus there is none, and pointing that variable at the desktop's would make the daemon *adopt the desktop's session*); `--print-address` prints the profile env line like the other sidecars.
  - **Field fixes found on the dev VM (2026-12-14):** `dbus-daemon` has no `--listen` flag (the option is `--address=`, `a67c88b`); it must run `--nofork` — with `--fork` the daemon daemonises, the direct child exits 0, and the pidfd fires before the loop can supervise it (`0ea0d35`); `gnome-keyring-daemon` has no `--dir` option — the keyring *file* location is not a CLI option at all, the secret store module hardcodes `$XDG_DATA_HOME/keyrings` (`gkm_util_locate_keyrings_directory`), so the sidecar steers it with `XDG_DATA_HOME` (`d2ac08e`).
  - **Keyring store moved out of the state tree (`29aecca`, user-raised):** the first cut parked the keyring dir and the default passphrase file in the per-app state tree — whose subdirs are bound over the sandbox's home and XDG dirs (decision #43). A keyring file (or the plaintext passphrase) inside a tree the sandbox can reach defeats the "use but cannot extract" boundary (the app runs as its real uid; Landlock has no deny rules, so the only safe design is a place with no grant *and* no path). They move to a dedicated tree, `$XDG_DATA_HOME/apse-keyring/<app-id>/` (keyring files under `keyrings/`, passphrase at `keyring-passphrase`) — bound nowhere, granted nowhere, per-app and persistent. This also **resolves item 5's keyring-file read question structurally** (no deny rule needed — the file is simply not reachable); the confined-mode SELinux label for the new tree remains part of item 5's denial-driven loop.
  - **First-run passphrase UX (resolved, 2026-12-14):** no prompt and no `--create-passphrase` flag — the sidecar **auto-creates the default passphrase file when it is absent** (`getrandom`, 32 bytes hex — the same shape as the `openssl rand -hex 32` it replaces; written atomically via temp+rename at mode `0600`; logged at `info!`, never the secret itself). Auto-create applies to the **default path only**: an explicit `--passphrase-file <PATH>` that does not exist stays a hard error (the user named a path, respect it). The `secret-tool` error now distinguishes "no match" (exit 1, empty stderr — nothing stored/locked) from other failures, and points at the file source as the fallback. Generate-don't-prompt: the keyring's only contents are the app's own API keys, a typed passphrase buys little and costs UX; storing the generated passphrase back into the desktop keyring was rejected (keep it simple — the file is the fallback by design). Unit-tested; end-to-end on the dev VM.
  - **Still open — RESOLVED (2026-12-17):** field verification on the dev VM is **done** (the sidecar stays up, the keyring lands in the dedicated `apse-keyring` tree, `run --keyring` + `secret-tool` answers from the private bus — field-verified, LESSONS #109); the enforcing-mode SELinux treatment is **closed** by the zero-AVC denial-driven loop (commit `30c5819`: the `setsid`/`dup2`/relabel/bus-path code fixes + the `apse_busd_t`/`apse_keyringd_t` CIL grants — a live `apse run --keyring` under enforcing is zero-denial across startup, runtime and teardown; the full suite 335 green under `setenforce 1`). The only remaining piece of 6.6 is item 6 (the bridge), explicitly deferred.
  - **Follow-up idea — now IMPLEMENTED (2026-12-16):** running the keyring daemon itself in a micro-sandbox. The "blocked by the rootfs build binding the per-instance runtime dir" concern is resolved by the **dir-bind** decision (docs/keyring-sandbox-plan.md §4, revised 2026-12-16 — the single-file bind was killed by field evidence: dbus-daemon creates the socket, so bind the socket's *directory*, the sidecar's stable `<inst>/bus`, at the identical path): no relocation, no env divergence, and the app never gains the keyring *store* (which stays `apse_keyring_t` with no `apse_app_t` rule). Implemented as `src/sandbox/keyringd.rs`: a forked daemon host (A/B split, commit `065a712`) enters user/mount/pid/ipc/uts (+ cgroup, best-effort) namespaces, builds a minimal whitelist rootfs (namespaced `/proc` mounted by B after the chroot), applies a **Landlock-only** floor (no seccomp-notify supervisor — the daemons open `/proc` paths a notify filter would deadlock on, LESSONS #113), and spawns the two daemons with `HOME` + a dedicated `XDG_RUNTIME_DIR`. **The SELinux closure is split (2026-12-16):** `apse_busd_t` for `dbus-daemon`, `apse_keyringd_t` for `gnome-keyring-daemon` — a socket object carries its *creator's* label, so the app's `connectto` is checked against the bus domain (LESSONS #120); the quick fix (app→keyringd connectto) was rejected — the bus will grow portals/services. Each daemon is forked by hand with **its own** exec-context write + **its own** Landlock floor in the forked child (real code before exec, not `pre_exec`). Design + the implementation's deviations: docs/keyring-sandbox-plan.md (§3 superseded, §7 decision 6).
  - **Item 6 (the bridge) explicitly NOT started** — user's instruction; the sketch above stands.
  - **Field-verified on the dev VM (2026-12-14, kernel 7.2.15 desktop):** the sidecar stays up with both children supervised (no orphans), the keyring file lands in `$XDG_DATA_HOME/apse-keyring/<app>/keyrings/` (the desktop's `~/.local/share/keyrings` untouched), and `apse run --keyring … -- secret-tool search …` **answers from the private bus** — the app's Secret Service is its own, the desktop's is unreachable. The first failed attempts were the three daemonisation/flag bugs above plus one user error (forgetting `--keyring` — without it the app falls back to the host session bus, whose socket is not in the rootfs, and the trapped `connect(2)` surfaces as `Permission denied`, the default unreachable-bus stance working as designed).

- [ ] 6.4 *(future, #35)* varlink tier once a released systemd ships a scope context with `PIDs` in `io.systemd.Unit.StartTransient` (main only as of 2026-10-16, after v262; rechecked 2026-11-04: still main-only — v263 is in development, newest release is v262 of 2026-09-22, and Fedora 45's 262.1 exposes no user-bus varlink socket at all, `/run/systemd/user/io.systemd.System`)

### Phase 6.5 — Wayland proxy & prompt broker (clipboard branch, merged `35413ee`)

The clipboard branch built the `--proxy` relay and the host-side broker as its own workstream (its phases 1–9, tracked in its own TASKS.md); the 2026-10-23 merge folded that work in here. All of it is integration-tested (`tests/proxy_integration.rs`, `tests/broker_integration.rs`):

- [x] 6.5.1 Mode A relay (`wayland --proxy`): convention-adaptive object bookkeeping between the app's connections and fresh tagged security-context connections (`src/proxy/`; the fd misrouting defect and its fix: `docs/postmortems/fd-swap-fix-plan.md`). SIGHUP is a rebuild, not a stub: an in-place re-exec of `/proc/self/exe` in `--listen` mode (same pid; re-binds and re-tags the freed socket) and a clean exit for a systemd restart when socket-activated.
- [x] 6.5.2 Global allow-list (`--allow-globals`): filters the `wl_registry` globals and rejects binds of non-allowlisted interfaces. **Absent flag = pass-through** (`Policy::all()`). The branch-era code mapped *absent* to an *active-but-empty* allow-list (hides everything) — the desktop e2e caught it; fixed in `454d1c3`.
- [x] 6.5.3 Clipboard receive-gate (`--clipboard-policy=deny`): a dropped read becomes a consent request to the broker (allow = a 1500 ms intent window; deny and every failure path fail closed); clipboard/primary writes are audited, and `--notify-copy-out` fires a one-way `clipboard-write` notification (fire-and-forget, fail-open, rate-limited to one per selection per second per app — the window is anchored on the *fired* notification, so a continuous stream never starves).
- [x] 6.5.4 Prompt broker (`apse broker` + `apse decide`): N-D-JSON over the broker socket; a session decision socket (`$XDG_RUNTIME_DIR/apse/decision.sock`, bound once for the life of the session, chmod 0600) so several prompts can be pending at once — FIFO, `--prompt <id>` targets — and `decide` without `--decision` lists them. `notify-send` announces with a ready-made reply command; a timeout is a deny; a failed decision-socket bind degrades interactive prompts to a deny at once (`no-decision-socket`) while copy-out notifications keep working; `--auto-decide` never binds the socket.
- [x] 6.5.5 Selection audit log (branch phase 9): one `key=value` record per `set`/`read`/`clear`/`serve` event to the **host journal** (the relay logs to stderr); payload recorded as **size only, never content**; no rate-limiting (a persistent record, not a digest). Drag-and-drop fully closed (the write audit 2026-10-24, v2.13; the `serve`-label drag refinement v2.19, 2026-11-04): a `start_drag` is audited as a write (`action=set selection=drag`, its own copy-out notification), and the relay tracks the client's active drag source (a `start_drag` until that source's `cancelled`/`dnd_finished`/`destroy`; a `dnd_drop_performed` does *not* end it — a "move" drop transfers its data on the drop, so those serves stay the drag's) so the `serve` records for bytes served *during* a drag are labeled `selection=drag` (the `wl_data_source` is shared by the clipboard and the drag and the wire does not say which), while the `read` on the stable-protocol offer stays `selection=clipboard` — the exact contrast the refinement exists to make. Verified end to end (`drag_serve_is_audited_as_drag`) and at unit level (`the_active_drag_source_lifecycle`).
- [x] 6.5.6 Protocol-table CI (branch deferred refinement): `scripts/gen_interface_table.py` regenerates `interfaces.rs` from `protocols/*.xml` and CI diffs the result (`git diff --exit-code`); `wlr_tables.rs` is the compiler's sync check (the `wayland_scanner::generate_interfaces!` macro expands the same XML at build time).
- [x] 6.5.7 Broker arrival order (`c29efef`): prompts are ordered by a sequence stamped in the broker's sequential `poll(2)` accept loop, never by the order the per-connection threads happened to take the queue lock (LESSONS #17).
- [x] 6.5.8 Per-instance paste-arm hotkey (done 2026-11-23, v2.37 — decision #53): the host pre-authorizes **one** clipboard read for **one** instance, so the user's next paste into that instance is delivered without the notification round-trip.
  **Feasibility, three questions:** (1) *Does the paste have to be triggered by the app?* Yes — Wayland paste is pull-based: `wl_data_offer.receive(mime, fd)` is the only path by which the app requests selection data, and neither compositor nor relay can push bytes into another client's fd. But the host does not need to *trigger* the paste; it only pre-opens the receive gate, and the app's ordinary paste gesture (Ctrl+V, or a drop into the app) fires the read the armed token lets through. No input injection, no new protocol direction, no in-sandbox shim — the app never knows. (2) *Does the handshake get in the way?* No — the offer → `receive` handshake is exactly what `ClipboardGate::on_receive` already intercepts; arming only changes what happens when the read arrives (the token answers the `clipboard-read` with allow instead of queueing an interactive prompt). (3) *Global arm vs. per-instance:* a global (instance-less) arm is **rejected** — it would match every relay's dropped reads, letting a *different* sandboxed instance suck up the clipboard (the exact hole the interactive prompt exists to close). The arm is keyed on (app, instance), which is already in the architecture: each relay identifies itself to the broker by (app, instance) (the tagged security context carries `app_id`/`instance_id`/`sandbox_engine`, `src/wayland/context.rs`), and the broker matches the read's identity against the arm map — the cross-instance leak is closed by construction, no new isolation mechanism.
  **Mechanism (host-side only — no sandbox changes, no SELinux changes):** (a) a new request kind `clipboard-arm` on the existing N-D-JSON broker socket: `{v, kind, app, instance, selection?, mime?, ttl_ms?}` → an ack carrying the effective `{one-shot, expires_at}`. The broker keeps an in-memory token map keyed by (app, instance) — one arm per instance (re-arm replaces), default TTL 10 s (shorter than the 30 s prompt timeout: a standing pre-authorization, and a stale arm must not silently permit a later paste).

  (b) The read path keeps its shape: when the broker handles a `clipboard-read` it first consults the arm map under the same lock that guards the prompt queue (6.5.7's sequence keeps the order); a matching token (same (app, instance), `selection` matches if present, `mime` matches if present) is **consumed atomically** — one-shot, gone after the first matching read — and the reply is `allow` with the standard intent window, so the relay's existing `ask()` → `unlock(now + window)` → forward flow runs exactly as after a manual allow; the audit record carries which way it resolved (an optional `via` field on the `Decision` reply, so the log distinguishes `armed` from `approved` — decide at implementation; without it the record reads as an ordinary approval, which is true and safe). No match → the interactive prompt, so un-armed reads keep today's path as fallback.
  (c) A new subcommand `apse arm` (a distinct verb from `decide` — decide *answers* a pending prompt; arm *pre-authorizes* a read): `apse arm --focus | --app <app> --instance <inst> [--selection clipboard|primary] [--mime <type>] [--ttl-millis N]`. `--focus` targets the keyboard-focused window — the compositor's i3-IPC `get_tree`, resolved to an instance **by the node's `pid`, never by its `app_id`** — desktop-verified 2026-11-19 with two `foot` instances (default and `--instance-id=2`): the tree's `app_id` is the app's *self-reported* Wayland identity (foot sets no custom one, so its binary name `foot`; firefox: `org.mozilla.firefox`), the security context's `app_id` (`app`) does not surface in the tree at all, and two same-app instances are indistinguishable by it — a hint only, never a match key. The tree's `pid` is the compositor's *direct peer*: without a relay that is the app itself (verified: the node's pid is the `apse_app_t` process in its own pidns), and a same-real-uid CLI reads its `/proc/<pid>/environ` (verified); a tagged-socket run **forces** `XDG_RUNTIME_DIR` to the in-sandbox instance dir (`app_env`; the profile's env cannot override it), so `XDG_RUNTIME_DIR=/run/user/<uid>/apse/<app>-<inst>` parses straight into (app, instance). With `--proxy` the direct peer is the *relay*, so the node's pid is the relay's — the one remaining one-time desktop check (the gate lives in this mode, so this is the one that matters) — and the relay's fd table holds the **bound** instance listener whose socket inode carries the path `/run/user/<uid>/apse/<app>-<inst>/wayland-*` in `/proc/net/unix` (a readlink + `/proc/net/unix` match; no fd open — this kernel refuses the open with ENXIO), so the same parse applies to the relay.
  **Focus resolution.** A window resolving to neither → an "not an apse instance" error — **refuse to guess** (guessing is the leak hole again); in confined mode the CLI (`apse_t`) may need a small module grant to read another apse process's `/proc/<pid>/environ` (a `ptrace`-class read) — decide at implementation, cf. decision #48.
  **The wire dialect.** The CLI speaks the same framed request `swaymsg -t get_tree` sends **directly** (no subprocess, no new dependency); the dialect is version-dependent (sway 1.12: 6-byte `i3-ipc` magic + 14-byte header, GET_TREE = type 4, socket `$XDG_RUNTIME_DIR/sway-ipc.<uid>.<pid>.sock`; classic i3: magic `0x5043490a`, 12-byte header, GET_TREE = 2, `sway-ipc-<uid>-<pid>.sock` — detect by the response magic, since the wrong one is rejected with a reset), and a missing socket degrades to an actionable error pointing at explicit `--app`/`--instance`. The CLI then prints what it armed and its expiry (a keybinding should give visible feedback).
  (d) Scope: the arm covers a keyboard paste and a drop into the app alike — a drop arrives as the same `receive` with the same selection semantics on the wire (the same asymmetry 6.5.5 hit on the serve side: the wire does not say whether an offer belongs to a drag or the clipboard), so an arm authorizes *one paste gesture into this instance*, which is the intent; the audit still records the delivered read (size only, as always).
  **Security model:** both halves are deliberate user gestures on the host (arm with the hotkey, then paste), the arm is per-instance, one-shot, TTL-bounded, and the existing tripwires are unchanged (an armed read is a normal `read` audit record; a later app *write* of the selection still fires the copy-out notification). `--auto-decide` rejects arm requests (that mode answers prompts itself; an arm would be inert).
  **Test plan:** `tests/broker_integration.rs` — the arm round-trip (ack + expiry; one arm per instance; re-arm replaces), a matching read auto-allowed with no decision socket involved, the consumed token covering no second read (falls through to prompt/deny), a non-matching read (other instance/selection/mime) neither consuming nor covered, TTL expiry; `tests/proxy_integration.rs` — the full chain (fake compositor + real wayland-client + relay + broker: arm, client `receive`, data delivered, audit record present); desktop verification of `--focus` (the open item above) and the keybinding UX.
  **Implementation (2026-11-23, v2.37; decision #53):** everything in this item landed as designed — the `clipboard-arm` protocol and the decision's `via=armed` field (the relay audits the delivered read as `gate=armed`, distinct from a prompted `gate=approved`), the `apse arm` CLI (with `--focus`'s refuse-to-guess pid→instance resolution, `src/focus.rs`), the whole test plan (the six broker integration tests; the proxy full chain, including the audit assertion), and `--focus` field-verified on live sway against both a non-apse focused window (refused) and a real sandboxed instance (armed end to end against a live broker). The two open items above stay open: the `--proxy`-mode node-pid leg (a focused window whose pid is the relay itself — the ancestor-cmdline branch's case) and the possible confined-mode grant for reading another apse process's `/proc/<pid>/environ`. The `--in`/`--out` direction flags are deliberately 6.5.9's: a 6.5.8 arm is inherently paste-into.
- [x] 6.5.9 Per-instance copy-out gate (done 2026-11-30, v2.38 — the deferred `--out` half of decision #53) — the opposite direction of 6.5.8: the sandboxed app's **publication** of the selection is gated (hold-and-release), so a copy inside the sandbox reaches the host clipboard only when the user arms it.
  **What it gates:** the write side is a *publication* control, not a transfer control — the app's `wl_data_device.set_selection(source, mime_list)` hands its `wl_data_source` to the compositor, but the **data does not move until a *later* client calls `receive`** and the app fills the fd (the existing `send`/serve path, audited by 6.5.5). So the gate holds the *publication* and releases it on demand; the serve path itself is unchanged.
  **The flow (two hotkeys, both `--focus`):** (1) copy in the sandboxed app → the relay **holds** the `set_selection` (it buffers the re-encodable message — source id, mime list — and does not forward it; the host selection stays what it was, the data never leaves the sandbox); audit `gate=held`; the copy-out tripwire fires with a ready-made reply command in the body (the current `apse arm` grammar — LESSONS #89). (2) the copy-out hotkey, focus still on the *source* → `apse arm --out --focus` → the CLI resolves the focused instance (the same pid→instance resolution as 6.5.8) and connects to **that relay's per-instance arm socket** → the relay forwards the held set; audit `gate=released`. (3) switch to the destination: a **host** app just pastes (the compositor sends `send` to the source app through its relay — the existing serve path, no arming needed); a **sandboxed** destination's `receive` is dropped by its own read gate as today (6.5.3) and answered by a **6.5.8 paste-into arm** (`apse arm --in --focus`) or the interactive prompt. (4) paste in the target.

  **Mechanism — what is new (host-side only; no sandbox changes, no protocol changes):** (a) the relay's **one pending slot per selection**: a new `--copy-out-gate` flag on `wayland --proxy` (independent of `--clipboard-policy`, which stays read-side) turns the write side from today's pass-through (audit + optional `--notify-copy-out`) into hold-and-release; a new copy **replaces** the pending (the relay keeps the latest set per selection), the app **destroying** the source **expires** it, and a TTL (default 30 s; re-notify + audit `gate=expired`) bounds it — the hold is *never* auto-released. (b) The **per-instance arm socket** at `$XDG_RUNTIME_DIR/apse/arm-<app>-<inst>.sock` — **deliberately at the parent level, *outside* the instance dir**: the instance dir is the app's *in-sandbox* `XDG_RUNTIME_DIR` (home of the relay's public Wayland socket, which the app connects to and can write), so an arm socket there would be reachable from inside the sandbox and the app could **self-arm, bypassing the gate**; at the parent level the path does not resolve inside the sandbox at all — the rootfs carry binds the instance dir *itself* into the fresh `/run` (verified in `src/sandbox/mounts.rs`), so the in-sandbox `/run/user/<uid>/apse/` is a fresh dir containing only the instance dir. Owner-only 0600, one-shot connect by the CLI; in confined mode the relay (`apse_t`) creates it outside the instance-dir tree — file context/labeling decided at implementation (a small module addition, cf. decision #48). (c) **`apse arm` gains a direction**: `--in` (6.5.8 — via the broker, because the read *decision* is made there) and `--out` (this item — **direct to the source relay**, because the pending write exists only there and there is no broker→relay channel; adding a push channel is more machinery than the direct socket). One verb, two channels; one keybinding per direction.
  **Trade-offs (accepted):** the app **cannot know** its copy was held — `set_selection` has no reply (fire-and-forget), so its UI will say "copied" while the data is held, and after expiry the app must re-copy (the same divergence class as the read-drop; the notification tells the user); the app **can detect** the gate (copy distinctive data, read the selection back, observe the mismatch) — a visible boundary, not a confidentiality hole. **`start_drag` is out of initial scope** (it is a stateful interactive stream — motion/drop/dnd-finished on the source — and hold-and-release for it would mean buffering a live drag): under the gate it keeps today's pass-through + audit + tripwire, a follow-up if it ever earns its complexity.
  **Security posture:** composable with 6.5.8 — publication (does data leave the sandbox) and reception (who gets it once it is on the host) are independent halves. Once **released**, any *host* app can read it (that is what copying out means; the tripwire + audit record the exposure, size-only as always), but *sandboxed* instances each still hit their own read gate — the cross-instance auto-suckup stays closed (only the armed 6.5.8 destination auto-receives; every other instance's read still prompts).
  **Test plan:** relay level (`tests/proxy_integration.rs`, fake compositor + real wayland-client): the hold (the host-side client sees the *old* selection after the app copies), the release (the new selection appears and a `receive` from the fake compositor is served — `serve` audit present), replace-on-re-copy, expire-on-destroy, TTL expiry (the `held`/`expired` audit pair), a release with nothing pending (error reply); the **full chain with two instances**: sandboxed source (armed `--out`) → sandboxed destination (armed `--in`) → the data arrives at the destination, while a third instance's read of the same selection still prompts; `--focus` and the notification UX verified on the desktop (the resolution is shared with 6.5.8 — desktop-verified 2026-11-19 except the node's pid source in `--proxy` mode, the mode this gate lives in).
  **Implementation (2026-11-30, v2.38):** everything in this item landed as designed — the relay hold-and-release (one pending slot per selection; replace/destroy/TTL; the audit's `gate=held`/`gate=released`/`gate=expired` values; the attribution cancel/re-arm so a held write can never be mis-echoed own), the per-instance arm socket at the *parent* of the instance dir and the `clipboard-arm-release` N-D-JSON kind served by the relay's event loop (the one-byte poke, the two-byte reply frame, the identity-guarded release map), the `--copy-out-gate` flag, and `arm --in`/`--out` (the CLI's `--out` talks directly to the relay — no broker hop). The 13 unit tests and the 6 integration tests of the test plan above landed with two deliberate narrowings: the TTL leg is covered at unit level (no test hook shortens the 30 s const — the destroy leg produces the same audit pair), and the "two instances" leg is asserted at relay level on counts (the audit identity is per-proxy, not per-relay) — so the *sandboxed* two-instance full chain (source `--out` → destination `--in`, a third instance's read still prompting) and the `--focus`/notification UX stay field-verification items. One real bug found along the way: a Wayland `destroy` request names no argument — the destroyed object is the request's *sender* — so the original match on `msg.args.first()` could never succeed and the destroy leg silently fell through to the TTL (fixed in `5038dcf`). **Field-verified on the dev VM (2026-12-18, enforcing, live sway):** the hold/release chain end to end — a sandboxed `wl-copy` through the `--copy-out-gate` relay is held (audit `gate=held`, the host clipboard stays what it was), `apse arm --out` releases it (audit `gate=released`, the copy lands on the host clipboard), the app's exit expires the hold (a later arm answers "nothing pending"), and a never-armed hold lapses on its own after the 30 s TTL (audit `gate=expired`, the hold never auto-released — verified with the app alive and the host clipboard untouched); the `--focus` leg too (a sandboxed `foot` window focused via swaymsg, `apse arm --out --focus` resolved it through the relay's bound-listener inode — the focused pid *was* the relay, the `--proxy`-mode node-pid case 6.5.8 left open — and released; a host `foot` window focused was refused, "not associated with an apse instance dir … refusing to guess", rc=1); the notification UX (the broker fired the d-bus `Notify` call — `dbus-monitor` caught it, summary "apse: clipboard write (copy-out)" — though no notification daemon is installed on this box, so nothing visibly displayed); the arm socket binds `user_tmp_t` under the `user_tmp_t` runtime parent with **no new CIL grant** (the kernel's default label is already granted to the relay) and the whole run is zero-AVC. The two-sandboxed-instance full chain (source `--out` → destination `--in`, a third instance's read still prompting) is now an integration test (`tests/chain_sandboxed.rs`: three gate relays, one shared fake compositor that announces the current selection to late-binding clients, the real `BrokerCore`; the destination's read lands `CHAIN-SECRET-659` audited `gate=armed`, the third instance's is asked and denied `gate=dropped`, and the source's serve is audited with the settled payload size). The 6.5.9 test plan is complete.

**Desktop e2e (this machine, sway; 2026-10-23).** `wayland-info` on the *tagged* socket sees 35 of the host's 56 globals, and `wp_security_context_manager_v1` is absent — the nesting guard the spec requires (a tagged client must not be able to stamp again); on the host socket the manager is present (name 34). Through the proxy the same checks hold: after `454d1c3`, all 35 (before the fix: 0). A SIGHUP on the proxy re-execs in place (same pid, re-binds and re-tags, still 35). 5.5 is done (the Firefox e2e, 2026-10-24). The *full chain* is done (2026-10-24): a sandboxed `wayland-info` is driven through the `--proxy` relay into the live sway — it enumerates the compositor's globals and exits 0. The relay's public socket is bound inside the per-instance runtime dir (the app's in-sandbox `$XDG_RUNTIME_DIR`), which the rootfs build carries into the sandbox, so the bare `run` (no `--wayland` tag of its own) resolves `$WAYLAND_DISPLAY` to the relay.

**Branch TASKS.md follow-ups:** the zbus 5→6 migration is done (`ca08217`).

### Phase 7 — Re-homing the deployment units + sidecars

- [x] 7.1 Re-home the broker deployment for the containerless world: `systemd/user/apse-broker.{socket,service}` rewritten from the branch-era global-flag forms (`apse --broker --socket-activation`, `apse --decide`) to the merged subcommand CLI (`apse broker --socket-activation`, `apse decide`); verified with `systemd-analyze --user verify` and by running the exact ExecStart line. *Decision:* per-app proxies stay **documented manual runs**, not a unit — the proxy's public socket path must match the app profile's env (`XDG_RUNTIME_DIR`/`WAYLAND_DISPLAY`), which is per-instance coordination a template instance cannot derive. The deployment recipe (incl. the audit sink: the relay's stderr → journal via `StandardError=journal` / `LogDriver=passthrough` in any unit the user writes) lands with the README rewrite in 8.1
- [x] 7.2 `apse dbus-proxy <app> <instance>`: host-side `xdg-dbus-proxy` (per-instance; **direct spawn**, not a socket-unit — the sidecar *is* the unit-equivalent: it blocks its signal mask, owns the child via a signalfd+pidfd `poll(2)` loop, and stops the child on SIGTERM/SIGINT/SIGHUP). The public socket lands in the per-instance runtime dir (`bus.sock`), owner-only from birth (umask 0077 + chmod 0600); the app profile's `[env]` points `DBUS_SESSION_BUS_ADDRESS=unix:path=…` at it. The sidecar's `--see/--talk/--own/--call/--broadcast` map 1:1 to the proxy's (with `--filter` implied by the first rule — fail-closed once any rule is present). Lifetime is by fd: one end of a private socketpair is handed to the proxy as `--fd=3` (non-CLOEXEC — `execve(2)` *closes* CLOEXEC descriptors), the proxy writes its sync byte there and exits on peer close (decision #36). Verified: pass-through `busctl --list`, SIGTERM teardown, and SIGKILL-teardown of the sidecar (the proxy dies on the HUP).
- [x] 7.3 (optional) `apse xwayland` host-side satellite (design: decision #37). Per-instance `Xwayland` for sandboxed X clients: a *host* process (the in-sandbox alternative is rejected — see #37) mirroring the `dbus-proxy` sidecar's shape: direct spawn, signalfd + pidfd `poll(2)` ownership, TERM→2 s→KILL teardown, exit with the child's status. The sidecar creates the X socket itself (unix stream, bound to `<instance-dir>/xwayland.sock`, owner-only from birth) and hands it to Xwayland as `-listenfd` — the same pattern sway uses to spawn its own Xwayland (verified on this machine: `Xwayland :0 -rootless … -listenfd N -displayfd K`) — with the fd made *non*-CLOEXEC (the decision-#36 fd contract: `execve` closes CLOEXEC descriptors).

  Readiness is Xwayland's own `-displayfd` (a private socketpair): Xwayland writes the display number in use when it can take clients; the sidecar cross-checks it against `--display` (default 97, kept clear of sway's auto-Xwayland) and fails loudly on mismatch — the profile's env must name a stable display, so a silent renumbering is worse than an error.
  `-auth <instance-dir>/xwayland-auth` gives Xwayland a cookie file (the app points `XAUTHORITY` at the in-sandbox copy, decision #28's path); `-nolisten tcp` (never a TCP listener); **no `-once`** (it turned out to be XDMCP *session* semantics — a no-op for a non-XDMCP rootless Xwayland, which does **not** exit when its last X client disconnects, #37; the lifetime backstop is instead the decision-#42 `PR_SET_PDEATHSIG` belt, which tears Xwayland down whenever the satellite dies); `-rootless` by default (the window integrates with the desktop; `--no-rootless` for the framed window — **never landed**: the CLI exposes `--rootless` (default true) only, rootless is the only mode).
  The sidecar prints the profile env line: `DISPLAY=unix:<in-sandbox socket>`, `XAUTHORITY=<in-sandbox auth>`. The instance socket is the *only* host-visible X path: given `-listenfd`, Xwayland does **not** create the conventional `/tmp/.X11-unix/X<N>` (verified on this box — a live `X0` there was a stale leftover of a dead instance, #37).

### Phase 8 — Docs, SELinux, hardening

- [x] 8.1 Rewrite `README.md`: architecture, threat model (what changed vs. containers; residual risks: network, GPU, downloads, portal attribution), install, verify-your-setup, adding an app. Done: full container-era replacement — the S→A→B pipeline, the rebuilt rootfs and the nono policy, the tagged socket's three modes, the relay (allowlist / gate / notify / audit), the broker/decider, a 10-layer containment table, install, TOML profiles, the per-app relay manual-run recipe (public socket inside the instance dir, tagged socket outside it; the app's `[env]` routes it through, `run` without `--wayland`), the audit-sink journal wiring (7.1's deferred deployment recipe), verify-your-setup (56 vs 35 globals, nesting guard), and the residual-risk list (network egress, copy-out, GPU, own-home exposure, portal attribution, multi-process deadlock, FOOT/PTY `EACCES`).
- [x] 8.2 New SELinux policy: the local module confining the supervisor and app domains; the bind-mounted `/dev` nodes keep canonical labels, which makes this tractable — see §3.3.

  **Done 2026-10-28 → 11-04** (`selinux/apse.cil`; decision #38 — design and current state: `selinux/README.md`). Built from the permissive **container-selinux probe** of 2026-10-28: apse run under podman's own two domains — the S/A runtime side as `container_runtime_t` with **zero genuine denials** (crun does exactly this work, so the shipped rules cover it; the full chain incl. the `--proxy` relay into live sway ran clean) and the app as `container_t` (the rebuilt rootfs' fresh `seclabel` tmpfs `/tmp`/`/dev`/`/run` inherit the creator's exec label for free; `/proc` reads, loopback, `/dev/urandom` covered; `/dev/dri` via the tunable). The probe's deduped AVC inventory is the module's template, and the zero-new-policy option it exposed (label the binary `container_runtime_exec_t`) is #38's rejected alternative. Installed as pure CIL (`sudo semodule -i` — one command for rules *and* file contexts; LESSONS #24-28).
  The enforcing-mode tuning loop (2026-10-29) iterated audit2allow against a confined run until **zero denials across nine consecutive runs** — closing two code bugs the loop forced (LESSONS #30-#31), an intra-app *pipe* self-`fifo_file` gap the test never exercised (LESSONS #32), and the supervisor's `/proc/<pid>/cwd` `lnk_file read`.
  The **default_range** investigation corrected the early MCS assumption: the per-instance MCS isolates the instance's **processes**, not its **objects** (created objects are `s0` — file separation is the namespaces + landlock rootfs; LESSONS #29), and this kernel's `signull` (kill -0) is outside the base mlsconstrain, so the `terminate_app` kill -0 probe is not category-scoped (LESSONS #33). The 8.5 threat-model review was re-checked against the findings (2026-10-29). The last item — confined-mode field verification of the `dbus-proxy`/`xwayland` satellites and the broker — completed 2026-11-04, kernel 7.2.15 (v2.18; zero denials; LESSONS #45-#46).
- [x] 8.3 Update `AGENTS.md` (layout, facts): the header points at the rewritten README; the `systemd/user/` entry notes the broker units are the only units left (proxies are manual runs, sidecars would land here); the target fact drops the phase-7 re-home as pending (7.1 done); the per-instance-dir fact gains the in-sandbox path translation and the app-env wiring (decision #28); the WIP bullet lists the true next steps.
- [x] 8.4 Integration test suite (`tests/`) (2026-10-24): `tests/sandbox_integration.rs` — eight tests driving the *built* `apse run` binary as a subprocess with a python3 probe as the app (all runnable as a regular user): identity (single-extent `uid_map`, PID 1, cgroup-ns root `0::/`, uts hostname, `setuid(0)` fails), the rebuilt rootfs (fresh `/dev` with only the standard nodes, `/sys` with empty `/sys/fs`, `/run` holding only the instance tree, fresh `/tmp`, namespaced `/proc`), the Landlock floor (seccomp filter active; a write denied outside the granted subtrees, allowed inside them, read-granted trees unwritable), the network (`shared` completes a ping/pong with a host-side listener; `none` denies `bind` and `connect` before the packet leaves — the bare netns per `/proc/net/dev` holds only `lo`), the tagged socket (the only one visible in the instance dir, the app's `connect(2)` succeeds, and the 5.4 cleanup removes the per-instance runtime dir after the run), and the lifecycle (a forwarded TERM to a handler exits 0; an ignored TERM as pidns-init dies by the 2 s SIGKILL escalation, exit 137 after ≥1.5 s). The suite skips cleanly when python3, unprivileged user namespaces, a live wlroots compositor, or the systemd-standard session XDG is absent — the last because the supervisor builds its capability set against the *in-sandbox* instance-dir path (decision #28), which exists on the host only for that XDG (see LESSONS.md #22).
- [x] 8.5 Threat-model review against the old README's list, item by item (2026-10-24): reviewed the pre-8.1 README's threat model (README @ `6edc35f^`) against the in-process architecture.

  *What it protects:* **home files** — changed shape: the app is its real uid and keeps its *real* XDG dirs writable, so the protection is from other users and the system, not from you (the standard masks — other users' homes, `/root`, `/var`, `/srv`, `/media`, `/mnt` — still apply; 8.4 verified the floor empirically); **session D-Bus** — stronger: unreachable by default (the rebuilt `/run` carries only the instance tree and AF_UNIX `connect`/`bind` is trapped to it), with the `dbus-proxy` sidecar (7.2) as the opt-in filtered path; **privileged Wayland globals** — unchanged (compositor per-context policy via the tagged socket, plus the relay's `--allow-globals`); **privilege escalation** — stronger: the single-extent self-map leaves uid 0 *unmapped*, so `setuid(0)` is `EINVAL` rather than merely capability-dropped (8.4 verified); **app code integrity at build time** — retired: the container-era GPG-verified images are gone; the app is whatever command `run` is given, and its integrity is the user's as for any local program; **the selection read-gate** — unchanged (the relay's opt-in receive-gate, with broker consent and the always-on audit log riding on it).
  *What it does NOT protect:* **outbound network** — same stance, with `--network=none` as a new explicit knob (8.4: bare netns, `bind`/`connect` denied before the packet leaves); **clipboard copy-out** — same tripwire + audit-log stance (the `start_drag` write-audit remains open as 6.5.5); **the shared downloads volume** — absorbed into the new "your own home directory" residual (the same cross-app tamper, scoped to your own uid's files); **GPU render nodes** — unchanged; **portal attribution** — unchanged, now via the *built* `dbus-proxy` (the "planned" wording corrected); **within a pod** — now "within one app instance" (all its processes share the instance namespaces; the 7.3 xwayland satellite is per-instance, so there is no display shared across instances). The **SSH/git guidance** survives (mechanism: the profile's `unix_sockets`); the container-era **SELinux caveat** (the global `container_t → wl_dbus_proxy` connectto rule, MCS-bounded) is retired — the 8.2 module scopes every rule to the `apse_t`/`apse_app_t` domains. The review retired the container-era known gaps (at-spi allow-nothing, the image-frozen SIGHUP re-exec, the missing `wl-app@.pod`, the GPG-chain TODO, the commented-out drop-in knobs) and fixed three stale entries in the current README: the multi-process "deadlock" gap (resolved by decision #32 — the supervisor services *every* trapped notification, Firefox e2e the proof; the remaining caveat is app-internal pipe behaviour), the "sidecars are later" bullet (7.2/7.3 are built), and the "full chain … (Phase 5.5)" bullet (5.5 is done — what remains is the sandboxed client through the `--proxy` relay into the live compositor).
  **Re-checked 2026-10-29 against the enforcing-mode findings:** the SELinux module is now an *installed, tuned* containment layer (added to the README's "what it protects"), and two new residual-risk bullets landed in the README's "what it does NOT protect": (1) **SELinux MCS is process-level, not file-level** (created objects are `s0` under the `s0` parent via `default_range … target low`, so instances' files are *not* isolated from each other by SELinux — file/dir separation is the namespaces + landlock rootfs; LESSONS #29), and (2) the **`signull` (kill -0) category gap** (not in the base mlsconstrain, unfixable in a module CIL, minimal impact; LESSONS #33). The README's "known gaps" SELinux entry was rewritten from "first-pass, not installed" to "built, installed, tuned". Also corrected: the `start_drag` write-audit the 2026-10-24 review left open is closed (6.5.5 — a `start_drag` is audited as a write with its own copy-out notification), and the `serve`-label refinement for in-drag flow is closed too (v2.19 — the relay tracks the active drag source, so in-drag serves are labeled `selection=drag`).
- [x] 8.6 Per-invocation `--no-selinux` flag (env `APSE_NO_SELINUX`) (2026-11-18, v2.34): run one invocation unconfined while the binary stays confined by default. The current escape is the binary's *file label* (`semodule -r` / `chcon` back to stock, `selinux/README.md`) — root-only and persistent; this is the unprivileged per-invocation form.
  **Name (decided 2026-11-18):** `--no-selinux` + the `APSE_NO_SELINUX` env var, matching the repo's existing `--no-gpu`/`--no-rootless` boolean convention. `--no-lsm` was considered and *rejected*: Landlock is a kernel LSM-framework module, and this flag keeps it (only the SELinux module's domains are dropped) — a flag named "no lsm" would overstate what it lifts. Podman/docker's `--security-opt label=disable` was rejected too: their semantics is *labeling* only (no domain transition) — weaker than apse's whole-domain opt-out — and it drags a generic value grammar into a CLI with its own vocabulary. Scope: the `run` pipeline first; the satellites are separate processes the user starts anyway and can take the flag later.
  **Mechanism — a one-time self re-exec, not flag checks.** `apse_t` is a property of the *file*: the S/A/B forks inherit it regardless of any in-process flag, and B's exec of the app still fires the module's `apse_t → apse_app_t` typetransition — so merely skipping the MCS/shim checks does not un-confine the *app*. With the flag set and `is_confined()`, `main` writes the pre-module exec context (the binary's stock label — `unconfined_t` per the module README; pin the exact context in verify) to `/proc/self/attr/exec` and re-execs `/proc/self/exe` with the original argv (flag included) — reusing the MCS self-narrowing re-exec's one-time shape and loop guard (the second entry sees `is_confined() == false` and proceeds; the LESSONS #30/#31 NUL / no-`O_CREAT` traps apply to that write too). From there the whole pipeline *is* unconfined mode: no MCS, no shim, no exec-context writes, the app keeps its own file label — exactly as if the binary had never been relabeled.
  **Module side:** one new rule — `apse_t → unconfined_t (process (noatsecure rlimitinh siginh transition))`. The write needs only the self `setexec`, an *explicit* exec context skips the typetransition table at exec time (`selinux_bprm_creds_for_exec` takes the pending `exec_sid` directly — no `type_transition` rule is needed), and the `file:entrypoint` side is the stock `unconfined_t → apse_exec_t` grant; the kernel additionally checks `noatsecure`/`rlimitinh`/`siginh` on the SID change (found in the first run's audit trail, 2026-11-18) — the same trio the MCS self-narrowing re-exec passes via the `apse_t` self-grant: the target is the same non-setuid binary and uid, so the exec is deliberately not put into secure mode. The new part is a *type* change.
  **As implemented (2026-11-18, v2.34):** the flag and the env var (any non-empty value other than `0`), hooked at the top of the `run` arm *before* the MCS narrowing (`mcs::self_reexec_to_stock`; the loop guard is the type check itself — after the re-exec the label is no longer `apse_t`). The module rule is the single allow above — its `noatsecure`/`rlimitinh`/`siginh` trio was added after the first run's audit trail showed the kernel checking it (LESSONS #88).
  **Verified (target machine, enforcing, 7.2.15):** (a) `run --no-selinux <probe>` — the whole pipeline and the app run at `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`, byte-identical to the never-confined baseline (the module installed, the binary relabeled back to its stock `usr_t` file label — the stock *process* context is `unconfined_t`, since no transition from `unconfined_t` on `usr_t` exists); the app is not `apse_app_t`, zero denials; (b) the same invocation without the flag stays confined (`apse_t`/`apse_app_t` at the instance's `cN`); (c) `strace` shows exactly one `execve("/proc/self/exe")`; (d) the env var: `1` triggers, `0` does not. The residual `home_bin_t` PATH-search denials (the shim compiler) are confined-path-only, pre-existing (20 of them predate today's module reinstall) and non-fatal. CI is unaffected — the test-suite binary is unrelabeled, so the flag is a no-op there.
- [x] 8.7 In-sandbox debugging (2026-11-13, v2.33): a two-layer gate, because SELinux has no per-invocation policy (the type is a property of the file, not of a run — same split as 8.6).
  **As implemented:** (1) *per-sandbox, default on*: B installs a second stacked classic-BPF seccomp filter *after* nono's notify filter (filters evaluate newest-first, so it is checked first; `SECCOMP_RET_ALLOW` for everything except `ptrace` → `EPERM`) — `run --debug` skips the install for that one run (`Seccomp_filters: 2` → `1` in `/proc/self/status`; the X32 guard bit lives in the syscall *number*, not the arch — LESSONS #80). (2) *global, default off*: a new CIL boolean `apse_app_ptrace` gates the `apse_app_t` **self**-grant `(process (ptrace))` — a self-grant because the debugger (strace/gdb) execs into `apse_app_t` exactly like its target — and the per-instance MCS `cN` bounds it to the run's own process tree (a single category is incomparable with any other; the base mlsconstrain on `process:ptrace` denies cross-category, and disjoint PID namespaces make the target invisible anyway).
  **AND semantics:** a debug run needs *its* `--debug` to have removed the seccomp gate *and* the boolean on. The toggle is root-only (`setsebool -P` — an unprivileged `setsebool` is `EACCES`); the read is unprivileged (a file read on selinuxfs, `<value> <state>` — two fields), and `run --debug` in confined mode fail-fasts on it **before** building anything (a would-be first-`ptrace` denial becomes an early, actionable error); `apse_t` needed its own `security_t` `search`/`read` grants to make the read possible (LESSONS #79).
  **Verified (enforcing, 7.2.15):** (a) boolean off — baseline unchanged (2 filters, `ptrace` EPERM, zero denials) and `--debug` fails fast with the correct message; (b) boolean on + `--debug` — `strace` on its own child (fork+exec `TRACEME`), `strace -p` on an in-instance child (`ATTACH`), and `gdb` running a small C target — all attach/detach with **zero denials**; (c) boolean on *without* `--debug` — still denied (the layers are independent); (d) host-side `strace -p` from unconfined unaffected (attach + clean detach, zero denials — the "user can trace" line); (e) cross-instance: two live instances ran different `cN`s (`c311`/`c746`) — MCS intact (the `signull` kill-0 gap, LESSONS #33, is unchanged). Documented in `selinux/README.md` ("In-sandbox debugging") and AGENTS.md.
- [x] 8.8 Dedicated-type exec grant — the `hostname` / `ip` denial class (2026-11-13, v2.32): stop chasing the distribution's per-binary exec labels.
  **As implemented (refined from the original `exec_type` plan):** the grant targets the base **`application_exec_type`** attribute instead — checked with `seinfo -a <attr> -x` (the compiled membership oracle: this `sesearch` does not resolve attribute membership in rule queries) — that is 311 members, a strict subset of `exec_type`'s 1048. The exclusion is exactly the intended boundary: init scripts, server daemons, inetd services — plus the generic catch-alls `bin_t`/`shell_exec_t`/`usr_t`, which are `exec_type` members but *not* `application_exec_type` members (on this box the attribute is the *dedicated* set, not "most normal binaries" — LESSONS #76). Those three keep their enumerated rules, so the union (attribute + catch-alls) is everything but the daemon/init dedicated types, and nothing about the generic tools changes. *Both levels* got the full exec union (`entrypoint execute execute_no_trans getattr map open read` — plus `ioctl` at the child level): `apse_t` (absorbing the former `xserver_exec_t`/`apse_exec_t` file rules — both members) and `apse_app_t`. No `noatsecure` at either level: a setuid exec runs setuid-stripped (secure-exec — the kernel leaves the euid at the caller's), so `su`/`pkexec`-class tools gain nothing; verified: `su` execs but cannot authenticate (its setuid-root helper `unix_chkpwd` is equally stripped — no escalation), `pkexec` (not a member) stays denied, and DAC remains the backstop. **The generic (attribute-object) `typetransition` did not happen** — infeasible, not just unverified (LESSONS #77): the transition table is single-valued on (subject, objtype, class), and `xserver_exec_t` is an `application_exec_type` member that must keep its own `xserver_t` target (the Xwayland satellite), so a 311-member expansion collides at install. The app transition set therefore stays enumerated (one line per dedicated-type app actually run): `mozilla_exec_t` (Firefox) and `hostname_exec_t` (the standing dedicated-type-app probe) were added.
  **Follow-on (the functional half, done):** `ip` needed two grants — `process:setcap` (iproute2's startup `capset(2)`; always self-targeted, privilege-neutral here) and the `netlink_route_socket` self-grant (this 7.2 kernel's netlink classes carry separate `nlmsg_read`/`nlmsg_write` permissions; `getsockname` is the distinct `getattr`; the socket is born in the creator's context — no `sockcreate` filetrans — so the grant is self-targeted and MCS-bounded). `hostname` get mode needed nothing more; **set** mode is intentionally *not* granted (the UTS hostname is the instance's private identity, set by apse at sandbox init). Deliberately *not* granted (accepted, the "Deferred denial classes" list): `ping`/`traceroute` raw and ICMP sockets (a packet-sniffing capability in a shared netns — a separate policy decision, not a tooling convenience), `netlink_audit_socket` (8.7), and `journalctl`'s journal reads (the fresh `/run` carries no runtime journal; the persistent one is host data). The narrow `exec_type:file:getattr` rule stays — it is now precisely the stat() path for the `exec_type` remainder outside `application_exec_type` (the daemon/init trees, e.g. `ls -l /usr/sbin`). The structural gain (no more rule+rebuild+retest per dedicated type; immune to distro filecon relabels) holds; the `exec_type`-wide variant would only have bought a slimmer rule list (net −6 vs the actual +4) at the cost of exec surface over 737 extra types that are DAC root-only for a real-uid app anyway.

  **Verified** (enforcing; the battery below): baseline reproduced pre-change (`route` OK; `ip`/`hostname` `file:execute` denied at both levels); after — child level: `ip link`/`ip addr` with a full RTNL round trip, `hostname` (prints `apse-<app>-<inst>`), `gpg --version`, `journalctl` (executes), `su` (execs, stripped, no escalation) — zero `file:execute` denials; app level: `apse run -- /usr/bin/hostname` starts and the in-sandbox `/proc/self/attr/current` shows `apse_app_t:s0:cN` — zero denials; the full suite (231 tests, single-threaded) passes. Documented in `selinux/README.md` (The dedicated-type exec world).
- [x] 8.9 Drop the `home = "host"` profile mode (2026-11-13, v2.31) — per decision #44 the private home is the only mode.

  **What goes** (everything host-mode only; the private home is untouched): (1) *Code:* `src/profile/mod.rs` — the `home` field, its `"private"` default, and `private_home()`; with `deny_unknown_fields`, a `home = "…"` line in a user TOML is now a hard parse error — the migration signal (no built-in profile sets the field). `src/sandbox/policy.rs` — the `home.as_str()` validation match and its host-mode comment; the home/XDG landlock loop stays (the same strings resolve to the state-tree inodes in B's namespace either way). `src/sandbox/mounts.rs` — three branches become unconditional: `prepare_app_state`'s early return, the step-1 state-tree carry, and step 7's else half (the legacy rw self-binds of home/config/cache/state/data); rewrite the step-7 comment and the module doc to the single mode. `src/sandbox/mod.rs` — B's pre-exec `chdir` (the private-home branch) becomes unconditional (the warn fallback stays).
  (2) *Module — 14 rules* (the app-side home family; every supervisor-side home rule stays): the `apse_app_t` dir+file grants on `user_home_t` / `cache_home_t` / `config_home_t` / `data_home_t` / `gconf_home_t` (~858-880), the two `apse_t → {user_home_t, gconf_home_t}` `apse_app_t` typetransitions (~271/276 — the app-binary-in-the-real-home case) and their paired `process (noatsecure rlimitinh siginh)` mirrors (~297/298; no process of those types can exist in a private-home sandbox). Stays: the supervisor-side profile lookup and traversal (~437-450), the state-tree creation (the named filetrans ~294 + its parent-dir grant ~460), the one-time relabel migration walk (~501-510), and the app-side *path-traversal* grants (`home_root_t` / `user_home_dir_t` ~856/857 — the bind target still sits at the real `/home/<user>` path). The home-family `cil_gen_require` lines stay (still referenced).
  (3) *Docs:* README (the rootfs-build step-7 description, the profile example, and the threat-model home paragraph — the `home = "host"` opt-in sentence goes), `selinux/README.md` (the confined-mode summary line), and this file's architecture-table row.
  **Breaking change (accepted, personal repo):** a profile TOML with `home = "host"` stops parsing (unknown field) — delete the line; an app wanting specific *non-home* host paths still has `rw_binds`, while home-subtree paths are unreachable by design (that is the isolation).
  **Verify:** (a) `cargo test --locked -- --test-threads=1` green with the rewritten profile test (asserts `home = …` is rejected); (b) enforcing confined live run — reinstall the module per `selinux/README.md` (Operating modes) and run a GUI app (foot) plus a shell app under the default profile: zero new denials, audit baseline flat — this exercises every kept supervisor rule (profile read, state-tree creation, the migration walk, both traversal families); (c) an unconfined run unchanged; (d) a `home = "host"` profile fails at parse with the unknown-field error.

- [x] 8.10 Per-instance `/etc` files (2026-11-13, v2.30): the UTS name `apse-<app>-<inst>` resolves on loopback with no DNS fallback. A generates `hosts` (the localhost lines, then `127.0.0.1 <name> <name>.localhost` (the loopback users have learnt to expect, and what systemd's nss-myhostname answers — the user's call over the stock file's `127.0.1.1` alias) — **constant content, not a verbatim copy of the host's file**: static for the instance's lifetime, stable label, never mutated by host drift) and `hostname` (= the UTS name) into the **per-instance runtime dir** (`$XDG_RUNTIME_DIR/apse/<inst>/etc/` — under the /run tmpfs, not the scratch: the user's call, 2026-11-13), and the new **step 7.5** (between the home binds and the `/var` mask) binds both over the self-bind-layer `/etc` as single files (the targets must exist on the host — a user-owned build cannot create files in the root-owned `/etc`; the sources ride the step-1 runtime carry and are removed with the runtime dir at teardown). Static for the instance's lifetime (a known limitation): an in-sandbox `hostname <new>` changes the UTS name without touching the files — the *instance* name still resolves. Access is **read-only**: the single-file binds leave the inodes out of the `/etc` dentry tree, so the dir grants do not reach them — Landlock gets file-level `Read` grants (`allow_file` on the `/etc/…` paths; the kernel accepts a file fd as a `PATH_BENEATH` parent for a file-access subset) in unconfined mode, and `apse_etc_t` in confined: born by named filetrans under the runtime dir's `user_tmp_t` parent (the `tmp_t` parent was right for the scratch era; `filesystem:associate` against `tmpfs_t` — `/run` — and `fs_t` for an off-default XDG, because `may_create` checks the *new label's* SID), read-only for `apse_app_t`, plus `getattr`+`mounton` on the bind targets' `net_conf_t`/`hostname_etc_t` (the build's exists-check stats them).

  **Verified:** unconfined and `--network=none` (in-sandbox `/etc/hostname` == UTS, the name resolves to loopback in both modes, the host's `/etc/hosts` byte-identical, a write attempt `EACCES` in *both* modes — in confined the Landlock floor answers before SELinux, so the audit baseline stays flat); confined enforcing probe (python3, shared netns) with **zero denials** after the filetrans parent change; the integration case `etc_files_are_per_instance_and_readonly` (`tests/sandbox_integration.rs`, both network modes). S startup cost unchanged (two small file writes).
  **Deferred** (spec sub-part, revisit if an app needs it): the `--network=none` `resolv.conf` extension (host's file with the `nameserver` lines stripped) — none mode's bare loopback netns already fails every lookup immediately (no route, no timeout), and shared mode keeps the host's file.

- [x] 8.12 Per-instance derived `/etc/machine-id` (decision #59, proposed 2026-12-14): the host's machine-id never reaches the sandbox.
  **As implemented:** `run --machine-id derived|per-app|host` (default `derived`). `namespaces::machine_id_key` (FNV-1a 64 over a mode-tagged input — the same hash family as `mcs::instance_category`), `namespaces::derive_machine_id` (two FNV passes → 128 bits → 32 hex chars), `namespaces::host_machine_id` (read + trim `/etc/machine-id`). `mounts::machine_id_for` computes the id host-side in `build_rootfs` **before** the swap (a `Host` mode yields `None` — the host file stays bound; a missing host id falls back to `getrandom`, never to the all-zero id except as a warn-path last resort); `scratch_and_carry` → `write_etc_files` writes it into the per-instance runtime dir (0644, task 8.10's machinery), `bind_etc` binds it over the new root's `/etc/machine-id` (the file-level Landlock `Read` grant joins `hosts`/`hostname` — conditionally, not in `Host` mode), and `new_root` unconditionally creates `/var/lib/dbus` + the `machine-id → /etc/machine-id` symlink (the tmpfiles.d invariant — dbus reads the symlink, systemd the file; they must agree). CIL: the `machine-id` named filetrans under `user_tmp_t` → `apse_etc_t` (same set as `hosts`/`hostname`), `cil_gen_require machineid_t`, `apse_t → machineid_t (file (getattr mounton))` for the bind target's exists-check + mount; **no new app-side rules** — the symlink traversal rides the existing `tmpfs_t` dir/search + `lnk_file getattr read` grants and the file read the existing `apse_app_t → apse_etc_t` grants.
  **Label confirmed (2026-12-16):** `/etc/machine-id` is `machineid_t` on the enforcing box (`ls -laZ`), not the first cut's `machine_id_etc_t` guess — repointed in `dab72d2`, and `semodule -i` now succeeds.
  **Dev-VM verification: DONE (2026-12-18, enforcing, kernel 7.3.9).** The integration case `machine_id_is_derived_per_instance_and_readonly` passes in the full suite on this box (the "environment-blocked" note below was stale — the box runs the sandbox suite fine). The live confined run verified all three modes end to end: `derived` (per-instance ids differ, stable across re-runs of one instance), `per-app` (one id across the app's instances), `host` (the host's real id, bound through); the dbus symlink resolves to `/etc/machine-id` in every mode; the write is `EACCES` (DENIED) in every mode; the scratch teardown is clean (no leftovers). **Two SELinux gaps found and fixed by the run** (both in `selinux/apse.cil`, installed + field-verified zero-AVC): (1) the scratch teardown's `chr_file` denials are **real**, not the "mis-parsed sibling" the old comment claimed — the overlay workdir marker (`work/work`, mode 000, LESSONS #125) carries a kernel-made `#NNNNNN` char-device node that `remove_dir_all` must `getattr`+`unlink`; without `apse_t → tmp_t (chr_file (getattr unlink))` the scratch leaks (EACCES). (2) `--machine-id host` was **broken under confinement**: the host file keeps its `machineid_t` label (the derived mode's filetrans to `apse_etc_t` never fires in Host mode), so the app's read was denied — fixed with `apse_app_t → machineid_t (file (getattr open read))`, read-only, the task-8.10 stance. The "no new app-side rules" claim in the implementation note above held only for the derived/per-app modes.

- [x] 8.11 Whitelist rootfs — a fresh tmpfs root with explicit binds, not a self-bind + mask (decision #54, proposed 2026-12-03)

  **Rationale:** after steps 2–8 of the current build the self-bind layer carries only `/usr` (+ the usrmerge entries), `/etc`, `/opt` (the app's own tree) and the root-level entries — everything else is rebuilt or masked. The self-bind exists purely to carry those four trees, at the cost of an O(host-tree) recursive bind plus a mask subsystem that must know *every* path to hide (the `/home`/`/opt` enumeration, demoting protected-holding trees, the #99 follow-read class on layout links — the v0.1.0 ostree failure). The whitelist makes hiding the default.

  **New build order (A, the ns root; every path is resolved against the *current* root — the host's — until the swap):**
  1. `scratch_and_carry` — unchanged (the scratch must stay resolvable until all binds are done; it is the *source* side only).
  2. The new root: a tmpfs at `{scratch}/root` (mode 755); create the target dirs (`/usr` `/etc` `/opt` `/proc` `/dev` `/dev/pts` `/dev/shm` `/sys` `/sys/devices` `/sys/class` `/sys/fs` `/run` `/run/user/<uid>/apse/<inst>` `/tmp` `/home` `/home/<user>` + the XDG / `rw_bind` / `ro_bind` targets); create the usrmerge symlinks (`/bin` `/lib` `/lib64` `/sbin` → the matching `usr/*` — mirroring the host: a symlink where the host symlinks, a bind where the host has a real dir; without them every `#!/bin/sh` shebang and `/bin/...` exec dies on the empty root); create `/var` as a plain dir + `/var/run` → `run` (the faithful systemd-layout mirror; exposes nothing new — `/run` is already the app's only runtime view; a host `/var/run` that is a real dir instead of a link → an empty dir).
  3. The host trees — `/usr`, `/etc`, `/opt`: a real dir → a bind; a symlink whose target is a path *inside* the new root (ostree: `/opt` → `/usr`) → the same symlink re-created (**lstat + readlink only — never a follow**; the #99 `usr_t` `lnk_file` grant is what makes the check itself possible); a symlink elsewhere → a bind of its canonical target. All bind *targets* are expressed through the scratch path (`{scratch}/root/<path>`).
  4. The volatile trees, inside the new root — the same code as today, retargeted: `/dev` (+ the fresh devpts instance — `MS_NOSUID` only, #39; `/dev/shm` 1777; the GPU nodes), `/sys` (the `devices`/`class` binds; `/sys/fs` left empty, #12), `/run` (only the instance dir, #28), `/tmp` (sized by the profile). The host's `/run` is never touched at all (a simplification over today, where the fresh `/run` mounts over it).
  5. The binds: the carried `/dev` nodes and `/sys` subpaths, the runtime dir → the instance dir, the per-instance `/etc` files → `/etc/{hosts,hostname}` (task 8.10, unchanged), the state tree → `/home/<user>` + the XDG targets (the home bind goes **first** — under-home XDG targets resolve through it, the existing trick), and the profile `rw_binds`/`ro_binds` (both ends canonicalized; targets pre-created in the new root — `ro_binds` outside `/usr`/`/etc`/`/opt`/the home become **explicit binds**: today they worked only via the self-bind carry, since the current code has no `ro_bind` bind call).
  6. The root swap (decision #67): `chdir` into the new root (via the scratch path) + `pivot_root` — every bind source has been resolved against the *host* root before the swap; the old root is moved aside but **not yet detached** (the kernel's userns procfs visibility rule needs it present for B's fresh `/proc` mount). Afterwards the scratch is unreachable from the new root by path; the detach (step 7) removes it from the mount table. S's host-side `rm -rf` of the scratch still works (S's mount ns never saw A's mounts, as today).
  7. B: the fresh `/proc` (B is the pidns PID 1; mounted **before** the capability set is built, so the Landlock `/proc` rule lands on the procfs inode — and **before** the old root's detach, which the visibility rule requires), then `umount2(MNT_DETACH)` the old root, the chdir to the app's home, `set_exec_context`, the nono apply (filter before the landlock apply, #22/#27), the exec.

  **What goes:** `self_bind_root`; the whole mask subsystem (`mask_paths`/`mask_plan`/`demote`/`REBUILT`, the fail-lout `/home`+`/opt` enumeration, the four mask tests); the #99 build-time follow-read hazard (no walk of `/root` `/srv` `/media` `/mnt` `/boot`, and `/var` is not in the root at all — the only remaining follows are the home/XDG/bind-path canonicalizations, which the #99 grants already cover). §3.3's table is rewritten to this shape.

  **What the app loses (accepted):** the unmounted trees go from *empty writable tmpfs* to **absent** (`/var` as a tree, `/boot`, `/srv`, `/media`, `/mnt`, `/root`; other users' homes — `/home` becomes a fresh dir holding only the app's user, which also deletes the per-user `/home` enumeration). The one behavioral difference: an app that wrote into `/var/…` today (the throwaway tmpfs) gets `ENOENT` (most fall back to stderr; non-fatal). Opt-in additions stay the profile `rw_binds`/`ro_binds`.

  **Policy (expected small):** Landlock `BASE_READ` unchanged — every path still exists in the new root (`/` is the new tmpfs; `/bin` `/lib` `/lib64` `/sbin` resolve through the usrmerge symlinks — redundant but harmless, rules are inode-based); + an `/opt` Read grant when `/opt` is a bind (not a symlink into `/usr`). CIL: no *new* app-side rules expected — the new root's inodes take the same `tmpfs_t` the app already traverses (it follows `/dev/ptmx`, a `tmpfs_t` `lnk_file`); the build-side `/usr`/`/etc` binds are subpaths of the same root fs the self-bind already covered; the #99 `lnk_file` grants' consumer shifts from the mask planner to profile-path canonicalization (a XDG dir or `rw_bind` may sit behind any link) — keep all five, update the comments. The 'unshare the cgroup ns before the build' ordering rationale (the self-bind makes cgroup2 read-only) goes stale — the order is kept anyway (harmless; the build no longer touches cgroup2 at all).

  **Toolchains note (parked #45):** the planned runtime overlay assumed the step-2 self-bind (`lowerdir=<store>/N/root:/` over it); in the whitelist root the overlay composes over the *binds* — its per-target `/usr`+`/etc` fallback shape (`docs/toolchains.md` §3, runtime mount §10.4) fits the whitelist better than the whole-root overlay did.

  **Done** (2026-12-08): all five code commits in — `1954071` (the build: the whitelist root in `mounts.rs`, the whole mask subsystem deleted, `opt_is_bind`), `5c03515` (the integration test asserts the whitelist), `643605a` (the conditional `/opt` Read grant), `414abd7` (the profile's `mask` field is now a hard parse error — `deny_unknown_fields` is the migration signal), `9feeacb` (the comments). Full suite green single-threaded on the dev VM (303 tests; kernel 7.3.6, enforcing, live compositor). As landed, the build order differs from this draft in three details (LESSONS #100): the skeleton pre-creates only `usr`/`etc`/`opt` (the usrmerge names are created by `host_trees` at bind time); bind **targets** are created *at bind time* (a later tree bind clobbers a pre-created subdir); B's `/proc` mounts over the plain skeleton dir (the rootless-container pattern — verified working). The dev-VM field run (2026-12-08, confined enforcing, kernel 7.3.6) is complete at zero denials: the shell probe (the full whitelist shape — carried binds, usrmerge links, absent non-carried trees, the state-tree home, the generated `/etc/hosts`), the foot GUI (the tagged-socket handshake into live sway), and the `/opt` → `/usr` conversion test (the in-root link is re-created as the same string and gets no mount of its own — reads flow through the already-granted `/usr` inodes; `opt_is_bind()` correctly false). It surfaced five module grant gaps (usrmerge `bin_t`/`lib_t` and manual `root_t` `lnk_file` for the build's lstat; the `tmpfs_t` `lnk_file` follow-`read` for B's capability-set canonicalization; `tmpfs_t` dir `remove_name`+`rmdir` for `clear_placeholder`; `home_bin_t` dir for the shim compile's PATH walk, in `apse_t` and `apse_app_t`), all fixed in `7c1731f` (LESSONS #101). Remaining: the ostree machine via the 0.2.x release round-trip (v0.2.0 is out; the round-trip itself is still pending).

  **Tests:** rewrite `the_rootfs_matches_the_reference` (the mount table: `/` = tmpfs; `/usr` `/etc` `/opt` = the host's fstype (binds); the usrmerge + `/var/run` links present; `/home` holds only the app's user; the absent trees absent; a home write still lands in the state tree; the etc files still per-instance/read-only); rewrite the integration rootfs probe (the 'rebuilt, not masked' assertions become 'present vs absent'); temporarily convert `/opt` → `/usr` on the dev box (sudo, the earlier `/srv`-test pattern) to exercise the symlink rule, then restore it. Full suite single-threaded.

  **Verify:** the full suite; an enforcing field run on the dev VM (foot + a shell app — zero denials; the audit loop surfaces any build-side grant the prediction missed); the user's ostree machine (the 0.2.x release round-trip: the new binary + module, then the previously-failing invocation — this exercises the ostree-specific legs the dev box cannot: `/opt` → `/usr` as a link, the `/home` → `/var/home` carry).

### Phase 9 — Architecture quality sweep (2026-12-11; complete — the test-file split parked)

> From the 2026-12-11 architecture sweep. **Scope discipline:** every task
> here is a *behaviour-preserving* move — no wire-format, semantic, or
> policy change (9.5 is the one flagged exception, and it needs a decision
> before it lands). Each task is a small commit (LESSONS #8: keep the diff
> to the refactor) and the phase rule holds: every step ends with a green,
> committed state. **Verification for every task:** `cargo fmt --check`,
> `cargo clippy --all-targets -- -D warnings`, and the full suite
> single-threaded (`cargo test --locked -- --test-threads=1`, LESSONS
> #15/#16). No field run is needed except where noted — nothing user-visible
> changes.
>
> **Ordering rationale:** 9.1 is fully isolated (zero protocol surface),
> 9.2 is mechanical extraction, 9.3 is the cross-module move with the
> strongest test coverage behind it, 9.4 lands last because it touches the
> borrow-checker friction that 9.2 just reduced. 9.5/9.6 close the phase.

- [x] 9.1 Extract the shared sidecar helpers — `src/sidecar.rs` (lib crate) (done 2026-12-11, `21b659d`)

  **Duplication found (verified byte-for-byte or near-identical):**
  `terminate_child` (dbus_proxy.rs:399 / xwayland.rs:756 — identical but
  one comment word), `sidecar_action`/`satellite_action` (identical bodies),
  `instance_name` + `host_instance_dir` (identical), `validate_id`
  (identical), and the lifetime socketpair wrappers (`side_socketpair` /
  `displayfd_socketpair` — both are `fds::create_socketpair` + clearing
  CLOEXEC on the child's end, differing only in the context message).
  Even the tests are duplicated (`instance_name_is_app_dash_instance` ×2,
  the signal-mask contract test ×2, the socketpair-cloexec test ×2).

  **Moves:** `terminate_child` (TERM → 2 s → KILL → wait), the signal →
  action mapping (one `sidecar_action`), `instance_name`/`host_instance_dir`,
  `validate_id`, and a `sidecar::lifetime_socketpair(what: &str)` wrapper
  around `fds::create_socketpair` with the child-end CLOEXEC clear.
  `xwayland`'s `sandbox_instance_dir` is *not* duplicated (only the satellite
  has it) — it stays, or rides along as `sidecar::sandbox_instance_dir`.

  **What stays inline on purpose:** the `poll(signalfd, pidfd)` loops. The
  two loops differ in their readiness gates (the D-Bus sync byte vs the
  displayfd cross-check) and their post-exit behaviour; a generic loop would
  need callbacks — that is over-abstraction for two call sites. Extract the
  helpers, not the loop.

  **Note:** `sandbox/namespaces.rs` has a third `validate_id` (binary
  crate). Leave it — the lib crate cannot depend on a binary module, and
  folding it in would mean moving id validation into the lib crate; not
  worth the churn now.

  **Commit:** `♻️ refactor: the sidecars share their helpers (src/sidecar.rs)`

- [x] 9.2 Split `proxy/mod.rs` (2674 lines → the event loop + Relay only) (done 2026-12-11, `766470e` + `7605d1d`; mod.rs 2674 → 1994)

  The submodules exist (audit, clipboard, objects, policy, wire, interfaces),
  but mod.rs still hosts three clusters that belong in their own files:

  - [x] 9.2a (`766470e`) **`src/proxy/copy_out_gate.rs`**: `CopyOutGate`, `HeldWrite`,
    `gate_socketpair`, the `POKE_CLIPBOARD`/`POKE_PRIMARY` constants and the
    probe/TTL constants, plus their tests (~250 lines incl. tests). While
    moving, fix the `CopyOutGate::note` static (a free function wearing an
    associated-function costume — it takes `(clipboard, broker, selection)`,
    not `self`): make it a free function in the new module.
  - [x] 9.2b (`7605d1d`) **`src/proxy/signals.rs`**: the signalfd cluster —
    `run_signal_loop`, `interpret_signal`/`handle_signal`/`interpret_*`,
    `re_exec`, `osstring_bytes_to_cstring`, `SignalAction`. Re-export
    `LoopEnd` and `run_signal_loop` from mod.rs so `main.rs` is untouched.
    (Phase 0.3's `wayland/signals.rs` was deleted; this is the proxy's, not
    a revival of that.)
  - [x] 9.2c The arm handler (`handle_arm_request`, `arm_socket_name`, the
    `ARM_*_TIMEOUT`s) **stays in mod.rs** for now — it is the event loop's
    serving side; 9.3 only changes its imports. (Confirmed at 9.3: the
    handler stayed; only its imports changed.)

  Two commits (one per extraction). `cargo doc` must still resolve — the
  intra-doc links in mod.rs's module doc point at these items.

  **Commit:** `♻️ refactor: the copy-out gate and the signal loop leave proxy/mod.rs`

- [x] 9.3 Move the N-D-JSON wire protocol out of `broker.rs` — `src/protocol.rs` (done 2026-12-11, `9ba02e0`)

  **The problem:** the protocol structs and codec live in the *daemon*
  module, but `ArmRelease`/`ArmReleaseAck` are never served by the daemon —
  `proxy/mod.rs::handle_arm_request` decodes them and `main.rs` (`ndjson_roundtrip`,
  `run_decide`, `run_arm`) speaks them. AGENTS.md already flags the oddity
  ("encoded here but served by the relay's event loop, not this daemon").
  `src/protocol.rs` (crate root, lib crate) makes ownership honest; the
  name is unambiguous next to `proxy::wire` (the *Wayland* wire codec —
  a different protocol entirely).

  **Moves:** `PROTOCOL_VERSION`, the `*_KIND` constants, the `REASON_*`
  constants, the 13 message structs + `Envelope`, the codec
  (`encode`/`decode`/`check_version`/`check_kind` + the per-kind decoders),
  `read_line`, `DECIDER_READ_TIMEOUT`, and the roundtrip tests (they belong
  with the protocol, not the daemon).

  **Drops:** the seven pass-through `encode_x` wrappers (`encode_request`,
  `encode_notification`, `encode_arm_request`, …) — every one is a one-line
  delegate to `encode`; callers use `protocol::encode` directly. The
  decoders keep their version/kind checks — that is where the real work is.

  **Stays in broker.rs:** `BrokerCore`/`Queue`/`PendingPrompt`/`ArmToken`,
  the daemon loop (`run`, `handle_connection`, `handle_decider`,
  `decide_interactive`, `announce*`), and the core-behaviour tests.
  **Pure move, zero format change** — the bytes on the wire are identical;
  `tests/broker_integration.rs` + `tests/proxy_integration.rs` are the gate.

  **Commit:** `♻️ refactor: the wire protocol moves out of the broker module`

- [x] 9.4 Thin the relay's message helpers (after 9.2 has shrunk mod.rs) (done 2026-12-11, `b9e61da` + `abd6386`)

  The sweep found the borrow-splitting pattern (`Relay` → `RelayContext`,
  rebuilt per message) leaking into high-arity signatures:

  - [x] 9.4a **`ParsedMessage`** — a small struct `{dir, sender, desc, msg,
    raw}` replacing the 5–8-arg lists of `forward`, `observe_selection_write`,
    `intercept`, `intercept_registry`. `down` stays a parameter (it is the
    socket for error injection, not message state). Borrow lifetimes: the
    struct holds references only, never owns — `RelayContext`'s disjoint-
    borrow property is unchanged. (done 2026-12-11, `b9e61da`; `sender`/`desc` verified
    `&'static` — `sender_interface`/`match_desc` resolve against the shared
    protocol tables; 9.4c folded into this commit.)
  - [x] 9.4b **Group the gate trio** for `expire_held`/`release_held`/
    `clear_release_map_entry` (currently 6–7 loose field references each).
    These were written with explicit args so the tests drive them without a
    full `Relay` — keep that property with a small `HoldCtx`-style struct
    (or a test-only constructor), don't lose it by folding them into
    `&mut self` methods. (done 2026-12-11, `abd6386`, as `HeldCtx` — but only for
    `expire_held`/`release_held`. `clear_release_map_entry` stays a
    three-argument primitive: it needs only `release_map` + `release_write`,
    and three of its four call sites — the destroy expiry in
    `observe_selection_write`, the `spawn_relay` teardown, and its unit
    test — have neither of the other four fields, so folding it in would
    mean fabricating a six-field context (and an extra `Arc` clone) at
    each. No borrow-checker fight occurred — the escape hatch did not
    fire.)
  - [x] 9.4c The `if let (true, Some(g)) = (!matches!(selection, "drag"),
    self.gate.as_mut())` tuple pattern in `observe_selection_write` →
    a plain nested `if let`. (done with 9.4a's commit; it landed as a
    let-chain, not a literal nested `if let`: clippy's `collapsible_if`
    rejects the nesting under `-D warnings`, and the let-chain is the
    idiom the destroy branch below already uses. Same semantics.)

  One commit per sub-task; the borrow checker is the referee — if 9.4b fights
  back, stop and leave it (the sweep flagged it, not the compiler).

- [x] 9.5 ReleaseMap poison guard — landed as (a), decision #55 (2026-12-11)

  `map.lock().unwrap()` appears in the relay threads *and* in
  `handle_arm_request` on the event-loop thread. A panicking relay (e.g. the
  guarded `slot_mut(...).unwrap()`) poisons the shared map, and the next
  `apse arm --out` then panics the *event loop* — taking down the whole
  proxy. Options: (a) `unwrap_or_else(|e| e.into_inner())` at the sites —
  the map's invariant is weak (a name → fd map; a stale entry is already
  handled: the poke fails, the caller re-copies); (b) keep fail-closed (the
  project's model) and document the failure mode. **Recommend (a)**, but it
  is a behaviour change — record it as a decision (#55+) if accepted.

  **Done** (2026-12-11, `527a63b`, decision #55): option (a) landed — the four
  production lock sites go through one `lock_release_map` helper
  (`unwrap_or_else` + `warn!` + `into_inner()`); test sites keep the plain
  `unwrap()`. Test `relay_release_map_survives_a_poisoned_lock` proves the
  recovery. The broker queue mutex has the same shape — considered, not
  addressed (scope); noted in #55.

  **Parked with it:** splitting `tests/proxy_integration.rs` (4766 lines,
  three embedded harnesses) — high churn, low value while it works; revisit
  only if it starts getting in the way.

- [x] 9.6 Docs follow-through (done 2026-12-11, with the commit recording the phase's hashes)

  AGENTS.md layout (the new modules: `sidecar.rs`, `proxy/copy_out_gate.rs`,
  `proxy/signals.rs`, `protocol.rs`), the PLAN.md status/change-log line,
  LESSONS.md if anything durable surfaced, README if its module map names
  these. Repo pattern: the docs commit follows the code commit.

### Phase 10 — Vulkan rendering in the sandbox (proposed 2026-12-13; decision #56)

> Motivation: the sandbox already carries the GPU device nodes (the whole
> `/dev/dri` bind — `card*` included; the logind `uaccess` ACL and the
> `dri_device_t` label ride along with the inode) and the `/usr` mirror
> already carries the Vulkan loader and the Mesa drivers, yet `vkcube` and
> friends fail: what is missing is the *loader's search configuration*. The
> fix is pure plumbing — an explicit ICD/layer wiring that must **not**
> fall back to the loader's default discovery, because the app's private
> home is writable and `$HOME/.config/vulkan/icd/` would let a sandboxed
> app inject its own "driver". Field probe that shaped this (2026-12-13):
> `DRM_IOCTL_VERSION` on `renderD128` answers major 64 inside `--gpu`;
> `card1` opens rw in-sandbox with the uaccess ACL intact (`getfacl`
> shows `user:<desktop-user>:rw-`).

- [x] 10.1 `run --vulkan` — Vulkan rendering inside the sandbox (decision #56) — **done 2026-12-13** (`0d812bf` the code, `951d79f` the tests, `34896b7` the `/sys/dev` fix; field-verified on the live desktop: `vkcube --c 1` renders with the **AMD Radeon** renderer through `--gpu --vulkan --wayland`). The field run surfaced the real blocker — a missing `/sys/dev` bind (libdrm's device correlation), not a permission one; see LESSONS #105. The confined-mode **enforcing** run followed the same day: the first one produced an AVC wave (the `dri_device_t:ioctl` grant was never the blocker — decision #57 decomposes the wave into four app oversights + the supervisor's glibc NSS path, all granted explicitly), and after the module reinstall the run produces **zero AVCs**. Task 10.1 complete.

  **As landed** (differs from the draft below in two places): the
  implication check (`--vulkan` without `--gpu`) lives in
  `build_run_state` (`src/sandbox/mod.rs`), not `validate()` — it is a
  *runtime* decision (the profile can enable Vulkan while the CLI turns
  the GPU off), so it belongs with the other host-side prechecks, not
  the CLI's cross-field validation; and the scan/validate pass is a
  dedicated `src/sandbox/vulkan.rs` module (dir-parameterized
  `collect_icds_in` so the unit tests run against a fixture ICD dir),
  not code in `mounts.rs`. The profile default landed **off** (the
  draft's proposal). Everything else matches the draft.

  **CLI** (`src/cli.rs`): `--vulkan` / `--no-vulkan` pair (the `--gpu`
  `overrides_with` shape); `--vulkan` implies `--gpu` — a hard error at
  `validate()` if the effective GPU is off (no `/dev/dri` to render
  through). Profile: a `vulkan: bool` field (default `true`? — decide:
  default **off** matches "explicit opt-in for a new surface"; the CLI
  overrides). Cross-field checks in `validate()`.

  **Rootfs** (`src/sandbox/mounts.rs`): no new bind for the JSONs — they
  are *inside* the `/usr` mirror. The new work is a scan-and-validate
  pass run **host-side at run start** (before the fork, like
  `precheck_gpu`): enumerate `/usr/share/vulkan/icd.d/*.json`, parse each
  JSON's `library_path`, require it to resolve inside the mirrored `/usr`
  (canonicalize + prefix check); a lib outside `/usr` (NVIDIA-style split
  layouts) is recorded for an extra explicit bind (or a clear error naming
  the offending path — decide: **error**, keep the first cut minimal;
  the bind is a follow-up if a real machine needs it). Implicit layers:
  validate `/usr/share/vulkan/implicit_layer.d` exists (it may not —
  that's fine, `VK_LAYER_PATH` may point at an absent dir).

  **Env** (`src/sandbox/mod.rs`, where `WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR`
  are set): `VK_ICD_FILENAMES` = the curated `:`-joined JSON list (the
  *in-sandbox* paths — same string as the host's for `/usr/...`), and
  `VK_LAYER_PATH` = `/usr/share/vulkan/implicit_layer.d`. Both set only
  when the effective vulkan is on; the profile's `env` map still layers
  on top (user override wins — document the precedence).

  **Precheck**: ICDs exist on the host (error with an actionable message:
  install `vulkan-loader`/Mesa, or pass `--no-vulkan`); a card-or-render
  node openable by the current uid (the ACL probe — a *warning*-level
  check, not hard: render-node-only compute is legitimate on headless
  boxes; the loader's enumeration wants a card, so the message should say
  what the failure will look like).

  **Policy expectation (verify, don't assume)**: zero new module rules —
  JSONs/libs are `usr_t`/`lib_t` reads (granted), card nodes are
  `dri_device_t` (canonical genfs label, already handled), no new Landlock
  path. The confined field run (enforcing, foot-style GUI app: a Vulkan
  app through `--wayland` into live sway) is the verification; an audit
  loop surfaces any missed grant.

  **Tests**:
  - unit: the ICD scan/validate pass (a fixture dir with a good JSON, a
    JSON whose `library_path` escapes `/usr`, a missing dir); the
    `--vulkan`-without-`--gpu` validate error; the profile roundtrip.
  - integration (`tests/sandbox_integration.rs`, skip-guarded like the
    GPU tests — needs a real GPU + ICDs): a python probe asserting
    `VK_ICD_FILENAMES`/`VK_LAYER_PATH` are set to the curated values, and
    (the strong one) a `ctypes` `vulkaninfo`-style probe: load
    `libvulkan.so.1`, `vkCreateInstance` + `vkEnumeratePhysicalDevices`
    returns ≥ 1 device. The card-open probe runs here too.
  - the negative test that matters: **the app's private home cannot
    inject an ICD** — write a JSON into the in-sandbox `$HOME/.config/
    vulkan/icd/`, run the probe, assert it is *not* loaded (the explicit
    `VK_ICD_FILENAMES` is what makes this true; the test pins it).

  **Verify**: full suite single-threaded; the live-desktop run —
  `apse run --gpu --vulkan --wayland -- vkcube` into sway (the ultimate
  proof; the 6.5.9 field-verification pattern), and the same under
  enforcing mode with zero denials. Field note for the README's
  verify-your-setup section.

  **Out of scope (parked)**: the out-of-`/usr` `library_path` bind
  (NVIDIA split layouts); `drirc`/`VK_LAYER_SETTINGS_PATH` tuning; the
  X11 path (`apse xwayland` + Vulkan — the satellite exists, the loader
  wiring is display-agnostic, but no field target yet); GLX/EGL
  (`--gpu` already carries the DRI drivers for the Gallium path; a
  `--gl` analogue would be the same shape if ever wanted).

### Phase 12 — Device passthrough: WebAuthn/FIDO2 and conditional-access AV devices (proposed 2026-12-18; not scheduled)

> Parked feature idea from the 2026-12-17 Chromium field run (the app_dir
> discovery test): two device classes a browser app needs that today's
> whitelist rootfs simply does not carry. Recorded so the thinking survives;
> no design decisions made yet — the shape below is a starting sketch, not a
> plan.

**The gap today.** `/dev` is a fresh tmpfs with a fixed node set (the
standard nodes + `/dev/dri` with `--gpu` + `/dev/shm`); `/run/udev` is not
carried at all. So a sandboxed browser sees no hardware security key and no
camera/microphone — WebAuthn sign-in and video calls are impossible,
independently of any policy question.

**WebAuthn / FIDO2 (at least for browser apps).** The token classes and
what each needs:

- **USB HID security keys** (YubiKey etc.): the device nodes
  (`/dev/hidraw*`, possibly `/dev/bus/usb/...`) bind-mounted in, plus
  **udev** — Chromium's WebAuthn flow discovers keys through udev, and
  without `/run/udev` the enumeration fails even with the nodes present.
  The udev *daemon* stays host-side (it is a host service); the sandbox
  needs the udev **database/run dir** (`/run/udev`) read-only, and the
  nodes pre-bound by apse (the app cannot run udevadm-trigger to renumber
  them).
- **FIDO2 over NFC** (`/dev/nfc*` — rare, same bind shape).
- **Platform authenticators** (fingerprint/Windows Hello analogues): these
  arrive over D-Bus (`org.freedesktop.credentials` / the portal
  `org.freedesktop.portal.Secret`-shaped interfaces) — that is the **6.6
  bridge's** territory, not a `/dev` problem; note the dependency if this
  phase ever grows that half.
- **Policy angle:** the bind is opt-in per profile (a `devices`/
  `webauthn` field, say), never automatic — a security key is a
  *credential* surface, and exposing it to every app by default would be
  the wrong default. The consent story (which app may ask for a key)
  likely rides the existing broker/prompt machinery if it ever needs a
  prompt.

**Conditional access to audio/video devices** (the second idea): a webcam
for video calls, a microphone — per-app, per-device *conditional* access:

- **V4L2 cameras** (`/dev/video*`) and **ALSA/PulseAudio/PipeWire**
  endpoints. The audio half is mostly a **bus** problem, not a `/dev`
  problem: PipeWire/Pulse reach the app over the session bus (or a
  private bus — the 6.6 keyring shape extends naturally), and the portal
  route (`org.freedesktop.portal.Access`/the screen-share/camera
  portals) is the desktop-standard conditional-access mechanism — again
  the bridge's territory.
- The `/dev` half is the same bind shape as the security keys
  (`/dev/video*`, `/dev/snd/*`), and the *conditional* part (which app,
  which device, with consent) wants the same per-profile opt-in + broker
  prompt machinery as WebAuthn.
- **The conditional-access question to answer first:** does the user want
  apse to *enforce* per-device consent (a prompt per camera open), or just
  *expose* devices per profile and let the app's own portal/policy layer
  (Chromium's own camera permission UI) do the consent? The former is a
  new seccomp/landlock mediation point; the latter is mostly plumbing.

**The hot-plug problem (raised 2026-12-18, after the idea was parked):**
a bind made at *build* time carries only the devices present then — a
security key plugged in after the app started has no node in the sandbox.
This is the question that decides the architecture, and the options are:

1. **Bind the parent directory instead of individual nodes.** Bind
   `/dev/bus/usb` (devtmpfs) rather than enumerating `/dev/hidraw*` —
   new devices appear as new nodes *inside the already-bound directory*,
   no apse involvement. This is how most container runtimes do USB.
   Cost: the app sees *every* USB device on the host, not just the
   opted-in token — which breaks the per-profile opt-in stance unless
   paired with device filtering. (Also: `/dev/hidraw*` nodes live in
   devtmpfs proper and there is no `/dev/hidraw` *directory* to bind,
   so this really only works for the `/dev/bus/usb` subtree — Chromium's
   WebAuthn can use either hidraw or libusb.)
2. **A host-side watch + live rebind (the apse-shaped answer).** apse
   already owns a signalfd/pidfd `poll(2)` loop in every sidecar and a
   supervisor process per run — add a **netlink udev monitor** (or
   inotify on `/dev`) to the supervisor: when a matching device appears
   (by VID/PID or a profile-declared rule), bind its node into B's
   mount namespace *live* (`setns(B's mntns) + mount()` — apse has
   B's pidfd already). True per-device opt-in (only the declared token
   class is ever bound), hot-plug works, and the policy stays where
   apse's policy lives. Cost: a new live-mutation path in the
   supervisor — the first thing apse does *after* the build that changes
   the sandbox, so it needs its own threat review (what if the device
   disappears mid-use? unbind on removal).
3. **Delegate the whole question to a broker/portal.** The token never
   enters `/dev` at all: a host-side daemon (the shape of the 6.6
   keyring sidecar, or the future bus bridge) owns the physical token
   and exposes it over a private bus/portal as a FIDO2 relay —
   Chromium's WebAuthn speaks to it through the portal interface.
   Hot-plug is the daemon's problem (it watches udev on the host,
   which it is allowed to do). Cost: the most machinery, but it is the
   only option that also solves platform authenticators and keeps the
   token *completely* out of the app's reach except through the consent
   path.

**Leaning (not a decision):** option 2 as the baseline (per-profile
device rules, supervisor watches, live bind/unbind — consistent with
the "nodes are bound, never mknod'd" precedent and the opt-in stance),
with option 3 as the long-term shape once the bridge exists, since it
subsumes hot-plug, platform authenticators, and consent in one place.
Option 1 is the cheap fallback if live rebind proves too invasive.

**Dependencies this phase would land on:** the 6.6 bus bridge (portal/
D-Bus-mediated authenticators and audio), the broker's prompt machinery
(if consent prompts are wanted), and the `--gpu` device-bind precedent
(the nodes-are-bound-not-mknod'd pattern, decision #19/#54).

### Phase 13 — Per-instance state, the coupled MCS category, and `apse shell` (proposed 2026-12-20; decision #68)

> The S19 SELinux-gap fix and the "are we a container runtime?"
> introspection landed on one coherent change: extend the `(app,
> instance)` container-instance key (already the runtime dir, cgroup,
> hostname, keyring bus) to the two remaining shared-scope assets — the
> MCS category and the state tree — and add `apse shell` so the
> per-instance environment is usable. Each task ends with a working,
> committed state; the gates are the standing ones (`cargo fmt
> --check`, `cargo clippy --locked --all-targets` warning-free, `cargo
> test --locked` single-threaded, `python3 scripts/check_doc_refs.py`
> when docs change). Order matters: 13.1 (the hash) is independent and
> lands first; 13.2 (the pair) builds on it; 13.3 (the state tree) and
> 13.4 (the SELinux labels) are the behavioural core; 13.5 (`apse
> shell`) is the UX that makes 13.3 coherent.

- [x] **13.1 — Replace the hand-rolled FNV-1a with `foldhash`.** (done
  2026-12-20, `5925ccd`) Add
  `foldhash = "0.2"` to `Cargo.toml` (zero-dep, already in the tree via
  `hashbrown` ← `serde_json`; the `Cargo.toml` comment records the
  justification the way the `zeroize` pin does). In `src/mcs.rs`,
  replace the FNV-1a body of `instance_category` with a
  `foldhash::fast::FixedState::with_seed(SEED)` hasher over the input
  bytes; keep the function's signature and its "stable, in range"
  contract. Update `instance_category_is_stable_and_in_range`'s
  expected values (the comment records the current c885/c604 — they
  change). **Verify:** the existing stability/range test passes; a
  two-process probe (the PoC's `det.rs` shape) confirms the category is
  identical across separate invocations. No behavioural change yet —
  the category is still a single `cN`; only the hash underneath moved.

- [x] **13.2 — The coupled two-half pair.** (done 2026-12-20,
  `017ba94`) Add `app_category(app) ->
  u32` (`foldhash(app)` mod 512) alongside `instance_category(app,
  instance)` (now the high half, `foldhash("{app}\0{inst}")` mod 512).
  Add `category_pair(app, inst) -> (u32, u32)` and a
  `category_range(app, inst) -> String` that formats `s0:c{a},c{512+b}`
  (the canonical low==high form the loop guard compares — the existing
  `self_reexec_with_category` comment's reasoning applies). Change
  `self_reexec_with_category` to narrow to the pair. Add a test that
  asserts the **disjointness invariant** (`a < 512`, `512 <= 512+b`)
  and that the two halves are independent (same app different inst →
  high half differs; different app same inst → low half differs, the
  default-`instance-id=1` case). **Verify:** the re-exec narrows to the
  pair (a confined `run` shows `s0:cN,cM` in `/proc/self/attr/current`);
  the satellites (`xwayland.rs`, `dbus_proxy`, `keyring`) narrow to the
  same pair (they call `self_reexec_with_category`, so they follow
  automatically — confirm none hard-codes the single-`cN` format).

- [x] **13.3 — The state tree becomes per-(app, instance).** (done
  2026-12-20, `4f3c932`) Change
  `app_state_dir` (`src/sandbox/mounts.rs:108`) from
  `$XDG_STATE_HOME/apse/<app-id>` to `$XDG_STATE_HOME/apse/<app>-<inst>`
  (the same `instance_name` form the runtime dir uses — `sidecar.rs:26`
  — so the state tree and the runtime dir agree on the instance key).
  `prepare_app_state` creates the per-instance tree; the step-7 binds
  and the Landlock grants follow `app_state_dir` unchanged (they read
  the one function). **Migration:** an existing per-app tree is *not*
  auto-moved (it may hold several instances' worth of data); the
  decision is to leave it in place and let the user move it if they
  want — document this in the README's state-tree section and in
  `apse ps`/`run` output if a pre-instance tree is found. **Verify:**
  the rootfs reference test's "a `$HOME` write lands in the state tree"
  now asserts the per-instance path; two instances of one app get two
  separate trees (a write in instance 1 is invisible to instance 2).

- [x] **13.4 — The SELinux labels for the per-instance state tree.**
  (done 2026-12-20, `99d19a1`)
  `relabel_state_tree` (`src/sandbox/mounts.rs:163`) currently forces
  the whole tree to `apse_state_t:s0` ("reachable from every
  instance"). With per-instance trees it labels each instance's tree at
  that instance's `c{a},c{512+b}` pair (the `apse_tmp_t` relabel
  pattern — `mounts.rs:1352`'s `current_label()` range read, which now
  carries the pair). The module's `apse_state_t` grants stay (the app
  still needs full file lifecycle on *its own* tree); the
  `mcs_constrained` machinery does the separation (a `cN,cM` subject
  cannot read another pair's `apse_state_t` file — the stock
  `mlsconstrain file { read } ( h1 dom h2 )` already binds the
  `mcs_constrained_type` apse types). Update `selinux/apse.cil`'s
  `apse_state_t` comment (the "no MCS category: shared across
  instances" note at `:123` is now wrong) and the filecon's expected
  level if it pins `s0`. **Verify:** a confined run shows the state
  tree at the instance's pair (`ls -lZ`); instance 1's tree is not
  readable by instance 2 (a cross-instance read AVCs or is denied);
  zero AVCs on a normal run.

- [x] **13.5 — `apse shell` (exec into the instance).** (done
  2026-12-20, `65a12e0`) A new
  subcommand that re-runs the `run` pipeline (same rootfs/mounts/policy/
  state tree, decision #68 route 2) with a shell payload instead of the
  app's command: `apse shell --app-id <app> --instance-id <inst>
  [-- <shell>]` (default `$SHELL` or `/bin/sh`). It shares the
  per-instance state tree with the running app (13.3), so the shell and
  the app see one environment — the "agent harness / sidecar beside the
  main app" use case. Reuse the `run` pipeline's S/A/B construction
  (the command is just a different payload); the supervisor, Landlock,
  seccomp, and the MCS narrowing are unchanged. **Not** `setns`-into
  the live process (route 1 — the capability wall). **Verify:**
  `apse shell` on a live instance shows the same `$HOME`/state tree as
  the app (a file the app wrote is visible to the shell and vice
  versa); the shell is sandboxed (no host `/home`, the tagged Wayland
  socket reachable like the app's).

- [x] **13.6 — Docs + the collision backstop.** (done 2026-12-20 —
  backstop `f73c7b6`; the docs live in the commit that follows it) Update the README
  (the state-tree section → per-instance; the MCS section → the coupled
  pair; a short "are we a container runtime?" framing note in the
  intro/threat model — Docker/podman redistribute backend services
  across machines, apse sandboxes desktop apps keeping clipboard/GPU/
  persistent-state, borrowing the host's libraries not shipping a
  runtime). Update `docs/repo-layout.md` + `docs/component-facts.md`
  (the state-tree and MCS facts). Add the run-time collision check
  (13.2's backstop): before narrowing, verify no other *live* instance
  (decision #58's `apse ps` liveness rule) holds the same pair; refuse
  or pick the next free category. Run `python3
  scripts/check_doc_refs.py`. **Verify:** the full suite passes; the
  doc-refs check is clean; a confined `run` + `shell` pair on the dev VM
  shows the pair in both processes' labels and zero AVCs.

- [ ] **13.7 — INVESTIGATE (later): can `apse_app_t`'s `user_tmp_t`
  access be removed or limited to the supervisor side?** S19's second
  part: `apse_app_t` holds broad RW on `user_tmp_t`
  (`selinux/apse.cil:1664-1677` — dir/file/sock_file/unix_stream_socket),
  the type of most `$XDG_RUNTIME_DIR` and `/tmp` content, so the
  runtime-dir contents of *other* instances are not separated by type.
  The per-instance pair (13.2/13.4) does not change this directly. The
  question to take up later: can the app-side `user_tmp_t` grants be
  narrowed or moved to the supervisor (`apse_t`) only — i.e. can the
  app reach its *own* instance's runtime dir through a dedicated
  per-instance type (the `apse_tmp_t` pattern) or through the supervisor,
  rather than through the broad `user_tmp_t` RW? Not investigated here;
  recorded so the finding is not lost. (Decision #68 / Phase 13.)

### Phase 11 — Instance discoverability (proposed 2026-12-14; decision #58)

> The instance-id question that came out of the 6.5.9 field-verification
> work: "should the default `1` become random or the host PID?" Answer:
> no (decision #58) — the fixed default stays, and the two real warts
> (the silent duplicate failure, the discoverability gap) are fixed
> directly.

- [x] 11.1 `apse ps` — list the instances (decision #58) — **done
  2026-12-14**: `src/ps.rs` (the listing + the STATE/NAME/ROLES/MODIFIED
  table) + the `Ps` subcommand (`--all` for the stale dirs). The
  liveness rule is decision #40's own `connect(2)` probe, so what `ps`
  calls live is exactly what a new `run` would collide with; a live
  socket `ps` cannot name is reported as `other`, never hidden. 12 unit
  tests (live/stale/other-shapes/date math/table layout).
- [x] 11.2 The duplicate-instance collision error names the fix
  (decision #58) — **done 2026-12-14**: the `prepare_bind_path`
  `AddrInUse` message now points at `--instance-id <name>` and `apse ps`
  instead of the old generic "stop that process first" (the
  compositor-socket collision case is covered by the same pointer —
  `ps` shows whether an apse instance actually serves the path).

## 8. Risks / things to watch

- **Kernel features on Fedora 45**: unprivileged user+mount+proc+devpts from a plain user session — the Phase 1/2 verify tasks exist exactly for this (Fedora ships unprivileged userns enabled, but verify).
- **`uid_map` is write-once and, for us, single-extent (#9, #10)**: confirmed on 7.2.11-300.fc45 — the single-extent self-map works, the full ns cap set is held at exec, `setresuid(0)` is EINVAL, and the write-once probe (second write EPERM, map unchanged) passes. What remains of this risk: a subuid range for file ownership needs a setuid helper (`newuidmap`) if we ever want it — a later phase, not a blocker.
- **seccomp friction with GUI apps**: JVMs and browsers do exotic syscalls; nono's default is allow-everything-except-notified, which should keep friction low — but `strace`-driven tuning is expected in Phase 4.
- **nono API churn**: pin the version in `Cargo.lock`; the supervisor/prepare/apply split needs source-level reading in Phase 4 (docs are thin; the source is the reference).
- **cgroup corner cases**: no-internal-process rule (we only *create* children, never enable controllers under a populated cgroup — safe), and how the user-slice delegation behaves in Phase 6.1 — the fallback path covers any surprise.
- **Tagged-socket coverage is absent from CI (headless runner)**: the pre-fork `wp_security_context_v1` tag exchange runs against the session's live compositor (`sway`/wlroots), which the GitHub `ubuntu-latest` runner has none of, so the in-crate tagged test (`sandbox::tests::tagged_socket_is_carried_reachable_and_untagged`) and the integration test (`wayland_tagged_socket_is_the_only_socket`) skip via the same three-check predicate (empty `WAYLAND_DISPLAY`, non-standard `XDG_RUNTIME_DIR`, absent session socket). The tagged path itself (tag creation, the `security.context` xattr, reachability, untagging on teardown) is therefore only exercised on a live desktop, not in CI. A standalone future item: a small fake wlroots compositor that advertises `wp_security_context_v1` (accepts the `get_security_context` request, sets the socket's `security.context` xattr, returns the context) so the tagged path runs headlessly. Not a blocker for the current suite — the other sandbox tests need only the `run` pipeline, which works without a compositor.
- **AppArmor as the confinement layer (no-SELinux targets, e.g. Ubuntu/Debian)**: parked design sketch in `docs/apparmor.md` (2026-11-11). The baseline needs zero changes — the unconfined mode already works on AppArmor machines (CI's `ubuntu-latest` runner is one), so this is purely the phase-8.2-analogue second layer: three path-based profiles (`apse`/`apse_app`/`apse_xserver`), an exec-transition backend replacing `/proc/self/attr/exec` (write `/proc/self/attr/apparmor/current` + `prctl(PR_SET_SECURECOMPUTING, 1)`), and no MCS equivalent (accepted — the pidns already isolates the apps, and the host-side signal gap equals today's unconfined behavior). The one open question that shapes the work: whether AppArmor's exec hook sets `bprm->secureexec` on a `change_profile` transition (the same clear the pdeathsig shim exists for) — a 10-line probe answers it (§2.2 of the doc).

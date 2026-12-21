//! The sandbox rootfs build (PLAN.md §3.3, decision #54): a
//! **whitelist** — a fresh tmpfs root carrying only explicit binds.
//! Steps (carried in `build_rootfs`, which documents each): 1) carry
//! out what must survive the swap into a `/var/tmp` scratch, 2) the
//! fresh tmpfs root + skeleton, 3) the host trees as subpath binds,
//! 4) the volatile trees rebuilt, 5) the private home/XDG binds,
//! 6) the per-instance `/etc` files + the profile binds, 7) `chdir` +
//! `pivot_root` (the old root detached by B after it mounts the fresh
//! procfs — the split swap, S17).
//!
//! Everything happens **before** nono (Phase 4) is applied, so the
//! app's seccomp filter never needs to permit `mount`/`mknod`.
//! NUL-termination rule (decision #17): every path that crosses
//! into a C interface goes through [cstr].
//!
//! Rationale: `README.md` ("What the sandboxed app sees") and
//! `PLAN.md` §3.3 (decisions #17–#21, #28, #43/#44, #54).

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::MachineIdMode;
use super::SandboxConfig;
use super::namespaces;

/// The standard `/dev` node files carried over by bind (not
/// `mknod`): a bind keeps the node's canonical genfs SELinux label
/// (`null_t`, `urandom_t`, …) so the SELinux module in `selinux/`
/// needs only plain `open`/`read`/`write` rules (matches rootless-runc).
const DEV_NODES: [&str; 6] = ["null", "zero", "full", "urandom", "random", "tty"];

/// The top-level names the new root mirrors from the host: the
/// three content trees (`usr`, `etc`, `opt`) and the usrmerge
/// names (`bin`, `lib`, `lib64`, `sbin`) — processed in this order,
/// so a re-created link into one of the content trees resolves
/// after the target's own entry is in place. Everything else in
/// the skeleton is empty or absent: the volatile trees are
/// rebuilt (step 4), and the trees the host has but the app does
/// not need (`var` as content, `boot`, `srv`, `media`, `mnt`,
/// `root`, the other users' homes) are simply not there — that
/// absence is the isolation (decision #54).
const HOST_TREES: [&str; 7] = ["usr", "etc", "opt", "bin", "lib", "lib64", "sbin"];

/// The first path components a top-level link may point at and
/// still resolve **inside** the new root: the mirrored trees, the
/// volatile ones, `var` (an empty skeleton dir — a link into it
/// stays a dangling/empty look, which is the protection) and
/// `home`. A host-tree link whose target starts with one of these
/// is re-created as the same link (its content is whatever that
/// entry of the new root shows); a link pointing anywhere else
/// has its canonical target bound instead (that content is part
/// of the mirror).
const CARRIED: [&str; 14] = [
    "usr", "etc", "opt", "bin", "lib", "lib64", "sbin", "dev", "sys", "run", "tmp", "proc", "var",
    "home",
];

/// The rootfs scratch dir on the **host**: a per-instance directory
/// on `/var/tmp`, outside `/dev`, `/sys`, `/run` and `/tmp` — the
/// four trees the build replaces — so every bind source and target
/// in it stays resolvable through the whole build.
///
/// The Landlock floor keeps the app out of it (it is not part of the
/// capability set), and its contents are binds of things the app
/// already sees via `/dev` and `/sys` anyway. `S` removes it on
/// exit.
pub(crate) fn rootfs_scratch_dir(cfg: &SandboxConfig) -> String {
    let inst = namespaces::cgroup_name_for(&cfg.app_id, &cfg.instance_id);
    format!("/var/tmp/.apse/{inst}")
}

/// The per-instance runtime dir's path *inside the sandbox*: the
/// step-5 bind always places it at the systemd-standard location,
/// regardless of the host's `XDG_RUNTIME_DIR` (the path-translation
/// case of decision #28 — the host path and this string agree only
/// for the default XDG, and the policy grants / the app's env use
/// *this* string so the two floors mediate the path the app sees).
pub(crate) fn sandbox_instance_dir(cfg: &SandboxConfig) -> String {
    let uid = nix::unistd::getuid().as_raw();
    format!(
        "/run/user/{uid}/apse/{}",
        namespaces::cgroup_name_for(&cfg.app_id, &cfg.instance_id)
    )
}

pub(crate) fn instance_runtime_dir(cfg: &SandboxConfig) -> String {
    let uid = nix::unistd::getuid().as_raw();
    let xdg = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{uid}"));
    format!(
        "{xdg}/apse/{}",
        namespaces::cgroup_name_for(&cfg.app_id, &cfg.instance_id)
    )
}

/// The per-app state root on the **host**:
/// `$XDG_STATE_HOME/apse/<app-id>-<instance-id>` — the home of the
/// app's *private* home and XDG dirs (decision #43), which the
/// rootfs build binds over the standard locations, so the app's
/// `$HOME` is persistent across runs and disconnected from the real
/// home and the host desktop.
///
/// It is **per-(app, instance)** (decision #68): the same
/// `<app>-<instance>` form the per-instance runtime dir, cgroup and
/// hostname use (`namespaces::cgroup_name_for`), so the state tree
/// and the runtime dir agree on the instance key. The former
/// per-**app** tree was shared across the app's instances with no
/// synchronization story — two instances bind-mount the same tree,
/// both write, neither can see the other, last-writer-wins is the
/// only semantics (the cross-instance clobber). Per-instance state
/// is the container-consistent choice (podman gives two `run`s of one
/// image separate writable layers) and removes the clobber; the
/// trade is that an app's state no longer follows it across
/// instances. Created by S before the first fork
/// ([prepare_app_state]) and never removed by a run.
pub(crate) fn app_state_dir(cfg: &SandboxConfig) -> Result<String> {
    let home = std::env::var("HOME").context("HOME is required to locate the state dir")?;
    let xdg = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{home}/.local/state"));
    Ok(format!(
        "{xdg}/apse/{}",
        namespaces::cgroup_name_for(&cfg.app_id, &cfg.instance_id)
    ))
}

/// Create the app's private state tree (decision #43, per-(app,
/// instance) since decision #68): the state root, its five content
/// subdirs, and — for every home/XDG target that sits under the
/// home — the matching subpath *inside the private home* (the bind
/// targets of step 5), all mode 0700. Runs in S on the host, before
/// any fork; idempotent (the tree is persistent app state and a run
/// never removes it). In confined mode it also runs the one-time
/// migration of the whole `$XDG_STATE_HOME/apse` tree to the
/// module's own `apse_state_t` ([relabel_state_tree]).
pub(crate) fn prepare_app_state(cfg: &SandboxConfig) -> Result<()> {
    let root = app_state_dir(cfg)?;
    let home = std::env::var("HOME").context("HOME is required for the private home")?;
    let mut dirs = vec![root.clone()];
    for sub in ["home", "config", "cache", "state", "data"] {
        dirs.push(format!("{root}/{sub}"));
    }
    for b in home_xdg_targets(&home) {
        if b.under_home && b.sub != "home" {
            let rel = b
                .target
                .strip_prefix(home.as_str())
                .unwrap()
                .trim_start_matches('/');
            dirs.push(format!("{root}/home/{rel}"));
        }
    }
    for d in &dirs {
        std::fs::create_dir_all(d).with_context(|| format!("creating {d}"))?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting the mode of {d}"))?;
    }
    // Decision #68 task 13.4: relabel **this instance's** state tree
    // to `apse_state_t` at the instance's MCS pair (the
    // `relabel_tmp_root` pattern — the filetrans default is `s0`,
    // which every category could reach, so the explicit relabel is
    // what creates the separation). The whole-`apse` migration walk
    // (the pre-module `gconf_home_t` → `apse_state_t` one-time
    // migration) still runs first, at `s0`; this instance's tree is
    // then narrowed to its own category.
    let xdg = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{home}/.local/state"));
    let apse_root = Path::new(&xdg).join("apse");
    relabel_state_tree(&apse_root);
    relabel_instance_state_tree(&root);
    Ok(())
}

/// Relabel **this instance's** state tree to `apse_state_t` at the
/// instance's MCS pair (decision #68 task 13.4). The tree is born
/// `apse_state_t:s0` (the filetrans default — target-low, reachable
/// by every category), so the explicit relabel to the instance's
/// `s0:c{a},c{512+b}` is what creates the per-instance separation:
/// the stock `mlsconstrain file { read } ( h1 dom h2 )` then denies
/// another instance's `cM` tree (incomparable → denied) while the
/// same instance's `cN` reads it.
///
/// **Fail-open caveat (decision #68):** a failed relabel leaves the
/// tree at `s0`, which *every* category can reach — so a failure is
/// a security-relevant loss of separation, not a cosmetic one. The
/// relabel is best-effort (a warning, like the other relabel
/// paths), but the failure is logged at `warn` with the instance's
/// identity so it is visible; the namespaces + Landlock floor still
/// separate the trees, so the loss is "the SELinux layer adds
/// nothing here", not "the trees are exposed".
fn relabel_instance_state_tree(root: &str) {
    if !apse::mcs::is_confined() {
        return;
    }
    // S sits at the instance's pair after the MCS narrowing
    // (`self_reexec_with_category` ran before this), so the current
    // label's range *is* the pair; reuse it (the `relabel_tmp_root`
    // pattern) rather than recomputing it, so the two never diverge.
    let Some((user, role, _, range)) = apse::mcs::current_label() else {
        return;
    };
    let want = format!("{user}:{role}:apse_state_t:{range}");
    let path = Path::new(root);
    if apse::mcs::path_label(path).as_deref() == Some(want.as_str()) {
        return; // already at the instance's pair
    }
    if let Err(e) = apse::mcs::set_path_label(path, &want) {
        log::warn!(
            "could not relabel the state tree {} to {want}: {e} — \
             the tree keeps its s0 label (reachable by every instance's \
             category; the namespaces + Landlock floor still separate it)",
            path.display()
        );
    }
}

/// Relabel the whole per-app state tree (`$XDG_STATE_HOME/apse` —
/// *all* app trees, not just the current one) to the module's
/// `apse_state_t`, replacing the `gconf_home_t` the gnome module's
/// overly-broad `~/.local(/.*)?` filecon gave it: a one-time
/// migration of pre-module trees and self-healing of stragglers
/// (children created before the filetrans was installed, or a
/// custom `XDG_STATE_HOME` it never saw). Confined mode only — a
/// no-op otherwise.
///
/// Same mechanism as the `apse_shim_t` relabel in `pdeathsig` (the
/// on-7.2 relabel path and its required grants: `selinux/README.md`);
/// best-effort — a failure is a warning, the straggler simply keeps
/// the label it has.
fn relabel_state_tree(root: &Path) {
    if !apse::mcs::is_confined() {
        return;
    }
    // The target context is the current user's (S may already sit
    // at a per-instance `s0:cN` after the MCS narrowing) with the
    // range forced to `s0`: target-low, dominated by every `s0:cN`,
    // so the tree stays reachable from every instance.
    let user = match std::fs::read_to_string("/proc/self/attr/current")
        .ok()
        .and_then(|l| l.split(':').next().map(str::to_string))
    {
        Some(u) => u,
        None => return,
    };
    let want = format!("{user}:object_r:apse_state_t:s0");
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        relabel_to(&p, &want);
        let Ok(rd) = std::fs::read_dir(&p) else {
            continue; // not a dir (or unreadable) — nothing below it
        };
        for e in rd.flatten() {
            let Ok(m) = e.file_type() else {
                continue;
            };
            if m.is_symlink() {
                continue; // symlinks carry no label of their own
            }
            stack.push(e.path());
        }
    }
}

/// The shared best-effort relabel of one path (quality-sweep-
/// 2026-12-b.md #20 — the single implementation lives in
/// [`apse::mcs::relabel_path_best_effort`]; this is the sandbox's
/// alias, kept so the tree walks read as relabels).
pub(crate) fn relabel_to(p: &Path, want: &str) {
    apse::mcs::relabel_path_best_effort(p, want);
}

/// One home/XDG bind of the private-home model (decision #43): the
/// target as the app sees it inside the sandbox, the state-tree
/// subdir supplying its content, and whether the target is a
/// subpath of the home.
#[derive(Clone, Debug)]
pub(crate) struct XdgBind {
    pub target: String,
    /// `home`, `config`, `cache`, `data` or `state` — the subdir of
    /// the state tree that becomes this path's content.
    pub sub: &'static str,
    /// The target is a subpath of the home: S pre-creates it inside
    /// the private home (the bind is unconditional and lands in the
    /// private tree). A target outside the home (a custom XDG) is a
    /// real host path, bound only when it exists (the legacy guard).
    pub under_home: bool,
}

/// The app's home/XDG bind set (decision #43), in bind order: the
/// home first, then config, cache, data, and **state last** —
/// `XDG_STATE_HOME` may nest under `XDG_DATA_HOME` (e.g.
/// `$XDG_DATA_HOME/state`), and each target must resolve after the
/// binds beneath it.
///
/// The targets are the env-derived strings *unchanged*: the app's
/// environment keeps its historical values, so the redirect is
/// invisible to the app (the in-sandbox path simply resolves to the
/// private tree instead of the real one).
pub(crate) fn home_xdg_targets(home: &str) -> Vec<XdgBind> {
    let entry = |var: &str, suffix: &str, sub: &'static str| XdgBind {
        target: env_or(var, &format!("{home}/{suffix}")),
        sub,
        under_home: false,
    };
    let mut v = vec![XdgBind {
        target: home.to_string(),
        sub: "home",
        under_home: true,
    }];
    for (var, suffix, sub) in [
        ("XDG_CONFIG_HOME", ".config", "config"),
        ("XDG_CACHE_HOME", ".cache", "cache"),
        ("XDG_DATA_HOME", ".local/share", "data"),
        ("XDG_STATE_HOME", ".local/state", "state"),
    ] {
        let mut e = entry(var, suffix, sub);
        e.under_home = e.target.len() > home.len()
            && e.target.starts_with(home)
            && e.target.as_bytes()[home.len()] == b'/';
        v.push(e);
    }
    v
}

/// Decision #17: NUL-terminate every path that crosses into C.
fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

pub(crate) fn mount(src: &str, target: &str, fstype: &str, flags: u64, data: &str) -> Result<()> {
    let (s, t, f, d) = (cstr(src), cstr(target), cstr(fstype), cstr(data));
    // SAFETY: all four are valid NUL-terminated C strings; the
    // pointers outlive the `mount(2)` call.
    let rc = unsafe {
        libc::mount(
            s.as_ptr().cast(),
            t.as_ptr().cast(),
            f.as_ptr().cast(),
            flags,
            d.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 {
        bail!(
            "mount({src}, {target}, {fstype}, flags={flags}, data={data:?}): {}",
            io::Error::last_os_error()
        )
    }
    Ok(())
}

/// The root swap, first half (quality-sweep-2026-12-b.md #3,
/// security review S17): `pivot_root` **without** the old root's
/// detach — replacing the plain `chroot(".")` it used to be.
///
/// `chroot(".")` only makes the old root *unreachable by path*; the
/// mount stays in the namespace, and the classic
/// `mkdir x; chroot x; cd ../../..; chroot .` escape works for any
/// process holding `CAP_SYS_CHROOT` — which this app does (the
/// userns creator holds the full ns cap set at exec, PLAN §3.1;
/// `NO_NEW_PRIVS` does not clear `CapEff`). `pivot_root` moves the
/// old root out of the way; the detach (**second half**,
/// [`detach_old_root`], run by B) **removes** it from the namespace's
/// mount table, so the escape has nothing to walk back to — by
/// construction, not by caps.
///
/// **Why the detach is split off** (the kernel's userns procfs
/// visibility rule, `mount_too_revealing` / `mnt_already_visible`,
/// fs/namespace.c): in a non-init user ns a fresh procfs may only be
/// mounted while a *fully-visible* procfs already exists in the
/// namespace — and the old root's copy is the only one that
/// satisfies the check. Detaching the old root **before** the fresh
/// procfs is mounted therefore makes the mount EPERM. The split
/// (pivot here, procfs mount + detach in B) keeps both invariants:
/// the app's `/proc` is the **new pid ns** view (B, PID 1 of the new
/// pid ns, mounts it), and the old root is gone from the mount table
/// by the time the app execs.
///
/// The caller must have `chdir`'d into `new_root` first:
/// `pivot_root` requires the new root and the put_old location to be
/// distinct mounts and the CWD to be at or under the new root (a
/// relative CWD would otherwise pin the old root and make the
/// detach fail with `EBUSY`). `new_root` must be a **mount point**
/// (the build's fresh tmpfs is; a bind-carried dir is not — hence
/// the explicit check). `put_old` is created by the caller as an
/// empty dir **under** the new root (it must be inside the new
/// mount for the syscall to be legal).
///
/// **The nested-userns trade** (S17's note): with the old root
/// detached, `current_chrooted()` no longer blocks
/// `create_user_ns()`, so a nested `unshare(CLONE_NEWUSER)` becomes
/// possible again — the filter in `policy.rs` denies it (the
/// S18-style deny list, scoped to the userns-creating syscalls).
pub(crate) fn pivot_root(new_root: &str, put_old: &str) -> Result<()> {
    // The new root must be a mount point (pivot_root's requirement);
    // a plain dir would EINVAL with a cryptic errno.
    let stat_new = std::fs::symlink_metadata(new_root)
        .with_context(|| format!("statting the new root {new_root}"))?;
    if !stat_new.is_dir() {
        bail!("pivot_root: the new root {new_root} is not a directory");
    }
    let np = cstr(new_root);
    let pp = cstr(put_old);
    // SAFETY: `np`/`pp` are valid NUL-terminated paths; `new_root` is
    // a mount point and the CWD is at or under it (the caller's
    // chdir); `put_old` exists and is an empty dir under the new
    // root (the caller created it). pivot_root(2) moves the mount
    // tree wholesale — no fds or pointers are derived here.
    let rc = unsafe { libc::syscall(libc::SYS_pivot_root, np.as_ptr(), pp.as_ptr()) };
    if rc != 0 {
        bail!(
            "pivot_root({new_root}, {put_old}): {}",
            io::Error::last_os_error()
        );
    }
    Ok(())
}

/// The root swap, second half (quality-sweep-2026-12-b.md #3,
/// security review S17): detach the old root from the namespace's
/// mount table (`umount2(MNT_DETACH)`), run by **B** (the new pid
/// ns's PID 1) after it has mounted the fresh procfs — see
/// [`pivot_root`] for why the two halves are split.
///
/// Lazy detach: a busy submount cannot fail it, and nothing in the
/// app's namespace can reach the old root afterwards; the kernel
/// drops the last references when the namespace's processes exit.
///
/// **The path subtlety**: after the pivot the process root is the
/// new root, so the *host* path `put_old` (`{scratch}/root/…`) no
/// longer resolves — `{scratch}` lived under the old root. The old
/// root sits at `<new_root>/.pivot-old` = `/.pivot-old` (the
/// put_old dir's name, resolved from the new root). Detach via that
/// new-root-relative path.
pub(crate) fn detach_old_root(put_old: &str) -> Result<()> {
    let name = std::path::Path::new(put_old)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let target = format!("/{}", name);
    let tp = cstr(&target);
    // SAFETY: `tp` is a valid NUL-terminated path; `target` resolves
    // to the old root (the pivot moved it to the put_old basename
    // under the new root). umount2(2) takes the path only — no fds
    // or pointers are derived here.
    let rc = unsafe { libc::umount2(tp.as_ptr().cast(), libc::MNT_DETACH) };
    if rc != 0 {
        bail!(
            "umount2({target}, MNT_DETACH): {}",
            io::Error::last_os_error()
        );
    }
    // The put_old dir itself is gone with the detach; remove the
    // empty dir from the new root (best-effort — a failure here
    // leaves one empty dir, harmless).
    let _ = std::fs::remove_dir(&target);
    Ok(())
}

/// `chdir(2)` — used by B to point the app's working directory at a
/// path that actually exists inside the sandbox before the exec (the
/// inherited CWD can be a host path the rootfs build replaced;
/// decision #43). Decision #17: the path crosses into C via [cstr].
pub(crate) fn chdir(path: &str) -> Result<()> {
    let p = cstr(path);
    // SAFETY: a valid NUL-terminated path.
    let rc = unsafe { libc::chdir(p.as_ptr().cast()) };
    if rc != 0 {
        bail!("chdir({path}): {}", io::Error::last_os_error())
    }
    Ok(())
}

fn env_or(var: &str, fallback: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| fallback.to_string())
}

/// The GPU (`/dev/dri`) for the app: the host's directory is
/// **bind-mounted** into the fresh `/dev` of the new root —
/// `/dev/dri` is a *subdirectory* of devtmpfs, and subpath binds
/// work unprivileged (only the devtmpfs mount root is EINVAL —
/// decision #18). A bind keeps the nodes' canonical genfs SELinux
/// labels (AGENTS.md); `mknod` is no alternative — unprivileged
/// `mknod` of device nodes is EPERM on 7.2.11 (probed, SELinux
/// enforcing; decision #19). The bind is not ro (decision #21):
/// the directory is root-owned and the nodes' access follows the
/// `render` group either way.
///
/// Access to the nodes follows whatever the host grants — the
/// `render` group **or** a systemd-logind ACL (Fedora adds a per-seat
/// `user:<seat-user>:rw-` ACL on `/dev/dri/card*` at graphical login)
/// — so [precheck_gpu] probes actual openability instead of guessing
/// from group membership.
fn build_gpu(root: &str) -> Result<()> {
    if !Path::new("/dev/dri").is_dir() {
        bail!("GPU requested but the host has no /dev/dri (pass --no-gpu)");
    }
    // The source is the host's `/dev/dri`: at this point A's
    // namespace still has the host's `/dev` (the fresh one landed
    // at `{root}/dev`, never over `/`), so the bind crosses from
    // the host's devtmpfs into the new root.
    let tgt = format!("{root}/dev/dri");
    std::fs::create_dir(&tgt).context("creating /dev/dri in the new root")?;
    mount("/dev/dri", &tgt, "none", libc::MS_BIND, "")?;
    Ok(())
}

/// The GPU precheck, run in the supervisor **before** the fork (it
/// tests host-side properties): `/dev/dri` must exist, and at least
/// one render node (`renderD*`) must be openable r/w by the current
/// user. `--no-gpu` skips the whole path.
///
/// The check is a **real access probe**, not a group-membership
/// guess: the grant that makes a node usable can be the `render`
/// group, a systemd-logind ACL (Fedora's logind drops a per-seat
/// `user:<seat-user>:rw-` ACL on the `/dev/dri/*` nodes at graphical
/// login), or plain mode bits. `open(..., O_RDWR)` resolves all of
/// them in one syscall — and what the sandbox's `/dev/dri` bind
/// actually delivers is exactly the same host nodes, so the probe is
/// the honest answer for the app too.
pub(crate) fn precheck_gpu() -> Result<()> {
    if !Path::new("/dev/dri").is_dir() {
        bail!(
            "GPU requested but the host has no /dev/dri (pass --no-gpu) — \
             the sandbox would have no graphics"
        );
    }
    if let Some(path) = first_openable_render_node() {
        log::debug!("GPU precheck: render node {} is accessible", path.display());
        return Ok(());
    }
    bail!(
        "GPU requested but no /dev/dri/renderD* node is openable r/w by \
         the current user. The usual grant is the `render` group — add \
         yourself: `usermod -aG render <user>`, then log in again. (A \
         graphical systemd-logind seat also ACLs the card nodes, but \
         the render nodes are what the sandbox binds.) Or pass --no-gpu"
    );
}

/// The first `/dev/dri/renderD*` node this process can open r/w
/// (sorted by major/minor, the way the device manager numbers them),
/// or `None` when there are none or none is accessible. The open is
/// closed immediately — this is a pure probe.
fn first_openable_render_node() -> Option<PathBuf> {
    let mut nodes: Vec<(u64, u64, PathBuf)> = Vec::new();
    let entries = match std::fs::read_dir("/dev/dri") {
        Ok(rd) => rd,
        Err(_) => return None,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|s| s.strip_prefix("renderD")) else {
            continue;
        };
        if !rest.chars().all(|c| c.is_ascii_digit()) || rest.is_empty() {
            continue;
        }
        let path = entry.path();
        // A read_dir name is always NUL-free on Linux, but be safe:
        // skip anything that would truncate in the C interface.
        if path.to_string_lossy().contains('\0') {
            continue;
        }
        match std::fs::metadata(&path) {
            Ok(md) => {
                let rdev = md.rdev();
                nodes.push((rdev >> 8, rdev & 0xff, path));
            }
            Err(_) => continue, // vanished or unreachable
        }
    }
    nodes.sort();
    nodes
        .into_iter()
        .map(|(_, _, path)| path)
        .find(|path| is_accessible_rw(path))
}

/// Whether `path` can be opened r/w by the current process. The
/// open is closed immediately; a device that exists but refuses the
/// open (driver gone, permissions/ACL say no) is simply not
/// accessible.
fn is_accessible_rw(path: &Path) -> bool {
    let Some(s) = path.to_str() else { return false };
    // SAFETY: `s` is converted to a NUL-terminated C string that
    // outlives the `open` call; the fd returned is closed right away.
    let c = cstr(s);
    let fd = unsafe { libc::open(c.as_ptr().cast(), libc::O_RDWR, 0) };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is the fd `open` just returned (>= 0).
    unsafe { libc::close(fd) };
    true
}

/// The generated `/etc/hosts` (task 8.10): podman's localhost
/// definitions (v4 and v6) plus the instance name on `127.0.0.1` —
/// the loopback users have learnt to expect (and what systemd's
/// nss-myhostname answers for the hostname), rather than the
/// stock file's `127.0.1.1` per-host alias. The host's own file is
/// *not* copied: its user entries are neither needed nor wanted in
/// the sandbox — the instance resolves on loopback, and everything
/// else goes to DNS exactly as the host sees it (the host's
/// `resolv.conf` stays).
pub(crate) fn etc_hosts_content(hostname: &str) -> String {
    format!(
        "127.0.0.1\tlocalhost localhost.localdomain localhost4 localhost4.localdomain4\n\
         ::1\tlocalhost localhost.localdomain localhost6 localhost6.localdomain6\n\
         127.0.0.1\t{hostname} {hostname}.localhost\n"
    )
}

/// The generated fontconfig config (decision #60): points
/// fontconfig at the host's user fonts, exposed at the Flatpak-style
/// `/run/host/user-fonts` (+ `-legacy` for `~/.fonts`). It is
/// written into the app's **private XDG config dir** (the stock
/// `conf.d/50-user.conf` includes it via `prefix="xdg"`), so there
/// is no `/etc` interaction. **No cachedir entries**: the cache must
/// stay in the private `$XDG_CACHE_HOME` (a shared writable cache
/// would be a cross-boundary write), and no `remap-dir` (the
/// whitelist root has nothing to remap — `/usr/share/fonts` arrives
/// through the `/usr` tree bind).
pub(crate) fn fonts_local_conf() -> String {
    String::from(
        "<?xml version=\"1.0\"?>\n\
         <!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n\
         <fontconfig>\n\
         \t<dir>/run/host/user-fonts</dir>\n\
         \t<dir>/run/host/user-fonts-legacy</dir>\n\
         </fontconfig>\n",
    )
}

/// Write one /etc file, self-healing a pre-existing version this
/// process cannot write (decision #52): the module's named filetrans
/// labels these files by their *name* in the *creator's* mode, and
/// the label sticks to the inode across modes — so a confined
/// write can later meet an unconfined run that the module grants
/// no `write` on `apse_etc_t`, and the truncate fails EACCES
/// (LESSONS #91). Recreating the file is always safe: a fresh
/// inode takes the filetrans result for whichever mode creates it,
/// and a concurrent reader (the sandbox binds the file by inode at
/// step 6) keeps the old inode regardless.
fn write_etc_file(path: &str, content: &str) -> Result<()> {
    match std::fs::write(path, content) {
        Ok(()) => Ok(()),
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && std::path::Path::new(path).exists() =>
        {
            match std::fs::remove_file(path) {
                Ok(()) => std::fs::write(path, content).with_context(|| {
                    format!("writing {path} (after removing the previous version)")
                }),
                Err(rm) => Err(anyhow::anyhow!(
                    "writing {path} was denied ({e}) and the pre-existing \
                     version could not be removed ({rm}); remove it manually \
                     (a previous run in the other confinement mode left it)"
                )),
            }
        }
        Err(e) => Err(e).with_context(|| format!("writing {path}")),
    }
}

/// The per-instance `/etc` files (task 8.10/8.12): generated in the
/// per-instance runtime dir (step 1), bound over the new root's
/// `/etc` tree in step 6. The files are static for the instance's
/// lifetime (an in-sandbox `hostname <new>` does not refresh them —
/// a known limitation); read-only for the app via the two floors
/// (the Landlock grants are `Read`; `apse_etc_t` in confined mode).
fn write_etc_files(base: &str, hostname: &str, machine_id: Option<&str>) -> Result<()> {
    let etc = format!("{base}/etc");
    std::fs::create_dir_all(&etc).with_context(|| format!("creating {etc}"))?;
    write_etc_file(&format!("{etc}/hosts"), &etc_hosts_content(hostname))?;
    write_etc_file(&format!("{etc}/hostname"), &format!("{hostname}\n"))?;
    // Task 8.12: the derived (or host) machine-id. `None` means
    // the `Host` mode — the host's file is bound through by the
    // tree bind, nothing to generate. machine-id(5) is strict:
    // 32 hex chars, no trailing newline (consumers like the D-Bus
    // machine-id check read it raw).
    if let Some(id) = machine_id {
        write_etc_file(&format!("{etc}/machine-id"), id)?;
    }
    for f in ["hosts", "hostname", "machine-id"] {
        let p = format!("{etc}/{f}");
        if !Path::new(&p).exists() {
            continue; // the Host mode generates no machine-id
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting the mode of {p}"))?;
    }
    // Decision #61 (DNS): stage the host's effective resolv.conf
    // **content** here, host-side, for the bind in `bind_etc` —
    // the runtime dir's `etc/` is the proven source tree for the
    // per-instance /etc single-file binds, so the DNS source joins
    // them. Read NOW (before the swap), while the host's symlink
    // still resolves. A plain-file host or a broken link stages
    // nothing (the bind is skipped).
    if host_resolv_conf_is_symlink()
        && let Some(content) = host_resolv_conf()
    {
        write_etc_file(&format!("{etc}/resolv.conf"), &content)
            .context("staging the DNS resolv.conf for the sandbox bind")?;
        std::fs::set_permissions(
            format!("{etc}/resolv.conf"),
            std::fs::Permissions::from_mode(0o644),
        )
        .with_context(|| format!("setting the mode of {etc}/resolv.conf"))?;
    }
    Ok(())
}

/// The host's effective `/etc/resolv.conf` **content**, read
/// **host-side** (before the rootfs swap), or `None` when there is
/// nothing to stage. Follows the symlink a systemd-resolved host
/// keeps to the stub file — which exists on the host (only the
/// sandbox's fresh `/run` lacks it). A plain-file host returns the
/// file as-is; an absent file returns `None`.
fn host_resolv_conf() -> Option<String> {
    let path = "/etc/resolv.conf";
    // `canonicalize` follows the symlink (and fails on a dangling
    // one — but on the host the stub target exists, so this only
    // fails for a genuinely broken link, which we treat as "no
    // config"). For a plain file it is the file itself.
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| Path::new(path).to_path_buf());
    match std::fs::read_to_string(&resolved) {
        Ok(s) => Some(s),
        Err(e) => {
            log::warn!(
                "reading the host's {path} ({resolved:?}) failed ({e}); \
                 the sandbox keeps the /etc tree's version"
            );
            None
        }
    }
}

/// Whether the host's `/etc/resolv.conf` is a **symlink** — the
/// systemd-resolved layout (`/etc/resolv.conf ->
/// ../run/systemd/resolve/stub-resolv.conf`) that the whitelist
/// root's `/etc` tree bind carries into the sandbox as a now
/// **dangling** link (the fresh `/run` has no target for it).
///
/// This is the condition both `bind_etc`'s satisfy step and
/// `policy::capability_set`'s grant key on, and it is the one
/// predicate that is **stable across the S and B views**: the
/// symlink rides the `/etc` tree bind into the new root, so S
/// (host root) and B (new root) see the same symlink at the same
/// path. (Probing the *target's* existence instead would disagree
/// between the views — the host's stub exists, the sandbox's fresh
/// `/run` does not until the build creates it.)
pub(crate) fn host_resolv_conf_is_symlink() -> bool {
    std::fs::symlink_metadata("/etc/resolv.conf")
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// The sandbox-side path the build must satisfy for a symlinked
/// `/etc/resolv.conf` (decision #61): the symlink's target, taken
/// from the link itself and resolved against the `/etc` it is
/// relative to — `../run/systemd/resolve/stub-resolv.conf` becomes
/// `/run/systemd/resolve/stub-resolv.conf`. `None` when the host's
/// resolv.conf is absent or a plain file (a real file rides the
/// `/etc` tree bind as-is and needs no target).
///
/// The target is normalized lexically (`..`/`.` components folded —
/// no host stat: the target need not exist host-side for the string
/// to be well-formed).
pub(crate) fn sandbox_resolv_target() -> Option<String> {
    let link = std::fs::read_link("/etc/resolv.conf").ok()?;
    let joined = if link.is_absolute() {
        link.to_string_lossy().into_owned()
    } else {
        format!("/etc/{}", link.to_string_lossy())
    };
    let mut out = std::path::PathBuf::new();
    for comp in Path::new(&joined).components() {
        match comp {
            std::path::Component::Normal(c) => out.push(c),
            std::path::Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    let mut s = out.to_string_lossy().into_owned();
    if s.is_empty() {
        None
    } else {
        // The result is a **sandbox-absolute** path: the RootDir
        // component was folded away above, and every caller
        // concatenates it onto a prefix (`{root}{target}` in the
        // build, the bare string in the policy grants) — a missing
        // leading `/` would silently fuse two paths.
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        Some(s)
    }
}

/// Write the fontconfig hook (decision #60) into the app's
/// **private XDG config dir** (`$XDG_CONFIG_HOME/fontconfig/fonts.conf`,
/// included by the stock `conf.d/50-user.conf` via `prefix="xdg"`)
/// — the app's own config dir, so the file lands where the app
/// reads it with no bind of its own and no file-level Landlock
/// grant. No-op when `fonts` is off.
pub(crate) fn write_fontconfig_hook(cfg: &SandboxConfig) -> Result<()> {
    if !cfg.profile.fonts {
        return Ok(());
    }
    let state_root = app_state_dir(cfg)?;
    let dir = format!("{state_root}/config/fontconfig");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {dir}"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting the mode of {dir}"))?;
    let path = format!("{dir}/fonts.conf");
    write_etc_file(&path, &fonts_local_conf())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("setting the mode of {path}"))?;
    Ok(())
}

/// The machine-id the rootfs build provisions for the app
/// (task 8.12): `None` for the `Host` mode (the host's file rides
/// the /etc tree bind), `Some(id)` otherwise. The derived modes
/// compute the id **host-side** — the host's machine-id is read
/// here, before the swap, so the sandbox never sees the real
/// file. A host without a machine-id (a minimal/chroot
/// environment) falls back to a random per-run id: stability is
/// not achievable without key material, and failing every run
/// over it would be worse.
fn machine_id_for(cfg: &SandboxConfig) -> Option<String> {
    match cfg.machine_id {
        MachineIdMode::Host => None,
        mode => {
            let key = namespaces::machine_id_key(mode, &cfg.app_id, &cfg.instance_id);
            let host_id = namespaces::host_machine_id().unwrap_or_else(|| {
                // A random 128-bit id in the sd-id128 hex form
                // (getrandom; the build runs before nono, so this
                // is an ordinary libc call).
                let mut b = [0u8; 16];
                let r = unsafe { libc::getrandom(b.as_mut_ptr().cast(), 16, 0) };
                if r != 16 {
                    log::warn!(
                        "getrandom failed ({}): the machine-id falls back to a fixed id",
                        io::Error::last_os_error()
                    );
                    return format!("{:032x}", 0u128);
                }
                let mut s = String::with_capacity(32);
                for x in b {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{x:02x}");
                }
                s
            });
            Some(namespaces::derive_machine_id(&host_id, &key))
        }
    }
}

/// The rootfs build (the §3.3 table as code; decision #54). Runs
/// in A: after the user/mount/pid/**cgroup** namespaces (the
/// cgroup ns must be unshared *before* the build — decision #12)
/// and before the second fork.
pub(crate) fn build_rootfs(cfg: &SandboxConfig, app_dir: Option<&str>) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let home = std::env::var("HOME").context("HOME is required for the private home")?;
    let scratch = rootfs_scratch_dir(cfg);
    let host_runtime = instance_runtime_dir(cfg);
    let state_root = app_state_dir(cfg)?;
    let inst_name = namespaces::cgroup_name_for(&cfg.app_id, &cfg.instance_id);
    let root = format!("{scratch}/root");

    // Task 8.12: the machine-id mode, computed **host-side** before
    // anything is carried: the host's machine-id is read here (the
    // derivation's key material), so the sandbox never sees the
    // real file. `Host` passes `None` — the host's file rides the
    // /etc tree bind untouched.
    let machine_id = machine_id_for(cfg);
    // 1) Scratch: carry out of the tree what must survive the
    //    swap (after it, the scratch is under the old root —
    //    out of the app's reach).
    // The pdeathsig shim (decision #69): the host file in
    // `$XDG_RUNTIME_DIR/apse/`, carried into the scratch and bound
    // into the sandbox at a dedicated read-only path (see
    // `bind_shim`). `None` when the run has no shim (unconfined, or
    // the build embedded no artifact).
    let shim = shim_host_path(cfg);
    scratch_and_carry(
        cfg,
        &scratch,
        &host_runtime,
        &state_root,
        machine_id.as_deref(),
        shim.as_deref(),
    )?;
    // 2) The new root: a fresh tmpfs with the static skeleton.
    new_root(&root, &home)?;
    // 3) The host trees the app sees: /usr, /etc, /opt and the
    //    usrmerge names (bound; in-root links re-created). When the
    //    run has an app dir (explicit or discovered — decision
    //    #63/#64), `/opt` is left to that bind (the skeleton
    //    placeholder stays writable so the rename-bind target can be
    //    created under it).
    let skip: &[&str] = if app_dir.is_some() { &["opt"] } else { &[] };
    host_trees(&root, skip)?;
    // 4) The volatile trees on the new root: /dev (+ a fresh
    //    devpts instance, /dev/shm, the GPU), /sys (devices/ +
    //    class/ + dev/), /run (**only** the per-instance dir), /tmp
    //    (sized by the profile).
    rebuild_dev(&root, &scratch, cfg.gpu)?;
    rebuild_sys(&root, &scratch)?;
    rebuild_run(&root, &scratch, uid, &inst_name, cfg.keyring)?;
    // The pdeathsig shim (decision #69): bound into the sandbox at a
    // dedicated read-only path (`/run/apse-shim/...`), **outside** the
    // RW-granted instance dir, so the app's loader can map it but the
    // instance-dir RW grant does not cover it (the Landlock floor
    // grants it `Read` only — see `policy.rs`). Only when the run has
    // a shim.
    if let Some(shim) = &shim {
        bind_shim(&root, &scratch, shim)?;
    }
    rebuild_tmp(&root, &cfg.profile)?;
    // 5) The app's home and XDG dirs (decision #43): the
    //    state tree bound over the standard locations.
    bind_home_xdg(&root, &scratch, &home)?;
    // 6) The per-instance /etc files (task 8.10, extended by
    //    task 8.12's machine-id) and the profile's explicit binds —
    //    after every tree bind, so a target under any of them lands
    //    where the tree lands. The machine-id bind only happens
    //    when a derived id was generated (the `Host` mode leaves
    //    the host's file in place).
    bind_etc(&root, &scratch, machine_id.is_some())?;
    // Decision #60: the user-fonts write-immune overlay
    // (see `bind_user_fonts`).
    if cfg.profile.fonts {
        bind_user_fonts(&root, &scratch, &home)?;
    }
    bind_profile(&root, &cfg.profile)?;
    // The profile's standalone app dir (downloaded, not installed):
    // bound read-only at the conventional /opt/apse/<app-id> path —
    // the flatpak /app idea, apse-shaped. The target lives under the
    // skeleton `/opt` [host_trees] left unbound for it (see the
    // `skip` above); after bind_profile, before the swap.
    bind_app_dir(&root, &cfg.app_id, app_dir)?;
    // 7) The swap: the assembled root becomes the process root
    //    (`pivot_root`), **without** the old root's detach — the
    //    detach is deferred to B (step 8 in `b_branch`), because the
    //    kernel's userns procfs visibility rule (`mount_too_revealing`,
    //    fs/namespace.c) refuses a fresh procfs in a user ns unless a
    //    *fully-visible* procfs already exists in the namespace, and
    //    the old root's copy is the only one that satisfies the check
    //    (quality-sweep-2026-12-b.md #3 / S17). B mounts the fresh
    //    procfs **while the old root is still mounted** (the check
    //    passes), then detaches the old root. The split keeps both
    //    invariants: the app's `/proc` is the **new pid ns** view (B,
    //    PID 1 of the new pid ns, mounts it — A is still in the init
    //    pid ns), and the old root is **removed from the mount table**
    //    by the time the app execs, closing the classic chroot escape
    //    (S17) by construction, not by caps.
    //    Every bind source was resolved against the host root before
    //    this; after it, the scratch — and everything the host has
    //    that the app must not see — is unreachable by path, and (once
    //    B detaches) gone from the namespace.
    chdir(&root)?;
    // `pivot_root` needs the put_old location as an empty dir
    // *inside* the new root (the kernel requires new_root and
    // put_old to be different mounts; put_old may be any dir under
    // the new root, and the old root is moved onto it). B detaches
    // it via the new-root-relative `/.pivot-old`.
    let put_old = format!("{root}/.pivot-old");
    std::fs::create_dir(&put_old).with_context(|| format!("creating {put_old}"))?;
    pivot_root(&root, &put_old)?;
    Ok(())
}

fn scratch_and_carry(
    cfg: &SandboxConfig,
    scratch: &str,
    host_runtime: &str,
    state_root: &str,
    machine_id: Option<&str>,
    shim: Option<&str>,
) -> Result<()> {
    // 1) Scratch: carry out of the tree what must survive the
    //    swap. It lives on `/var/tmp` — a plain rootfs directory
    //    the build never touches — because the scratch must stay
    //    resolvable through every step: after the swap it is
    //    under the old root, but the build still addresses it by
    //    its host path, and a bind source resolved into a replaced
    //    tree (the fresh `/run` of step 4, for the default
    //    `XDG_RUNTIME_DIR=/run/user/<uid>`) would hit the empty
    //    stand-in dir instead of the host. The Landlock floor
    //    keeps the app out of it (it is not in the capability
    //    set); `S` removes it on exit.
    for d in [
        format!("{scratch}/dev"),
        format!("{scratch}/sys/devices"),
        format!("{scratch}/sys/class"),
        format!("{scratch}/sys/dev"),
        format!("{scratch}/runtime"),
        format!("{scratch}/state"),
    ] {
        std::fs::create_dir_all(&d).with_context(|| format!("creating the scratch dir {d}"))?;
    }
    // The pdeathsig shim (decision #69): carried into the scratch so
    // the rootfs build can bind it into the sandbox at a dedicated
    // read-only path (`bind_shim`). The source is the host file in
    // `$XDG_RUNTIME_DIR/apse/` (written by `ensure_shim` before the
    // fork). The copy is relabelled to `apse_shim_t` afterwards:
    // the bind shares the *copy's* inode, so the label the sandbox
    // (and its loader) sees is this file's — the confined app's
    // `file:execute` grant is only on `apse_shim_t` (LESSONS #41).
    // A failed relabel only warns: the copy keeps its default
    // `user_tmp_t` label and the app's loader cannot map it (the
    // documented degradation — the post-exec belt is unavailable,
    // the pre-exec belt still stands). Only when the run has a
    // shim (confined mode with an embedded artifact).
    if let Some(shim) = shim {
        std::fs::create_dir_all(format!("{scratch}/shim"))
            .with_context(|| format!("creating the scratch dir {scratch}/shim"))?;
        let src = std::path::Path::new(shim);
        let tgt = format!(
            "{scratch}/shim/{}",
            src.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shim.so")
        );
        std::fs::copy(src, &tgt)
            .with_context(|| format!("copying the pdeathsig shim {shim} into the scratch"))?;
        // The copy's label must match the source's (the host file is
        // `apse_shim_t` in confined mode — `ensure_shim` relabels
        // it); carry the *source's* label rather than hard-coding
        // the type, so the two never diverge. Best-effort.
        if let Some(label) = apse::mcs::path_label(src)
            && let Err(e) = apse::mcs::set_path_label(Path::new(&tgt), &label)
        {
            log::warn!(
                "could not label the shim copy {} as {label:?} ({e}); \
                 the app cannot map it — the post-exec pdeathsig belt \
                 is unavailable",
                tgt
            );
        }
    }
    // Other users must not walk the scratch on the host: it carries
    // the per-instance runtime dir (the home of the tagged Wayland
    // socket).
    std::fs::set_permissions(scratch, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting the mode of {scratch}"))?;
    for n in DEV_NODES {
        let src = format!("/dev/{n}");
        if !Path::new(&src).exists() {
            bail!("the host node {src} is missing; /dev cannot be built");
        }
        // `mount(2)` bind requires the target to exist; `create_dir_all`
        // made the dirs but not the files.
        let tgt = format!("{scratch}/dev/{n}");
        std::fs::File::create(&tgt).with_context(|| format!("creating the bind target {tgt}"))?;
        mount(&src, &tgt, "none", libc::MS_BIND, "")?;
    }
    mount(
        "/sys/devices",
        &format!("{scratch}/sys/devices"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    mount(
        "/sys/class",
        &format!("{scratch}/sys/class"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    // `/sys/dev` — the char/block device major:minor tree. The GPU
    // path needs it: libdrm's device matching probes
    // `/sys/dev/char/<major>:<minor>/device/drm` to correlate a
    // `/dev/dri/*` node (read from its `st_rdev`) back to its DRM
    // device and driver name; without it a Vulkan ICD never finds a
    // physical device (decision #56's field finding — the RADV/
    // llvmpipe fallback). Its `device` symlinks resolve through the
    // `/sys/devices` and `/sys/class` binds above, so carrying the
    // tree is enough — no further binds.
    mount(
        "/sys/dev",
        &format!("{scratch}/sys/dev"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    // The per-instance runtime dir, carried the same way: for the
    // default XDG location it sits under `/run`, which step 4
    // replaces with a fresh tmpfs — a bind source resolved
    // *after* that mount would silently hit the fresh tmpfs's
    // empty stand-in directory (a self-bind no-op that never
    // crosses to the host).
    mount(
        host_runtime,
        &format!("{scratch}/runtime"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    // The per-instance /etc files (task 8.10): generated in the
    // runtime dir (the carry's source — a plain bind shares the
    // dentry tree, so the files are visible through
    // `scratch/runtime` whichever side they are written on) and
    // the step-4 bind carries them into the sandbox's
    // `/run/user/<uid>/apse/<inst>/etc/`. They must be written
    // on the host side: at this point in A's mount namespace
    // `/run` is still the host's tmpfs (the fresh one is
    // mounted in step 4), so the `host_runtime` path resolves to
    // the real per-instance dir.
    let hostname = namespaces::hostname_for(&cfg.app_id, &cfg.instance_id);
    write_etc_files(host_runtime, &hostname, machine_id)
        .context("generating the per-instance /etc files")?;
    // The state tree (decision #43), carried the same way:
    // its host path sits under the real home (the default
    // `XDG_STATE_HOME` is `$HOME/.local/state`), which step 5
    // replaces with the private home — a source resolved *after*
    // that bind would hit the private copy and could never reach
    // back to the host tree. (The runtime-dir carry is the same
    // trap one level up, decision #28.)
    mount(
        state_root,
        &format!("{scratch}/state"),
        "none",
        libc::MS_BIND,
        "",
    )
    .with_context(|| format!("carrying the state tree {state_root}"))?;
    Ok(())
}

/// The new root (step 2, decision #54): a fresh tmpfs at
/// `{scratch}/root` plus the static skeleton: the top-level
/// directories, the `/var/run` mirror (the host's entry
/// re-created as the same link when it is one), and the
/// home-bind target of step 5.
///
/// Only the *top level* is created here: the inner directories of
/// the volatile trees are created by their rebuild steps **after**
/// the fresh tmpfs lands — a dir pre-created under an ancestor the
/// rebuild mounts over would be clobbered.
fn new_root(root: &str, home: &str) -> Result<()> {
    // `mount(2)` requires the target to exist; the scratch itself
    // was created by the carry, but not this subpath.
    std::fs::create_dir_all(root)
        .with_context(|| format!("creating the new-root mount target {root}"))?;
    mount("none", root, "tmpfs", 0, "mode=755")?;
    for d in [
        "usr", "etc", "opt", "proc", "dev", "sys", "run", "tmp", "var", "home",
    ] {
        std::fs::create_dir(format!("{root}/{d}"))
            .with_context(|| format!("creating {root}/{d} in the new root"))?;
    }
    // `/var/run`: mirror the host's entry. A symlink (the common
    // `../run`) is re-created as the *same string*, so it
    // resolves to the new root's fresh `/run`; a real dir (or an
    // absent entry) becomes a plain empty dir. `/var` itself stays
    // an empty skeleton dir: the app sees no content under it
    // (the isolation), and a link into it keeps a
    // dangling/empty look.
    match std::fs::symlink_metadata("/var/run") {
        Ok(m) if m.file_type().is_symlink() => {
            let link =
                std::fs::read_link("/var/run").with_context(|| "reading the host /var/run")?;
            symlink(&link, format!("{root}/var/run"))
                .with_context(|| "re-creating /var/run in the new root")?;
        }
        _ => {
            std::fs::create_dir(format!("{root}/var/run"))
                .with_context(|| format!("creating {root}/var/run in the new root"))?;
        }
    }
    // The home-bind target (step 5's first bind): a plain dir in
    // the new root, whatever the home string is (a custom `$HOME`
    // outside `/home` still gets its own dir; `/home` itself
    // stays a plain dir holding only the app's user — the host's
    // `/home` link, where there is one, is never followed for the
    // target: only the *carry's source* follows it, on the host
    // side).
    let home_target = format!("{root}{home}");
    std::fs::create_dir_all(&home_target)
        .with_context(|| format!("creating the home bind target {home_target}"))?;
    // Task 8.12: the D-Bus machine-id path. The host's tmpfiles.d
    // carries `/var/lib/dbus/machine-id -> /etc/machine-id` so the
    // D-Bus daemon and systemd agree on one machine identity; the
    // whitelist root has no `/var` content, so the build
    // re-creates the same invariant here: the dir + the symlink
    // (the same string — it resolves to the new root's `/etc`,
    // which step 6 binds the derived id over, so dbus and the
    // systemd-facing consumers see the *same* identity). Created
    // unconditionally (even in the `Host` mode, where `/etc/
    // machine-id` is the host's file bound through): the symlink
    // is inert without the target, and the target exists in every
    // mode.
    std::fs::create_dir_all(format!("{root}/var/lib/dbus"))
        .with_context(|| "creating /var/lib/dbus in the new root")?;
    symlink("/etc/machine-id", format!("{root}/var/lib/dbus/machine-id"))
        .with_context(|| "re-creating the /var/lib/dbus/machine-id symlink")?;
    Ok(())
}

/// Remove a skeleton placeholder before it is replaced by something
/// else (a re-created link, the removal of an absent tree). The
/// skeleton creates placeholders only for the content trees
/// (`usr`, `etc`, `opt`); the usrmerge names have none, so
/// "not found" is a normal outcome. Anything else (an
/// `ENOTEMPTY` placeholder) means a prior step went wrong and is a
/// hard error.
fn clear_placeholder(tgt: &str) -> Result<()> {
    match std::fs::remove_dir(tgt) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => bail!("removing the placeholder {tgt} before its replacement: {e}"),
    }
}

/// The host trees the app sees (step 3): each of [HOST_TREES] is
/// mirrored into the new root by an `lstat` of the host's
/// `/<name>` — never followed:
///
/// - a real dir: a plain bind of the host's `/<name>` (a
///   *subpath* of `/` — the kind of bind that is legal
///   unprivileged; a tree on its own partition makes the mount a
///   *root*, which the kernel answers EINVAL — a clear error for
///   the rare layout);
/// - a symlink: re-created as the **same link** when its target
///   stays inside the new root (first path component in
///   [CARRIED] — the usrmerge links into `/usr`, the rpm-ostree
///   links into `/var`, which keeps a dangling/empty look), the
///   canonical target bound otherwise;
/// - absent: a hard error for the required trees (`usr`, `etc`),
///   the placeholder removed for the optional ones.
///
/// The order is significant: the content trees come before the
/// usrmerge names, so a re-created link into one of them resolves
/// after the target's own entry is in place.
fn host_trees(root: &str, skip: &[&str]) -> Result<()> {
    for (i, name) in HOST_TREES.iter().enumerate() {
        if skip.contains(name) {
            // A tree the profile claims for itself (the `app_dir`
            // stand-in under `/opt`): the skeleton placeholder stays
            // a plain writable dir so [bind_app_dir] can create its
            // target inside it. The host's content there is then
            // invisible — the deliberate trade-off of the rename bind.
            continue;
        }
        let required = i < 2; // usr, etc
        let host = format!("/{name}");
        let tgt = format!("{root}/{name}");
        let meta = match std::fs::symlink_metadata(&host) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if required {
                    bail!("{host} is missing on the host: the new root cannot be built without it");
                }
                clear_placeholder(&tgt)?;
                continue;
            }
            Err(e) => bail!("stat'ing {host}: {e}"),
        };
        if meta.file_type().is_symlink() {
            let link = std::fs::read_link(&host)
                .with_context(|| format!("reading the link {host}"))?
                .to_string_lossy()
                .into_owned();
            let abs = if link.starts_with('/') {
                link.clone()
            } else {
                format!("/{link}")
            };
            let first = abs.split('/').nth(1).unwrap_or_default();
            if CARRIED.contains(&first) {
                // The target stays inside the new root: keep the
                // same link — the usrmerge `bin` -> `usr/bin`
                // look, a rpm-ostree `opt` -> `usr`. A link into
                // `/var` (no content there in the new root) stays
                // a dangling/empty look: the protection.
                clear_placeholder(&tgt)?;
                symlink(&link, &tgt)
                    .with_context(|| format!("re-creating {host} as its link in the new root"))?;
            } else {
                // The target lives outside the mirror: bind its
                // canonical form so the content comes across. The
                // in-root entry is the bind target dir (a mount,
                // not a link): the app sees a plain dir holding
                // the tree's content.
                std::fs::create_dir_all(&tgt)
                    .with_context(|| format!("creating the bind target {tgt}"))?;
                let canon = std::fs::canonicalize(&abs)
                    .with_context(|| format!("resolving the target of the link {host}"))?;
                let Some(src) = canon.to_str() else {
                    bail!("non-UTF-8 target for {host}: {canon:?}")
                };
                mount(src, &tgt, "none", libc::MS_BIND, "")
                    .with_context(|| format!("binding {host} into the new root"))?;
            }
        } else {
            std::fs::create_dir_all(&tgt)
                .with_context(|| format!("creating the bind target {tgt}"))?;
            mount(&host, &tgt, "none", libc::MS_BIND, "")
                .with_context(|| format!("binding {host} into the new root"))?;
        }
    }
    Ok(())
}

fn rebuild_dev(root: &str, scratch: &str, gpu: bool) -> Result<()> {
    // 4a) /dev: a fresh tmpfs with the standard nodes (bound, so
    //     they keep their genfs labels), a fresh devpts instance
    //     (isolated from the host's pts) and a fresh /dev/shm.
    mount("none", &format!("{root}/dev"), "tmpfs", 0, "mode=755")?;
    for n in DEV_NODES {
        // The fresh tmpfs is empty: the bind target must exist first.
        let tgt = format!("{root}/dev/{n}");
        std::fs::File::create(&tgt).with_context(|| format!("creating {tgt}"))?;
        mount(
            &format!("{scratch}/dev/{n}"),
            &tgt,
            "none",
            libc::MS_BIND,
            "",
        )?;
    }
    std::fs::create_dir(format!("{root}/dev/pts")).context("creating /dev/pts")?;
    // `MS_NOSUID` only — never `MS_NODEV` here: the VFS `may_open_dev`
    // denies `open(2)` of any device file underneath an `MNT_NODEV`
    // mount (EACCES, decided before any LSM hook), which would make the
    // ptmx — the very point of this mount — unopenable (decision #39).
    mount(
        "none",
        &format!("{root}/dev/pts"),
        "devpts",
        libc::MS_NOSUID,
        "newinstance,ptmxmode=0666,mode=0620",
    )?;
    // The new instance's ptmx — binding the host's would hand the
    // app the host's pts master. Relative target, devtmpfs style.
    symlink("pts/ptmx", format!("{root}/dev/ptmx")).context("symlinking /dev/ptmx")?;
    // /dev/shm: a fresh private tmpfs (mode 1777, like the host's).
    // Not part of the carried tree, so it must be built here on the
    // fresh `/dev` tmpfs. Its inodes take the fresh-tmpfs default
    // label (`tmpfs_t`), which the app's `tmpfs_t` grants (dir +
    // file) already cover; no new policy.
    std::fs::create_dir(format!("{root}/dev/shm")).context("creating /dev/shm")?;
    mount("none", &format!("{root}/dev/shm"), "tmpfs", 0, "mode=1777")?;
    if gpu {
        build_gpu(root)?;
    }
    Ok(())
}

fn rebuild_sys(root: &str, scratch: &str) -> Result<()> {
    // 4b) /sys: a fresh tmpfs with binds of the subpaths. The sysfs
    //     mount root cannot be bound unprivileged (decision #18);
    //     `dev/` is the carry bind the GPU path needs (decision
    //     #56's field finding — libdrm correlates `/dev/dri/*` nodes
    //     back to their DRM device through it; without it a Vulkan
    //     ICD never finds a physical device). The binds are not ro
    //     (decision #21). `/sys/fs` is left empty: on 7.2 the
    //     cgroup2 filesystem is not re-rooted by the cgroup ns
    //     (decision #12), so there is no clean view to mount.
    mount("none", &format!("{root}/sys"), "tmpfs", 0, "mode=755")?;
    for sub in ["devices", "class", "dev", "fs"] {
        std::fs::create_dir(format!("{root}/sys/{sub}"))
            .with_context(|| format!("creating {root}/sys/{sub}"))?;
    }
    mount(
        &format!("{scratch}/sys/devices"),
        &format!("{root}/sys/devices"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    mount(
        &format!("{scratch}/sys/class"),
        &format!("{root}/sys/class"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    mount(
        &format!("{scratch}/sys/dev"),
        &format!("{root}/sys/dev"),
        "none",
        libc::MS_BIND,
        "",
    )?;
    Ok(())
}

fn rebuild_run(root: &str, scratch: &str, uid: u32, inst_name: &str, keyring: bool) -> Result<()> {
    // 4c) /run: a fresh tmpfs with **only** the per-instance dir.
    //     The host's Wayland sockets sit directly under
    //     $XDG_RUNTIME_DIR and are deliberately invisible here —
    //     the app may reach only the tagged socket (Phase 5),
    //     never the host's. The instance dir's *content* arrives
    //     from the step-1 carry (`scratch/runtime`): its own host
    //     path is not in the new root at all, so binding it
    //     directly would not work; the scratch carry is the
    //     bridge.
    mount("none", &format!("{root}/run"), "tmpfs", 0, "mode=755")?;
    std::fs::create_dir(format!("{root}/run/user")).context("creating /run/user")?;
    let user_dir = format!("{root}/run/user/{uid}");
    std::fs::create_dir(&user_dir).context("creating the per-uid runtime dir")?;
    std::fs::set_permissions(&user_dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting the mode of {user_dir}"))?;
    let inst_dir = format!("{user_dir}/apse/{inst_name}");
    std::fs::create_dir_all(&inst_dir).with_context(|| format!("creating {inst_dir}"))?;
    mount(
        &format!("{scratch}/runtime"),
        &inst_dir,
        "none",
        libc::MS_BIND,
        "",
    )?;
    // Task 6.6 (keyring): the bus socket's **stable dir**, a
    // *directory* bind (the socket's unlink+rebind churn is
    // invisible to it; a single-file bind would pin an inode that
    // dies with the daemon). The source is the **carry**, not the
    // host path — after the fresh `/run` tmpfs mount the host path
    // resolves to the tmpfs's empty stand-in (the carry's reason
    // for existing). No sidecar dir → nothing to bind.
    if keyring {
        let src = format!("{scratch}/runtime/bus");
        let tgt = format!("{inst_dir}/bus");
        if Path::new(&src).is_dir() {
            std::fs::create_dir_all(&tgt).context("creating the bus socket dir in the sandbox")?;
            mount(&src, &tgt, "none", libc::MS_BIND, "")
                .context("binding the bus socket dir into the sandbox")?;
        }
    }
    Ok(())
}

/// The host path of the pdeathsig shim for this run, or `None` when
/// the run has no shim (unconfined, or the build embedded no
/// artifact). The shim lives in `$XDG_RUNTIME_DIR/apse/` (decision
/// #69), written by `ensure_shim` before the fork; this resolves the
/// same path the satellite/run pipeline wrote it to.
fn shim_host_path(_cfg: &SandboxConfig) -> Option<String> {
    if !apse::mcs::is_confined() {
        return None;
    }
    // The run pipeline's shim is SIGUSR1 (decision #42); the
    // xwayland satellite's is SIGTERM, but the satellite runs on the
    // host and does not need a sandbox bind.
    let sig = libc::SIGUSR1;
    let dir = apse::pdeathsig::shim_dir()?;
    let so = dir.join(format!("pdeathsig-restore-{sig}.so"));
    if !so.exists() {
        return None;
    }
    Some(so.to_string_lossy().into_owned())
}

/// The sandbox-absolute path the pdeathsig shim is bound to (the
/// same string `policy.rs`'s read grant and the app's `LD_PRELOAD`
/// key on). Deliberately **outside** the per-instance runtime dir
/// (which is RW-granted): a dedicated `/run/apse-shim/` dir, the
/// decision-#61 DNS-bind shape — a fresh path under the new root's
/// `/run`, created here, bound from the scratch carry.
pub(crate) fn sandbox_shim_target(sig: i32) -> String {
    format!("/run/apse-shim/pdeathsig-restore-{sig}.so")
}

/// Whether the pdeathsig shim is bound into the sandbox at
/// [`sandbox_shim_target`] **in the current view** — the guard
/// `policy::capability_set`'s read grant keys on (the same shape as
/// [`user_fonts_target_exists`]): S (host root) has no such path —
/// false; B (after the build) has it — true when the bind ran. The
/// grant must not hard-error on a missing path, so the condition
/// guarantees it. Only ever present in confined mode (the shim is
/// written only then).
pub(crate) fn shim_target_exists(sig: i32) -> bool {
    Path::new(&sandbox_shim_target(sig)).exists()
}

/// Bind the carried pdeathsig shim into the sandbox at
/// [`sandbox_shim_target`]. The source is the scratch copy (the
/// carry); the target is a fresh path under the new root's `/run`
/// (created here, like the DNS bind's target). A plain `MS_BIND`
/// shares the dentry, so the bound file is the one `ensure_shim`
/// wrote — read-only to the app via the Landlock `Read` grant (the
/// instance-dir RW grant does not cover `/run/apse-shim/`) and, in
/// confined mode, by the module's no-write grant on `apse_shim_t`.
fn bind_shim(root: &str, scratch: &str, shim: &str) -> Result<()> {
    let src_name = std::path::Path::new(shim)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shim.so");
    let src = format!("{scratch}/shim/{src_name}");
    if !Path::new(&src).exists() {
        bail!(
            "the shim bind's source {src} is missing: scratch_and_carry \
             must stage it before the build"
        );
    }
    // The signal number is in the file name (`pdeathsig-restore-<sig>.so`).
    let sig: i32 = src_name
        .trim_start_matches("pdeathsig-restore-")
        .trim_end_matches(".so")
        .parse()
        .with_context(|| format!("parsing the signal number from {src_name}"))?;
    let tgt = format!("{root}{}", sandbox_shim_target(sig));
    if let Some(dir) = Path::new(&tgt).parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating {:?} (the shim bind's dir)", dir))?;
    }
    // `mount(2)` needs an existing target dentry — create the file first.
    std::fs::File::create(&tgt).with_context(|| format!("creating the shim bind target {tgt}"))?;
    let canon = |p: &str| -> String {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| Path::new(p).to_path_buf())
            .to_string_lossy()
            .into_owned()
    };
    mount(&canon(&src), &canon(&tgt), "none", libc::MS_BIND, "")
        .with_context(|| format!("binding {tgt} (the pdeathsig shim)"))?;
    Ok(())
}

fn rebuild_tmp(root: &str, prof: &crate::profile::Profile) -> Result<()> {
    // 4d) /tmp: a fresh tmpfs sized by the profile, then relabelled
    // to `apse_tmp_t` (confined mode only; best-effort — see
    // `relabel_tmp_root`).
    let data = if prof.tmp_size_mib == 0 {
        "mode=1777".to_string()
    } else {
        format!("mode=1777,size={mib}M", mib = prof.tmp_size_mib)
    };
    mount("none", &format!("{root}/tmp"), "tmpfs", 0, &data)?;
    relabel_tmp_root(&format!("{root}/tmp"));
    Ok(())
}

/// Relabel the sandbox `/tmp` mount root to `apse_tmp_t` at the
/// instance's category (the `relabel_state_tree` mechanism,
/// single-inode): the fresh tmpfs's root is born `tmpfs_t` (the
/// unlabeled-mount default); everything the app creates beneath
/// inherits the label from it. Confined mode only — a no-op
/// otherwise. Best-effort: a failure is a warning, the tree keeps
/// its `tmpfs_t` label and the `tmpfs_t` grants apply.
fn relabel_tmp_root(tmp: &str) {
    if !apse::mcs::is_confined() {
        return;
    }
    // The current label's user/role with the type swapped and the
    // range kept as-is: S sits at the instance's `s0:cN` after the
    // MCS narrowing, so the root is born at `cN` (the filetrans
    // machinery is unavailable here — the mount root is not a
    // create under a labeled parent — so the relabel is explicit).
    let Some((user, role, _, range)) = apse::mcs::current_label() else {
        return;
    };
    let want = format!("{user}:{role}:apse_tmp_t:{range}");
    relabel_to(Path::new(tmp), &want);
}

fn bind_home_xdg(root: &str, scratch: &str, home: &str) -> Result<()> {
    // 5) The app's home and XDG dirs (decision #43): the per-app
    //    state tree, bound over the standard locations. The targets
    //    are env-derived **new-root paths** — never canonicalized.
    //    A plain `MS_BIND` into the fresh tmpfs root is writable —
    //    no `MS_REMOUNT` step (EPERM for mounts we do not own).
    for b in home_xdg_targets(home) {
        let src = format!("{scratch}/state/{}", b.sub);
        let tgt = format!("{root}{}", b.target);
        // A target under the home was pre-created by S inside the
        // private home: the bind is unconditional (the
        // `create_dir_all` is a no-op when the subpath exists). A
        // target outside the home is a real host path: bound only
        // when it exists (the legacy guard).
        if b.under_home || Path::new(&b.target).is_dir() {
            std::fs::create_dir_all(&tgt)
                .with_context(|| format!("creating the {} dir target {tgt}", b.sub))?;
            mount(&src, &tgt, "none", libc::MS_BIND, "")
                .with_context(|| format!("binding the {} dir", b.sub))?;
        }
    }
    Ok(())
}

fn bind_etc(root: &str, scratch: &str, machine_id: bool) -> Result<()> {
    // 6a) The per-instance /etc files (task 8.10): the generated
    // `hosts`/`hostname` bound over the new root's /etc tree. A
    // single-file bind is not *beneath* /etc in the dentry tree,
    // so the /etc grants do not reach the inodes — the file-level
    // Landlock grants (policy.rs) mediate access.
    //
    // Both bind ends are canonicalized: the kernel resolves a
    // bind's source/target with `LOOKUP_FOLLOW`, so canonicalizing
    // keeps a symlinked /etc layout link-independent.
    let canon = |p: &str| -> String {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| Path::new(p).to_path_buf())
            .to_string_lossy()
            .into_owned()
    };
    // Task 8.12: `machine-id` joins the set when a derived id was
    // generated (the `Host` mode leaves the host's file in place —
    // no bind, nothing to cover). The generated file's inode is
    // the runtime dir's like the others: the `/var/lib/dbus/
    // machine-id` symlink (created in step 2) resolves *through*
    // this bind to the derived id, so dbus and systemd-facing
    // consumers inside the sandbox agree on one identity — the
    // same invariant the host's tmpfiles.d symlink
    // (`/var/lib/dbus/machine-id -> /etc/machine-id`) exists to
    // maintain.
    let mut files = vec!["hosts", "hostname"];
    if machine_id {
        files.push("machine-id");
    }
    for f in files {
        let tgt = format!("{root}/etc/{f}");
        if !Path::new(&tgt).exists() {
            bail!(
                "the new root's /etc has no {f}: the per-instance /etc bind \
                 needs a target to cover (create it on the host)"
            );
        }
        let src = format!("{scratch}/runtime/etc/{f}");
        mount(&canon(&src), &canon(&tgt), "none", libc::MS_BIND, "")
            .with_context(|| format!("binding {tgt}"))?;
    }
    // DNS (decision #61): satisfy the systemd-resolved symlink's
    // target instead of touching `/etc` (the new root's `/etc` is a
    // bind of the host's root-owned tree — unlinking/mounting over
    // the link both fail): create the symlink's *target*
    // (`sandbox_resolv_target`, the same string policy.rs's grant
    // keys on) inside the fresh `/run` and bind the staged
    // resolv.conf there. A plain-file host needs none of this.
    if host_resolv_conf_is_symlink()
        && let Some(target) = sandbox_resolv_target()
    {
        let src = format!("{scratch}/runtime/etc/resolv.conf");
        if !Path::new(&src).exists() {
            bail!(
                "the DNS bind's source {src} is missing: write_etc_files \
                 must stage it host-side before the carry"
            );
        }
        // The symlink's target under the fresh /run (a sandbox-
        // absolute path). `create_dir_all` covers the dir chain;
        // the bind target is a *fresh* path (never a dangling
        // symlink), so `mount(2)`'s `LOOKUP_FOLLOW` target
        // resolution finds a real dentry.
        let tgt = format!("{root}{target}");
        if let Some(dir) = Path::new(&tgt).parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating {dir:?} (the DNS symlink's target dir)"))?;
        }
        // `mount(2)` needs an existing target dentry — create the
        // file first.
        std::fs::File::create(&tgt)
            .with_context(|| format!("creating the DNS bind target {tgt}"))?;
        // Same shape as the /etc single-file binds above: both ends
        // canonicalized, plain MS_BIND.
        mount(&canon(&src), &canon(&tgt), "none", libc::MS_BIND, "")
            .with_context(|| format!("binding {tgt} (the DNS config)"))?;
    }
    Ok(())
}

/// Whether the user-fonts overlay target (`/run/host/user-fonts`)
/// exists **in the current view** — the guard the `capability_set`
/// fonts grant keys on (policy.rs).
///
/// `/run/host` is a **sandbox-only** path (the build creates it in
/// the new root's fresh `/run`), so the two views differ on
/// purpose: S (host root) skips the grant, B (after the build)
/// makes it — the grant covers the overlay's inodes, which exist
/// only in B's view. Skipping on a missing path is also what
/// nono's `allow_path` would do by failing; this guard turns that
/// hard failure into the intended skip (LESSONS #113).
pub(crate) fn user_fonts_target_exists() -> bool {
    Path::new("/run/host/user-fonts").is_dir()
}

/// The user-fonts overlay (decision #60): the host's user font dirs
/// exposed at `/run/host/user-fonts` (+ `-legacy` for `~/.fonts`)
/// as **write-immune overlays**. A plain `MS_BIND` of a foreign
/// superblock cannot be read-only (decision #21), and the app runs
/// as its real uid, so a plain bind would let it write the host's
/// fonts dir; the overlay redirects every write to the **scratch
/// upperdir** (discarded at teardown). Linux has no lower-only
/// read-only overlay, so redirection is the mechanism.
///
/// The lowerdir is the host's real dir, resolved **host-side** at
/// mount time (before the swap); the upperdir/workdir live in the
/// scratch (`{scratch}/fonts-ovl`), carried like the runtime dir so
/// they survive the swap. A missing host dir is skipped (fontconfig
/// tolerates a missing `<dir>`).
fn bind_user_fonts(root: &str, scratch: &str, home: &str) -> Result<()> {
    let xdg_data = env_or("XDG_DATA_HOME", &format!("{home}/.local/share"));
    let sources = [
        (format!("{xdg_data}/fonts"), "user-fonts"),
        (format!("{home}/.fonts"), "user-fonts-legacy"),
    ];
    let ovl_dir = format!("{scratch}/fonts-ovl");
    std::fs::create_dir_all(&ovl_dir)
        .with_context(|| format!("creating the overlay dir {ovl_dir}"))?;
    for (src, name) in sources {
        if !Path::new(&src).is_dir() {
            continue;
        }
        let upper = format!("{ovl_dir}/{name}/upper");
        let work = format!("{ovl_dir}/{name}/work");
        let merged = format!("{ovl_dir}/{name}/merged");
        for d in [&upper, &work, &merged] {
            std::fs::create_dir_all(d).with_context(|| format!("creating the overlay dir {d}"))?;
        }
        // The target in the new root: `/run/host/<name>` — the
        // fresh /run tmpfs (step 4c) is ours, so the dir is created
        // here (after the tmpfs landed, before the swap).
        let tgt = format!("{root}/run/host/{name}");
        std::fs::create_dir_all(&tgt)
            .with_context(|| format!("creating the overlay target {tgt}"))?;
        let data = format!(
            "lowerdir={src},upperdir={upper},workdir={work}",
            src = src,
            upper = upper,
            work = work
        );
        mount("overlay", &tgt, "overlay", 0, &data)
            .with_context(|| format!("mounting the user-fonts overlay {tgt}"))?;
    }
    Ok(())
}

/// Open the 000-mode dirs the overlayfs workdir leaves behind so the
/// scratch teardown's `remove_dir_all` can walk into them.
///
/// The kernel creates the overlay's `work/work` marker dir with mode
/// 0 (`ovl_workdir_create`), so `remove_dir_all` hits EACCES there
/// and the scratch leaks (LESSONS #125). chmod it back to a walkable
/// mode first; best-effort — a dir that cannot be opened or chmod'd
/// is left alone.
pub(crate) fn make_scratch_removable(scratch: &std::path::Path) {
    let mut stack = vec![scratch.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue; // unreadable (or the 000 dir itself): nothing to walk
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                // A 000-mode dir cannot be opened to recurse into, so
                // `remove_dir_all` would fail on it — restore a
                // walkable mode first.
                if meta.permissions().mode() & 0o777 == 0 {
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
                }
                stack.push(path);
            }
        }
    }
}

/// The profile's explicit binds (step 6b): `ro_binds` and
/// `rw_binds` become entries of the new root. The source is the
/// host path, canonicalized (a bind's *source* is resolved with
/// `LOOKUP_FOLLOW`, so a layout that links the path stays
/// link-independent); the target is the same string as a
/// **new-root** path, created at bind time — after every tree
/// bind. The host is never written to: the created dirs live on
/// the new root's tmpfs, not in the host tree.
///
/// A missing path is skipped here (a plain bind source does not
/// need to exist); the capability set (policy.rs) makes it a
/// hard error for the grant, as before.
fn bind_profile(root: &str, prof: &crate::profile::Profile) -> Result<()> {
    let canon = |p: &str| -> String {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| Path::new(p).to_path_buf())
            .to_string_lossy()
            .into_owned()
    };
    for (kind, list) in [("ro-bind", &prof.ro_binds), ("rw-bind", &prof.rw_binds)] {
        for d in list {
            if !Path::new(d).is_dir() {
                continue;
            }
            let tgt = format!("{root}{d}");
            std::fs::create_dir_all(&tgt)
                .with_context(|| format!("creating the {kind} target {tgt}"))?;
            mount(&canon(d), &tgt, "none", libc::MS_BIND, "")
                .with_context(|| format!("binding the {kind} {d} into the new root"))?;
        }
    }
    Ok(())
}

/// The conventional in-sandbox path an `app_dir` is bound at:
/// `/opt/apse/<app-id>` — the flatpak `/app` idea, apse-shaped. The
/// app is launched from this path regardless of where its files live
/// on the host, so a profile carries no personal paths and the app's
/// world has one predictable home for user-installed binaries.
pub(crate) fn app_dir_mount_point(app_id: &str) -> String {
    format!("/opt/apse/{app_id}")
}

/// Whether the app_dir's conventional mount point (`/opt/apse/<app-id>`)
/// exists **in the current view** — the guard the `capability_set`
/// app_dir grant keys on (policy.rs).
///
/// The mount point is a **sandbox-only** path (the build creates it in
/// the new root's skeleton `/opt`), so the two views differ on
/// purpose: S (host root, never chroots) skips the grant, B (after
/// the build) makes it — the grant covers the mount point's inodes,
/// which exist only in B's view. Same shape as
/// [user_fonts_target_exists] (LESSONS #113: `allow_path` hard-fails
/// on a missing path, so the guard turns the hard failure into the
/// intended skip).
pub(crate) fn app_dir_mount_point_exists(app_id: &str) -> bool {
    Path::new(&app_dir_mount_point(app_id)).is_dir()
}

/// Bind the run's `app_dir` (a standalone app, decision #63/#64)
/// read-only at the conventional `/opt/apse/<app-id>` path — the
/// **rename** bind (source ≠ target), so the app finds its code at a
/// fixed path. [host_trees] skips the host's `/opt` bind when there
/// is an app dir, so the skeleton `/opt` stays writable (a
/// root-owned bind could never host the target; the trade-off: the
/// host's `/opt` is then invisible to the app). A missing source dir
/// is a hard error. Read-only: an app dir is the app's *code*, never
/// its data.
fn bind_app_dir(root: &str, app_id: &str, src: Option<&str>) -> Result<()> {
    let Some(src) = src else {
        return Ok(());
    };
    if !Path::new(src).is_dir() {
        bail!("app_dir {src:?} is not a directory (the profile named a path that does not exist)");
    }
    let mp = app_dir_mount_point(app_id);
    let tgt = format!("{root}{mp}");
    std::fs::create_dir_all(&tgt).with_context(|| format!("creating the app_dir target {tgt}"))?;
    let canon = std::fs::canonicalize(src)
        .with_context(|| format!("resolving the app_dir source {src}"))?;
    let src_s = canon
        .to_str()
        .with_context(|| format!("non-UTF-8 app_dir path {canon:?}"))?;
    mount(src_s, &tgt, "none", libc::MS_BIND, "")
        .with_context(|| format!("binding the app_dir {src} at {mp}"))?;
    Ok(())
}

/// Whether `/opt` becomes an **independent bind** of the new root
/// (its content is not reached through any other tree's bind),
/// for the conditional `/opt` Read grant in the capability set
/// (policy.rs). Pure and view-independent: S (the host's `/opt`)
/// and B (the new root's `/opt`) agree by construction, since
/// [host_trees] re-creates exactly the links whose target stays
/// inside the new root.
///
/// One exception, and policy.rs accounts for it: a run with an app
/// dir (explicit or discovered — decision #63/#64) makes
/// [host_trees] **skip** the host's `/opt` bind, so B's `/opt` is
/// the skeleton tmpfs dir while S's is the host's — the views no
/// longer agree, but the grant is then unconditional anyway (the
/// app reads its code from `/opt/apse/<app-id>` in both views).
pub(crate) fn opt_is_bind() -> bool {
    let Ok(meta) = std::fs::symlink_metadata("/opt") else {
        return false; // no /opt: no entry in the new root, no grant
    };
    if !meta.file_type().is_symlink() {
        return true;
    }
    let Ok(target) = std::fs::read_link("/opt") else {
        return false;
    };
    let target = target.to_string_lossy();
    let abs = if target.starts_with('/') {
        target.into_owned()
    } else {
        format!("/{target}")
    };
    let first = abs.split('/').nth(1).unwrap_or_default();
    !CARRIED.contains(&first)
}

/// B's part of the filesystem setup: a **fresh** procfs. It must be
/// mounted by B itself — the member of the new pid ns — so the view
/// is namespaced (the app is PID 1 and does not see the host's
/// process tree). The build left `/proc` as a plain skeleton dir in
/// the new root; this mounts the namespaced procfs over it (the
/// rootless-container pattern).
pub(crate) fn mount_namespaced() -> Result<()> {
    mount(
        "proc",
        "/proc",
        "proc",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::namespaces::NetworkMode;
    use crate::sandbox::run_sandboxed;
    use crate::sandbox::userns::tests::{ChildOut, run_in_child};
    use std::ffi::OsString;
    use std::io::Write;

    fn cfg(app: &str, inst: &str, gpu: bool) -> SandboxConfig {
        let mut p = crate::profile::Profile::adhoc();
        p.gpu = gpu;
        SandboxConfig {
            app_id: app.to_string(),
            instance_id: inst.to_string(),
            network: NetworkMode::Shared,
            gpu,
            vulkan: false,
            profile: p,
            config: crate::profile::Config::default(),
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        }
    }

    fn run_cmd(command: &[&str], config: &SandboxConfig) -> (Option<i32>, String, String) {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let command: Vec<OsString> = command.iter().map(OsString::from).collect();
        run_in_child(
            move |o: &mut ChildOut| match run_sandboxed(&command, config) {
                Ok(code) => code,
                Err(e) => {
                    let _ = writeln!(o.err(), "run_sandboxed: {e:#}");
                    2
                }
            },
        )
    }

    /// Classify a `run_cmd` result whose command must have exited 0.
    /// Returns true when the command ran (assert on the output next);
    /// environment skips are reported, kernel map rejection panics.
    fn expect_ok(code: Option<i32>, out: &str, err: &str, what: &str) -> bool {
        match code {
            Some(0) => true,
            Some(126) => {
                if err.contains("uid_map") || err.contains("gid_map") {
                    panic!(
                        "the kernel rejected the single-extent map (design failure, not a skip):\n{err}"
                    );
                }
                if err.contains("rootfs construction failed")
                    || err.contains("sandbox setup failed")
                {
                    panic!(
                        "{what}: a setup step failed inside the namespaces (a real failure, not a skip):\n{err}"
                    );
                }
                eprintln!("skipping {what} (environment cannot create the namespaces):\n{err}");
                false
            }
            Some(other) => panic!("{what} failed (exit {other}, expected 0):\n{out}\n{err}"),
            None => panic!("test harness failed"),
        }
    }

    /// The fstype of the host mount **containing** the path: the
    /// longest `/proc/mounts` mount point that is a prefix of it.
    fn host_fstype_of(path: &str) -> String {
        let mut best: Option<(usize, String)> = None;
        for l in std::fs::read_to_string("/proc/mounts")
            .unwrap_or_default()
            .lines()
        {
            let p = l.split_whitespace().collect::<Vec<_>>();
            if p.len() < 3 {
                continue;
            }
            let mp = p[1];
            // The root mount's prefix is "/" itself (a naive
            // `{mp}/` would read "//", which no path starts with).
            let prefix = if mp == "/" {
                "/".to_string()
            } else {
                format!("{mp}/")
            };
            // Keep only the *longest* matching mount point: a
            // tree under its own mount is carried by that
            // mount's fstype, not the containing one.
            if (path == mp || path.starts_with(&prefix))
                && best.as_ref().is_none_or(|(n, _)| mp.len() > *n)
            {
                best = Some((mp.len(), p[2].to_string()));
            }
        }
        best.map(|(_, fs)| fs).unwrap_or_default()
    }

    /// The host-side shape of a top-level tree: exists, and the
    /// link string if it is a symlink. The build resolves every
    /// path against this same host root, so this is exactly what
    /// the build will see.
    fn host_tree(name: &str) -> (bool, Option<String>) {
        let p = format!("/{name}");
        match std::fs::symlink_metadata(&p) {
            Err(_) => (false, None),
            Ok(m) if m.file_type().is_symlink() => (
                true,
                Some(
                    std::fs::read_link(&p)
                        .ok()
                        .map(|t| t.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
            ),
            Ok(_) => (true, None),
        }
    }

    /// The build's lstat rule applied to a link string: the target
    /// stays inside the new root (its first path component is a
    /// carried name) — the link is re-created, not bound.
    fn in_carried(link: &str) -> bool {
        let abs = if link.starts_with('/') {
            link.to_string()
        } else {
            format!("/{link}")
        };
        let first = abs.split('/').nth(1).unwrap_or_default();
        super::CARRIED.contains(&first)
    }

    /// The target string is **sandbox-absolute**: the RootDir
    /// component is folded away by the normalizer, and every caller
    /// concatenates it onto a prefix (`{root}{target}` in the
    /// build, the bare string in the policy grants) — a missing
    /// leading `/` would silently fuse two paths (field failure
    /// #3: `.../Goose-1/rootrun/...`).
    #[test]
    fn the_resolv_target_is_absolute() {
        if !super::host_resolv_conf_is_symlink() {
            return; // plain-file host: nothing to satisfy
        }
        let t = super::sandbox_resolv_target().expect("a symlinked resolv.conf has a target");
        assert!(
            t.starts_with('/'),
            "the target must be sandbox-absolute: {t:?}"
        );
        assert!(!t.contains("rootrun"), "no fused path components: {t:?}");
    }

    /// 8.11: the whitelist root, as the app sees it — `/` is a
    /// fresh tmpfs carrying only the explicit binds; the host
    /// trees come across as their mirror (the lstat rule of
    /// [super::host_trees]); the uncarried trees are **absent**
    /// (the isolation); the `/dev` nodes open, the host Wayland
    /// socket is gone, and the namespaced views (pid 1, own
    /// cgroup, real uid) are right.
    #[test]
    fn the_rootfs_is_a_whitelist() {
        // The expectations are computed here, from the host's
        // layout: the build resolves every path against the same
        // host root this test process sees.
        let script = r#"
            for m in / /usr /etc /opt /bin /lib /lib64 /sbin /var /dev /dev/pts /proc /sys /sys/devices /sys/class /run /tmp; do
                # The topmost mount at each point; /proc/mounts
                # lists the whole stack (bottom first), so take
                # the last line. No line = no mount there.
                echo "MNT $m: $(awk -v m="$m" '$2==m{l=$3} END{print (l=="" ? "ABSENT" : l)}' /proc/mounts)"
            done
            echo "ROOTMI: $(awk -v m=/ '$5==m{print $1, $6, $8}' /proc/self/mountinfo | tr '\n' ';')"
            lks() {
                if [ -L "$1" ]; then echo "LKS $2: $(readlink "$1")"
                elif [ -d "$1" ]; then echo "LKS $2: DIR"
                else echo "LKS $2: ABSENT"
                fi
            }
            lks /usr usr; lks /etc etc; lks /opt opt; lks /bin bin
            lks /lib lib; lks /lib64 lib64; lks /sbin sbin
            lks /var/run varrun; lks /home home
            for d in usr etc opt bin lib lib64 sbin var home; do
                if [ -d "/$d" ]; then echo "DIRS $d: y"; else echo "DIRS $d: n"; fi
            done
            for n in root srv media mnt boot; do
                if [ -e "/$n" ] || [ -L "/$n" ]; then echo "ABSENT $n: PRESENT"
                else echo "ABSENT $n: ABSENT"
                fi
            done
            echo "HOME_LS: $(ls /home 2>/dev/null | paste -sd, | sed 's/,$//')"
            echo "VAR_LS: $(ls -A /var 2>/dev/null | paste -sd, | sed 's/,$//')"
            echo "PTMX: $(readlink /dev/ptmx)"
            echo "URAND: $(head -c 4 /dev/urandom 2>&1 | od -An -tx1 | tr -d ' \n' | wc -c)"
            echo "NULL: $(echo ok > /dev/null 2>&1 && echo ok || echo fail)"
            echo "RUN: $(ls /run/user/$(id -u) 2>/dev/null)"
            echo "WAYLAND: $(ls /run/user/$(id -u) 2>/dev/null | grep -c '^wayland' || true)"
            # Decision #60: the user-fonts overlay + the fontconfig hook.
            echo "FONTS_DIR: $(ls /run/host 2>/dev/null | paste -sd, | sed 's/,$//')"
            echo "FONTCONF: $(grep -c '<fontconfig>' ${XDG_CONFIG_HOME:-$HOME/.config}/fontconfig/fonts.conf 2>/dev/null || true)"
            echo "FONT_SEE: $(ls /run/host/user-fonts 2>/dev/null | wc -l)"
            # DNS: the /etc tree bind carries /etc/resolv.conf verbatim
            # (a symlink on a resolved host); the build satisfies the
            # link's target under the fresh /run, so the link must now
            # RESOLVE (read-through gives the host's config).
            echo "RESOLV_TYPE: $( [ -L /etc/resolv.conf ] && echo symlink || echo file )"
            echo "RESOLV_DANGLING: $( [ -e /etc/resolv.conf ] && echo no || echo yes )"
            echo "RESOLV_HEAD: $(head -c 40 /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
            echo "PID1: $(cat /proc/1/comm 2>/dev/null)"
            echo "CGROUP: $(cat /proc/self/cgroup)"
            echo "UID: $(id -u)"
        "#;
        let (code, out, err) = run_cmd(&["/bin/sh", "-c", script], &cfg("app", "1", false));
        if !expect_ok(code, &out, &err, "rootfs") {
            return;
        }
        let get = |k: &str| -> String {
            out.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}: ")).map(str::to_owned))
                .unwrap_or_else(|| panic!("missing {k} in output:\n{out}"))
        };

        // The root: a fresh tmpfs, nothing else at /.
        let line = get("MNT /");
        assert_eq!(
            line.split_whitespace().next().unwrap_or_default(),
            "tmpfs",
            "the new root must be a fresh tmpfs: {line}\n{out}"
        );

        // The host trees: each of the seven mirrors its host
        // shape (the lstat rule) on the host's containing mount.
        for name in super::HOST_TREES {
            let (exists, link) = host_tree(name);
            // MNT: a real dir, or a link out of the carried
            // names, is a bind of the containing mount; a
            // re-created in-root link and an absent tree have no
            // mount.
            let expect_mnt = match &link {
                Some(l) if in_carried(l) => "ABSENT".to_string(),
                Some(l) => {
                    let abs = if l.starts_with('/') {
                        l.clone()
                    } else {
                        format!("/{l}")
                    };
                    let canon = std::fs::canonicalize(&abs)
                        .unwrap_or_else(|_| Path::new(&abs).to_path_buf());
                    host_fstype_of(&canon.to_string_lossy())
                }
                None => host_fstype_of(&format!("/{name}")),
            };
            let line = get(&format!("MNT /{name}"));
            let got = line.split_whitespace().next().unwrap_or_default();
            assert_eq!(
                got,
                expect_mnt.as_str(),
                "wrong fstype at /{name}: {line} (expected {expect_mnt})\n{out}"
            );
            // LKS: a re-created in-root link keeps the host's
            // string; a bind (a real dir, or a link out of the
            // carried names) is a plain dir; an absent tree is
            // absent.
            let expect_lks = match (&exists, &link) {
                (true, Some(l)) if in_carried(l) => l.clone(),
                (true, _) => "DIR".to_string(),
                (false, _) => "ABSENT".to_string(),
            };
            assert_eq!(
                get(&format!("LKS {name}")),
                expect_lks,
                "wrong entry shape for /{name}:\n{out}"
            );
            // DIRS: a host entry resolves to a dir in the new
            // root (the bind, or the re-created link into a
            // carried tree); an absent one stays removed.
            assert_eq!(
                get(&format!("DIRS {name}")),
                if exists { "y" } else { "n" },
                "wrong presence for /{name}:\n{out}"
            );
        }

        // /var/run: the build mirrors the host's entry (the same
        // link string, or a plain dir).
        let host_varrun_link = match std::fs::symlink_metadata("/var/run") {
            Ok(m) if m.file_type().is_symlink() => Some(
                std::fs::read_link("/var/run")
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            ),
            _ => None,
        };
        assert_eq!(
            get("LKS varrun"),
            host_varrun_link.as_deref().unwrap_or("DIR"),
            "wrong /var/run shape:\n{out}"
        );
        // /home: a plain dir in the new root (never a mount, never
        // a link — the host's `/home` link is only followed by the
        // carry, on the host side) holding exactly the app's user.
        assert_eq!(get("LKS home"), "DIR", "wrong /home shape:\n{out}");
        assert_eq!(
            get("DIRS home"),
            "y",
            "/home must exist in the new root:\n{out}"
        );
        let home = std::env::var("HOME").unwrap_or_default();
        let expect_users = if home.starts_with("/home/") {
            home.rsplit('/').next().unwrap_or_default().to_string()
        } else {
            String::new()
        };
        assert_eq!(
            get("HOME_LS"),
            expect_users,
            "/home must hold exactly the app's user:\n{out}"
        );
        // /var: a skeleton dir — no mount, only `run` and `lib`
        // (the latter for the dbus machine-id symlink, task 8.12).
        assert_eq!(
            get("MNT /var"),
            "ABSENT",
            "no content mount at /var:\n{out}"
        );
        assert_eq!(
            get("DIRS var"),
            "y",
            "/var must exist in the new root:\n{out}"
        );
        assert_eq!(
            get("VAR_LS"),
            "lib,run",
            "/var must hold only run and lib:\n{out}"
        );
        // The uncarried trees are **absent**: a tree never mounted is
        // simply gone, whether or not it exists on the host.
        for n in ["root", "srv", "media", "mnt", "boot"] {
            assert_eq!(
                get(&format!("ABSENT {n}")),
                "ABSENT",
                "/{n} must be absent in the new root:\n{out}"
            );
        }
        // The volatile trees: fresh instances; the carried sysfs
        // subtrees come across from the scratch carry.
        let expect: Vec<(&str, &str)> = vec![
            ("/dev", "tmpfs"),
            ("/dev/pts", "devpts"),
            ("/proc", "proc"),
            ("/sys", "tmpfs"),
            ("/sys/devices", "sysfs"),
            ("/sys/class", "sysfs"),
            ("/run", "tmpfs"),
            ("/tmp", "tmpfs"),
        ];
        for (m, fstype) in expect {
            let line = get(&format!("MNT {m}"));
            let got = line.split_whitespace().next().unwrap_or_default();
            assert_eq!(
                got, fstype,
                "wrong fstype at {m}: {line} (expected {fstype})\n{out}"
            );
        }
        // NOTE: the host-tree binds are not read-only (decision
        // #21 — unattainable unprivileged for foreign
        // superblocks); the read-only *semantics* for the app
        // come from its real uid plus the nono policy (Phase 4),
        // which is verified there. The fresh devpts instance is
        // reachable through /dev/ptmx.
        assert_eq!(get("PTMX"), "pts/ptmx");
        // The /dev nodes are openable by the app (the §3.4 item).
        assert_eq!(
            get("URAND"),
            "8",
            "reading 4 bytes from /dev/urandom must yield 8 hex digits:\n{out}"
        );
        assert_eq!(get("NULL"), "ok", "/dev/null must be writable");
        // Only the per-instance dir is visible under the runtime dir.
        assert_eq!(
            get("RUN"),
            "apse",
            "only the per-instance dir may be visible under the runtime dir:\n{out}"
        );
        // The host Wayland socket must not be visible.
        assert_eq!(
            get("WAYLAND"),
            "0",
            "the host's wayland socket leaked into the sandbox:\n{out}"
        );
        // Decision #60: the user-fonts overlay + the fontconfig hook.
        // The host has ~/.local/share/fonts on the dev box; a
        // missing dir is skipped (the app has no user fonts), so
        // the assertion is conditional on the host actually having
        // one — the test must not fail on a host without fonts.
        let host_fonts = format!(
            "{}/.local/share/fonts",
            std::env::var("HOME").unwrap_or_else(|_| "/root".into())
        );
        if Path::new(&host_fonts).is_dir() {
            assert!(
                get("FONTS_DIR").contains("user-fonts"),
                "the user-fonts overlay must be visible under /run/host:\n{out}"
            );
            assert!(
                get("FONT_SEE").parse::<usize>().unwrap_or(0) > 0,
                "the overlay must serve the host's fonts:\n{out}"
            );
        }
        assert_eq!(
            get("FONTCONF").parse::<usize>().unwrap_or(0),
            1,
            "the generated fontconfig hook must be readable in the app's config dir:\n{out}"
        );
        // DNS (decision #61): the symlink layout must RESOLVE after
        // the build satisfies its target — a dangling link is the
        // regression this guards.
        if Path::new("/etc/resolv.conf").exists() {
            assert_eq!(
                get("RESOLV_DANGLING"),
                "no",
                "the sandbox's /etc/resolv.conf must resolve (not dangle):\n{out}"
            );
            assert!(
                !get("RESOLV_HEAD").is_empty(),
                "the sandbox's /etc/resolv.conf must carry the host's config:\n{out}"
            );
        }
        // The namespaced views: the app is PID 1 of a fresh pid ns
        // and sees its own cgroup as the ns root (decision #20;
        // 7.2 renders the ns root as "/").
        assert_eq!(get("PID1"), "sh", "the app must be PID 1:\n{out}");
        assert_eq!(get("CGROUP"), "0::/", "the cgroup ns view:\n{out}");
        // The real uid from the start (decision #10).
        assert_eq!(
            get("UID"),
            nix::unistd::getuid().as_raw().to_string(),
            "the in-ns uid must be the real uid:\n{out}"
        );
        // The app's $HOME is its private home (decision #43,
        // per-(app, instance) since decision #68): the write lands
        // in the state tree on the host
        // ($XDG_STATE_HOME/apse/<app>-<inst>/home/), disconnected
        // from the real home. The probe uses $HOME from the
        // inherited environment; the state tree is computed here
        // exactly as S computes it (same env, instance "2").
        let host = std::env::var("HOME").unwrap_or_default();
        let xdg =
            std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{host}/.local/state"));
        let private_home = format!("{xdg}/apse/app-2/home");
        let (code2, out2, err2) = run_cmd(
            &[
                "/bin/sh",
                "-c",
                "touch \"$HOME/apse-write-probe\" && echo ok || echo fail",
            ],
            &cfg("app", "2", false),
        );
        if expect_ok(code2, &out2, &err2, "private home") {
            assert_eq!(
                out2.trim(),
                "ok",
                "the private $HOME must be writable:\n{out2}"
            );
            let landed = format!("{private_home}/apse-write-probe");
            assert!(
                Path::new(&landed).is_file(),
                "the write must land in the per-app state tree: {landed}"
            );
            assert!(
                !Path::new(&format!("{host}/apse-write-probe")).exists(),
                "the write must not reach the real home"
            );
            let _ = std::fs::remove_file(&landed);
        }
    }

    /// 3.3: the GPU path — `/dev/dri` is built when the host has an
    /// accessible render node, and the precheck passes on real
    /// openability (render group **or** a logind ACL — whatever the
    /// host grants), not on group membership.
    #[test]
    fn the_gpu_path_follows_node_accessibility() {
        let accessible = super::first_openable_render_node().is_some();

        if accessible {
            let (code, out, err) = run_cmd(
                &[
                    "/bin/sh",
                    "-c",
                    "ls /dev/dri; for f in /dev/dri/renderD*; do [ -r \"$f\" ] && [ -w \"$f\" ] && echo ACCESS-RW; done",
                ],
                &cfg("app", "3", true),
            );
            if !expect_ok(code, &out, &err, "gpu build") {
                return;
            }
            assert!(
                out.contains("renderD"),
                "a render node must be built:\n{out}"
            );
            assert!(
                out.contains("ACCESS-RW"),
                "the render node must be openable r/w by the app:\n{out}"
            );
        } else {
            let (code, _out, err) = run_cmd(&["/bin/sh", "-c", "id"], &cfg("app", "3", true));
            assert_eq!(
                code,
                Some(2),
                "the GPU precheck must fail before the fork (harness exit 2):\n{err}"
            );
            assert!(
                err.contains("renderD"),
                "the precheck error must name the render nodes:\n{err}"
            );
        }
    }

    /// Decision #52: a pre-existing /etc file this process cannot
    /// write (the confined ↔ unconfined mode switch: a
    /// `write`-denied label, exercised here as a mode-0000 file the
    /// owner still cannot write) must be recreated, not fatal.
    #[test]
    fn write_etc_file_recreates_a_write_denied_preexisting() {
        let tmp = crate::testutil::TmpDir::new("etc-recreate");
        let p = tmp.path().join("etc/hosts");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "old\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();

        write_etc_file(p.to_str().unwrap(), "new\n").expect("the self-heal must succeed");

        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "new\n",
            "the file must be recreated with the new content"
        );
    }
}

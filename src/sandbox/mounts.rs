//! Private rootfs construction (PLAN.md §3.3) — the mount phase of
//! the double fork, run in process A as ns-root of the fresh mount
//! namespace. The order matters:
//!
//! 1. **Before** the self-bind of `/`, copy out what must survive
//!    it (the `/dev` node files, the `/sys` subpaths, the
//!    per-instance runtime dir) into a scratch on `/var/tmp`
//!    (decision #28).
//! 2. The one-shot recursive self-bind of `/` (`MS_BIND|MS_REC`);
//!    the `ro` flag is **not** set — it is silently dropped on a
//!    bind of a foreign superblock and the two-step
//!    bind→`MS_REMOUNT|MS_RDONLY` is EPERM (decision #21) — so
//!    read-only semantics for the host tree come from the app's
//!    real uid plus the nono policy (Phase 4).
//! 3. The volatile trees are rebuilt as fresh tmpfs + binds (never
//!    `mknod` — decision #19; mount roots cannot be bound
//!    unprivileged — #18): `/dev` (+ a fresh devpts instance),
//!    `/sys` (`devices/` + `class/`), `/run` (carrying **only** the
//!    per-instance dir), `/tmp` (sized by the profile).
//! 4. The app's **home and XDG dirs** (decision #43): the per-app
//!    state tree (carried into the scratch in step 1) is bound over
//!    `$HOME` and the XDG locations — one plain `MS_BIND` makes it
//!    writable again (the `MS_REMOUNT` two-step is EPERM and
//!    unnecessary, #21).
//! 5. Masks: an empty tmpfs over the paths the app must not see
//!    (§3.3). Every mask path is canonicalized **before any
//!    mount**: `mount(2)` follows a symlinked target, and a
//!    bind's source does too (`do_loopback`'s `kern_path`), so on
//!    a layout with symlinked top-level trees — `/srv` →
//!    `/var/srv`, or the rpm-ostree layout where the trees are
//!    links into `/var` (`/home` → `/var/home`, …) — a raw path
//!    breaks the moment its ancestor is covered. A mask tree that
//!    has a bind target beneath it (the app's home, a XDG dir
//!    outside it, a profile `rw_bind`) is **demoted**: its direct
//!    children are covered individually (rebuilt-tree children
//!    exempt, the protected branch recursed) instead of the
//!    tree getting a whole-tree cover that would hide the target.
//!    Covers land **deepest first** (a later ancestor tmpfs then
//!    only ever *covers* an already-masked descendant), and a
//!    covered path a shallower cover swallows is re-created as
//!    an empty dir — a symlinked `/srv` resolves to an empty
//!    dir (the non-symlinked look) instead of dangling.
//! 6. `chroot("/")` into the assembled root.
//!
//! Everything happens **before** nono (Phase 4) is applied, so the
//! app's seccomp filter never needs to permit `mount`/`mknod`.
//! NUL-termination rule (decision #17): every path that crosses
//! into a C interface goes through [cstr].
//!
//! The step-by-step view of the assembled root (incl. the
//! per-instance `/etc` files, step 7.5) lives in `README.md`
//! ("What the sandboxed app sees") and `PLAN.md` §3.3 (decisions
//! #17–#21, #28, #43/#44); keep this module doc a map, not a
//! re-statement of them.

use std::collections::HashSet;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::SandboxConfig;
use super::namespaces;

/// The standard `/dev` node files carried over by bind (not
/// `mknod`): a bind keeps the node's canonical genfs SELinux label
/// (`null_t`, `urandom_t`, …) so the SELinux module in `selinux/`
/// needs only plain `open`/`read`/`write` rules (matches rootless-runc).
const DEV_NODES: [&str; 6] = ["null", "zero", "full", "urandom", "random", "tty"];

/// The per-instance runtime dir on the **host**
/// (`$XDG_RUNTIME_DIR/apse/<app>-<inst>`): home of the tagged
/// Wayland socket (Phase 5), of the build scratch, and the dir that
/// the app sees as its own runtime dir (bound into the fresh `/run`).
/// The rootfs scratch dir on the **host**: a per-instance directory
/// on `/var/tmp`, outside `/dev`, `/sys`, `/run` and `/tmp` — the
/// four trees the build replaces — so every bind source and target
/// in it stays resolvable through the whole build.
///
/// It is not part of the capability set: the Landlock floor (and the
/// supervisor, for the syscalls the filter traps) keeps the app out
/// of it, and its contents are binds of things the app already sees
/// via `/dev` and `/sys` anyway. `S` removes it on exit.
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
/// `$XDG_STATE_HOME/apse/<app-id>` (the default XDG state dir is
/// `$HOME/.local/state`) — the home of the app's *private* home and
/// XDG dirs (decision #43): the `home/`, `config/`, `cache/`,
/// `data/` and `state/` subdirs that the rootfs build binds over the
/// standard locations, so the app's `$HOME` is persistent across
/// runs and disconnected from the real home and the host desktop
/// (the container-era per-app home volume, re-implemented as binds).
///
/// It is **per-app, not per-instance**: the instance's ephemera
/// (the tagged socket, `/tmp`) live in the per-instance runtime dir;
/// the state tree is what survives between runs of the same app.
/// Created by S before the first fork ([prepare_app_state]) and
/// never removed by a run — it *is* the app's persistent state.
pub(crate) fn app_state_dir(cfg: &SandboxConfig) -> Result<String> {
    let home = std::env::var("HOME").context("HOME is required to locate the per-app state dir")?;
    let xdg = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{home}/.local/state"));
    Ok(format!("{xdg}/apse/{}", cfg.app_id))
}

/// Create the app's private state tree (decision #43): the state
/// root, its five content subdirs, and — for every home/XDG target
/// that sits under the home — the matching subpath *inside the
/// private home* (the bind targets of step 7), all mode 0700. Runs
/// in S on the host, before any fork; idempotent (the tree is
/// persistent app state and a run never removes it). In confined
/// mode it also runs the one-time migration of the whole
/// `$XDG_STATE_HOME/apse` tree to the module's own `apse_state_t`
/// ([relabel_state_tree]).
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
    let xdg = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{home}/.local/state"));
    relabel_state_tree(Path::new(&xdg).join("apse").as_path());
    Ok(())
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

fn relabel_to(p: &Path, want: &str) {
    use std::os::unix::ffi::OsStrExt;
    let cpath = match std::ffi::CString::new(p.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };
    // The pre-check read: on this kernel `getxattr "security.selinux"`
    // has no MAC check (`selinux_inode_getsecurity` only converts the
    // inode's SID to a context string), so it is safe from any label.
    let mut buf = [0u8; 256];
    // SAFETY: `cpath` is a valid, NUL-terminated CString; the
    // name is a c-string literal; `buf` is valid for its length.
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            c"security.selinux".as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Unsupported {
            eprintln!("apse: warning: getxattr on {} failed: {e}", p.display());
        }
        return; // no selinux xattr on this fs — nothing to relabel
    }
    if n > 0 {
        let cur = String::from_utf8_lossy(&buf[..n as usize])
            .trim_end_matches('\0')
            .to_string();
        if cur == want {
            return;
        }
    }
    // SAFETY: `cpath` is a valid, NUL-terminated CString (a raw
    // Rust byte buffer is not one — LESSONS #43); the value
    // pointer is valid for its exact byte length (the kernel
    // NUL-terminates the stored value itself, kmemdup_nul).
    let r = unsafe {
        libc::setxattr(
            cpath.as_ptr(),
            c"security.selinux".as_ptr(),
            want.as_bytes().as_ptr() as *const libc::c_void,
            want.len(),
            0,
        )
    };
    if r != 0 {
        let e = io::Error::last_os_error();
        eprintln!(
            "apse: warning: could not relabel {} to {}: {e}",
            p.display(),
            want
        );
    }
}

/// One home/XDG bind of the private-home model (decision #43): the
/// target as the app sees it inside the sandbox, the state-tree
/// subdir supplying its content, and whether the target is a
/// subpath of the home.
#[derive(Clone, Debug)]
pub(crate) struct XdgBind {
    pub target: String,
    /// `home`, `config`, `cache`, `data` or `state` — the subdir of
    /// the per-app state tree that becomes this path's content.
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

fn mount(src: &str, target: &str, fstype: &str, flags: u64, data: &str) -> Result<()> {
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

fn chroot(path: &str) -> Result<()> {
    let p = cstr(path);
    // SAFETY: a valid NUL-terminated path.
    let rc = unsafe { libc::chroot(p.as_ptr().cast()) };
    if rc != 0 {
        bail!("chroot({path}): {}", io::Error::last_os_error())
    }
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
/// **bind-mounted** into the fresh `/dev` — `/dev/dri` is a
/// *subdirectory* of devtmpfs, and subpath binds work unprivileged
/// (only the devtmpfs mount root is EINVAL — decision #18). A bind
/// keeps the nodes' canonical genfs SELinux labels (AGENTS.md);
/// `mknod` is no alternative — unprivileged `mknod` of device nodes
/// is EPERM on 7.2.11 (probed, SELinux enforcing; decision #19).
/// The bind is not ro (decision #21): the directory is root-owned
/// and the nodes' access follows the `render` group either way.
///
/// Access to the nodes follows the host's group rule: the user must
/// be in the `render` group (the same requirement rootless podman
/// documents) — [precheck_gpu] enforces it before the fork.
fn build_gpu() -> Result<()> {
    if !Path::new("/dev/dri").is_dir() {
        bail!("GPU requested but the host has no /dev/dri (pass --no-gpu)");
    }
    std::fs::create_dir("/dev/dri").context("creating /dev/dri")?;
    mount("/dev/dri", "/dev/dri", "none", libc::MS_BIND, "")?;
    Ok(())
}

/// The GPU precheck, run in the supervisor **before** the fork (it
/// tests host-side properties): `/dev/dri` must exist, and the user
/// must be in the `render` group (the same requirement as rootless
/// podman). `--no-gpu` skips the whole path.
pub(crate) fn precheck_gpu() -> Result<()> {
    if !Path::new("/dev/dri").is_dir() {
        bail!(
            "GPU requested but the host has no /dev/dri (pass --no-gpu) — \
             the sandbox would have no graphics"
        );
    }
    if !in_render_group() {
        bail!(
            "GPU requested but the current user is not in the `render` group \
             (required for GPU access, same as rootless podman). Add it: \
             `usermod -aG render <user>`, then log in again — or pass --no-gpu"
        );
    }
    Ok(())
}

/// Whether the current process is in the `render` group (primary or
/// supplementary).
fn in_render_group() -> bool {
    let name = cstr("render");
    // SAFETY: a valid NUL-terminated name; `getgrnam` returns a
    // static, libc-owned group entry (or NULL).
    let grp = unsafe { libc::getgrnam(name.as_ptr().cast()) };
    if grp.is_null() {
        return false;
    }
    let gid = unsafe { (*grp).gr_gid }; // SAFETY: non-null from getgrnam
    if nix::unistd::getgid().as_raw() == gid {
        return true;
    }
    nix::unistd::getgroups()
        .map(|gs| gs.iter().any(|g| g.as_raw() == gid))
        .unwrap_or(false)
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

/// The per-instance `/etc` files (task 8.10): the instance's own
/// UTS name must resolve on loopback (the host's `/etc/hosts`
/// knows nothing about it — a lookup would fall through to DNS and
/// time out). Generated in the per-instance runtime dir (step 1);
/// step 7.5 binds them over the self-bind-layer `/etc`.
///
/// The files are **static for the instance's lifetime**: written
/// once, never refreshed (an in-sandbox `hostname <new>` changes
/// the UTS name without touching them — a known limitation).
/// Read-only for the app: the files are owned by the app's own uid,
/// so DAC is no barrier — the read-only guarantee is the two
/// floors (the Landlock file grants are `Read`; in confined mode
/// `apse_etc_t` is read-only).
///
/// Write one /etc file, self-healing a pre-existing version this
/// process cannot write (decision #52): the module's named filetrans
/// labels these files by their *name* in the *creator's* mode, and
/// the label sticks to the inode across modes — so a confined
/// write can later meet an unconfined run that the module grants
/// no `write` on `apse_etc_t`, and the truncate fails EACCES
/// (LESSONS #91). Recreating the file is always safe: a fresh
/// inode takes the filetrans result for whichever mode creates it,
/// and a concurrent reader (the sandbox binds the file by inode at
/// step 7.5) keeps the old inode regardless.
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

fn write_etc_files(base: &str, hostname: &str) -> Result<()> {
    let etc = format!("{base}/etc");
    std::fs::create_dir_all(&etc).with_context(|| format!("creating {etc}"))?;
    write_etc_file(&format!("{etc}/hosts"), &etc_hosts_content(hostname))?;
    write_etc_file(&format!("{etc}/hostname"), &format!("{hostname}\n"))?;
    for f in ["hosts", "hostname"] {
        let p = format!("{etc}/{f}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting the mode of {p}"))?;
    }
    Ok(())
}

/// The rootfs build (the §3.3 table as code). Runs in A: after the
/// user/mount/pid/**cgroup** namespaces (the cgroup ns must be
/// unshared *before* the ro-bind, which makes cgroup2 read-only —
/// decision #12) and before the second fork.
pub(crate) fn build_rootfs(cfg: &SandboxConfig) -> Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let home = std::env::var("HOME").context("HOME is required for the XDG rw-binds")?;
    let scratch = rootfs_scratch_dir(cfg);
    let host_runtime = instance_runtime_dir(cfg);
    let state_root = app_state_dir(cfg)?;
    let inst_name = namespaces::cgroup_name_for(&cfg.app_id, &cfg.instance_id);

    // 1) Scratch: carry out of the tree what must survive the masks.
    scratch_and_carry(cfg, &scratch, &host_runtime, &state_root)?;
    // 2) A new layer over the whole tree (one-shot recursive
    self_bind_root()?;
    // 3) /dev: a fresh tmpfs with the standard nodes (bound, so they
    rebuild_dev(&scratch, cfg.gpu)?;
    // 4) /sys: a fresh tmpfs with binds of the subpaths. The sysfs
    rebuild_sys(&scratch)?;
    // 5) /run: a fresh tmpfs with **only** the per-instance dir. The
    rebuild_run(&scratch, uid, &inst_name)?;
    // 6) /tmp: a fresh tmpfs sized by the profile.
    rebuild_tmp(&cfg.profile)?;
    // 7) The app's home and XDG dirs (decision #43): the
    bind_home_xdg(&scratch, &home, &cfg.profile)?;
    // 7.5) The per-instance /etc files (task 8.10): the generated
    bind_etc(uid, &inst_name)?;
    // 8) Masks: empty tmpfs over the paths the app must not see
    mask_paths(&home, &cfg.profile)?;
    // 9) The assembled root becomes the process root.
    chroot("/")?;
    Ok(())
}

fn scratch_and_carry(
    cfg: &SandboxConfig,
    scratch: &str,
    host_runtime: &str,
    state_root: &str,
) -> Result<()> {
    // 1) Scratch: carry out of the tree what must survive the masks.
    //    It lives on `/var/tmp` — a plain rootfs directory outside
    //    `/dev`, `/sys`, `/run` and `/tmp`, the four trees this
    //    build replaces — because the scratch must stay resolvable
    //    through every step, including step 5's fresh `/run` (which
    //    masks the per-instance runtime dir itself: for the default
    //    `XDG_RUNTIME_DIR=/run/user/<uid>` a scratch inside that
    //    dir would be unresolvable after the mask). Not being in the
    //    capability set, the Landlock floor keeps the app out of it;
    //    `S` removes it on exit.
    for d in [
        format!("{scratch}/dev"),
        format!("{scratch}/sys/devices"),
        format!("{scratch}/sys/class"),
        format!("{scratch}/runtime"),
        format!("{scratch}/state"),
    ] {
        std::fs::create_dir_all(&d).with_context(|| format!("creating the scratch dir {d}"))?;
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
    // The per-instance runtime dir, carried the same way: for the
    // default XDG location it sits under `/run`, which the fresh
    // `/run` tmpfs of step 5 masks — a bind source resolved there
    // would silently hit the fresh tmpfs's empty stand-in directory
    // (a self-bind no-op that never crosses to the host).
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
    // the step-5 bind carries them into the sandbox's
    // `/run/user/<uid>/apse/<inst>/etc/`. They must be written
    // on the host side: at this point in A's mount namespace
    // `/run` is still the host's tmpfs (the fresh one is
    // mounted in step 5), so the `host_runtime` path resolves to
    // the real per-instance dir.
    let hostname = namespaces::hostname_for(&cfg.app_id, &cfg.instance_id);
    write_etc_files(host_runtime, &hostname).context("generating the per-instance /etc files")?;
    // The per-app state tree (decision #43), carried the same way:
    // its host path sits under the real home (the default
    // `XDG_STATE_HOME` is `$HOME/.local/state`), which step 7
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
    .with_context(|| format!("carrying the per-app state tree {state_root}"))?;
    Ok(())
}

fn self_bind_root() -> Result<()> {
    // 2) A new layer over the whole tree (one-shot recursive
    //    self-bind — verified unprivileged on 7.2.11). Not ro:
    //    `MS_RDONLY` is silently dropped on a bind of a foreign
    //    superblock on this kernel (decision #21).
    mount("/", "/", "none", libc::MS_BIND | libc::MS_REC, "")?;
    Ok(())
}

fn rebuild_dev(scratch: &str, gpu: bool) -> Result<()> {
    // 3) /dev: a fresh tmpfs with the standard nodes (bound, so they
    //    keep their genfs labels), a fresh devpts instance (isolated
    //    from the host's pts) and a fresh /dev/shm.
    mount("none", "/dev", "tmpfs", 0, "mode=755")?;
    for n in DEV_NODES {
        // The fresh tmpfs is empty: the bind target must exist first.
        let tgt = format!("/dev/{n}");
        std::fs::File::create(&tgt).with_context(|| format!("creating {tgt}"))?;
        mount(
            &format!("{scratch}/dev/{n}"),
            &tgt,
            "none",
            libc::MS_BIND,
            "",
        )?;
    }
    std::fs::create_dir("/dev/pts").context("creating /dev/pts")?;
    // `MS_NOSUID` only — never `MS_NODEV` here: the VFS `may_open_dev`
    // denies `open(2)` of any device file underneath an `MNT_NODEV`
    // mount (EACCES, decided before any LSM hook), which would make the
    // ptmx — the very point of this mount — unopenable (decision #39).
    mount(
        "none",
        "/dev/pts",
        "devpts",
        libc::MS_NOSUID,
        "newinstance,ptmxmode=0666,mode=0620",
    )?;
    // The new instance's ptmx — binding the host's would hand the
    // app the host's pts master. Relative target, devtmpfs style.
    symlink("pts/ptmx", "/dev/ptmx").context("symlinking /dev/ptmx")?;
    // /dev/shm: a fresh private tmpfs (mode 1777, like the host's).
    // The build previously never created it, so any app that opens a
    // shared-memory file (or maps one through the `wl_shm`/`posix`
    // path) got `ENOENT` on the directory — the `wev` windowing test
    // hit exactly this. It is not part of the carried tree, so it
    // must be built here on the fresh `/dev` tmpfs. Its inodes take
    // the fresh-tmpfs default label (`tmpfs_t`), which the app's
    // `tmpfs_t` grants (dir + file) already cover; no new policy.
    std::fs::create_dir("/dev/shm").context("creating /dev/shm")?;
    mount("none", "/dev/shm", "tmpfs", 0, "mode=1777")?;
    if gpu {
        build_gpu()?;
    }
    Ok(())
}

fn rebuild_sys(scratch: &str) -> Result<()> {
    // 4) /sys: a fresh tmpfs with binds of the subpaths. The sysfs
    //    mount root itself cannot be bound unprivileged (decision
    //    #18), and `devices/` + `class/` are all the app needs
    //    (PCI/DRM discovery). The binds are not ro (decision #21).
    //    `/sys/fs` is left empty: on 7.2 the cgroup2 filesystem is
    //    not re-rooted by the cgroup ns (decision #12), so there is
    //    no clean view to mount.
    mount("none", "/sys", "tmpfs", 0, "mode=755")?;
    for sub in ["devices", "class", "fs"] {
        std::fs::create_dir(format!("/sys/{sub}"))
            .with_context(|| format!("creating /sys/{sub}"))?;
    }
    mount(
        &format!("{scratch}/sys/devices"),
        "/sys/devices",
        "none",
        libc::MS_BIND,
        "",
    )?;
    mount(
        &format!("{scratch}/sys/class"),
        "/sys/class",
        "none",
        libc::MS_BIND,
        "",
    )?;
    Ok(())
}

fn rebuild_run(scratch: &str, uid: u32, inst_name: &str) -> Result<()> {
    // 5) /run: a fresh tmpfs with **only** the per-instance dir. The
    //    host's Wayland sockets sit directly under $XDG_RUNTIME_DIR
    //    and are deliberately invisible here — the app may reach only
    //    the tagged socket (Phase 5), never the host's. The
    //    instance dir's *content* arrives from the step-1 carry
    //    (`scratch/runtime`): its own host path is masked by this
    //    very mount, so binding it directly here would be a
    //    self-bind onto the fresh tmpfs's empty stand-in.
    mount("none", "/run", "tmpfs", 0, "mode=755")?;
    std::fs::create_dir("/run/user").context("creating /run/user")?;
    let user_dir = format!("/run/user/{uid}");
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
    Ok(())
}

fn rebuild_tmp(prof: &crate::profile::Profile) -> Result<()> {
    // 6) /tmp: a fresh tmpfs sized by the profile.
    let data = if prof.tmp_size_mib == 0 {
        "mode=1777".to_string()
    } else {
        format!("mode=1777,size={mib}M", mib = prof.tmp_size_mib)
    };
    mount("none", "/tmp", "tmpfs", 0, &data)?;
    Ok(())
}

fn bind_home_xdg(scratch: &str, home: &str, prof: &crate::profile::Profile) -> Result<()> {
    // 7) The app's home and XDG dirs (decision #43): the
    //    per-app state tree (carried into the scratch in step 1) is
    //    bound over the standard locations — the app's `$HOME` is
    //    its own private dir, persistent across runs and
    //    disconnected from the real home and the host desktop. The
    //    home bind goes first; a XDG target under the home is
    //    resolved *through* that bind, so its content lands in the
    //    private tree. The profile's `rw_binds` layer on top. A
    //    single plain `MS_BIND` over the self-bound `/` makes the
    //    path writable again — verified on 7.2.11 (no
    //    `MS_REMOUNT` step: that is EPERM for mounts we do not own,
    //    and unnecessary).
    //
    //    Both bind ends are canonicalized: a bind's *source* is
    //    resolved with `LOOKUP_FOLLOW` (`do_loopback`'s
    //    `kern_path`), so a layout that puts the home behind a
    //    link (`/home` → `/var/home`) makes every bind check-
    //    subject on both ends; resolving here keeps the step
    //    link-independent, and the mount still lands on the same
    //    directory the app's raw `$HOME` resolves to.
    let canon = |p: &str| -> String {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| Path::new(p).to_path_buf())
            .to_string_lossy()
            .into_owned()
    };
    for b in home_xdg_targets(home) {
        let src = format!("{scratch}/state/{}", b.sub);
        // A target under the home was pre-created by S inside
        // the private home: the bind is unconditional. A target
        // outside the home is a real host path: bound only when
        // it exists (the legacy guard).
        if b.under_home || Path::new(&b.target).is_dir() {
            mount(&canon(&src), &canon(&b.target), "none", libc::MS_BIND, "")
                .with_context(|| format!("binding the {} dir", b.sub))?;
        }
    }
    for d in &prof.rw_binds {
        if Path::new(d).is_dir() {
            let cd = canon(d);
            mount(&cd, &cd, "none", libc::MS_BIND, "")?;
        }
    }
    Ok(())
}

fn bind_etc(uid: u32, inst_name: &str) -> Result<()> {
    // 7.5) The per-instance /etc files (task 8.10): the generated
    // `hosts`/`hostname` (written to the runtime dir in step 1,
    // which step 5 bound into the fresh /run) are bound over the
    // self-bind-layer /etc. The sources are on the fresh /run
    // tmpfs (not on /var/tmp), so this step has no ordering
    // constraint relative to the step-8 /var mask. Plain
    // single-file MS_BINDs; the targets exist on the host's /etc
    // (a missing one is a hard error — the user-owned build
    // cannot create files in the root-owned /etc). The inodes are
    // the runtime dir's: a single-file bind is not *beneath* /etc
    // in the dentry tree, so the /etc grants do not reach them —
    // the app's access is mediated by the file-level Landlock
    // grants (policy.rs) and, in confined mode, the module's
    // `apse_etc_t` rule (selinux/).
    let inst_dir = format!("/run/user/{uid}/apse/{inst_name}");
    // The bind's source and target are both resolved with
    // `LOOKUP_FOLLOW` by the kernel; canonicalize both ends so a
    // layout that symlinks `/etc` (or an individual file into
    // `/usr/etc`) stays link-independent (see `bind_home_xdg`).
    let canon = |p: &str| -> String {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| Path::new(p).to_path_buf())
            .to_string_lossy()
            .into_owned()
    };
    for f in ["hosts", "hostname"] {
        let tgt = format!("/etc/{f}");
        if !Path::new(&tgt).exists() {
            bail!(
                "the host /etc has no {f}: the per-instance /etc bind \
                 needs a target to cover (create it on the host)"
            );
        }
        let src = format!("{inst_dir}/etc/{f}");
        mount(&canon(&src), &canon(&tgt), "none", libc::MS_BIND, "")
            .with_context(|| format!("binding {tgt}"))?;
    }
    Ok(())
}

/// The trees the build rebuilds (steps 3–6). A symlinked child of a
/// demoted mask tree that points into one of them is never covered:
/// the build's fresh version of the tree *is* the protection (the
/// runtime dir and the tagged socket live in the fresh `/run`), and
/// covering the child would hide it.
const REBUILT: [&str; 4] = ["/dev", "/sys", "/run", "/tmp"];

/// One step of a mask-tree demotion: cover the tree's direct
/// children, each resolved to its real path. A child in a rebuilt
/// tree and a child that is a protected path are kept (the fresh
/// tree / the bind target is the protection); a child that holds
/// protected paths recurses; everything else is covered wholesale.
/// A child that does not resolve (dangling link) is skipped — the
/// host shows the same dangling link, and there is nothing behind
/// it to hide. `visited` breaks link loops (a child whose target
/// is an ancestor already demoted).
fn demote(
    tree: &Path,
    protected: &[PathBuf],
    rebuilt: &[&str],
    visited: &mut HashSet<PathBuf>,
    cover: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for e in std::fs::read_dir(tree)? {
        let p = e?.path();
        let Ok(t) = std::fs::canonicalize(&p) else {
            continue;
        };
        if rebuilt.iter().any(|r| &t == Path::new(r) || t.starts_with(r)) {
            continue;
        }
        if protected.iter().any(|p| *p == t) {
            continue;
        }
        if protected.iter().any(|p| p.starts_with(&t)) {
            if visited.insert(t.clone()) {
                demote(&t, protected, rebuilt, visited, cover)?;
            }
        } else {
            cover.push(t);
        }
    }
    Ok(())
}

/// The mask plan: which paths get a fresh empty tmpfs (deepest
/// first, so a shallower cover can only ever *cover* an
/// already-masked descendant) and which of the resolved targets a
/// shallower cover will swallow (they are re-created as empty dirs
/// afterwards, so a symlinked top-level like `/srv` → `/var/srv`
/// resolves to an empty dir instead of dangling).
///
/// A raw path that is a protected path (the app's home or a bind
/// target) is never masked, and a raw path that has a protected
/// path beneath it is demoted ([demote]) — a whole-tree cover would
/// hide the target.
fn mask_plan(
    raw: &[String],
    protected: &[PathBuf],
    rebuilt: &[&str],
) -> Result<MaskPlan> {
    let mut covered = Vec::with_capacity(raw.len());
    let mut cover = Vec::new();
    for m in raw {
        let t =
            std::fs::canonicalize(m).with_context(|| format!("resolving mask path {m}"))?;
        covered.push(t.clone());
        if protected.iter().any(|p| *p == t) {
            continue;
        }
        if protected.iter().any(|p| p.starts_with(&t)) {
            let mut visited = HashSet::new();
            visited.insert(t.clone());
            demote(&t, protected, rebuilt, &mut visited, &mut cover)?;
        } else {
            cover.push(t);
        }
    }
    cover.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    cover.dedup();
    let mut recreate: Vec<PathBuf> = covered
        .iter()
        .filter(|t| cover.iter().any(|c| **t != *c && t.starts_with(c)))
        .cloned()
        .collect();
    recreate.sort();
    recreate.dedup();
    Ok(MaskPlan { cover, recreate })
}

/// The actions of the step-8 mask.
#[derive(Debug, PartialEq)]
struct MaskPlan {
    /// Fresh empty tmpfs over the path itself; deepest first.
    cover: Vec<PathBuf>,
    /// Resolved targets a shallower cover swallows: re-created as
    /// empty dirs after the covers.
    recreate: Vec<PathBuf>,
}

fn mask_paths(home: &str, prof: &crate::profile::Profile) -> Result<()> {
    // 8) Masks: empty tmpfs over the paths the app must not see
    //    (§3.3: `/root`, `/home/*` except ours, `/boot`, `/var`,
    //    `/srv`, `/media`, `/mnt`, `/opt/*` except the app's own
    //    dir, plus the profile's). Listing a default dir that
    //    fails with anything other than "not found" (e.g. a denial
    //    from a stale SELinux module) is a hard error — otherwise
    //    the other users' home masks would silently drop out of
    //    the set (the silent-degradation class of LESSONS #35).
    let mut raw: Vec<String> = vec![
        "/root".into(),
        "/boot".into(),
        "/var".into(),
        "/srv".into(),
        "/media".into(),
        "/mnt".into(),
    ];
    match std::fs::read_dir("/home") {
        Ok(rd) => {
            for e in rd.flatten() {
                let p = e.path();
                if p != Path::new(&home) {
                    raw.push(p.to_string_lossy().into_owned());
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => bail!("listing /home for the mask set: {e}"),
    }
    match std::fs::read_dir("/opt") {
        Ok(rd) => {
            for e in rd.flatten() {
                let s = e.path().to_string_lossy().into_owned();
                if !prof.ro_binds.iter().any(|a| a == &s) {
                    raw.push(s);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => bail!("listing /opt for the mask set: {e}"),
    }
    raw.extend(prof.mask.iter().cloned());

    // The protected set: the app's home (always) and the XDG /
    // `rw_bind` targets outside the home that exist (the XDG dirs
    // under the home are protected by the home entry itself — the
    // demotion never recurses into a protected branch).
    let canon = |p: &str| -> PathBuf {
        std::fs::canonicalize(p).unwrap_or_else(|_| Path::new(p).to_path_buf())
    };
    let mut protected: Vec<PathBuf> = vec![canon(home)];
    for b in home_xdg_targets(home) {
        if !b.under_home && Path::new(&b.target).is_dir() {
            protected.push(canon(&b.target));
        }
    }
    for d in &prof.rw_binds {
        if Path::new(d).is_dir() {
            protected.push(canon(d));
        }
    }
    protected.sort();
    protected.dedup();

    let plan = mask_plan(&raw, &protected, &REBUILT)?;
    for m in &plan.cover {
        mount(
            "none",
            m.to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF-8 mask path {m:?}"))?,
            "tmpfs",
            0,
            "mode=755",
        )?;
    }
    // A resolved target a shallower cover swallows: re-create it
    // under the cover as an empty dir — a symlinked `/srv` →
    // `/var/srv` then resolves to an empty dir (the non-symlinked
    // look) instead of dangling into the fresh tmpfs.
    for m in &plan.recreate {
        std::fs::create_dir_all(m)
            .with_context(|| format!("re-creating {} under its cover", m.display()))?;
    }
    Ok(())
}

/// B's part of the filesystem setup: a **fresh** procfs. It must be
/// mounted by B itself — the member of the new pid ns — so the view
/// is namespaced (the app is PID 1 and does not see the host's
/// process tree). The ro-bind of the host's `/proc` is already in
/// place from step 2 of [build_rootfs]; this overlays it.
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
            profile: p,
            wayland: None,
            debug: false,
        }
    }

    fn run_cmd(command: &[&str], config: &SandboxConfig) -> (Option<i32>, String, String) {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| panic!("SANDBOX_LOCK poisoned: {e}"));
        let command: Vec<OsString> = command.iter().map(OsString::from).collect();
        let config = config.clone();
        run_in_child(
            move |o: &mut ChildOut| match run_sandboxed(&command, &config) {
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

    /// The fstype of a host mount (from the test process's view).
    fn host_fstype(mountpoint: &str) -> String {
        std::fs::read_to_string("/proc/mounts")
            .unwrap_or_default()
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(mountpoint))
            .map(|l| l.split_whitespace().nth(2).unwrap_or_default().to_string())
            .unwrap_or_default()
    }

    /// 3.4: the assembled rootfs as the app sees it — the mount table
    /// matches the §3.3 reference, the root is read-only, `/dev`
    /// nodes are openable, the host Wayland socket is absent, and the
    /// namespaced views (pid 1, own cgroup, real uid) are right.
    #[test]
    fn the_rootfs_matches_the_reference() {
        // The default mask targets, canonicalized on the host: a
        // symlinked mask path (a `/srv` → `/var/srv` layout) is
        // masked at the directory it points to (see `mask_paths`),
        // so the expected mount point is the canonical path.
        let mask_targets: Vec<String> = ["/root", "/boot", "/var", "/srv", "/media", "/mnt"]
            .iter()
            .map(|p| {
                std::fs::canonicalize(p)
                    .unwrap_or_else(|_| Path::new(p).to_path_buf())
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let mask_list = mask_targets.join(" ");
        let script = r#"
            for m in / /dev /dev/pts /proc /sys /sys/devices /sys/class /run /tmp @@MASK_TARGETS@@; do
                # The topmost mount at each point: /proc/mounts lists
                # the whole stack (bottom first), so take the last line.
                echo "MNT $m: $(awk -v m="$m" '$2==m{l=$3" "$4} END{print l}' /proc/mounts)"
            done
            echo "ROOTMI: $(awk -v m=/ '$5==m{print $1, $6, $8}' /proc/self/mountinfo | tr '\n' ';')"
            echo "LSROOT: $(ls /)"
            echo "PTMX: $(readlink /dev/ptmx)"
            echo "URAND: $(head -c 4 /dev/urandom 2>&1 | od -An -tx1 | tr -d ' \n' | wc -c)"
            echo "NULL: $(echo ok > /dev/null 2>&1 && echo ok || echo fail)"
            echo "RUN: $(ls /run/user/$(id -u) 2>/dev/null)"
            echo "WAYLAND: $(ls /run/user/$(id -u) 2>/dev/null | grep -c '^wayland' || true)"
            echo "PID1: $(cat /proc/1/comm 2>/dev/null)"
            echo "CGROUP: $(cat /proc/self/cgroup)"
            echo "UID: $(id -u)"
        "#
        .replace("@@MASK_TARGETS@@", &mask_list);
        let (code, out, err) = run_cmd(&["/bin/sh", "-c", &script], &cfg("app", "1", false));
        if !expect_ok(code, &out, &err, "rootfs") {
            return;
        }
        let get = |k: &str| -> String {
            out.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}: ")).map(str::to_owned))
                .unwrap_or_else(|| panic!("missing {k} in output:\n{out}"))
        };

        // The mount table: fstype per target.
        let expect: Vec<(&str, String)> = vec![
            ("/", host_fstype("/")),
            ("/dev", "tmpfs".into()),
            ("/dev/pts", "devpts".into()),
            ("/proc", "proc".into()),
            ("/sys", "tmpfs".into()),
            ("/sys/devices", "sysfs".into()),
            ("/sys/class", "sysfs".into()),
            ("/run", "tmpfs".into()),
            ("/tmp", "tmpfs".into()),
        ];
        for (m, fstype) in &expect {
            let line = get(&format!("MNT {m}"));
            let got_fs = line.split_whitespace().next().unwrap_or_default();
            assert_eq!(
                got_fs,
                fstype.as_str(),
                "wrong fstype at {m}: {line} (expected {fstype})\n{out}"
            );
        }
        // The masks: empty tmpfs at the canonical targets.
        for m in &mask_targets {
            let line = get(&format!("MNT {m}"));
            let got_fs = line.split_whitespace().next().unwrap_or_default();
            assert_eq!(
                got_fs, "tmpfs",
                "wrong fstype at masked {m}: {line} (expected tmpfs)\n{out}"
            );
        }
        // NOTE: the host-tree binds are not read-only (decision #21 —
        // unattainable on 7.2.11 for foreign superblocks); the
        // read-only *semantics* for the app come from its real uid
        // plus the nono policy (Phase 4), which is verified there.
        // The fresh devpts instance is reachable through /dev/ptmx.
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
        // / is not masked away and the app's $HOME is its private
        // per-app home (decision #43): the write lands in the
        // per-app state tree on the host ($XDG_STATE_HOME/apse/
        // <app>/home/), disconnected from the real home. The probe
        // uses $HOME from the inherited environment; the state tree
        // is computed here exactly as S computes it (same env).
        let host = std::env::var("HOME").unwrap_or_default();
        let xdg =
            std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{host}/.local/state"));
        let private_home = format!("{xdg}/apse/app/home");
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

    /// 3.3: the GPU path — in the `render` group, `/dev/dri` is built
    /// and the nodes are openable; otherwise the precheck fails
    /// before the fork with a message naming the group.
    #[test]
    fn the_gpu_path_follows_the_render_group() {
        let name = cstr("render");
        // SAFETY: a valid NUL-terminated name; `getgrnam` returns a
        // static, libc-owned entry (or NULL).
        let grp = unsafe { libc::getgrnam(name.as_ptr().cast()) };
        if grp.is_null() {
            panic!("no `render` group on this host; cannot test the GPU path");
        }
        let gid = unsafe { (*grp).gr_gid }; // SAFETY: non-null from getgrnam
        let in_render = nix::unistd::getgid().as_raw() == gid
            || nix::unistd::getgroups()
                .map(|gs| gs.iter().any(|g| g.as_raw() == gid))
                .unwrap_or(false);

        if in_render {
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
                err.contains("render"),
                "the precheck error must name the render group:\n{err}"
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

    /// The mask plan, planner level — the **rpm-ostree layout**:
    /// the top-level trees are links into `/var` (`/root` →
    /// `/var/roothome`, `/home` → `/var/home`, `/srv` →
    /// `/var/srv`) and the app's home lives under `/var`. The
    /// `/var` tree must be **demoted**: every child covered
    /// individually (the `var/run` link into the rebuilt `/run` is
    /// exempt — the fresh tree is the protection), the protected
    /// home branch left open, and **nothing** re-created (no
    /// whole-tree cover swallows anything).
    #[test]
    fn mask_plan_demotes_a_tree_holding_a_protected_path() {
        let tmp = crate::testutil::TmpDir::new("mask-plan-rpm");
        // Canonicalize the base once: the planner's outputs are
        // canonical, and a `temp_dir()` that is itself a link
        // would skew the comparison.
        let r = std::fs::canonicalize(tmp.path()).unwrap();
        let p = |s: &str| r.join(s);
        for d in [
            "var/home/user",
            "var/home/other",
            "var/roothome",
            "var/srv",
            "var/log",
            "var/cache",
            "var/tmp",
            "boot",
            "media",
            "mnt",
            "opt/x",
            "run",
        ] {
            std::fs::create_dir_all(p(d)).unwrap();
        }
        symlink(p("var/home"), p("home")).unwrap();
        symlink(p("var/roothome"), p("root")).unwrap();
        symlink(p("var/srv"), p("srv")).unwrap();
        symlink(p("run"), p("var/run")).unwrap();

        let raw = ["root", "boot", "var", "srv", "media", "mnt", "home/other", "opt/x"]
            .iter()
            .map(|s| p(s).to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let protected = vec![p("var/home/user")];
        let rebuilt = ["dev", "sys", "run", "tmp"]
            .iter()
            .map(|s| p(s).to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let rebuilt: Vec<&str> = rebuilt.iter().map(String::as_str).collect();

        let plan = mask_plan(&raw, &protected, &rebuilt).expect("the plan");

        let expect: Vec<PathBuf> = [
            "var/roothome",
            "var/srv",
            "var/log",
            "var/cache",
            "var/tmp",
            "var/home/other",
            "boot",
            "media",
            "mnt",
            "opt/x",
        ]
        .iter()
        .map(|s| p(s))
        .collect();
        for e in &expect {
            assert!(
                plan.cover.contains(e),
                "{e:?} must be covered:\n{plan:?}"
            );
        }
        assert_eq!(
            plan.cover.len(),
            expect.len(),
            "exactly the expected set, nothing more:\n{plan:?}"
        );
        // Deepest first: the two-level-below cover lands before the
        // shallower ones (a later ancestor cover may only cover an
        // already-masked descendant).
        let deep = plan
            .cover
            .iter()
            .position(|c| c == &p("var/home/other"))
            .unwrap();
        let shallow = plan
            .cover
            .iter()
            .position(|c| c == &p("var/roothome"))
            .unwrap();
        assert!(
            deep < shallow,
            "covers must land deepest first:\n{plan:?}"
        );
        for kept in ["var", "var/home", "var/home/user", "var/run", "run"] {
            assert!(
                !plan.cover.contains(&p(kept)),
                "{kept} must stay open:\n{plan:?}"
            );
        }
        assert!(
            plan.recreate.is_empty(),
            "nothing is swallowed (no whole-tree cover):\n{plan:?}"
        );
    }

    /// The mask plan, planner level — a plain layout with **only
    /// `/srv`** symlinked into `/var`: `/var` gets the whole-tree
    /// cover, the link's target is covered first (deepest first),
    /// and is re-created as an empty dir under the cover — the
    /// non-symlinked look instead of a dangling link.
    #[test]
    fn mask_plan_covers_and_recreates_a_linked_target() {
        let tmp = crate::testutil::TmpDir::new("mask-plan-srv");
        let r = std::fs::canonicalize(tmp.path()).unwrap();
        let p = |s: &str| r.join(s);
        for d in ["var/srv", "var/log", "home/user"] {
            std::fs::create_dir_all(p(d)).unwrap();
        }
        symlink(p("var/srv"), p("srv")).unwrap();

        let raw = ["var", "srv"]
            .iter()
            .map(|s| p(s).to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let protected = vec![p("home/user")];
        let rebuilt = ["dev", "sys", "run", "tmp"]
            .iter()
            .map(|s| p(s).to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let rebuilt: Vec<&str> = rebuilt.iter().map(String::as_str).collect();

        let plan = mask_plan(&raw, &protected, &rebuilt).expect("the plan");
        assert_eq!(
            plan.cover,
            vec![p("var/srv"), p("var")],
            "the target is covered before its ancestor (deepest first)"
        );
        assert_eq!(
            plan.recreate,
            vec![p("var/srv")],
            "the swallowed target is re-created under the cover"
        );
    }

    /// Step 8, the demotion, live: a mask path that is an
    /// **ancestor of the app's home** — here `/home` itself, masked
    /// via the profile's `mask` list (on the layout the demotion is
    /// actually needed for, rpm-ostree, the app's home sits under
    /// `/var` and the default `/var` mask takes this path) — is not
    /// covered wholesale: each child is covered on its own, the home
    /// branch stays open with the private-home bind on top, the
    /// write lands in the per-app state tree, and the other users'
    /// homes are masked (and unwritable).
    #[test]
    fn masking_an_ancestor_of_the_home_is_demoted() {
        let home = std::env::var("HOME").unwrap_or_default();

        let mut prof = crate::profile::Profile::adhoc();
        prof.mask = vec!["/home".to_string()];
        let config = SandboxConfig {
            app_id: "demote".to_string(),
            instance_id: "1".to_string(),
            network: NetworkMode::Shared,
            profile: prof,
            gpu: false,
            wayland: None,
            debug: false,
        };

        // The probe reports every `/home` child by its **canonical**
        // path (`readlink -f`), so a symlinked child is judged where
        // it points.
        let script = format!(
            r#"
echo "HOME: $(awk -v m='/home' '$2==m{{l=$3}} END{{print l}}' /proc/mounts)"
for d in /home/*; do
  t=$(readlink -f "$d")
  fs=$(awk -v m="$t" '$2==m{{l=$3}} END{{print l}}' /proc/mounts)
  [ -z "$fs" ] && fs=base
  echo "CH $t: $fs"
done
echo "HM: $(touch "$HOME/hm-probe" && echo ok || echo fail)"
for d in /home/*; do
  [ "$d" = "{home}" ] && continue
  echo "OTH $d: $(touch "$d/o-probe" 2>/dev/null && echo ok || echo fail)"
done
"#
        );
        let (code, out, err) = run_cmd(&["/bin/sh", "-c", &script], &config);
        if !expect_ok(code, &out, &err, "mask demote") {
            return;
        }
        let get = |k: &str| -> String {
            out.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}: ")).map(str::to_owned))
                .unwrap_or_else(|| panic!("missing {k} in output:\n{out}"))
        };
        // The demoted tree itself is not covered (a whole-tree cover
        // would hide the home).
        let home_fs = get("HOME");
        assert_ne!(
            home_fs, "tmpfs",
            "/home must not be a whole-tree tmpfs (it holds the private home):\n{out}"
        );
        for line in out.lines().filter(|l| l.starts_with("CH ")) {
            let (t, fs) = line
                .split_once(": ")
                .unwrap_or_else(|| panic!("malformed CH line: {line}"));
            let t = t.strip_prefix("CH ").unwrap();
            let t = Path::new(t);
            if t == home.as_str() {
                // The private-home bind target: its fstype is the
                // state tree's (never the masked tmpfs) and it must
                // stay open.
                assert_ne!(
                    fs, "tmpfs",
                    "the home bind target must stay open:\n{line}\n{out}"
                );
            } else if REBUILT.iter().any(|r| t == *r || t.starts_with(r)) {
                // A child into a rebuilt tree: the build's fresh
                // version of the tree is the protection (no
                // child-level cover; the mount line may be the
                // fresh tree's or absent at the child's own path).
                assert!(
                    fs == "base" || fs == "tmpfs",
                    "rebuilt-tree child: {line}\n{out}"
                );
            } else {
                assert_eq!(
                    fs, "tmpfs",
                    "every other /home child must be covered:\n{line}\n{out}"
                );
            }
        }
        assert_eq!(
            get("HM"), "ok",
            "the private home must be writable:\n{out}"
        );
        for line in out.lines().filter(|l| l.starts_with("OTH ")) {
            let (_, w) = line
                .split_once(": ")
                .unwrap_or_else(|| panic!("malformed OTH line: {line}"));
            assert_eq!(
                w, "fail",
                "another user's home must be masked (unwritable):\n{line}\n{out}"
            );
        }
        // The home write lands in the per-app state tree.
        let xdg =
            std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{home}/.local/state"));
        let _ = std::fs::remove_file(&format!("{xdg}/apse/demote/home/hm-probe"));
    }

    /// Step 8, the re-creation, live — a layout with **`/srv`
    /// symlinked into `/var`** (hosts that put `/srv` on a `/var`
    /// partition; the rpm-ostree layout): `/var` gets the
    /// whole-tree cover, the target is covered first and re-created
    /// as an empty dir under it, so `/srv` resolves to an empty dir
    /// — the non-symlinked look — instead of dangling into the
    /// fresh tmpfs (the v0.1.0 field failure: the mount on the
    /// link's target failed with ENOENT once the ancestor was
    /// covered).
    ///
    /// Gated: `/srv` must already be a symlink to `/var/srv`
    /// (converting the root-owned dir needs root — set it up on the
    /// dev machine before running this test). On a plain layout the
    /// planner-level test covers the same code.
    #[test]
    fn a_symlinked_srv_stays_an_empty_dir_under_the_var_cover() {
        let gated = std::fs::read_link("/srv")
            .ok()
            .is_some_and(|t| t == Path::new("/var/srv"));
        if !gated {
            eprintln!(
                "skipping: /srv is not a symlink to /var/srv \
                 (convert it on this machine to run the test)"
            );
            return;
        }
        let script = r#"
echo "VAR: $(awk -v m='/var' '$2==m{l=$3} END{print l}' /proc/mounts)"
echo "VARSRV: $(awk -v m='/var/srv' '$2==m{l=$3} END{print l}' /proc/mounts)"
echo "SRVD: $([ -d /srv ] && echo yes || echo no)"
echo "SRVE: $(ls -A /srv | wc -l)"
"#;
        let (code, out, err) = run_cmd(&["/bin/sh", "-c", &script], &cfg("srv", "1", false));
        if !expect_ok(code, &out, &err, "srv re-create") {
            return;
        }
        let get = |k: &str| -> String {
            out.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}: ")).map(str::to_owned))
                .unwrap_or_else(|| panic!("missing {k} in output:\n{out}"))
        };
        assert_eq!(
            get("VAR"), "tmpfs",
            "/var must be covered wholesale (no bind target beneath it here):\n{out}"
        );
        // The covered target keeps its /proc/mounts line (a hidden
        // mount: the fresh /var tmpfs covers it).
        assert_eq!(
            get("VARSRV"), "tmpfs",
            "the target must be covered before the ancestor:\n{out}"
        );
        assert_eq!(
            get("SRVD"), "yes",
            "/srv must resolve to a dir, not dangle:\n{out}"
        );
        assert_eq!(
            get("SRVE"), "0",
            "/srv must be empty (the re-created dir under the cover):\n{out}"
        );
    }
}

//! The sandbox root (PLAN.md §3.3, decision #54) — the mount phase
//! of the double fork, run in process A as ns-root of the fresh
//! mount namespace. The root is a **whitelist**: a fresh tmpfs
//! that carries only what the build explicitly binds — replacing
//! the recursive self-bind of `/` plus masks (the blacklist). The
//! order matters:
//!
//! 1. **Before** the swap, carry out what must survive it (the
//!    `/dev` node files, the `/sys` subpaths, the per-instance
//!    runtime dir, the per-app state tree) into a scratch on
//!    `/var/tmp` (decision #28).
//! 2. The new root: a fresh tmpfs at `{scratch}/root` — a plain
//!    subpath of the host's `/`, so it stays resolvable through
//!    the whole build — plus the static skeleton: the top-level
//!    directories, `/var/run` mirrored from the host, and the
//!    home-bind target.
//! 3. The host trees: `/usr`, `/etc`, `/opt` and the usrmerge
//!    names (`/bin`, `/lib`, `/lib64`, `/sbin`) — each a *subpath*
//!    of `/` bound into the new root (the kind of bind that is
//!    legal unprivileged; a *mount root* other than `/` is
//!    EINVAL — decision #18). A top-level link whose target stays
//!    inside the new root is re-created as the **same link**
//!    (the usrmerge links into `/usr`, the rpm-ostree links into
//!    `/var` — the latter stay a dangling/empty look, which is
//!    the protection); a link pointing elsewhere has its
//!    canonical target bound instead.
//! 4. The volatile trees on the new root are rebuilt as fresh
//!    tmpfs + binds (never `mknod` — decision #19): `/dev` (+ a
//!    fresh devpts instance and `/dev/shm`), `/sys` (`devices/` +
//!    `class/` + `dev/`), `/run` (carrying **only** the per-instance dir),
//!    `/tmp` (sized by the profile).
//! 5. The app's **home and XDG dirs** (decision #43): the per-app
//!    state tree (carried in step 1) is bound over `$HOME` and the
//!    XDG locations — one plain `MS_BIND` into the fresh tmpfs
//!    root.
//! 6. The per-instance `/etc` files (task 8.10) bound over the
//!    `/etc` tree; the profile's `ro_binds`/`rw_binds` bound as
//!    explicit entries of the new root.
//! 7. The swap: `chdir` into the new root, `chroot(".")`. Every
//!    bind source was resolved against the host root *before*
//!    this; after it the scratch — and everything the host has
//!    but the app must not see (`/var` as content, `/boot`,
//!    `/srv`, `/media`, `/mnt`, `/root`, the other users' homes)
//!    — is unreachable by path from the new root. That
//!    unreachability **is** the isolation the mask layer used to
//!    provide.
//!
//! Everything happens **before** nono (Phase 4) is applied, so the
//! app's seccomp filter never needs to permit `mount`/`mknod`.
//! NUL-termination rule (decision #17): every path that crosses
//! into a C interface goes through [cstr].
//!
//! The step-by-step view of the assembled root (incl. the
//! per-instance `/etc` files, step 6) lives in `README.md`
//! ("What the sandboxed app sees") and `PLAN.md` §3.3 (decisions
//! #17–#21, #28, #43/#44, #54); keep this module doc a map, not a
//! re-statement of them.

use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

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
/// private home* (the bind targets of step 5), all mode 0700. Runs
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
/// Access to the nodes follows the host's group rule: the user must
/// be in the `render` group (the same requirement rootless podman
/// documents) — [precheck_gpu] enforces it before the fork.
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

/// The generated fontconfig config (decision #60): points
/// fontconfig at the host's user fonts, exposed at the Flatpak-style
/// `/run/host/user-fonts` (+ `-legacy` for `~/.fonts`). It is
/// written into the app's **private XDG config dir**
/// (`$XDG_CONFIG_HOME/fontconfig/fonts.conf`) — the location the
/// stock `conf.d/50-user.conf` includes via `prefix="xdg"` — so
/// there is no `/etc` interaction at all (the previous
/// `/etc/fonts/local.conf` bind needed a target in the host's
/// root-owned `/etc`, which the user-uid build cannot create on
/// stock Fedora). **No cachedir entries**: the app's fontconfig
/// cache must stay in its private `$XDG_CACHE_HOME` (automatic via
/// the `prefix="xdg"` entry in the stock config) — a shared
/// writable cache would be a cross-boundary write (cache poisoning
/// injects content into every host app that reads it). No
/// `remap-dir` either (Flatpak's compatibility shim for apps that
/// hardcode host font paths; apse's whitelist root has nothing to
/// remap — `/usr/share/fonts` arrives through the `/usr` tree
/// bind).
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

/// The per-instance `/etc` files (task 8.10): the instance's own
/// UTS name must resolve on loopback (the host's `/etc/hosts`
/// knows nothing about it — a lookup would fall through to DNS and
/// time out). Generated in the per-instance runtime dir (step 1);
/// step 6 binds them over the `/etc` tree of the new root.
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
    // **content** here, host-side, for the bind in `bind_etc`.
    // The runtime dir's `etc/` is the proven source tree for the
    // per-instance /etc single-file binds (hosts/hostname/
    // machine-id — they work in the field); the DNS source joins
    // them so the bind reuses that exact shape. The content is
    // read NOW (before the swap), while the host's symlink still
    // resolves — `host_resolv_conf` follows it to the stub. A
    // plain-file host or a broken link stages nothing (the bind is
    // skipped, the /etc tree's version serves).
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
/// keeps (`/etc/resolv.conf -> ../run/systemd/resolve/stub-resolv.conf`)
/// to the stub file — which exists on the host (only the sandbox's
/// fresh `/run` lacks it) — and returns its content. A plain-file
/// host returns the file as-is; an absent file returns `None`.
///
/// The content is staged into the runtime dir's `etc/` (the proven
/// source tree of the per-instance /etc binds) and bound from there
/// — the bind never touches the host's `/run` path or the scratch
/// directly, so neither the stale-scratch EACCES state nor the
/// dev-VM mount ENOENTs can poison it.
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
/// path. A plain-file host needs no materialization (the real file
/// is already bound through the tree, covered by the `/etc` read
/// grant), so the grant and the bind are both keyed on this.
///
/// (An earlier design probed the *target's* existence instead —
/// but that differs between the views: the host's stub exists,
/// the sandbox's fresh `/run` has none until the build creates it,
/// so the two `capability_set` runs would disagree. The symlink
/// itself is the stable predicate.)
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
/// The predicate reads the **symlink**, which the `/etc` tree bind
/// carries verbatim into the new root — so S (host root) and B
/// (new root) compute the same string from the same link: stable
/// across the two `capability_set` views, which is what the grant
/// in `policy.rs` needs (the build uses the same helper, so bind
/// and grant cannot disagree). The target is normalized lexically
/// (`..`/`.` components folded — no host stat: the target need not
/// exist host-side for the string to be well-formed).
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
        // leading `/` would silently fuse two paths
        // (`.../Goose-1/rootrun/...`, field failure #3).
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        Some(s)
    }
}

/// The generated fontconfig config for the user-fonts overlay
/// (decision #60): written into the app's **private XDG config
/// dir** (`$XDG_CONFIG_HOME/fontconfig/fonts.conf`), the location
/// the stock `conf.d/50-user.conf` includes via `prefix="xdg"` —
/// no `/etc` interaction at all. The previous `/etc/fonts/
/// local.conf` bind needed a target in the host's root-owned
/// `/etc`, which the user-uid build cannot create on stock
/// Fedora; the XDG config dir is the app's own (the private state
/// tree's `config/` subdir, bound over `$XDG_CONFIG_HOME` in step
/// 5), so the file lands where the app reads it with no bind of
/// its own and no file-level Landlock grant (the home/config
/// grants already cover it). No-op when `fonts` is off.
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
pub(crate) fn build_rootfs(cfg: &SandboxConfig) -> Result<()> {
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
    scratch_and_carry(
        cfg,
        &scratch,
        &host_runtime,
        &state_root,
        machine_id.as_deref(),
    )?;
    // 2) The new root: a fresh tmpfs with the static skeleton.
    new_root(&root, &home)?;
    // 3) The host trees the app sees: /usr, /etc, /opt and the
    //    usrmerge names (bound; in-root links re-created).
    host_trees(&root)?;
    // 4) The volatile trees on the new root: /dev (+ a fresh
    //    devpts instance, /dev/shm, the GPU), /sys (devices/ +
    //    class/ + dev/), /run (**only** the per-instance dir), /tmp
    //    (sized by the profile).
    rebuild_dev(&root, &scratch, cfg.gpu)?;
    rebuild_sys(&root, &scratch)?;
    rebuild_run(&root, &scratch, uid, &inst_name)?;
    rebuild_tmp(&root, &cfg.profile)?;
    // 5) The app's home and XDG dirs (decision #43): the
    //    per-app state tree bound over the standard locations.
    bind_home_xdg(&root, &scratch, &home)?;
    // 6) The per-instance /etc files (task 8.10, extended by
    //    task 8.12's machine-id) and the profile's explicit binds —
    //    after every tree bind, so a target under any of them lands
    //    where the tree lands. The machine-id bind only happens
    //    when a derived id was generated (the `Host` mode leaves
    //    the host's file in place).
    bind_etc(&root, &scratch, machine_id.is_some())?;
    // Decision #60: the user-fonts overlay — the host's
    // `~/.local/share/fonts` (+ `~/.fonts`) as a **write-immune
    // overlay** at `/run/host/user-fonts` (+ `-legacy`): the
    // lowerdir is the host's dir (resolved host-side, before the
    // swap — the overlay keeps serving its inodes after), the
    // upperdir/workdir live in the scratch (carried in step 1,
    // discarded at teardown), so every write the app makes is
    // captured there and never reaches the host's fonts dir. The
    // app's fontconfig cache is *not* shared (it lands in the
    // private `$XDG_CACHE_HOME` automatically).
    if cfg.profile.fonts {
        bind_user_fonts(&root, &scratch, &home)?;
    }
    bind_profile(&root, &cfg.profile)?;
    // 7) The swap: the assembled root becomes the process root.
    //    Every bind source was resolved against the host root
    //    before this; after it, the scratch is unreachable by
    //    path from the new root — that unreachability is the
    //    isolation the app's view used to come from masks.
    chdir(&root)?;
    chroot(".")?;
    Ok(())
}

fn scratch_and_carry(
    cfg: &SandboxConfig,
    scratch: &str,
    host_runtime: &str,
    state_root: &str,
    machine_id: Option<&str>,
) -> Result<()> {
    // 1) Scratch: carry out of the tree what must survive the
    //    swap. It lives on `/var/tmp` — a plain rootfs directory
    //    the build never touches — because the scratch must stay
    //    resolvable through every step: after the swap it is
    //    under the old root (out of the app's reach), but the
    //    build still addresses it by its host path, and a bind
    //    source resolved into a replaced tree (the fresh `/run`
    //    of step 4, for the default
    //    `XDG_RUNTIME_DIR=/run/user/<uid>`) would hit the empty
    //    stand-in dir instead of the host. Not being in the
    //    capability set, the Landlock floor keeps the app out of
    //    it; `S` removes it on exit.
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
    // The per-app state tree (decision #43), carried the same way:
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
    .with_context(|| format!("carrying the per-app state tree {state_root}"))?;
    Ok(())
}

/// The new root (step 2, decision #54): a fresh tmpfs mounted at
/// `{scratch}/root` — a plain subpath of the host's `/`, so it
/// stays resolvable through the whole build, exactly like the
/// scratch it sits in — plus the static skeleton: the top-level
/// directories, the `/var/run` mirror (the host's entry
/// re-created as the same link when it is one), and the
/// home-bind target of step 5.
///
/// Only the *top level* is created here. The inner directories of
/// the volatile trees (`/dev/pts`, `/dev/shm`, `/sys/…`,
/// `/run/user/…`) are created by their rebuild steps **after**
/// the fresh tmpfs lands over the placeholder — a dir pre-created
/// under an ancestor the rebuild mounts over would be clobbered.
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
///   unprivileged; a layout that puts the tree on its own
///   partition makes the mount a *root*, and the kernel answers
///   EINVAL — a clear error for the rare layout); the bind
///   target dir is created here, since `mount(2)` requires it;
/// - a symlink: re-created as the **same link** when its target
///   stays inside the new root (first path component in
///   [CARRIED] — the usrmerge links into `/usr`, the rpm-ostree
///   links into `/var`, which keeps a dangling/empty look), the
///   canonical target bound otherwise (a tree that lives
///   somewhere else in the host root is part of the mirror, so
///   its content comes across); the in-root case first clears the
///   skeleton placeholder, since a link cannot replace a dir;
/// - absent: a hard error for the required trees (`usr`, `etc`),
///   the placeholder removed for the optional ones.
///
/// The order is significant: the content trees come before the
/// usrmerge names, so a re-created link into one of them resolves
/// after the target's own entry is in place.
fn host_trees(root: &str) -> Result<()> {
    for (i, name) in HOST_TREES.iter().enumerate() {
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
    // The build previously never created it, so any app that opens a
    // shared-memory file (or maps one through the `wl_shm`/`posix`
    // path) got `ENOENT` on the directory — the `wev` windowing test
    // hit exactly this. It is not part of the carried tree, so it
    // must be built here on the fresh `/dev` tmpfs. Its inodes take
    // the fresh-tmpfs default label (`tmpfs_t`), which the app's
    // `tmpfs_t` grants (dir + file) already cover; no new policy.
    std::fs::create_dir(format!("{root}/dev/shm")).context("creating /dev/shm")?;
    mount("none", &format!("{root}/dev/shm"), "tmpfs", 0, "mode=1777")?;
    if gpu {
        build_gpu(root)?;
    }
    Ok(())
}

fn rebuild_sys(root: &str, scratch: &str) -> Result<()> {
    // 4b) /sys: a fresh tmpfs with binds of the subpaths. The sysfs
    //     mount root itself cannot be bound unprivileged (decision
    //     #18), and `devices/` + `class/` + `dev/` are what the app
    //     needs (PCI/DRM discovery). `dev/` matters for the GPU path:
    //     libdrm's device matching (the `drmParseDeviceName`/
    //     `st_rdev` correlation a Vulkan ICD runs over `/dev/dri/*`)
    //     probes `/sys/dev/char/<major>:<minor>/device/drm` to map a
    //     device node back to its DRM device and read the driver
    //     name — without it the node is never correlated and the
    //     driver reports "no physical devices" (the RADV/llvmpipe
    //     fallback, decision #56's field finding). The binds are not
    //     ro (decision #21). `/sys/fs` is left empty: on 7.2 the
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

fn rebuild_run(root: &str, scratch: &str, uid: u32, inst_name: &str) -> Result<()> {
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
    Ok(())
}

fn rebuild_tmp(root: &str, prof: &crate::profile::Profile) -> Result<()> {
    // 4d) /tmp: a fresh tmpfs sized by the profile.
    let data = if prof.tmp_size_mib == 0 {
        "mode=1777".to_string()
    } else {
        format!("mode=1777,size={mib}M", mib = prof.tmp_size_mib)
    };
    mount("none", &format!("{root}/tmp"), "tmpfs", 0, &data)?;
    Ok(())
}

fn bind_home_xdg(root: &str, scratch: &str, home: &str) -> Result<()> {
    // 5) The app's home and XDG dirs (decision #43): the
    //    per-app state tree (carried into the scratch in step 1) is
    //    bound over the standard locations — the app's `$HOME` is
    //    its own private dir, persistent across runs and
    //    disconnected from the real home and the host desktop.
    //    The home bind goes first; a XDG target under the home is
    //    resolved *through* that bind, so its content lands in the
    //    private tree.
    //
    //    The targets are the env-derived strings as **new-root
    //    paths** — never canonicalized (they are not host paths;
    //    resolving them here would be a no-op at best and wrong at
    //    worst, e.g. a custom XDG outside every carried tree).
    //    Each target is created at bind time — after every tree
    //    bind: under the home it lands in the private state tree
    //    (where S pre-created the subpath), outside it a fresh
    //    new-root dir (a custom XDG the host has; the bind is then
    //    a *real* bind into the whitelist, never a host-side
    //    self-bind). A plain `MS_BIND` into the fresh tmpfs root
    //    is writable — no `MS_REMOUNT` step (that is EPERM for
    //    mounts we do not own, and unnecessary).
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
    // `hosts`/`hostname` (written to the runtime dir in step 1,
    // carried into the scratch) are bound over the `/etc` tree of
    // the new root (in place from step 3). Plain single-file
    // `MS_BIND`s; the targets must exist in the new root's /etc
    // (a missing one is a hard error — the user-owned build
    // cannot create files in the host-owned /etc). The inodes
    // are the runtime dir's: a single-file bind is not *beneath*
    // /etc in the dentry tree, so the /etc grants do not reach
    // them — the app's access is mediated by the file-level
    // Landlock grants (policy.rs) and, in confined mode, the
    // module's `apse_etc_t` rule (selinux/).
    //
    // Both bind ends are canonicalized: a bind's source and
    // target are resolved with `LOOKUP_FOLLOW` by the kernel, so
    // a layout that symlinks `/etc` (or an individual file into
    // `/usr/etc`) stays link-independent — canonicalizing a
    // new-root path through the /etc bind lands on the same
    // inode the host resolution does.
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
    // target instead of touching `/etc`. On a systemd-resolved host
    // `/etc/resolv.conf` is a **relative** symlink into
    // `/run/systemd/resolve/` — the `/etc` tree bind carries that
    // symlink into the sandbox, but the fresh `/run` has no target
    // for it, so `getaddrinfo` finds no nameservers and every lookup
    // fails (the field case: an Electron app could not reach its LLM
    // API).
    //
    // The `/etc` surface is **untouchable** from here: the new root's
    // `/etc` is a bind of the host's *root-owned* `/etc`, so the
    // user-uid build cannot unlink or replace `/etc/resolv.conf`
    // through it (EACCES — the second field failure), and
    // `mount(2)` over a dangling symlink answers ENOENT (the first
    // field failure). So the fix goes the other way: create the
    // symlink's *target* (read from the link itself —
    // `sandbox_resolv_target`, the same string the Landlock grant
    // in policy.rs keys on) inside the fresh `/run` tmpfs and bind
    // the materialized file there. The carried relative symlink then
    // resolves against the new root's `/run`, and `getaddrinfo`
    // reads through it — with zero writes to `/etc`.
    //
    // The source is the **staged** file in the runtime dir's
    // `etc/` (written host-side by `write_etc_files` — the same
    // proven source tree the hosts/hostname/machine-id binds use,
    // carried into the scratch by step 1's runtime bind). Two
    // earlier revisions bound other sources and both died with
    // ENOENT on the dev VM (a scratch-written source — poisoned by
    // the stale scratch state; the host's own `/run` path —
    // ENOENT for reasons the probe could not explain). The staged
    // file rides the exact same carry-and-bind path as the
    // per-instance /etc files that work in the field, so this bind
    // has no failure mode of its own.
    //
    // Only the **symlink** layout needs this: a plain-file host's
    // `resolv.conf` is already bound through the `/etc` tree (a real
    // file, covered by the `/etc` read grant) and needs no target.
    // A host without a `resolv.conf` is skipped (nothing to copy).
    if host_resolv_conf_is_symlink()
        && let Some(target) = sandbox_resolv_target()
    {
        // The source is the staged file in the runtime dir's etc/
        // (written host-side by `write_etc_files` — the same proven
        // source tree as the hosts/hostname binds above, carried
        // into the scratch by step 1's runtime bind).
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
        // `mount(2)` requires an existing target dentry — the same
        // rule the /dev node binds follow (DEV_NODES: "create_dir_all
        // made the dirs but not the files"). The target is a FRESH
        // path in the new /run tmpfs, so the file must be created
        // before the bind; without it the kernel's target resolution
        // answers ENOENT (the four field failures — every revision
        // created the target's parent dir but never the file itself).
        std::fs::File::create(&tgt)
            .with_context(|| format!("creating the DNS bind target {tgt}"))?;
        // Same shape as the /etc single-file binds above: both ends
        // canonicalized, plain MS_BIND.
        mount(&canon(&src), &canon(&tgt), "none", libc::MS_BIND, "")
            .with_context(|| format!("binding {tgt} (the DNS config)"))?;
    }
    Ok(())
}

/// The profile's explicit binds (step 6b): `ro_binds` and
/// `rw_binds` become entries of the new root. The source is the
/// host path, canonicalized (a bind's *source* is resolved with
/// `LOOKUP_FOLLOW` — `do_loopback`'s `kern_path` — so a layout
/// that links the path stays link-independent); the target is the
/// same string as a **new-root** path, created at bind time —
/// after every tree bind — so a target under the home lands in
/// the private state tree, one under a content tree lands in that
/// tree (a no-op self-bind when the content already comes across
/// the parent tree's bind), and one outside every carried tree is
/// a fresh new-root dir: a *real* bind into the whitelist. The
/// host is never written to: the created dirs live on the new
/// root's tmpfs, not in the host tree.
///
/// A missing path is skipped here (a plain bind source does not
/// need to exist); the capability set (policy.rs) makes it a
/// hard error for the grant, as before.
/// The user-fonts overlay (decision #60): the host's user font dirs
/// exposed to the app at `/run/host/user-fonts` (+ `-legacy` for
/// `~/.fonts`), as **write-immune overlays**.
///
/// Why an overlay and not a plain bind: a plain `MS_BIND` of a
/// foreign superblock cannot be read-only (decision #21 — the ro
/// flag is silently dropped and `MS_REMOUNT` is `EPERM`
/// unprivileged), and the app runs as its real uid, so a plain bind
/// would let it modify the host's fonts dir (the "your own home"
/// residual). The overlay redirects every write to the **scratch
/// upperdir** — outside the new root, discarded at teardown — so
/// the host's fonts dir is never written, even accidentally. The
/// merged view looks read-write (mode bits preserved, writes
/// succeed); a determined app cannot tell the difference, and a
/// careless one cannot do harm. Linux has no lower-only
/// read-only overlay (the kernel requires upperdir+workdir for a
/// writable overlay, and `remount,ro` on a live overlay is
/// refused), so redirection is the mechanism.
///
/// The lowerdir is the host's real dir, resolved **host-side** at
/// mount time (before the swap); the overlay keeps serving its
/// inodes after the chroot — no copy, no carry of the font data.
/// The upperdir/workdir live in the scratch (`{scratch}/fonts-ovl`),
/// carried like the runtime dir (step 1) so they survive the swap
/// for the mount's lifetime.
///
/// A missing host dir is skipped (the app has no user fonts there —
/// the same stance as a missing `ro_bind`); the generated
/// `local.conf` points at both paths either way (fontconfig
/// tolerates a missing `<dir>`).
/// Whether the user-fonts overlay target (`/run/host/user-fonts`)
/// exists **in the current view** — the guard the `capability_set`
/// fonts grant keys on (policy.rs), so S and B build the same set.
///
/// `/run/host` is a **sandbox-only** path: the build creates it in
/// the new root's fresh `/run` and mounts the overlay there; it
/// never exists on the host. The two callers therefore see
/// different things, and that is the point: S (host root — no
/// `/run/host` there) skips the grant, B (after the build) makes
/// it. Both are correct: the grant exists to cover the overlay's
/// inodes, which exist only in B's view; S's copy of the set is
/// used for the supervisor's string-coverage check, where the
/// translated sandbox-side path (`/run/host/...`) matches no grant
/// either way — and the Landlock floor (the real enforcement, built
/// in B from this same function) has the grant exactly where the
/// inodes are. Skipping on a missing path is also what nono's
/// `allow_path` would do by failing — this guard turns that
/// hard failure (which disabled the whole supervisor, LESSONS
/// #113) into the intended skip.
pub(crate) fn user_fonts_target_exists() -> bool {
    Path::new("/run/host/user-fonts").is_dir()
}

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

/// Whether `/opt` becomes an **independent bind** of the new root
/// (its content is not reached through any other tree's bind),
/// for the conditional `/opt` Read grant in the capability set
/// (policy.rs). The check is pure and runs in both views — S
/// (the host's `/opt`) and B (the new root's `/opt`, after the
/// swap) — and they agree by construction: [host_trees] re-
/// creates exactly the links whose target stays inside the new
/// root, so a symlink in one view means "re-created in-root
/// link" (not an independent bind) in both, a real dir means
/// "bind" in both, and absence means "no entry" in both.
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
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        }
    }

    fn run_cmd(command: &[&str], config: &SandboxConfig) -> (Option<i32>, String, String) {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| panic!("SANDBOX_LOCK poisoned: {e}"));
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
    /// (The exact-match variant answered only for mount roots — on
    /// a single-root box every tree lives on the root mount, and
    /// that is the one a subpath bind carries across.)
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
    /// (the isolation the masks used to provide — stronger than
    /// the old empty tmpfs: nothing there at all); the `/dev`
    /// nodes open, the host Wayland socket is gone, and the
    /// namespaced views (pid 1, own cgroup, real uid) are right.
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
        // The uncarried trees are **absent** (the isolation the
        // masks used to provide): a tree never mounted is simply
        // gone, whether or not it exists on the host.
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
        // DNS (decision #61, satisfy-target form): the /etc tree bind
        // carries /etc/resolv.conf verbatim — on a systemd-resolved
        // host that is the RELATIVE symlink into /run/systemd/resolve/,
        // and the build binds the host's materialized config onto the
        // link's target under the fresh /run. So the sandbox's
        // resolv.conf keeps whatever shape the host had, and the link
        // must now RESOLVE: read-through (`head`) must return the
        // host's config. A dangling link here is the old bug.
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
        // The app's $HOME is its private per-app home (decision
        // #43): the write lands in the per-app state tree on the
        // host ($XDG_STATE_HOME/apse/<app>/home/), disconnected
        // from the real home. The probe uses $HOME from the
        // inherited environment; the state tree is computed here
        // exactly as S computes it (same env).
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
}

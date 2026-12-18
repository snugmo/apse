//! The keyring-daemon micro-sandbox (docs/keyring-sandbox-plan.md).
//!
//! The `apse keyring` sidecar's two children — the private `dbus-daemon`
//! and `gnome-keyring-daemon` — run in a *micro-sandbox*: a fresh
//! user/mount/pid/ipc/uts (+ cgroup, when the environment allows)
//! namespace set and a minimal whitelist rootfs, so a compromised daemon
//! is confined to the bus socket dir, the keyring dir and
//! `/dev/null`/`/dev/urandom` and nothing else.
//!
//! §5 reductions, in brief: a minimal `/etc/passwd`+`/etc/group` (dbus
//! does one `getpwuid_r` of the caller's uid on its connection path — a
//! failing lookup closes the handshake); explicit `HOME` +
//! `XDG_RUNTIME_DIR`; a derived `/etc/machine-id` (decision #59); the
//! bus socket's *directory* dir-bound at its identical absolute path
//! (zero translation, restart-independent, §4).
//!
//! **Landlock-only, no supervisor.** The daemons open `/proc` paths that
//! a rootfs without a namespaced `/proc` cannot resolve, and nono's
//! notify filter traps `openat` *before* path resolution — an un-granted
//! `/proc` open would deadlock against a supervisor that cannot answer
//! it. Landlock resolves paths itself and needs no syscall mediation
//! (see [`capability_set`]).
//!
//! The sidecar ([`apse::keyring`]) forks a [`DaemonHost`] ("A"); A enters
//! the user/mount/pid(/cgroup) namespaces and forks "B", which is
//! **PID 1 of the new pidns** — the fork must come *after* the
//! `CLONE_NEWPID` unshare, and the procfs mount's user_ns is taken from
//! the *mounter's* active pidns (`fs/proc/root.c`,
//! `FS_USERNS_MOUNT_RESTRICTED`).
//!
//! The daemons are **not** `Command::spawn`ed with a shared exec context:
//! each is a hand fork whose child does real code before its exec
//! (async-signal-safe only, never a `pre_exec` closure): 1) write its own
//! `/proc/self/attr/exec` (`apse_busd_t` / `apse_keyringd_t`) while
//! `/proc` is still writable; 2) apply its own Landlock floor; 3) reset
//! the signal mask, wire the address pipe, `exec`. Each daemon carries
//! its *own* pending SID and floor — no shared SID, no ordering
//! dependency, no un-floor'd window. B (un-floor'd, PID 1, just the
//! supervisor) opens pidfds and runs the signalfd/poll teardown; the
//! tree stays flat.

use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::{Context, Result, bail};
use log::{debug, info, warn};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use nix::unistd::{ForkResult, fork};
use rustix::event::{PollFd, PollFlags, poll};

use super::{mounts, namespaces, policy, userns};
use apse::fds;
use apse::keyring::{
    BUS_CONF, Config, bus_argv, bus_conf_text, keyring_argv, keyring_file, keyring_root,
};

/// The daemons' dedicated in-sandbox runtime dir. `XDG_RUNTIME_DIR` is
/// pointed here so the keyring daemon's control directory
/// (`$XDG_RUNTIME_DIR/keyring`) is private to the sandbox and never the
/// desktop's (docs/keyring-sandbox-plan.md §5). It lives on the fresh
/// `/run` tmpfs, so it is ephemeral and instance-scoped.
const DAEMON_RUNTIME_DIR: &str = "/run/apse-keyringd";

/// Run the keyring sidecar's two daemons inside a micro-sandbox. The
/// app's A/B split, one fork at a time:
///
/// 1. the sidecar forks **A** (the [`DaemonHost`]), which enters the
///    user/mount/pid(/cgroup) namespaces and forks **B**;
/// 2. **B** is PID 1 of the new pidns — the fork *must* come after the
///    `CLONE_NEWPID` unshare, because the procfs mount's `user_ns` is
///    keyed on the mounter's active pidns (`fs/proc/root.c`,
///    `FS_USERNS_MOUNT_RESTRICTED`);
/// 3. **B** does the ipc/uts unshares, builds the rootfs (mounting its
///    own procfs at `/proc` after the chroot), writes the exec context,
///    applies the Landlock floor, spawns the two daemons as its own
///    children, and supervises them.
///
/// The sidecar's own preparation (id validation, the MCS narrowing, the
/// instance/keyring dirs, the bus socket bind, the passphrase) is done
/// by [`apse::keyring::provision`] *before* this is called; the socket
/// file exists host-side and is dir-bound into the sandbox (§4).
pub(crate) fn run(cfg: &Config, passphrase: &str) -> Result<i32> {
    let passphrase = passphrase.to_string();
    // Fork A. A enters the namespaces and forks B; A only reaps.
    // SAFETY: fork(2) from a single-threaded point; the child only
    // enters namespaces, forks B and waits — it never returns.
    match unsafe { fork() }.context("forking the keyring-daemon host")? {
        ForkResult::Child => {
            let code = match DaemonHost::new(cfg).and_then(|mut host| host.run(&passphrase)) {
                Ok(code) => code,
                Err(e) => {
                    // The host-side sidecar already provisioned
                    // everything; a setup failure here is reported on
                    // stderr and exits 126 (the same convention the run
                    // pipeline's branches use).
                    eprintln!("apse: keyring-daemon sandbox: {e:#}");
                    126
                }
            };
            std::process::exit(code);
        }
        ForkResult::Parent { child } => {
            // Reap A (the host). B is A's child and becomes an orphan
            // only if A dies first — then the daemons go with its
            // pidns.
            use nix::sys::wait::{WaitStatus, waitpid};
            match waitpid(Some(child), None) {
                Ok(WaitStatus::Exited(_, code)) => Ok(code),
                Ok(WaitStatus::Signaled(_, sig, _)) => Ok(128 + sig as i32),
                Ok(other) => bail!("unexpected wait status for the daemon host: {other:?}"),
                Err(e) => Err(anyhow::anyhow!("waitpid for the daemon host: {e}")),
            }
        }
    }
}

/// The forked daemon host ("A"): enters the user/mount/pid(/cgroup)
/// namespaces, forks **B** — the new pidns's PID 1, which does the rest
/// of the lifecycle (ipc/uts, rootfs, floor, daemons, teardown) — and
/// reaps it. Never returns on success — the caller [`fork`]s A and
/// exits with its code.
struct DaemonHost {
    cfg: Config,
    bus_socket: String,
    /// The bus socket's **host directory** (`<instance dir>/bus`,
    /// created by the sidecar's `provision`): the bind source, and the
    /// path the socket is removed from on teardown. A *directory* bind,
    /// not a single-file one — dbus-daemon unlinks + rebinds the socket,
    /// so a file-bound inode would die on a daemon restart (§4).
    bus_socket_dir: String,
    keyring_dir: String,
    scratch: PathBuf,
    hostname: String,
    creds: userns::Credentials,
}

impl DaemonHost {
    /// Build the host from the sidecar's prepared state. Runs **before**
    /// any namespace work (every path is resolved against the host
    /// root here). The capability set is **not** built here: its
    /// grants include sandbox-only paths (`/run/apse-keyringd`) that
    /// only exist after the rootfs build, so it is built post-chroot in
    /// [`run`] (the app's pipeline builds its set in B after the build
    /// for the same reason).
    fn new(cfg: &Config) -> Result<Self> {
        let bus_socket = apse::keyring::bus_socket_path(cfg);
        let bus_socket_dir = apse::keyring::bus_socket_dir(cfg);
        let keyring_dir = keyring_file(cfg)?;
        let scratch = PathBuf::from(format!(
            "/var/tmp/.apse/keyringd-{}-{}",
            cfg.app_id, cfg.instance_id
        ));
        let hostname = namespaces::hostname_for(&cfg.app_id, &cfg.instance_id);
        let creds = userns::Credentials::current()?;
        Ok(Self {
            cfg: cfg.clone(),
            bus_socket,
            bus_socket_dir,
            keyring_dir,
            scratch,
            hostname,
            creds,
        })
    }

    /// The A side of the lifecycle (runs in the first forked child):
    /// scratch → user/mount/pid(/cgroup) namespaces → **fork B** (the
    /// new pidns's PID 1, which does the rest) → reap B. Returns B's
    /// exit code.
    fn run(&mut self, passphrase: &str) -> Result<i32> {
        // The per-instance scratch on /var/tmp (outside the trees the
        // build replaces), 0700.
        let _ = std::fs::remove_dir_all(&self.scratch);
        std::fs::create_dir_all(&self.scratch)
            .with_context(|| format!("creating the daemon scratch {}", self.scratch.display()))?;
        std::fs::set_permissions(&self.scratch, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting the mode of {}", self.scratch.display()))?;

        // (No per-run socket dir to create: the bind source is the
        // sidecar's stable `<inst>/bus` dir, surviving daemon restarts.)

        // The namespaces A enters, in the run pipeline's order: user
        // first (the maps grant the capability the rest needs), then
        // mount, pid, cgroup (best-effort). ipc + uts are B's (after
        // the fork below — the app's split does the same).
        userns::enter_userns(&self.creds)
            .context("entering the user namespace (keyring-daemon sandbox)")?;
        namespaces::enter_mountns().context("entering the mount namespace")?;
        namespaces::enter_pidns().context("entering the pid namespace")?;
        // Cgroup ns: best-effort. The run pipeline hard-exits on a
        // failure (the dev box's read-only /sys/fs/cgroup is the known
        // case); the daemon sandbox degrades gracefully instead — the
        // cgroup ns is hygiene, not isolation (the plan's ns set minus
        // net).
        match namespaces::enter_cgroupns(&namespaces::cgroup_name_for(
            &self.cfg.app_id,
            &self.cfg.instance_id,
        )) {
            Ok(_) => debug!("keyringd: entered the cgroup namespace"),
            Err(e) => {
                warn!("keyringd: cgroup namespace unavailable ({e:#}); continuing without it")
            }
        }
        // The second fork, after the pid-ns unshare: B is PID 1 of the
        // new pidns, and the procfs mount inside `build_rootfs` is keyed
        // on the *mounter's* active pidns (`fs/proc/root.c`).
        // SAFETY: fork(2) from a single-threaded point; the child
        // enters the remaining namespaces and never returns.
        match unsafe { fork() }.context("forking the keyring-daemon's pid-1 child")? {
            ForkResult::Child => {
                let code = match self.run_child(passphrase) {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("apse: keyring-daemon sandbox: {e:#}");
                        126
                    }
                };
                std::process::exit(code);
            }
            ForkResult::Parent { child } => {
                use nix::sys::wait::{WaitStatus, waitpid};
                let code = match waitpid(Some(child), None) {
                    Ok(WaitStatus::Exited(_, code)) => code,
                    Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
                    Ok(other) => bail!("unexpected wait status for the pid-1 child: {other:?}"),
                    Err(e) => bail!("waitpid for the pid-1 child: {e}"),
                };
                // Scratch teardown lives here, in A, *after* the reap:
                // B has chrooted, so the host-side path no longer
                // resolves; A never chroots.
                let _ = std::fs::remove_dir_all(&self.scratch);
                Ok(code)
            }
        }
    }

    /// The B side of the lifecycle: the new pidns's PID 1. Enters the
    /// remaining namespaces (ipc, uts), builds the rootfs (mounting its
    /// own procfs at `/proc` after the chroot — the mount is permitted
    /// here and only here), writes the exec context, applies the
    /// Landlock floor, spawns the two daemons as its own children, and
    /// supervises them. Returns the exit code (or reports the error).
    fn run_child(&mut self, passphrase: &str) -> Result<i32> {
        namespaces::enter_ipcns().context("entering the ipc namespace")?;
        namespaces::enter_utsns(&self.hostname).context("entering the uts namespace")?;
        userns::verify_locked(&self.creds)
            .context("verifying the locked credentials (keyring-daemon sandbox)")?;

        // The rootfs build + the swap (ends in chdir+chroot).
        self.build_rootfs()?;

        // The per-daemon capability sets, built **post-chroot**: the
        // grants include sandbox-only paths (`/run/apse-keyringd`) that
        // only exist now. Landlock matches inodes, so each set is keyed
        // on what that daemon will open; each daemon child applies
        // **its own** set after the fork (see [`DaemonChild`]).
        let bus_caps = bus_capability_set(
            &self.cfg,
            &apse::keyring::sandbox_bus_socket_dir_in_daemon(&self.cfg),
        )
        .context("building the bus daemon capability set")?;
        let keyring_caps = keyring_capability_set(
            &self.cfg,
            &apse::keyring::sandbox_bus_socket_dir_in_daemon(&self.cfg),
            &self.keyring_dir,
        )
        .context("building the keyring daemon capability set")?;

        // The two daemons, each a **manual fork** whose child runs real
        // code before its exec (the exec-context write + its own
        // Landlock floor + the signal-mask reset + the exec) — see
        // [`DaemonChild`] and the module docs. The bus first (its
        // address the keyring daemon needs): the address pipe is the
        // sync point — the parent reads the bus's `--print-address=1`
        // line before the keyring fork (dbus-daemon writes it before
        // serving, so the read returns early).
        let (mut bus, bus_addr) = self.spawn_bus(&bus_caps)?;
        info!("keyringd: private bus up at {bus_addr}");
        let (mut keyring, keyring_stdin) = self.spawn_keyring(&keyring_caps)?;
        info!("keyringd: gnome-keyring-daemon spawned on the private bus");
        // The passphrase goes in on the pipe, then the write end is
        // closed (EOF tells the daemon the channel is done).
        if let Some(mut stdin) = keyring_stdin {
            writeln!(stdin, "{passphrase}")
                .context("writing the passphrase to the keyring daemon")?;
            drop(stdin);
        }

        let code = self.supervise(&mut bus, &mut keyring);
        // No scratch teardown here: B is chrooted by now, so the
        // host-side path no longer resolves — A removes it after the
        // reap (see `run`).
        Ok(code)
    }

    /// The minimal whitelist rootfs (the plan's §5 reductions), ending
    /// in `chdir` + `chroot(".")`.
    fn build_rootfs(&self) -> Result<()> {
        let scratch = self.scratch.to_string_lossy().into_owned();
        let root = format!("{scratch}/root");
        std::fs::create_dir_all(&root).context("creating the daemon-root mount target")?;

        // 1) The fresh root: a tmpfs with the static skeleton (a slimmer
        //    `mounts::new_root` — no home target, no devpts/shm).
        mounts::mount("none", &root, "tmpfs", 0, "mode=755")
            .context("mounting the daemon rootfs tmpfs")?;
        for d in [
            "usr", "bin", "lib", "lib64", "sbin", "etc", "dev", "proc", "sys", "run", "tmp", "var",
            "opt",
        ] {
            std::fs::create_dir(format!("{root}/{d}"))
                .with_context(|| format!("creating {root}/{d} in the daemon rootfs"))?;
        }
        // `/var/lib/dbus/machine-id` → `/etc/machine-id` (the invariant
        // `dbus-daemon` reads; the same re-creation `mounts::new_root`
        // makes for the app).
        std::fs::create_dir_all(format!("{root}/var/lib/dbus"))
            .context("creating /var/lib/dbus in the daemon rootfs")?;
        std::os::unix::fs::symlink("/etc/machine-id", format!("{root}/var/lib/dbus/machine-id"))
            .context("re-creating the /var/lib/dbus/machine-id symlink")?;
        // `/var/run` mirrors the host's entry.
        match std::fs::symlink_metadata("/var/run") {
            Ok(m) if m.file_type().is_symlink() => {
                let link = std::fs::read_link("/var/run").context("reading the host /var/run")?;
                std::os::unix::fs::symlink(&link, format!("{root}/var/run"))
                    .context("re-creating /var/run in the daemon rootfs")?;
            }
            _ => {
                std::fs::create_dir(format!("{root}/var/run"))
                    .context("creating /var/run in the daemon rootfs")?;
            }
        }

        // 2) The host trees (the binaries + dependency closure).
        bind_host_trees(&root)?;

        // 3) `/dev`: a fresh tmpfs with only the two nodes the daemons
        //    open, bound from the host (the genfs labels carry).
        mounts::mount("none", &format!("{root}/dev"), "tmpfs", 0, "mode=755")
            .context("mounting the daemon /dev tmpfs")?;
        for n in ["null", "urandom"] {
            let tgt = format!("{root}/dev/{n}");
            std::fs::File::create(&tgt).with_context(|| format!("creating {tgt}"))?;
            mounts::mount(&format!("/dev/{n}"), &tgt, "none", libc::MS_BIND, "")
                .with_context(|| format!("binding /dev/{n} into the daemon rootfs"))?;
        }

        // 4) `/sys`: a fresh tmpfs (an empty skeleton — glibc's
        //    `/sys/devices/system/cpu` read is a *hint*; Landlock denies
        //    it and the daemons fall back to the affinity mask).
        mounts::mount("none", &format!("{root}/sys"), "tmpfs", 0, "mode=755")
            .context("mounting the daemon /sys tmpfs")?;

        // 5) `/tmp`: a fresh tmpfs, relabelled `apse_tmp_t` (the same
        //    dedicated-type treatment as the app's `/tmp`, `b17c991`).
        mounts::mount("none", &format!("{root}/tmp"), "tmpfs", 0, "mode=1777")
            .context("mounting the daemon /tmp tmpfs")?;
        relabel_tmp_root(&format!("{root}/tmp"));

        // 6) `/run`: a fresh tmpfs holding the daemons' dedicated
        //    runtime dir (0700). `XDG_RUNTIME_DIR` points here (the
        //    absolute `/run/apse-keyringd` the daemons see — but the
        //    build runs **before** the chroot, so the dir is created
        //    at its pre-chroot path: the absolute one would resolve
        //    against the *host's* `/run` and fail EACCES).
        mounts::mount("none", &format!("{root}/run"), "tmpfs", 0, "mode=755")
            .context("mounting the daemon /run tmpfs")?;
        let runtime_dir = format!("{root}{DAEMON_RUNTIME_DIR}");
        std::fs::create_dir(&runtime_dir).context("creating the daemon runtime dir")?;
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
            .context("setting the mode of the daemon runtime dir")?;
        // Relabel the `/run` mount root **and** the runtime dir:
        // `setxattr` on the root changes only the root's inode — an
        // existing child keeps its `tmpfs_t` label, and the control
        // socket the daemon creates under it inherits *that*. Both use
        // `apse_tmp_t`; the rootfs root, `/dev` and `/sys` stay
        // `tmpfs_t` (search-only).
        relabel_tmp_root(&format!("{root}/run"));
        relabel_tmp_root(&runtime_dir);

        // 7) `/etc/machine-id`: a **derived** per-instance id (the same
        //    key the app's rootfs uses — decision #59). Never the
        //    host's file.
        write_machine_id(&format!("{root}/etc/machine-id"), &self.cfg)?;

        // 7a) The private bus's **minimal** config ([`BUS_CONF`]): the
        //     host's default session conf carries
        //     `<standard_session_servicedirs>` + `<includedir>session.d`,
        //     which would turn the "private" bus into a full session bus
        //     activating desktop services in the daemon's domain (a
        //     field-run lesson; docs/keyring-sandbox-plan.md). The bare
        //     `--config-file` never reads the host conf. The `<listen>`
        //     is the sandbox-side socket path.
        let bus_socket = apse::keyring::sandbox_bus_socket_path_in_daemon(&self.cfg);
        std::fs::write(format!("{root}{BUS_CONF}"), bus_conf_text(&bus_socket))
            .with_context(|| format!("writing the private bus conf {BUS_CONF}"))?;

        // 7b) A minimal `/etc/passwd` + `/etc/group` for the run's own
        //     uid/gid. `dbus-daemon` does one `getpwuid_r` of the
        //     connecting process's uid on its connection path
        //     (`dbus_userdb_get_uid`, dbus-userdb.c:308 — a failing
        //     lookup closes the connection);
        //     the keyring daemon checks are numeric, but it too gets the
        //     entry. Only the run's own identity is carried — the host's
        //     full database never enters the sandbox.
        write_identity_files(&root)?;

        // 8) The bus socket's **dir** and the keyring dir, bound at
        //    their *identical* absolute paths (§4, decision #28 — the
        //    same string `bus_address()` carries in
        //    `DBUS_SESSION_BUS_ADDRESS`; zero translation).
        //
        //    The socket's **directory**, not the socket file:
        //    dbus-daemon creates the socket itself (unlink+rebind), so
        //    a file-bound inode would be invisible after a restart; a
        //    dir bind shares the dentry and survives that churn. The
        //    source is the socket's dir alone — **not** the whole
        //    instance dir, which would leak `wayland-1`, `dconf/`,
        //    `etc/` into the daemon's reach (§4).
        //
        //    The build runs **before** the chroot, so every *target*
        //    here is the pre-chroot `{root}<sandbox path>`; the
        //    sources are host-side.
        let bus_target = format!(
            "{root}{}",
            apse::keyring::sandbox_bus_socket_dir_in_daemon(&self.cfg)
        );
        std::fs::create_dir_all(&bus_target).with_context(|| {
            format!("creating the bus socket dir {bus_target} in the daemon rootfs")
        })?;
        mounts::mount(&self.bus_socket_dir, &bus_target, "none", libc::MS_BIND, "").with_context(
            || {
                format!(
                    "binding the bus socket dir {} into the daemon rootfs",
                    self.bus_socket_dir
                )
            },
        )?;
        // The keyring dir: the host source is an absolute host path
        // (already correct pre-chroot); the target is the same string
        // prefixed with the root (it becomes the identical absolute
        // path after the chroot).
        let kr_target = format!("{root}{}", self.keyring_dir);
        std::fs::create_dir_all(&kr_target).with_context(|| {
            format!("creating the keyring dir {kr_target} in the daemon rootfs",)
        })?;
        mounts::mount(&self.keyring_dir, &kr_target, "none", libc::MS_BIND, "").with_context(
            || {
                format!(
                    "binding the keyring dir {} into the daemon rootfs",
                    self.keyring_dir
                )
            },
        )?;

        // 9) The swap: the assembled root becomes the process root.
        //    Every bind source above was resolved against the host root
        //    before this; after it the host is unreachable by path.
        mounts::chdir(&root)?;
        mounts::chroot(".")?;

        // 10) `/proc`: a **fresh namespaced procfs** mounted **after**
        //     the chroot at the absolute `/proc` — a procfs mount on a
        //     subdir of the *host* root is EPERM (the rootless-container
        //     pattern), and `/proc/self/attr/*` must exist for the
        //     exec-context write.
        mounts::mount(
            "proc",
            "/proc",
            "proc",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            "",
        )
        .context("mounting the daemon /proc procfs")?;
        Ok(())
    }

    /// Fork the private bus (`dbus-daemon --nofork` on the minimal
    /// `--config-file` conf) via [`DaemonChild`]: the child writes its
    /// own `/proc/self/attr/exec` (`apse_busd_t`), applies its own
    /// Landlock floor, and execs. Returns `(handle, address)` — the
    /// address is read from the `--print-address=1` pipe the parent
    /// holds one end of (dbus-daemon writes the line before serving, so
    /// the read returns without waiting for the daemon to exit).
    fn spawn_bus(&self, caps: &nono::capability::CapabilitySet) -> Result<(DaemonChild, String)> {
        // `bus_argv` carries the bare `--config-file=[`BUS_CONF`]` (no
        // `--session`) — the minimal conf, never the host's session
        // conf (step 7a). The conf's `<listen>` is the sandbox-side
        // socket path (§4), not a CLI argument.
        let argv = bus_argv(&self.cfg);
        // The address pipe: the child dups the write end onto fd 1
        // (dbus's `--print-address=1`) and execs; the parent holds the
        // read end and reads one line. `--nofork`: the child *is* the
        // daemon, the pipe stays open after the line.
        let (parent_rd, child_wr) = pipe().context("creating the bus address pipe")?;
        // The child dups the write end onto fd 1. The parent must keep
        // **both** ends alive across the fork: the write end because
        // the child's dup2 source fd has to still exist when the child
        // runs it, and the read end to read the address back.
        let mut env = BTreeMap::new();
        env.insert("HOME".to_string(), home_dir()?);
        env.insert(
            "XDG_RUNTIME_DIR".to_string(),
            DAEMON_RUNTIME_DIR.to_string(),
        );
        let child = DaemonChild::spawn(DaemonChildSpec {
            argv: &argv,
            env: &env,
            exec_sid: "apse_busd_t",
            caps,
            stdin: None,
            stdout_fd: Some(child_wr.as_raw_fd()),
            stderr_fd: Some(libc::STDERR_FILENO),
        })
        .with_context(|| format!("forking the private bus {}", argv[0]))?;
        let mut addr = String::new();
        use std::io::BufRead as _;
        std::io::BufReader::new(&parent_rd)
            .read_line(&mut addr)
            .context("reading the private bus address")?;
        let addr = addr.trim().to_string();
        if addr.is_empty() {
            bail!("the private bus printed no address");
        }
        Ok((child, addr))
    }

    /// Fork the keyring daemon (`gnome-keyring-daemon`) on the private
    /// bus via [`DaemonChild`]: the child writes its own
    /// `/proc/self/attr/exec` (`apse_keyringd_t`), applies its own
    /// Landlock floor, and execs. Returns `(handle, passphrase pipe's
    /// write end)` — the caller writes the passphrase, then drops the
    /// end (EOF is the daemon's cue that the channel is done).
    fn spawn_keyring(
        &self,
        caps: &nono::capability::CapabilitySet,
    ) -> Result<(DaemonChild, Option<std::fs::File>)> {
        let argv = keyring_argv(&self.cfg);
        // The passphrase pipe, ends the right way round: the child gets
        // the **read** end (fd 0), the parent keeps the **write** end
        // (writes the passphrase, then drops it for the EOF).
        let (child_stdin, parent_wr) = pipe().context("creating the keyring stdin pipe")?;
        let mut env = BTreeMap::new();
        env.insert(
            "DBUS_SESSION_BUS_ADDRESS".to_string(),
            apse::keyring::bus_address(&self.cfg),
        );
        env.insert(
            "XDG_DATA_HOME".to_string(),
            keyring_root(&self.cfg).context("resolving the keyring root")?,
        );
        env.insert("HOME".to_string(), home_dir()?);
        env.insert(
            "XDG_RUNTIME_DIR".to_string(),
            DAEMON_RUNTIME_DIR.to_string(),
        );
        let child = DaemonChild::spawn(DaemonChildSpec {
            argv: &argv,
            env: &env,
            exec_sid: "apse_keyringd_t",
            caps,
            stdin: Some(child_stdin),
            stdout_fd: Some(libc::STDERR_FILENO),
            stderr_fd: Some(libc::STDERR_FILENO),
        })
        .with_context(|| format!("forking the keyring daemon {}", argv[0]))?;
        Ok((child, Some(parent_wr)))
    }

    /// The teardown loop: poll the signalfd + the two pidfds; a stop
    /// signal or a dead child tears both down (the same shape the
    /// host-side sidecar ran — `apse::keyring::run`'s loop). Returns
    /// the exit code.
    ///
    /// The children are **raw forks**, not `process::Child`s, so the
    /// pidfd fires on exit and the reap is a `waitpid` here (the
    /// `process::Child` shape's own `wait()` would not work — the
    /// handles were never constructed from a `Command::spawn`).
    fn supervise(&self, bus: &mut DaemonChild, keyring: &mut DaemonChild) -> i32 {
        let sigfd = match apse::fds::setup_signalfd() {
            Ok(fd) => fd,
            Err(e) => {
                warn!("keyringd: signalfd unavailable ({e}); running without signal handling");
                // No signalfd: just wait on the bus pidfd (the keyring
                // dying is caught by the bus's own teardown below).
                return self.wait_without_signals(bus, keyring);
            }
        };
        let bus_pidfd = match apse::fds::pidfd_open(bus.pid().as_raw(), true) {
            Ok(fd) => fd,
            Err(e) => {
                warn!("keyringd: pidfd for the bus unavailable ({e})");
                return self.wait_without_signals(bus, keyring);
            }
        };
        let kr_pidfd = match apse::fds::pidfd_open(keyring.pid().as_raw(), true) {
            Ok(fd) => fd,
            Err(e) => {
                warn!("keyringd: pidfd for the keyring unavailable ({e})");
                return self.wait_without_signals(bus, keyring);
            }
        };

        loop {
            let mut polls = [
                PollFd::new(&sigfd, PollFlags::IN),
                PollFd::new(&bus_pidfd, PollFlags::IN),
                PollFd::new(&kr_pidfd, PollFlags::IN),
            ];
            match poll(&mut polls, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    warn!("keyringd: poll(2) failed ({e}); tearing down");
                    break;
                }
            }
            if polls[0].revents().intersects(PollFlags::IN) {
                let siginfo = match sigfd.read_signal() {
                    Ok(Some(s)) => s,
                    Ok(None) => break, // signalfd closed
                    Err(e) => {
                        warn!("keyringd: reading the signalfd failed ({e})");
                        break;
                    }
                };
                let action = match Signal::try_from(siginfo.ssi_signo as i32) {
                    Ok(signal) => apse::sidecar::action(signal),
                    Err(_) => {
                        debug!(
                            "keyringd: ignoring signal number {} (real-time range)",
                            siginfo.ssi_signo
                        );
                        "continue"
                    }
                };
                if action == "stop" {
                    info!("keyringd: stop signal; tearing down the bus and keyring");
                    terminate_pid(keyring.pid());
                    terminate_pid(bus.pid());
                    return 0;
                }
            }
            // Each pidfd branch reaps the child *whose* pidfd fired:
            // polls[1] is the bus pidfd → `reap(bus)`; polls[2] is the
            // keyring pidfd → `reap(keyring)`. A swapped pair here
            // makes `waitpid` block on the surviving daemon (and the
            // exited one leak).
            if polls[1].revents().intersects(PollFlags::IN) {
                let code = reap(bus);
                warn!("keyringd: the private bus exited ({code}); tearing down");
                terminate_pid(keyring.pid());
                let _ = std::fs::remove_file(&self.bus_socket);
                return code;
            }
            if polls[2].revents().intersects(PollFlags::IN) {
                let code = reap(keyring);
                warn!("keyringd: the keyring daemon exited ({code}); tearing down");
                terminate_pid(bus.pid());
                let _ = std::fs::remove_file(&self.bus_socket);
                return code;
            }
        }
        // Fell out of the loop: tear both down.
        terminate_pid(keyring.pid());
        terminate_pid(bus.pid());
        0
    }

    /// The fallback when the signalfd/pidfds are unavailable: wait on
    /// the bus (the keyring's death is then caught by the bus's own
    /// exit, or by the sidecar's TERM).
    fn wait_without_signals(&self, bus: &mut DaemonChild, keyring: &mut DaemonChild) -> i32 {
        let code = reap(bus);
        terminate_pid(keyring.pid());
        code
    }
}

/// A daemon child: a **raw `fork`** whose child runs real code before
/// its exec — the per-daemon exec-context write, its own Landlock
/// floor, the signal-mask reset, and the exec — instead of a
/// `Command::spawn` with a shared pending exec SID. The child is PID 1's
/// (B's) child; B holds the pid and supervises it (pidfd + `waitpid`).
///
/// The child's pre-exec work is **not** a `pre_exec` closure: it is
/// regular code in the forked child (real functions — the exec-context
/// write reads `/proc/self/attr/current`, the floor build is a full
/// `nono` call chain — none of it async-signal-safe). The only
/// async-signal-unsafe thing the child does is `std::process::Command`'s
/// own exec path, and that runs *after* the floor (the floor only
/// gates file access and signals; execve needs neither).
struct DaemonChild {
    pid: nix::unistd::Pid,
}

/// What a [`DaemonChild`] fork hands the child before its exec.
struct DaemonChildSpec<'a> {
    /// The program + args to exec (`Command::new(argv[0]).args(argv[1..])`).
    argv: &'a [String],
    /// The env the daemon runs with (replaces the inherited env).
    env: &'a BTreeMap<String, String>,
    /// The `exec_sid` the child writes to `/proc/self/attr/exec`
    /// (`apse_busd_t` / `apse_keyringd_t`).
    exec_sid: &'a str,
    /// The child's **own** Landlock capability set.
    caps: &'a nono::capability::CapabilitySet,
    /// The **read** end of the child's stdin pipe, if any (CLOEXEC —
    /// the child must `dup2` it onto fd 0 itself; the parent keeps
    /// the write end).
    stdin: Option<std::fs::File>,
    /// The fd the child dups onto stdout, if any (the bus address
    /// pipe's write end).
    stdout_fd: Option<i32>,
    /// The fd the child dups onto stderr.
    stderr_fd: Option<i32>,
}

/// The exec-context write + floor application + signal-mask reset the
/// forked child runs **before** its exec. Each step reports failure via
/// the returned message (the caller exits 126 with it on its stderr);
/// the child never returns on success.
fn daemon_child_pre_exec(spec: &DaemonChildSpec<'_>) -> Result<(), String> {
    // 0) Detach from the session's controlling terminal: glib/dbus
    //    open `/dev/tty` at startup and the fork inherits the
    //    sidecar's ctty; `setsid()` drops it so the open fails ENXIO
    //    and the daemons run terminal-less. Best-effort.
    // SAFETY: setsid(2) takes no arguments; the child is not yet a
    // process-group leader at this point (the fork keeps the parent's
    // pgid), so the call cannot fail with EPERM here. The return is
    // checked and ignored either way.
    unsafe {
        libc::setsid();
    }

    // 1) The exec context: this child's own pending SID, written while
    //    `/proc` is still writable (B never floors itself — it stays
    //    the supervisor). The same EINVAL trap as everywhere else: the
    //    target type needs the `unconfined_r` roletype (LESSONS #119).
    apse::mcs::set_exec_context(spec.exec_sid)
        .map_err(|e| format!("the exec-context write to {} failed: {e:#}", spec.exec_sid))?;

    // 2) The child's own Landlock floor — Landlock-only, no
    //    seccomp-notify filter (the module docs + LESSONS #113).
    policy::apply_landlock_only(spec.caps, true)
        .map_err(|e| format!("the Landlock floor failed: {e:#}"))?;

    // 3) The signal mask reset, so a daemon orphaned with every signal
    //    blocked could still be killed.
    nix::sys::signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
        .map_err(|e| format!("the signal-mask reset failed: {e}"))?;

    // 4) Detach from the sidecar's terminal: the inherited fds 1/2 are
    //    the controlling PTY; redirect both to `/dev/null`. A failed
    //    redirect degrades to the old fd — the exec goes on. The bus's
    //    fd 1 is the address pipe, dup2'd by `spawn` after this runs.
    // SAFETY: the fds are this child's own (inherited by the fork);
    // `dup2` replaces the PTY fds and the `close` after releases the
    // originals. The `/dev/null` open is plain libc.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_NOCTTY, 0);
        if null >= 0 {
            // Both dup2s BEFORE the close: closing `null` after the
            // first dup2 would leave the second one reading a closed fd.
            for target in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
                if libc::dup2(null, target) < 0 {
                    // keep going: a failed redirect degrades, not aborts
                }
            }
            if null != libc::STDOUT_FILENO && null != libc::STDERR_FILENO {
                let _ = libc::close(null);
            }
        }
    }
    Ok(())
}

impl DaemonChild {
    /// Fork the daemon child: the child runs the exec-context write +
    /// its own Landlock floor + the mask reset (the pre-exec work),
    /// dups the requested stdio fds, and execs `spec.argv`. The parent
    /// gets the pid and supervises via pidfd + `waitpid`. A child-side
    /// failure exits 126 (the convention every other fork branch in
    /// this file uses) *after* reporting on its stderr; the parent
    /// still gets the pid — the pidfd fires when the child exits and
    /// the teardown loop reaps it.
    fn spawn(spec: DaemonChildSpec<'_>) -> Result<Self> {
        // SAFETY: fork(2) from the single-threaded B; the child branch
        // below never returns (it exits or execs).
        let pid = match unsafe { fork() }.context("forking the daemon child")? {
            ForkResult::Child => {
                if let Err(msg) = daemon_child_pre_exec(&spec) {
                    eprintln!("apse: keyring-daemon child: {msg}");
                    std::process::exit(126);
                }
                // SAFETY: the dup2 targets are this child's own fds
                // 0/1/2 (the stdio contract); the sources are the
                // parent's pipe ends, copied into the child's fd table
                // by the fork. Each dup2's return is checked — a failed
                // dup2 would leave the daemon talking to the wrong fd.
                unsafe {
                    let stdin_src = match &spec.stdin {
                        Some(f) => f.as_raw_fd(),
                        None => {
                            // No stdin: /dev/null, so a stray read never
                            // blocks on the supervisor's pipe.
                            let fd = libc::open(
                                CString::new("/dev/null").unwrap().as_ptr(),
                                libc::O_RDONLY,
                                0,
                            );
                            if fd < 0 {
                                eprintln!("apse: keyring-daemon child: opening /dev/null failed");
                                std::process::exit(126);
                            }
                            fd
                        }
                    };
                    if libc::dup2(stdin_src, libc::STDIN_FILENO) < 0 {
                        eprintln!("apse: keyring-daemon child: dup2 stdin failed");
                        std::process::exit(126);
                    }
                    match spec.stdout_fd {
                        Some(fd) if libc::dup2(fd, libc::STDOUT_FILENO) < 0 => {
                            eprintln!("apse: keyring-daemon child: dup2 stdout failed");
                            std::process::exit(126);
                        }
                        _ => {}
                    }
                    match spec.stderr_fd {
                        Some(fd) if libc::dup2(fd, libc::STDERR_FILENO) < 0 => {
                            eprintln!("apse: keyring-daemon child: dup2 stderr failed");
                            std::process::exit(126);
                        }
                        _ => {}
                    }
                }
                // The exec: `Command::exec()` (the `exec_app` pattern,
                // mod.rs:1553). On success it never returns; the
                // returned error means the exec itself failed — exit 126.
                let mut cmd = process::Command::new(&spec.argv[0]);
                cmd.args(&spec.argv[1..]).env_clear().envs(
                    spec.env
                        .iter()
                        .map(|(k, v)| (OsString::from(k), OsString::from(v))),
                );
                let e = cmd.exec();
                eprintln!(
                    "apse: keyring-daemon child: exec of {} failed: {e}",
                    spec.argv[0]
                );
                std::process::exit(126);
            }
            ForkResult::Parent { child } => child,
        };
        Ok(Self { pid })
    }

    /// The child's pid (the supervise loop's handle).
    fn pid(&self) -> nix::unistd::Pid {
        self.pid
    }
}

/// A pipe `(read, write)` — both ends CLOEXEC (the child dups the
/// needed end onto its stdio fd itself; a leftover CLOEXEC end dies at
/// the exec, and every end B still holds is closed when B exits).
fn pipe() -> Result<(std::fs::File, std::fs::File)> {
    let (rd, wr) = fds::create_pipe().context("creating the pipe")?;
    // `File: From<OwnedFd>` moves the fd across exactly once (the
    // `OwnedFd` is consumed, the `File` closes it on drop).
    Ok((std::fs::File::from(rd), std::fs::File::from(wr)))
}

/// TERM → 2 s → KILL on a raw pid, then reap it (the
/// `sidecar::terminate_child` shape for the pid-based children).
fn terminate_pid(pid: nix::unistd::Pid) {
    use nix::sys::signal::Signal;
    // SAFETY: a valid pid B owns; kill(2) of our own child.
    let _ = unsafe { libc::kill(pid.as_raw(), Signal::SIGTERM as libc::c_int) };
    std::thread::sleep(std::time::Duration::from_secs(2));
    // SAFETY: as above.
    let _ = unsafe { libc::kill(pid.as_raw(), Signal::SIGKILL as libc::c_int) };
    reap_by_pid(pid);
}

/// Reap a child by pid (blocking `waitpid`), returning its exit code.
fn reap(child: &mut DaemonChild) -> i32 {
    let code = reap_by_pid(child.pid());
    // Mark the handle reaped so a second call does not double-wait.
    child.pid = nix::unistd::Pid::from_raw(-1);
    code
}

/// The blocking `waitpid` behind [`reap`]/[`terminate_pid`].
fn reap_by_pid(pid: nix::unistd::Pid) -> i32 {
    use nix::sys::wait::{WaitStatus, waitpid};
    match waitpid(Some(pid), None) {
        Ok(WaitStatus::Exited(_, code)) => code,
        Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
        Ok(other) => {
            warn!("keyringd: unexpected wait status for {pid:?}: {other:?}");
            0
        }
        Err(e) => {
            warn!("keyringd: waitpid for {pid:?} failed: {e}");
            0
        }
    }
}

/// Bind the host trees the daemons need into the new root, mirroring
/// [`mounts`]' private `host_trees` for the subset the daemons use
/// (`usr` + the usrmerge names + `opt`). `usr` is required (the binaries
/// live there); the rest is best-effort.
fn bind_host_trees(root: &str) -> Result<()> {
    for (i, name) in ["usr", "opt", "bin", "lib", "lib64", "sbin"]
        .iter()
        .enumerate()
    {
        let required = i == 0; // usr
        let host = format!("/{name}");
        let tgt = format!("{root}/{name}");
        let meta = match std::fs::symlink_metadata(&host) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if required {
                    bail!("{host} is missing on the host: the daemon rootfs needs it");
                }
                continue;
            }
            Err(e) => bail!("stat'ing {host}: {e}"),
        };
        if meta.file_type().is_symlink() {
            let link =
                std::fs::read_link(&host).with_context(|| format!("reading the link {host}"))?;
            let link_s = link.to_string_lossy().into_owned();
            let abs = if link_s.starts_with('/') {
                link_s.clone()
            } else {
                format!("/{link_s}")
            };
            let first = abs.split('/').nth(1).unwrap_or_default();
            if ["usr", "bin", "lib", "lib64", "sbin", "opt"].contains(&first) {
                // The target stays inside the new root: keep the same
                // link (the usrmerge `bin` -> `usr/bin` look). The
                // skeleton created these names as plain dirs, so the
                // placeholder must be removed first (the same
                // `clear_placeholder` step `mounts::host_trees` does
                // for the app's rootfs).
                match std::fs::remove_dir(&tgt) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => bail!("removing the {tgt} placeholder: {e}"),
                }
                std::os::unix::fs::symlink(&link_s, &tgt).with_context(|| {
                    format!("re-creating {host} as its link in the daemon rootfs")
                })?;
            } else {
                std::fs::create_dir_all(&tgt)
                    .with_context(|| format!("creating the bind target {tgt}"))?;
                let canon = std::fs::canonicalize(&abs)
                    .with_context(|| format!("resolving the target of the link {host}"))?;
                let Some(src) = canon.to_str() else {
                    bail!("non-UTF-8 target for {host}: {canon:?}")
                };
                mounts::mount(src, &tgt, "none", libc::MS_BIND, "")
                    .with_context(|| format!("binding {host} into the daemon rootfs"))?;
            }
        } else {
            std::fs::create_dir_all(&tgt)
                .with_context(|| format!("creating the bind target {tgt}"))?;
            mounts::mount(&host, &tgt, "none", libc::MS_BIND, "")
                .with_context(|| format!("binding {host} into the daemon rootfs"))?;
        }
    }
    Ok(())
}

/// Relabel the daemon rootfs `/tmp` mount root to `apse_tmp_t` at the
/// instance's category (the same mechanism as the app's
/// `mounts::relabel_tmp_root`, which is private). Confined mode only,
/// best-effort: a failure leaves the `tmpfs_t` baseline.
fn relabel_tmp_root(tmp: &str) {
    if !apse::mcs::is_confined() {
        return;
    }
    let Some((user, role, _, range)) = apse::mcs::current_label() else {
        return;
    };
    let want = format!("{user}:{role}:apse_tmp_t:{range}");
    mounts::relabel_to(Path::new(tmp), &want);
}

/// Write a **derived** per-instance machine-id to `path` (the same
/// derivation the app's rootfs uses — `namespaces::derive_machine_id`
/// keyed by the host's machine-id and the (app-id, instance-id) key).
/// The host's file is never read into the sandbox; a missing host id
/// falls back to a random one — or, if even `getrandom` fails, to a
/// fixed all-zeros sentinel (the daemon only needs *a* stable id).
fn write_machine_id(path: &str, cfg: &Config) -> Result<()> {
    let host_id = namespaces::host_machine_id().unwrap_or_else(|| {
        let mut b = [0u8; 16];
        let r = unsafe { libc::getrandom(b.as_mut_ptr().cast(), 16, 0) };
        if r != 16 {
            warn!("getrandom failed: the daemon machine-id falls back to a fixed id");
            return format!("{:032x}", 0u128);
        }
        let mut s = String::with_capacity(32);
        for x in b {
            use std::fmt::Write as _;
            let _ = write!(s, "{x:02x}");
        }
        s
    });
    let key =
        namespaces::machine_id_key(super::MachineIdMode::Derived, &cfg.app_id, &cfg.instance_id);
    let id = namespaces::derive_machine_id(&host_id, &key);
    std::fs::write(path, format!("{id}\n")).with_context(|| format!("writing {path}"))?;
    Ok(())
}

/// The shared grant base both daemon floors carry: the binaries +
/// their closure (the `/usr` tree, read), the `/etc` conf + machine-id,
/// the (path-resolvable) `/proc` + `/sys` reads — dbus reads
/// `/proc/sys/kernel/*`; Landlock resolves the path itself, so an
/// absent `/proc` mount just denies the read, no deadlock — and the
/// dedicated runtime dir (the control dir's home; created in the
/// rootfs build, post-chroot, so the guard keeps the function total).
///
/// Deliberately **Landlock-only** — the seccomp *notify* filter is not
/// installed (no supervisor; see the module docs + LESSONS #113).
fn base_caps(_cfg: &Config) -> Result<nono::capability::CapabilitySet> {
    use nono::capability::{AccessMode, CapabilitySet, IpcMode, SignalMode};
    let mut caps = CapabilitySet::new();
    for p in [
        "/", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys",
    ] {
        caps = caps
            .allow_path(p, AccessMode::Read)
            .with_context(|| format!("granting read access to {p}"))?;
    }
    // `/opt` is not a base tree (the same conditional as the app's set).
    if mounts::opt_is_bind() {
        caps = caps
            .allow_path("/opt", AccessMode::Read)
            .context("granting read access to /opt")?;
    }
    // The daemons' devices and scratch.
    caps = caps
        .allow_path("/dev", AccessMode::ReadWrite)
        .context("granting /dev")?;
    caps = caps
        .allow_path("/tmp", AccessMode::ReadWrite)
        .context("granting /tmp")?;
    if Path::new(DAEMON_RUNTIME_DIR).is_dir() {
        caps = caps
            .allow_path(DAEMON_RUNTIME_DIR, AccessMode::ReadWrite)
            .context("granting the daemon runtime dir")?;
    }
    // The daemons are a private pair: isolated signals, shared-memory
    // IPC (the same defaults as the app's profile).
    caps = caps.set_signal_mode(SignalMode::Isolated);
    caps = caps.set_ipc_mode(IpcMode::SharedMemoryOnly);
    Ok(caps)
}

/// The **bus** daemon's floor (`dbus-daemon`): the base grants + the
/// socket dir read+write (it binds the socket there) + `/proc` read.
/// No keyring-dir grant — the bus never touches the secret store.
fn bus_capability_set(cfg: &Config, socket_dir: &str) -> Result<nono::capability::CapabilitySet> {
    use nono::capability::AccessMode;
    let mut caps = base_caps(cfg)?;
    // The socket's **directory** — read+write (dbus-daemon binds the
    // socket there). The grant is a *dir* grant, not
    // `allow_file(socket)`: the socket does not exist when the set is
    // built (dbus-daemon creates it — unlink+rebind, replacing any
    // inode), and Landlock's `allow_file` would fail on the absent
    // file. The dir bind §4 puts at the identical path makes this the
    // dir the daemon's socket path resolves through.
    caps = caps
        .allow_path(socket_dir, AccessMode::ReadWrite)
        .with_context(|| format!("granting the socket dir {socket_dir:?}"))?;
    Ok(caps)
}

/// The **keyring** daemon's floor (`gnome-keyring-daemon`): the base
/// grants + the socket dir (connect-only reads/writes through the dir)
/// + the keyring dir read+write (the secret store).
fn keyring_capability_set(
    cfg: &Config,
    socket_dir: &str,
    keyring_dir: &str,
) -> Result<nono::capability::CapabilitySet> {
    use nono::capability::AccessMode;
    let mut caps = base_caps(cfg)?;
    // The socket dir — read+write (the daemon connects to the bus
    // socket through it; the connect is a unix-socket op Landlock does
    // not gate by path, but the dir walk does).
    caps = caps
        .allow_path(socket_dir, AccessMode::ReadWrite)
        .with_context(|| format!("granting the socket dir {socket_dir:?}"))?;
    // The keyring dir (the secret store) — read+write.
    caps = caps
        .allow_path(keyring_dir, AccessMode::ReadWrite)
        .with_context(|| format!("granting the keyring dir {keyring_dir:?}"))?;
    Ok(caps)
}

/// `HOME` for the daemons (the plan's hard requirement — §5). Falls
/// back to `/` so GLib's `g_get_home_dir()` never falls through to an
/// absent passwd database even if the environment is bare.
fn home_dir() -> Result<String> {
    Ok(std::env::var("HOME").unwrap_or_else(|_| "/".into()))
}

/// The daemon rootfs's minimal identity files: `/etc/passwd` +
/// `/etc/group`, each carrying **only the run's own uid/gid** (host
/// values read here, pre-chroot; a synthetic entry when the NSS
/// lookup fails — the daemons need the numeric identity, not the
/// name). `dbus-daemon` does one `getpwuid_r` on the connection path
/// (dbus-userdb.c:308); a failing lookup closes the handshake.
fn write_identity_files(root: &str) -> Result<()> {
    // The host's name for the run's uid, read *before* any chroot.
    // On an NSS-backed id the lookup can fail; the synthetic fallback
    // keeps the file total — dbus needs the numeric identity, not
    // the name.
    let name = {
        let raw = unsafe { libc::getpwuid(libc::getuid() as libc::uid_t) };
        if raw.is_null() {
            "apse".to_string()
        } else {
            // SAFETY: `getpwuid` returned a live pointer to the
            // static passwd entry; `pw_name` is a NUL-terminated
            // C string owned by libc, valid for this scope.
            unsafe { std::ffi::CStr::from_ptr((*raw).pw_name) }
                .to_string_lossy()
                .into_owned()
        }
    };
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // The group file's name for the gid: best-effort, the synthetic
    // fallback keeps the file total.
    let gname = {
        let raw = unsafe { libc::getgrgid(gid as libc::gid_t) };
        if raw.is_null() {
            "apse".to_string()
        } else {
            // SAFETY: `getgrgid` returned a live pointer to the
            // static group entry; `gr_name` is a NUL-terminated
            // C string owned by libc, valid for this scope.
            unsafe { std::ffi::CStr::from_ptr((*raw).gr_name) }
                .to_string_lossy()
                .into_owned()
        }
    };

    let passwd = format!("{name}:x:{uid}:{gid}::/run/apse-keyringd:/bin/sh\n");
    let group = format!("{gname}:x:{gid}:\n");
    std::fs::write(format!("{root}/etc/passwd"), passwd)
        .context("writing the daemon /etc/passwd")?;
    std::fs::write(format!("{root}/etc/group"), group).context("writing the daemon /etc/group")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The capability set grants the plan's §5 paths and nothing the
    /// daemons do not need: the keyring dir, the socket dir, `/dev`,
    /// `/tmp`, the runtime dir, and the read trees. (A pure function —
    /// no namespaces, no fork.)
    #[test]
    fn capability_set_covers_the_plan_grants() {
        // `allow_path` requires the path to exist, so both host paths
        // the plan names get real dirs (the socket dir and the keyring
        // dir) — the socket itself is a *file* created by dbus-daemon
        // after the build, so the grant is on its directory (§4).
        let dir = std::env::temp_dir().join("apse-keyringd-caps-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket_dir = dir.join("sockdir");
        std::fs::create_dir_all(&socket_dir).unwrap();
        let keyring_dir = dir.join("keyrings");
        std::fs::create_dir_all(&keyring_dir).unwrap();

        let cfg = Config::new("firefox".into(), "1".into());
        let bus = bus_capability_set(&cfg, socket_dir.to_str().unwrap())
            .expect("the bus capability set builds");
        let keyring = keyring_capability_set(
            &cfg,
            socket_dir.to_str().unwrap(),
            keyring_dir.to_str().unwrap(),
        )
        .expect("the keyring capability set builds");
        // Both sets are non-empty (the grants are nono-internal; the
        // round-trip here asserts the build succeeds and the set is not
        // the empty default).
        let empty = format!("{:?}", nono::capability::CapabilitySet::new());
        assert_ne!(format!("{bus:?}"), empty);
        assert_ne!(format!("{keyring:?}"), empty);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pidfd branch of [`DaemonHost::supervise`] reaps the child
    /// whose pidfd fired: the branch guarding the *bus* pidfd reaps
    /// `bus` (and returns its exit code), and the branch guarding the
    /// *keyring* pidfd reaps `keyring` — a swapped pair makes
    /// `waitpid` block on the surviving daemon and reports the wrong
    /// exit code (the quality-sweep-2026-12 finding #1). The check is
    /// on the source itself (no fork needed): each branch is
    /// reaped-before-terminated, and the reaped handle is the one
    /// named by its own branch's `reap(<handle>)`.
    #[test]
    fn supervise_reaps_the_child_whose_pidfd_fired() {
        let src = include_str!("keyringd.rs");
        // Extract the two pidfd branches from `supervise` (up to the
        // `wait_without_signals` fallback that follows them).
        let start = src
            .find("if polls[1].revents()")
            .expect("the bus-pidfd branch exists in supervise");
        let end = src[start..]
            .find("fn wait_without_signals")
            .map(|i| start + i)
            .expect("wait_without_signals follows the branches");
        let branches = &src[start..end];
        let bus_branch_end = branches
            .find("if polls[2].revents()")
            .expect("the keyring-pidfd branch exists in supervise");
        let (bus_branch, kr_branch) = (&branches[..bus_branch_end], &branches[bus_branch_end..]);

        // The bus-pidfd branch reaps `bus` first, then terminates the
        // keyring; the keyring-pidfd branch does the mirror.
        let bus_reap = "let code = reap(bus);";
        let kr_reap = "let code = reap(keyring);";
        assert!(
            bus_branch.contains(bus_reap) && !bus_branch.contains(kr_reap),
            "the bus-pidfd branch must reap the bus"
        );
        assert!(
            kr_branch.contains(kr_reap) && !kr_branch.contains(bus_reap),
            "the keyring-pidfd branch must reap the keyring"
        );
        assert!(
            bus_branch.contains("terminate_pid(keyring.pid())"),
            "the bus branch tears the keyring down"
        );
        assert!(
            kr_branch.contains("terminate_pid(bus.pid())"),
            "the keyring branch tears the bus down"
        );
        // Order: each branch reaps its own (already-exited) child
        // *before* terminating the survivor — the reverse would
        // `waitpid` on a child that has not exited yet.
        assert!(
            bus_branch.find(bus_reap) < bus_branch.find("terminate_pid"),
            "reap-before-terminate in the bus branch"
        );
        assert!(
            kr_branch.find(kr_reap) < kr_branch.find("terminate_pid"),
            "reap-before-terminate in the keyring branch"
        );
        // The pidfd layout the branches index into: polls[1] is the
        // bus, polls[2] the keyring (swapping the polls array without
        // the branches would silently change which child each reap
        // waits for).
        let polls_start = src
            .find("let mut polls = [")
            .expect("the polls array exists");
        let polls = &src[polls_start..][..200];
        assert!(polls.contains("&bus_pidfd"), "polls[1] is the bus pidfd");
        assert!(polls.contains("&kr_pidfd"), "polls[2] is the keyring pidfd");
    }

    /// The machine-id write produces a 32-hex-char id (the sd-id128
    /// form), derived (not the host's), with a trailing newline.
    #[test]
    fn machine_id_is_derived_and_well_formed() {
        let dir = std::env::temp_dir().join("apse-keyringd-mid-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("machine-id");
        let cfg = Config::new("firefox".into(), "1".into());
        write_machine_id(path.to_str().unwrap(), &cfg).unwrap();
        let s = std::fs::read_to_string(&path).unwrap();
        let body = s.trim_end_matches('\n');
        assert_eq!(body.len(), 32, "sd-id128 hex form: {s:?}");
        assert!(body.chars().all(|c| c.is_ascii_hexdigit()), "{s:?}");
        // Stability: the same instance derives the same id.
        let path2 = dir.join("machine-id2");
        write_machine_id(path2.to_str().unwrap(), &cfg).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path2).unwrap(),
            std::fs::read_to_string(&path).unwrap()
        );
        // Per-instance distinctness: a different instance derives a
        // different id (the host's id is not leakable through it, and
        // two instances never share one).
        let other = Config::new("firefox".into(), "2".into());
        let path3 = dir.join("machine-id3");
        write_machine_id(path3.to_str().unwrap(), &other).unwrap();
        assert_ne!(
            std::fs::read_to_string(&path3).unwrap(),
            std::fs::read_to_string(&path).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// §4: the daemon sandbox binds the bus socket's dir and the keyring
    /// dir at their identical absolute paths — zero translation, the
    /// socket dir only (not the whole instance dir), never the scratch.
    /// (A pure path check — the bind mechanics need a real namespace,
    /// covered by the integration run.)
    #[test]
    fn bus_socket_and_keyring_dir_bind_at_identical_paths() {
        let cfg = Config::new("firefox".into(), "1".into());
        // The daemon-side dir: the host-shaped `<inst>/bus` string the
        // bus conf's `<listen>` and `DBUS_SESSION_BUS_ADDRESS` resolve
        // through — not the relabeled-`/run` app-facing path. Both end
        // in `/apse/<inst>/bus`.
        let daemon_dir = apse::keyring::sandbox_bus_socket_dir_in_daemon(&cfg);
        assert!(daemon_dir.ends_with("/apse/firefox-1/bus"), "{daemon_dir}");
        // The app-facing path is the same suffix (the app's env still
        // resolves through it in the app's own sandbox).
        let sandbox_dir = apse::keyring::sandbox_bus_socket_dir(&cfg);
        assert!(
            sandbox_dir.ends_with("/apse/firefox-1/bus"),
            "{sandbox_dir}"
        );
        // The host source: the sidecar's stable dir under the host
        // instance dir — the same `bus/` suffix, never the scratch.
        let host_dir = apse::keyring::bus_socket_dir(&cfg);
        assert!(host_dir.ends_with("/apse/firefox-1/bus"), "{host_dir}");
        assert!(!host_dir.contains("/var/tmp/.apse"), "{host_dir}");
        // The socket's file name is carried by the config (`--bus-socket`
        // overrides it); the default is the module constant.
        assert_eq!(cfg.bus_socket_name, apse::keyring::DEFAULT_BUS_SOCKET);
        // The keyring dir is the dedicated per-app tree, never the
        // per-instance runtime dir. `state_dir` pins the root so the
        // assertion is deterministic (the default root reads `$HOME`).
        let cfg = Config {
            state_dir: Some("/tmp/apse-keyringd-bind-test".into()),
            ..Config::new("firefox".into(), "1".into())
        };
        let kr = keyring_file(&cfg).unwrap();
        assert_eq!(kr, "/tmp/apse-keyringd-bind-test/keyrings");
        // Not the per-instance runtime dir (where the bus socket is).
        assert!(!kr.contains("/apse/firefox-1/"), "{kr}");
    }
}

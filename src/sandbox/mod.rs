//! The in-process sandbox (PLAN.md): the namespace set
//! (user → mount → pid → ipc → uts → cgroup → net), the private
//! rootfs, and the landlock + seccomp policy applied via `nono`.
//!
//! The pipeline is the S → A → B triple-fork in [`run_sandboxed`]:
//! [userns] is the credential model, [namespaces] the remaining
//! namespaces, [mounts] the private rootfs (per-app profiles:
//! `crate::profile`), [policy] the nono floor, and [supervise] the
//! supervisor that mediates B's trapped syscalls. The design
//! rationale — the S→A→B split, the handoff and verdict flow, the
//! teardown — lives in `README.md` ("The sandbox: S → A → B") and
//! `PLAN.md`; keep this module doc a map, not a re-statement of
//! them.

pub(crate) mod keyringd;
pub(crate) mod mounts;
pub(crate) mod namespaces;
pub(crate) mod policy;
pub(crate) mod supervise;
pub(crate) mod userns;
pub(crate) mod vulkan;

use anyhow::{Context, Result, anyhow, bail};
use log::{debug, error, info, warn};
use nix::errno::Errno;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork};
use std::ffi::OsString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Instant;

/// The tagged Wayland socket of this run (Phase 5.1), created by S
/// before the first fork; `None` = no tagged socket.
#[derive(Clone, Debug, Default)]
pub struct WaylandSpec {
    /// The socket path: an absolute path as given; a relative path —
    /// or no path at all (default name `wayland-1`) — in the
    /// per-instance runtime dir.
    pub listen: Option<String>,
    /// Adopt the listener from systemd socket activation (LISTEN_FDS)
    /// instead of binding a path.
    pub socket_activation: bool,
    /// The value the socket is tagged with
    /// (`wp_security_context_v1.set_sandbox_engine`).
    pub sandbox_engine: String,
}

/// The per-instance identity and mode of a sandboxed run (PLAN §5).
#[derive(Debug)]
pub(crate) struct SandboxConfig {
    /// Application ID: part of the hostname (`apse-<app>-<inst>`)
    /// and of the per-instance cgroup name.
    pub app_id: String,
    /// Instance ID: part of the hostname and cgroup name.
    pub instance_id: String,
    /// Network mode (PLAN §5); the default is the shared host netns.
    pub network: namespaces::NetworkMode,
    /// The app profile (TOML file, built-in, or the ad-hoc default).
    pub profile: crate::profile::Profile,
    /// The global config (`~/.config/apse/config.toml`, decision
    /// #64): the app-dir discovery tiers. Loaded once in `main`
    /// (a malformed file is a hard error) and carried here so the
    /// sandbox resolves the app dir from the same view S and B use.
    pub config: crate::profile::Config,
    /// The final GPU decision: the profile's value unless overridden
    /// by `--gpu`/`--no-gpu`.
    pub gpu: bool,
    /// The final Vulkan decision (decision #56): the profile's value
    /// unless overridden by `--vulkan`/`--no-vulkan`. Always implies
    /// `gpu` (checked in `build_run_state`); when `true`, the app's
    /// env carries the curated `VK_ICD_FILENAMES`/`VK_LAYER_PATH`.
    pub vulkan: bool,
    /// The tagged Wayland socket (Phase 5.1); `None` = none.
    pub wayland: Option<WaylandSpec>,
    /// In-sandbox debugging (task 8.7): when `false` (the
    /// default) B installs a second seccomp filter that rejects
    /// `ptrace(2)` for the whole run — the per-sandbox debugger
    /// gate; when `true` `ptrace` is left to the remaining layers
    /// (the `apse_app_ptrace` SELinux boolean in confined mode,
    /// DAC/yama in baseline).
    pub debug: bool,
    /// The per-instance `/etc/machine-id` (task 8.12): the mode the
    /// rootfs build binds over the host's. `Derived` is the default —
    /// a per-instance id derived from the host's machine-id keyed by
    /// (app-id, instance-id), so the host's id never reaches the app
    /// and the id is stable across runs of the same instance;
    /// `PerApp` trades instance-isolation of the identity for license
    /// stability (machine-id-keyed licensing sees one identity per
    /// app); `Host` opts back into the host's real machine-id (an
    /// explicit, documented exposure — some license schemes cross-
    /// check it against a vendor-issued token).
    pub machine_id: MachineIdMode,
    /// The per-instance private session bus + Secret Service (task
    /// 6.6): when `true`, the app's `DBUS_SESSION_BUS_ADDRESS` points
    /// at the instance's private bus socket (`bus-priv.sock` in the
    /// instance runtime dir) instead of the host session bus — the
    /// app's `org.freedesktop.secrets` is its *own* keyring, never
    /// the desktop's. The socket is bound by the `keyring` sidecar
    /// (`apse keyring`), which normally runs before the app; the env
    /// is always pointed at the private socket when this is set — if
    /// the sidecar never bound it, the app simply fails to connect.
    pub keyring: bool,
}

/// How the sandbox's `/etc/machine-id` is provisioned (task 8.12).
/// The default is [`MachineIdMode::Derived`]: a per-instance id
/// derived from the host's machine-id, so the host's id never
/// reaches the app and the id is stable across runs of the same
/// instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum MachineIdMode {
    /// A per-instance id derived from the host's machine-id keyed
    /// by (app-id, instance-id).
    #[default]
    Derived,
    /// A per-**app** id (stable across the app's instances — the
    /// licensing-friendly mode: machine-id-keyed licensing sees one
    /// identity per app, so multiple instances do not read as extra
    /// seats and the vendor's abuse detection is not triggered).
    PerApp,
    /// The host's real machine-id, bound through unchanged (the
    /// explicit escape hatch; re-exposes the host id to the app —
    /// for license schemes that cross-check it against a
    /// vendor-issued token).
    Host,
}

/// The pre-fork state of the `run_sandboxed` pipeline, built by
/// `build_run_state` and shared by the three post-fork branches
/// (S/A/B).
///
/// Field order = original declaration order of the `run_sandboxed`
/// prologue locals (drop-order fidelity for the drops that outlive
/// the forks).
struct RunState<'a> {
    command: &'a [OsString],
    config: &'a SandboxConfig,
    hostname: String,
    creds: userns::Credentials,
    fwd_mask: Option<nix::sys::signal::SigSet>,
    sub_cgroup: String,
    runtime_dir: String,
    runtime_dir_preexisting: bool,
    /// The curated Vulkan ICD list (decision #56), empty when the
    /// run has no Vulkan. Computed in `build_run_state` (the
    /// host-side scan) and carried into the app's env at B's exec.
    vulkan_icds: Vec<String>,
    /// The resolved standalone app dir (decision #63/#64): the
    /// profile's explicit `app_dir`, or the first discovery tier
    /// that contains `<app-id>`, or `None`. Resolved once in
    /// `build_run_state` (host-side, before the fork) so S and B
    /// agree by construction — the build (`bind_app_dir`, the
    /// `host_trees` skip) and the capability grants both key off
    /// this one value.
    app_dir: Option<String>,
    shim: Option<std::path::PathBuf>,
    sandbox_runtime: String,
    tagged: Option<crate::wayland::TaggedWayland>,
    /// The B→A pipe's read end (A keeps it; S/B drop it).
    ///
    /// All six channel fds are `OwnedFd`s: `fork(2)` copies the fd
    /// *table*, so each branch's drop closes only its own copy of
    /// an end — the old `supervise::leak` + bare `libc::close`
    /// pattern (quality-sweep-2026-12-b.md #19) existed to keep the
    /// raw fd numbers stable across the fork, which `OwnedFd`
    /// preserves anyway (the number rides along in the copied
    /// table). The branches close the ends they are done with
    /// explicitly (drop), so no end outlives its last user.
    pr: OwnedFd,
    pw: OwnedFd,
    sa: OwnedFd,
    ss: OwnedFd,
    ar: OwnedFd,
    aw: OwnedFd,
}

/// Build the pre-fork state shared by S/A/B (the [`RunState`]
/// fields, and the order they must be created in — see the struct).
fn build_run_state<'a>(command: &'a [OsString], config: &'a SandboxConfig) -> Result<RunState<'a>> {
    if command.is_empty() {
        return Err(anyhow!("no command to run"));
    }
    namespaces::validate_id(&config.app_id, "--app-id")?;
    namespaces::validate_id(&config.instance_id, "--instance-id")?;
    // Task 13.6 (decision #68's collision backstop): before the
    // narrowing re-exec, refuse if another *live* instance already
    // holds this (app, instance) — the same enumeration + liveness
    // rule `apse ps` uses. The check runs before the re-exec so it
    // probes the pre-narrowing world (and the re-exec cannot race
    // the very instance it probes). Best-effort: an unreadable apse
    // dir skips the check (the namespaces + Landlock floor still
    // separate the instances).
    apse::mcs::check_no_live_pair_collision(&config.app_id, &config.instance_id)?;
    // Phase 8.2 (MCS): confine before S touches anything — the exec
    // context narrows our range to the instance's pair and re-execs
    // us once (a no-op in unconfined mode and on the post-re-exec
    // invocation, which is the loop guard). Everything S creates from
    // here (instance dir, scratch, tagged socket, sidecars) inherits
    // the category. Must run before the signal block below: execve
    // resets the mask.
    apse::mcs::self_reexec_with_category(&config.app_id, &config.instance_id)?;
    let hostname = namespaces::hostname_for(&config.app_id, &config.instance_id);
    if hostname.len() > 64 {
        bail!(
            "hostname {hostname:?} is {} bytes; the kernel limit is 64 (shorten --app-id/--instance-id)",
            hostname.len()
        );
    }
    let creds = userns::Credentials::current()
        .context("reading the current uid/gid (getresuid/getresgid)")?;

    // 5.4, amended in Phase 6: block the forwardable signals
    // (TERM/INT/HUP) on this thread before the session-bus scope
    // call below: that call is driven on a current-thread tokio
    // runtime (`src/systemd.rs::with_local_runtime`), so it runs on
    // *this* thread — while `S` is inside the D-Bus `block_on`, an
    // unblocked default-action SIGTERM would take the whole process
    // down before the forwarder could service it. Blocked here, the
    // three signals stay pending on every thread (the block is
    // inherited across the forks): the forwarder (S branch, below)
    // routes each to the app (decision #33), A keeps the block until
    // it has reaped B, and B unblocks before exec, so the app keeps
    // its historical (unblocked) behavior.
    let mut fwd_mask = nix::sys::signal::SigSet::empty();
    for sig in [
        nix::sys::signal::Signal::SIGTERM,
        nix::sys::signal::Signal::SIGINT,
        nix::sys::signal::Signal::SIGHUP,
    ] {
        fwd_mask.add(sig);
    }
    let fwd_mask = match fwd_mask.thread_block() {
        Ok(()) => Some(fwd_mask),
        Err(e) => {
            log::warn!(
                "blocking the forwardable signals failed: {e}; \
                 signal forwarding disabled"
            );
            None
        }
    };

    // Phase 6 (#35): move `S` into a transient systemd scope before
    // any fork, so the cgroup capture (decision #20) roots under it
    // and systemd removes scope + children when `S` exits. Any
    // failure degrades to the raw-cgroup tier (see `ScopeTier::
    // Unavailable`); a run is never aborted over this.
    let scope_unit = format!("apse-{}-{}.scope", config.app_id, config.instance_id);
    match crate::systemd::attach_scope(&scope_unit, &format!("apse sandbox: {}", config.app_id)) {
        crate::systemd::ScopeTier::Joined { unit } => {
            debug!("cgroup accounting: systemd scope {unit}")
        }
        crate::systemd::ScopeTier::Unavailable(reason) => {
            debug!("cgroup accounting: raw cgroup (no systemd unit: {reason})")
        }
    }

    // The full (host) path of the session cgroup, computed here — `S`
    // never unshares the cgroup namespace — so that after the
    // instance dies we can clean up its per-instance sub-cgroup.
    let sub_cgroup = format!(
        "/sys/fs/cgroup{}/{}",
        namespaces::full_cgroup_path()?,
        namespaces::cgroup_name_for(&config.app_id, &config.instance_id)
    );

    // The GPU precheck runs here (host-side properties: `/dev/dri`
    // exists, a render node is openable r/w by the current user —
    // group, ACL, or mode bits, since bb4cab6) so a bad
    // configuration fails before any namespace is entered.
    if config.gpu {
        mounts::precheck_gpu()?;
    }
    // The Vulkan precheck (decision #56): the curated ICD list is
    // computed here (host-side scan + validation) and carried into
    // the app's env; `--vulkan` implies `--gpu` (no `/dev/dri` to
    // render through).
    let vulkan_icds = if config.vulkan {
        if !config.gpu {
            bail!("--vulkan implies --gpu: the GPU is off (pass --gpu, or --no-vulkan)");
        }
        vulkan::precheck_vulkan()?
    } else {
        Vec::new()
    };
    // The standalone app dir (decisions #63/#64): resolved once,
    // host-side, before the fork — the profile's explicit `app_dir`
    // or the first discovery tier that contains the app-id. Carried
    // on the RunState so the build (bind_app_dir, the host_trees
    // skip) and the capability grants agree by construction; the
    // mount-point grant still keys on the per-view existence guard
    // (S never sees the mount point, B does — LESSONS #126).
    let app_dir = crate::profile::resolve_app_dir(&config.app_id, &config.profile, &config.config)?;
    // The per-instance runtime dir on the host: created before the
    // fork, so A can bind it into the fresh `/run` (it is also the
    // home of the tagged Wayland socket).
    let runtime_dir = mounts::instance_runtime_dir(config);
    // Whether the dir already existed *before this run* (decision
    // #49): a pre-fork failure may clean up only a dir this run
    // created — a pre-existing one is owned by a live run or
    // sidecar of the same instance, whose files a cleanup here
    // would destroy.
    let runtime_dir_preexisting = std::path::Path::new(&runtime_dir).exists();
    std::fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("creating the per-instance runtime dir {runtime_dir}"))?;
    // The private state tree on the host (decision #43, per-
    // (app, instance) since decision #68): the app's home and XDG
    // dirs, persistent across runs and disconnected from the real
    // home. Created before the fork so A's step-1 carry sees it
    // (like the runtime dir, it sits under a tree the build later
    // replaces — the default state dir is inside the real home).
    // Never removed on exit: it is the app's state.
    mounts::prepare_app_state(config)?;
    // Decision #60: the fontconfig hook into the app's **private XDG
    // config dir** (no `/etc` interaction — the host's `/etc` is
    // root-owned). Lands in the state tree's `config/` subdir, so A's
    // carry + step 5 bind it in; must run before the fork.
    mounts::write_fontconfig_hook(config)?;
    // decision #42 / #69: the pdeathsig-restore shim (B's post-exec
    // re-arm; see `apse::pdeathsig`), written here — before any
    // fork — into the **parent** of the instance runtime dir
    // (`$XDG_RUNTIME_DIR/apse/`, the same location class as the arm
    // socket), which the sandbox never sees: the instance dir is
    // bind-carried into the sandbox read-write, the parent is not.
    // The bytes are embedded at build time (decision #69), so no
    // compiler runs here; a host whose build had no C compiler gets
    // no artifact and degrades to the pre-exec belt alone. Only in
    // confined mode: a confined exec changes the process's SID, and
    // the kernel unconditionally clears pdeathsig on any SID change
    // (`selinux_bprm_committing_creds`,
    // `security/selinux/hooks.c:2545`); unconfined, the pre-exec
    // setting below already survives the exec, and there is no
    // reason to put an `LD_PRELOAD` in front of the app.
    let shim = if apse::mcs::is_confined() {
        match apse::pdeathsig::shim_dir() {
            Some(shim_dir) => {
                let dir_s = shim_dir.to_string_lossy().into_owned();
                apse::pdeathsig::ensure_shim(&dir_s, libc::SIGUSR1)
            }
            None => {
                log::warn!(
                    "no runtime dir for the pdeathsig shim; the post-exec belt is unavailable"
                );
                None
            }
        }
    } else {
        None
    };
    // The same dir's path *inside the sandbox* (the fresh `/run`'s
    // systemd-standard location, decision #28). The policy grants
    // and the app's env use this string: it is the one the app sees,
    // and it equals the host path only for the default XDG.
    let sandbox_runtime = mounts::sandbox_instance_dir(config);

    // Phase 5.1: the tagged socket is created *here*, before the
    // first fork — the rootfs build's step-1 carry must already see
    // it, and the tagging roundtrip must complete before A builds
    // the new root. S keeps the listener and the reference pipe
    // open until this function returns (the compositor drops the
    // tag when they close).
    let tagged = if let Some(spec) = &config.wayland {
        let t = match crate::wayland::prepare_tagged_socket(
            &config.app_id,
            &config.instance_id,
            &runtime_dir,
            spec.listen.as_deref(),
            spec.socket_activation,
            &spec.sandbox_engine,
        ) {
            Ok(t) => t,
            Err(e) => {
                // Cleanup only when this run created the dir: a
                // pre-existing one may be owned by a live duplicate
                // run or sidecar (decision #49). The form is
                // non-destroying (our own named files, `rmdir`), so
                // a concurrent sidecar that created the same dir
                // loses nothing either way.
                if !runtime_dir_preexisting {
                    remove_owned_runtime_dir(&runtime_dir, spec.listen.as_deref());
                }
                return Err(e).context("creating the tagged Wayland socket");
            }
        };
        if log::log_enabled!(log::Level::Info)
            && let Ok(local_addr) = t.listener.local_addr()
        {
            log::info!(
                "Tagged Wayland socket at {local_addr:?} (engine: {}, app: {}, instance: {})",
                spec.sandbox_engine,
                config.app_id,
                config.instance_id
            );
        }
        Some(t)
    } else {
        None
    };

    // The supervisor handoff channels, created before the first fork so
    // both S and A (and, down to B) inherit them (decisions #23, #26):
    //   * `pipe` — B→A: B writes the notify listener's *fd number* here.
    //   * `sock` — S↔A: A `pidfd_getfd`s B's listener into its own table
    //     and `SCM_RIGHTS`es it to S over this socketpair.
    //   * `ack` — A→B: A's handoff verdict (`1` = exec, `0` = die); B
    //     blocks on it before execing, which makes the handoff
    //     deterministic (the listener is `O_CLOEXEC` in B's table, and
    //     `pidfd_getfd` on B only works pre-exec — decision #26).
    // The ends are `OwnedFd`s: `fork(2)` copies the fd table, so each
    // branch's drop closes only its own copy of an end; every end is
    // closed explicitly when its last user is done with it (quality-
    // sweep-2026-12-b.md #19 — the old `supervise::leak` + raw
    // `libc::close` pattern is gone).
    let (pipe_read, pipe_write) = supervise::create_pipe().context("creating the B→A pipe")?;
    let (sock_a, sock_s) = apse::fds::create_socketpair().context("creating the S↔A socketpair")?;
    let (ack_read, ack_write) =
        supervise::create_pipe().context("creating the A→B verdict pipe")?;
    let (pr, pw, sa, ss, ar, aw) = (pipe_read, pipe_write, sock_a, sock_s, ack_read, ack_write);
    Ok(RunState {
        command,
        config,
        hostname,
        creds,
        fwd_mask,
        sub_cgroup,
        runtime_dir,
        runtime_dir_preexisting,
        vulkan_icds,
        app_dir,
        shim,
        sandbox_runtime,
        tagged,
        pr,
        pw,
        sa,
        ss,
        ar,
        aw,
    })
}

// A: the intermediate child. Everything from here on runs in
// the user/mount/pid namespaces we claim below; on success we
// never return (we exit with the app's status).
fn a_branch(state: RunState) -> ! {
    // A keeps the B→A pipe (read end `pr`, write end `pw` until
    // the second fork), the A→S socketpair end `sa`, the A→B
    // verdict pipe write end `aw`, and — until the second
    // fork — the verdict pipe read end `ar` too: B is the
    // verdict's reader and must *inherit* it, so A closes its
    // copy only *after* the fork (mirroring `pw`). A never
    // uses S's socketpair end, so close that now (before
    // forking B, so B does not inherit it). A *borrow* of the
    // end (not a move): the close is the explicit `close(2)`
    // below — a moved-out field would partially move `state`
    // and block the `b_branch(state)` move further down.
    let RunState { ss, .. } = &state;
    // SAFETY: `ss` is A's own copy of the socketpair end (the
    // fork gave this process its own table); the close frees
    // this process's reference only.
    let _ = unsafe { libc::close(ss.as_raw_fd()) };
    log::debug!(
        "A[{}]: arm=A (kept pr={} pw={} sa={} aw={})",
        std::process::id(),
        state.pr.as_raw_fd(),
        state.pw.as_raw_fd(),
        state.sa.as_raw_fd(),
        state.aw.as_raw_fd()
    );
    // decision #42: the pdeathsig cascade, first link
    // (A←S): whenever S dies the kernel queues SIGUSR1 at us.
    // SIGUSR1, deliberately not SIGTERM: A keeps the pre-fork
    // block on TERM/INT/HUP, and a pdeathsig that lands in a
    // block stays pending forever. Nothing else sends USR1, so
    // it means exactly "S is gone". `fork` resets the value to 0
    // (it is *not* inherited), so B arms its own link itself.
    if !apse::pdeathsig::set(libc::SIGUSR1) {
        let e = std::io::Error::last_os_error();
        error!(
            "A: setting the pdeathsig failed: {e}; \
                     the S-death backstop is off for this run"
        );
    }
    // A *keeps* the pre-fork block on the forwardable
    // signals: it must survive a group-wide TERM/INT/HUP
    // (Ctrl-C, `timeout`, systemd's kill) until it has
    // reaped B — if A died first, S would end the run while
    // the app is still alive and the supervisor is gone,
    // and the app's trapped syscalls would all fail,
    // freezing it on screen (B unblocks them before exec,
    // below).
    if let Err(e) = userns::enter_userns(&state.creds) {
        error!("user namespace setup failed: {e:#}");
        std::process::exit(126);
    }
    if let Err(e) = namespaces::enter_mountns() {
        error!("mount namespace setup failed: {e:#}");
        std::process::exit(126);
    }
    if let Err(e) = namespaces::enter_pidns() {
        error!("pid namespace setup failed: {e:#}");
        std::process::exit(126);
    }
    // The cgroup ns is unshared **before** the rootfs build
    // (decision #12): the instance sub-cgroup is created and
    // entered here, and the membership must be in place before
    // the unshare takes the snapshot. B, a fork of A, inherits
    // the namespace and the membership.
    let cgroup_name = namespaces::cgroup_name_for(&state.config.app_id, &state.config.instance_id);
    if let Err(e) = namespaces::enter_cgroupns(&cgroup_name) {
        error!("cgroup namespace setup failed: {e:#}");
        std::process::exit(126);
    }
    if let Err(e) = mounts::build_rootfs(state.config, state.app_dir.as_deref()) {
        error!("rootfs construction failed: {e:#}");
        std::process::exit(126);
    }
    // The second fork: B is the app and is PID 1 of the new
    // pid namespace. `state` is moved into `b_branch` on the
    // child path; the parent path below only borrows the handoff
    // fds it keeps.
    // SAFETY: fork(2) from a single-threaded point in the process
    // lifecycle; the parent only handles `app` below.
    let app = match unsafe { fork() } {
        Ok(app) => app,
        Err(e) => {
            error!("forking the app child: {e}");
            std::process::exit(126);
        }
    };
    match app {
        ForkResult::Child => b_branch(state),
        ForkResult::Parent { child } => {
            // decision #42: install the pdeathsig handler
            // *after* the second fork, so B does not inherit it
            // (B's USR1 stays at its default disposition: a
            // delivery to B kills B). The handler only sets a
            // flag; the teardown runs in normal context below,
            // woken by the `EINTR` the delivery causes. `sa_mask`
            // is A's current block, so the TERM/INT/HUP block is
            // not dropped while the handler runs.
            {
                let mask = match &state.fwd_mask {
                    Some(m) => *m,
                    None => nix::sys::signal::SigSet::empty(),
                };
                let act = nix::sys::signal::SigAction::new(
                    nix::sys::signal::SigHandler::Handler(a_s_gone_handler),
                    nix::sys::signal::SaFlags::empty(),
                    mask,
                );
                // SAFETY: a valid handler and a valid mask
                // (A's own block or empty); no SA_SIGINFO.
                if let Err(e) =
                    unsafe { nix::sys::signal::sigaction(nix::sys::signal::Signal::SIGUSR1, &act) }
                {
                    warn!(
                        "A: installing the pdeathsig handler failed: {e}; \
                                 the S-death backstop is off for this run"
                    );
                }
            }
            // A is done with the B→A pipe's write end (B holds
            // the only writer now) — close our copy *before*
            // blocking on the read: otherwise our copy would be
            // the pipe's last writer, holding the read open past
            // B's death instead of seeing EOF.
            drop(state.pw);
            // Read the listener's fd number B wrote and complete
            // the handoff (decision #23): extract a copy of B's
            // listener via `pidfd_getfd` (the one process Yama
            // `restricted` lets do it — B's direct parent) and
            // `SCM_RIGHTS` it to S, then send B the verdict
            // (decision #26) while B is still pre-exec. On
            // failure we tell B to die: the Landlock floor B
            // installed still holds.
            drop(state.ar);
            // SAFETY: setting the SIGPIPE disposition to IGN is
            // safe here: B (and the app it execs) already
            // inherited the default disposition from the fork
            // above, and IGN only matters on the failure path,
            // where a verdict write to a pipe whose reader (B)
            // is already gone would otherwise kill us before we
            // reap B and corrupt B's exit status.
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
            log::debug!(
                "A[{}]: arm=A2, B pid {} (kept pr={} sa={} aw={}); waiting for the fd number",
                std::process::id(),
                child.as_raw(),
                state.pr.as_raw_fd(),
                state.sa.as_raw_fd(),
                state.aw.as_raw_fd()
            );
            let handed_off = match supervise::read_fdnum(state.pr.as_raw_fd()) {
                Ok(Some(num)) => {
                    let ok = match supervise::extract_and_send(
                        child.as_raw(),
                        num,
                        state.sa.as_raw_fd(),
                    ) {
                        Ok(listener) => {
                            // 5.4: report B's host-visible pid to S,
                            // right after the listener, so S can
                            // signal the app (A is outside the new
                            // pid ns, so this is the pid S sees).
                            // If the send fails the run continues
                            // un-signalled: the floors still hold.
                            let _ = supervise::send_app_pid(state.sa.as_raw_fd(), child.as_raw());
                            drop(listener);
                            true
                        }
                        Err(e) => {
                            log::debug!("A: listener handoff failed: {e:#}");
                            false
                        }
                    };
                    let _ = supervise::send_ack(state.aw.as_raw_fd(), if ok { 1 } else { 0 });
                    ok
                }
                Ok(None) => {
                    // B died before writing (setup failure):
                    // tell it not to exec — the write may hit
                    // a closed pipe, which is exactly the point.
                    let _ = supervise::send_ack(state.aw.as_raw_fd(), 0);
                    false
                }
                Err(e) => {
                    log::debug!("A: reading the listener fd number failed: {e:#}");
                    let _ = supervise::send_ack(state.aw.as_raw_fd(), 0);
                    false
                }
            };
            drop(state.pr);
            drop(state.aw);
            drop(state.sa);
            if !handed_off {
                log::debug!("A: no supervisor (handoff failed; B will not exec)");
            }
            // Reap B and exit with B's status; `EINTR` is retried,
            // never fatal (decision #41 — see `waitpid_retry`).
            // decision #42: if the pdeathsig was delivered while A
            // was in a fast operation, tear down before the wait.
            a_pdeath_check(child.as_raw());
            let code = match waitpid_retry(child, "the app child", Some(&A_S_GONE)) {
                Ok(WaitStatus::Exited(_, code)) => code,
                Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
                Ok(other) => {
                    error!("unexpected wait status for the app child: {other:?}");
                    126
                }
                // The pdeathsig escape (see `waitpid_retry`):
                // S is gone — kill B and leave.
                Err(e) if e.downcast_ref::<Errno>() == Some(&Errno::EINTR) => {
                    a_tear_down(child.as_raw());
                }
                Err(e) => {
                    error!("waiting for the app child failed: {e:#}");
                    126
                }
            };
            std::process::exit(code);
        }
    }
}

// B: the app. It keeps only the B→A pipe write end
// (`pw`) and the A→B verdict read end (`ar`); the
// other ends are closed now so none reaches the
// exec'd app (decisions #23, #26).
fn b_branch(state: RunState) -> ! {
    // Destructure the three ends B does not keep (so they close
    // and never reach the exec'd app) while `pw`/`ar` stay
    // reachable for the handoff — a partial move would block the
    // later uses.
    let RunState { pr, sa, aw, .. } = state;
    drop(pr);
    drop(sa);
    drop(aw);
    log::debug!(
        "B[{}]: arm=B (kept pw={} ar={})",
        std::process::id(),
        state.pw.as_raw_fd(),
        state.ar.as_raw_fd()
    );
    // The app keeps its historical (unblocked)
    // signal behavior: undo the inherited pre-fork
    // block so the exec'd app receives TERM/INT/HUP
    // normally (a handler runs only for unblocked
    // signals; B is pid 1 of its own pid namespace,
    // so default-action delivery is ignored
    // regardless — decision #13).
    if let Some(m) = &state.fwd_mask
        && let Err(e) = m.thread_unblock()
    {
        log::warn!("B: unblocking the forwardable signals failed: {e}");
    }
    // The remaining namespaces, the credential check,
    // and — Phase 4 — the combined seccomp-notify filter
    // plus the Landlock floor, then the exec.
    if let Err(e) = (|| -> Result<()> {
        namespaces::enter_ipcns()?;
        namespaces::enter_utsns(&state.hostname)?;
        if state.config.network == namespaces::NetworkMode::None {
            namespaces::enter_netns()?;
        }
        // The root swap's second half (quality-sweep-2026-12-b.md
        // #3 / S17): the build (A) did `pivot_root` **without** the
        // old root's detach; B mounts the fresh procfs **now** — the
        // old root is still mounted, so the kernel's userns procfs
        // visibility rule (`mount_too_revealing`) is satisfied — and
        // only then detaches the old root. The procfs view is the
        // **new pid ns** (B is PID 1 of it; the mount is keyed on the
        // mounter's active pid ns, `fs/proc/root.c`), and by the time
        // the app execs the old root is gone from the mount table —
        // the classic chroot escape (S17) has nothing to walk back
        // to. The mount must precede `verify_locked`, which reads
        // `/proc/self/status`.
        mounts::mount_namespaced().context("mounting the fresh procfs")?;
        mounts::detach_old_root("/.pivot-old").context("detaching the old root")?;
        userns::verify_locked(&state.creds)?;
        // The app's CWD (decision #43): the inherited CWD is the
        // host's launch dir, which no longer resolves once the
        // rootfs build replaces the real home — an app that forks
        // and `chdir(cwd)`s before its exec (foot's slave) would
        // die on the bad chdir. Point the CWD at the app's home
        // instead. Done before the seccomp-notify filter and the
        // Landlock floor are installed (either could mediate a
        // chdir); the mount namespace is already up, so the target
        // resolves to the private tree.
        {
            let home = std::env::var("HOME").unwrap_or_default();
            let target = if !home.is_empty() && std::path::Path::new(&home).is_dir() {
                home
            } else {
                String::from("/")
            };
            if let Err(e) = mounts::chdir(&target) {
                warn!(
                    "B: chdir to the app's home ({target}) failed: {e}; \
                                     the app keeps the inherited CWD"
                );
            }
        }
        // Phase 8.2 (MCS): carry the instance's
        // category into the app's exec (the module's
        // `apse_t → apse_app_t` dyntransition).
        // This must happen *before* `policy::apply`
        // below: the openat of `/proc/self/attr/exec`
        // would then be trapped by the seccomp-notify
        // filter and answered `EACCES` by the
        // supervisor (`/proc` is Read-only in the
        // capability set), and denied by the Landlock
        // floor for the same reason — the write only
        // works from a floor-less `apse_t` process,
        // like S's. A write failure just drops the
        // range (logged); the exec goes on.
        if let Err(e) = apse::mcs::set_exec_context("apse_app_t") {
            warn!("{e}");
        }
        // Phase 4: build the single capability set that
        // drives both floors, install the combined
        // filter first, then the Landlock floor (the
        // filter must precede Landlock — decision #22).
        let caps = policy::capability_set(
            state.config,
            std::path::Path::new(&state.sandbox_runtime),
            state.app_dir.as_deref(),
        )
        .context("building the app's capability set")?;
        let notify = policy::apply(&caps, !state.config.debug)
            .context("installing the seccomp-notify filter + Landlock floor")?;
        // Hand the listener up to the supervisor
        // (decision #23): B's own `sendmsg` is trapped,
        // so it cannot `SCM_RIGHTS` the fd — write its
        // *number* to the B→A pipe instead; A (B's
        // parent) extracts it via `pidfd_getfd` and
        // forwards it to S.
        supervise::write_fdnum(state.pw.as_raw_fd(), notify.as_raw_fd())
            .context("handing the listener fd number to A")?;
        drop(state.pw);
        // Deterministic handoff (decision #26): the
        // listener is `O_CLOEXEC` in our table, and
        // A's `pidfd_getfd` on us succeeds only while
        // we are the still-dumpable *pre-exec* process
        // — so we must not start the exec until A has
        // extracted the listener and handed it to S.
        // If the verdict is a failure, exec is futile
        // anyway (every openat the dynamic loader
        // makes would be answered `ENOSYS`), so exit.
        match supervise::wait_ack(state.ar.as_raw_fd(), 10_000) {
            Ok(1) => {
                drop(state.ar);
                // Close our copy; S's (the one it
                // services) is the only one left.
                drop(notify);
                Ok(())
            }
            _ => bail!(
                "the supervisor handoff did not complete; refusing to exec an unsupervised process"
            ),
        }
    })() {
        error!("sandbox setup failed: {e:#}");
        std::process::exit(126);
    }
    // decision #42: B's link in the cascade (B←A). The `fork`
    // reset the value to 0, so this arms it; in confined mode the
    // shim re-arms it across the exec (the kernel unconditionally
    // zeros `pdeath_signal` on any SID change — see
    // `apse::pdeathsig`). `prctl` is not trapped by the filter
    // installed above; the loader's `openat` of the `.so` is
    // trapped and allowed (the file is in the app's own runtime
    // dir).
    if !apse::pdeathsig::set(libc::SIGUSR1) {
        let e = std::io::Error::last_os_error();
        warn!("B: re-arming the pdeathsig failed: {e}");
    }
    // Security review S4: the fd sweep — close every fd `>= 3` right
    // before the exec, so no non-CLOEXEC descriptor the launcher left
    // in apse's table (a terminal's log fd, a systemd manager's
    // inherited pipe) reaches the app. The two handoff fds (`pw`,
    // `ar`) are `O_CLOEXEC` and were dropped above; stdio (0/1/2) is
    // the app's and stays. The sweep runs after the floors are
    // installed — `close_range` is not trapped by the seccomp-notify
    // filter (only `openat`/AF_UNIX are), and a pre-floor sweep would
    // close the very fds the handoff verification needs. A missing
    // sweep (a pre-5.9 kernel without `close_range`) or a failing one
    // only warns: the run degrades to the pre-S4 behavior, the floors
    // still hold.
    match apse::fds::close_range_from(3) {
        Ok(Some(n)) => log::debug!("B: fd sweep closed {n} descriptor(s) before exec"),
        Ok(None) => warn!(
            "B: close_range is unavailable on this kernel; the app may \
             inherit non-CLOEXEC descriptors (security review S4)"
        ),
        Err(e) => warn!("B: the pre-exec fd sweep failed ({e}); continuing without it"),
    }
    let mut env = app_env(state.config, &state.runtime_dir, &state.vulkan_icds);
    if state.shim.is_some() {
        // The shim (decision #69): the sandbox sees it at the
        // dedicated read-only path `/run/apse-shim/pdeathsig-restore-10.so`
        // (bound in by `mounts::bind_shim`, outside the RW-granted
        // instance dir). The app's loader maps it from there; the
        // Landlock floor grants it `Read` only, and in confined mode
        // the module grants no write on `apse_shim_t`.
        let shim_s = mounts::sandbox_shim_target(libc::SIGUSR1);
        // Append, never clobber: a profile may set
        // its own LD_PRELOAD.
        if let Some(existing) = env.get("LD_PRELOAD").cloned() {
            env.insert("LD_PRELOAD".into(), format!("{existing}:{shim_s}"));
        } else {
            env.insert("LD_PRELOAD".into(), shim_s);
        }
    }
    exec_app(state.command, &env);
}

// S (us): the supervisor. We keep only the S↔A socketpair
// end (`ss`); the B→A pipe, the A→S end, and both ends of
// the verdict pipe are ours to drop here (decisions
// #23, #26). `ss` receives the notify listener from A
// (blocking; A sends it once B has handed up the fd
// number, or A exits early and `ss` sees EOF).
fn s_branch(state: RunState, child: Pid) -> Result<i32> {
    // Destructure the five ends S does not keep (decisions #23,
    // #26): they close here and only `ss` remains.
    let RunState {
        pr, pw, sa, ar, aw, ..
    } = state;
    drop(pr);
    drop(pw);
    drop(sa);
    drop(ar);
    drop(aw);
    // 5.4/Phase 6: this thread already has the forwardable
    // signals (TERM/INT/HUP) blocked (pre-fork, so every thread
    // inherits it — no default-action delivery can kill the
    // process during the handoff). The forwarder thread (below)
    // turns each into a signal at the app; if the earlier block
    // failed, `fwd_mask` is `None` and forwarding is disabled —
    // the run itself does not depend on it.
    log::debug!(
        "S[{}]: arm=S (kept ss={}); waiting for the listener",
        std::process::id(),
        state.ss.as_raw_fd()
    );
    // 5.2: the tagged Wayland socket is held *by this branch*
    // (S, the supervisor) from here until the process exits:
    // the listener copy and the reference pipe ("close" fd)
    // drop only when `run_sandboxed` returns, and their
    // close — the compositor's untag trigger — happens no
    // later than the app's death (which is what ends this
    // function).
    let RunState { tagged, .. } = state;
    if let Some(t) = &tagged {
        log::debug!(
            "S: holding the tagged Wayland socket {} (close_fd {})",
            t.host_path,
            t.close_fd.as_raw_fd()
        );
    }

    // The supervisor runs on a side thread so this one can
    // block in `waitpid` for A. It services B's trapped
    // syscalls; S itself never installs the filter.
    let stop = Arc::new(AtomicBool::new(false));
    let flags = Arc::new(AppSignalFlags::default());
    let mut supervisor: Option<std::thread::JoinHandle<()>> = None;
    // Assigned in both arms below (armed or not).
    let forwarder: Option<std::thread::JoinHandle<()>>;
    // decision #41: armed once the handoff completes, held to
    // the end of the run (see the struct's docs).
    let mut kill_guard = AppKillGuard::disarmed();
    let handoff_ok = match supervise::recv_fd(state.ss.as_raw_fd()) {
        Ok(Some(notify)) => {
            // 5.4: A reported B's host-visible pid right after
            // the listener (same socket, same order).
            let app_pid = match supervise::recv_app_pid(state.ss.as_raw_fd()) {
                Ok(Some(p)) => Some(p),
                _ => {
                    log::debug!("S: no app pid reported; forwarding disabled");
                    None
                }
            };
            // decision #41: the app is running; from this
            // instant, any exit of this process must not
            // leave its lineage behind (see the guard).
            kill_guard.sub_cgroup = Some(state.sub_cgroup.clone());
            drop(state.ss);
            log::debug!(
                "S[{}]: got the listener (fd {})",
                std::process::id(),
                notify.as_raw_fd()
            );
            match policy::capability_set(
                state.config,
                std::path::Path::new(&state.sandbox_runtime),
                state.app_dir.as_deref(),
            ) {
                Ok(caps) => {
                    let stop2 = Arc::clone(&stop);
                    // decision #63: the chroot path translation —
                    // the app's root-swapped openats resolve through
                    // /proc to the host-side scratch path; the
                    // supervisor strips this prefix before the
                    // coverage check. Same string the build used
                    // (`rootfs_scratch_dir` + "/root").
                    let scratch_root = std::path::PathBuf::from(format!(
                        "{}/root",
                        mounts::rootfs_scratch_dir(state.config)
                    ));
                    supervisor = Some(std::thread::spawn(move || {
                        supervise::supervisor(notify, caps, stop2, scratch_root)
                    }));
                }
                Err(e) => {
                    // Mediation needs the same capability set
                    // that built the floor; without it we
                    // cannot decide, so disable the supervisor
                    // (the Landlock floor B installed still
                    // holds). `notify` closes here.
                    log::warn!(
                        "supervisor: capability set unavailable ({e:#}); supervisor disabled"
                    );
                }
            }
            forwarder = arm_signal_forwarder(
                state.fwd_mask.as_ref(),
                app_pid,
                Arc::clone(&flags),
                Arc::clone(&stop),
            );
            // 5.4: sd-notify — the app is running (or about
            // to exec), so the unit is up. No-op (and
            // `Ok`) when `$NOTIFY_SOCKET` is unset; a send
            // failure (socket gone) is logged, not fatal.
            if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
                log::debug!("sd-notify READY=1: {e}");
            }
            true
        }
        _ => {
            // EOF (B died before the handoff) or a recv error:
            // nothing to supervise; the floor still holds in
            // whatever B ran.
            drop(state.ss);
            log::debug!("S: no supervisor (handoff did not complete)");
            // 5.4: arm the forwarder anyway (there is no app
            // pid to signal): a TERM/INT in this short window
            // is a clean shutdown (S exits 0, below) rather
            // than a signal stuck blocked, and a HUP keeps
            // its 129.
            forwarder = arm_signal_forwarder(
                state.fwd_mask.as_ref(),
                None,
                Arc::clone(&flags),
                Arc::clone(&stop),
            );
            false
        }
    };

    // Reap A, which carries B's status; `EINTR` retried, never
    // fatal (decision #41 — see `waitpid_retry`).
    let reap = waitpid_retry(child, "the sandbox child", None);
    // The supervisor and the forwarder threads stop and join on
    // *every* path, including the error paths below (quality-sweep-B
    // #18): a failed reap or an unexpected status must not leave
    // them parked — the supervisor would keep servicing a dead
    // app's notification fd and the forwarder would keep a blocked
    // signal mask alive past the run.
    stop.store(true, Ordering::Relaxed);
    if let Some(t) = supervisor {
        let _ = t.join();
    }
    if let Some(t) = forwarder {
        let _ = t.join();
    }
    let code = match reap {
        Ok(WaitStatus::Exited(_, code)) => code,
        // 128+signal, the shell convention.
        Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
        Ok(other) => {
            return Err(anyhow!(
                "unexpected wait status for the sandbox child: {other:?}"
            ));
        }
        Err(e) => {
            // A failed reap: the app's lineage is still cleaned by
            // the kill guard (decision #41) when this function
            // returns; the threads are already joined above.
            return Err(e);
        }
    };
    // 5.2/5.4: the tagged Wayland socket closes exactly now
    // that the app is dead: dropping S's listener copy and
    // the reference pipe is what triggers the compositor's
    // untag (the pipe's EOF), and that happens no later than
    // this point. The path is captured before the drop: the
    // cleanup below unlinks that one file by path (the untag
    // already happened; a liveness probe could still be
    // accepted by the compositor's now-dying dup).
    let own_tagged = tagged.as_ref().map(|t| t.host_path.clone());
    drop(tagged);
    // Best-effort cleanup of the per-instance sub-cgroup: the
    // app is dead, so it is empty (a parallel instance sharing
    // the name may still hold it — that just makes the rmdir
    // fail with ENOTEMPTY, which we ignore).
    if let Err(e) = std::fs::remove_dir(&state.sub_cgroup)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        log::warn!(
            "cleaning up the sub-cgroup {sub_cgroup} failed: {e}",
            sub_cgroup = state.sub_cgroup
        );
    }
    // Best-effort removal of the rootfs scratch (its mounts
    // died with the children's mount ns; the directory
    // itself is a plain host directory on /var/tmp).
    let scratch = mounts::rootfs_scratch_dir(state.config);
    mounts::make_scratch_removable(std::path::Path::new(&scratch));
    if let Err(e) = std::fs::remove_dir_all(&scratch)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        log::warn!("cleaning up the rootfs scratch {scratch} failed: {e}");
    }
    // The scratch's parent may be left empty (a sibling
    // instance still running makes this ENOTEMPTY — ignored).
    if let Some(parent) = std::path::Path::new(&scratch).parent() {
        let _ = std::fs::remove_dir(parent);
    }
    // 5.4: the per-instance runtime dir teardown, routed by
    // ownership: the dir may be shared with live sidecars
    // (decision #40 — their sockets are spared) and may be
    // owned by another run (decision #51 — only this run's own
    // artifacts may go).
    teardown_runtime_dir(
        &state.runtime_dir,
        own_tagged.as_deref(),
        state.runtime_dir_preexisting,
    );
    // 5.4: the signals S was asked to stop on override the
    // app's status: HUP keeps the historical `apse`
    // semantics — 129 (128+SIGHUP) — and a TERM/INT that
    // reached S with no app to forward to (handoff failure)
    // is a clean shutdown (0). When the app ran, its status
    // (possibly after the forwarded-and-escalated stop) wins.
    let code = if flags.hup.load(Ordering::Relaxed) {
        129
    } else if flags.term.load(Ordering::Relaxed) && !handoff_ok {
        0
    } else {
        code
    };
    Ok(code)
}

/// Run `command` inside the full namespace set, as our real uid
/// (PLAN.md §3; decisions #9, #10, #12, #14). Returns the command's
/// exit code. Topology: the S → A → B triple fork (PLAN §3.2) — S
/// stays outside every namespace, A claims the user/mount/pid/cgroup
/// namespaces, builds the rootfs and forks B, and B (PID 1 of the new
/// pidns) execs the app. Setup failures inside a child exit 126.
pub(crate) fn run_sandboxed(command: &[OsString], config: &SandboxConfig) -> Result<i32> {
    let state = build_run_state(command, config)?;

    // SAFETY: fork(2) from a single-threaded point in the process
    // lifecycle; the parent only handles `child` below.
    match unsafe { fork() }.context("forking the sandbox child")? {
        // The intermediate child: see `a_branch` (never returns).
        ForkResult::Child => a_branch(state),
        // The supervisor (us): see `s_branch` (the branch that returns).
        ForkResult::Parent { child } => s_branch(state, child),
    }
}

/// Teardown of the per-instance runtime dir, routing the removal by
/// **ownership** (decisions #40, #49, #51): a dir **this run
/// created** is swept fully ([`remove_runtime_dir`], live sidecar
/// sockets spared by the liveness probe); a **pre-existing** one is
/// left in place — only this run's own tagged socket is unlinked by
/// path. All steps are best-effort: a failure here only loses
/// hygiene, never the run's result.
fn teardown_runtime_dir(dir: &str, own_tagged: Option<&str>, preexisting: bool) {
    if !preexisting {
        remove_runtime_dir(dir, own_tagged);
        return;
    }
    if let Some(path) = own_tagged {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!("cleaning up the tagged socket {path:?} failed: {e}"),
        }
    }
    debug!(
        "runtime dir {dir:?} pre-existed this run: left in place \
         (only this run's own artifacts were removed)"
    );
}

/// Best-effort removal of the per-instance runtime dir that spares
/// the **live** sockets of the sidecars sharing it (decision #40):
/// every socket file is liveness-probed with `connect(2)` (the same
/// test [`crate::wayland::listener::bind_socket`] uses) and kept
/// while a live process serves it; a refused connect (stale) and
/// everything else (per-run state, leftovers, subdirectories) is
/// removed. S's **own** tagged socket is unlinked by path without
/// probing. The dir itself survives while a kept socket remains —
/// the cleanup is lazy, and a later run's teardown removes it.
/// A probe that fails for any other reason keeps the file: never
/// destroy what cannot be identified.
fn remove_runtime_dir(dir: &str, own_tagged: Option<&str>) {
    let dir = std::path::Path::new(dir);
    let mut kept = 0usize;
    sweep_runtime_dir(dir, own_tagged, &mut kept);
    match std::fs::remove_dir(dir) {
        Ok(()) => debug!("runtime dir removed: {dir:?}"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty && kept > 0 => {
            info!(
                "instance dir {dir:?} kept: {kept} live sidecar socket(s) share it \
                 (the sidecar outlives this run; the next run will re-expose the \
                 socket through the carry)"
            );
        }
        Err(e) => warn!("cleaning up the runtime dir {dir:?} failed: {e}"),
    }
}

/// Best-effort removal of an instance runtime dir **this run
/// created** — the pre-fork failure path (decision #49). Removes
/// only what this run can have put in it: the `--listen`'s
/// intermediate subdirectories — then `rmdir`s the dir itself.
/// (The pdeathsig shim is no longer here: decision #69 moved it to
/// `$XDG_RUNTIME_DIR/apse/`, shared and never reused, so a run must
/// not remove it.)
///
/// It never sweeps shared state, and the non-destroying form covers
/// the one race — a sidecar creating the *same* dir concurrently:
/// its files are untouched by our by-name removals, the `rmdir`
/// fails `ENOTEMPTY`, and the dir survives (logged) until a later
/// run's lazy teardown.
fn remove_owned_runtime_dir(dir: &str, listen: Option<&str>) {
    // The pdeathsig shim is no longer this run's to clean up: it
    // lives in `$XDG_RUNTIME_DIR/apse/` (decision #69), shared across
    // instances and rewritten (never reused) by every run, so a run
    // must not remove it — a concurrent instance's satellite or a
    // later run may be about to map it.
    // The `listen`'s intermediate dirs between the instance dir
    // and the socket path. An absolute `listen` resolves outside
    // the instance dir: none of its parents are ever touched.
    if let Some(l) = listen {
        let path = crate::wayland::resolve_socket_path(dir, Some(l));
        let rt = std::path::Path::new(dir);
        let mut cursor = std::path::Path::new(&path).parent();
        while let Some(parent) = cursor {
            if parent == rt || !parent.starts_with(rt) {
                break;
            }
            let _ = std::fs::remove_dir(parent);
            cursor = parent.parent();
        }
    }
    match std::fs::remove_dir(dir) {
        Ok(()) => debug!("runtime dir removed (this run created it): {dir:?}"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            info!(
                "instance dir {dir:?} kept: a sidecar sharing it arrived \
                 concurrently (its files remain); a later run's teardown \
                 will clean it up"
            );
        }
        Err(e) => warn!("cleaning up the runtime dir {dir:?} failed: {e}"),
    }
}

/// One level of [`remove_runtime_dir`]: remove every entry of `dir`
/// except a socket file a live process serves (and is not
/// `own_tagged`); recurse into subdirectories.
fn sweep_runtime_dir(dir: &std::path::Path, own_tagged: Option<&str>, kept: &mut usize) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            warn!(
                "cleaning the runtime dir {}: read_dir failed: {e}",
                dir.display()
            );
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("cleaning the runtime dir {}: {e}", dir.display());
                continue;
            }
        };
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                warn!(
                    "cleaning {}: stat {} failed: {e}; leaving it in place",
                    dir.display(),
                    path.display()
                );
                continue;
            }
        };
        if meta.file_type().is_socket() {
            if own_tagged.is_some_and(|o| same_path(&path, o)) {
                // S's own tagged socket: the untag already happened
                // with the listener drop; unlink it by path without
                // probing (see [`remove_runtime_dir`]).
                let _ = std::fs::remove_file(&path);
                continue;
            }
            match std::os::unix::net::UnixStream::connect(&path) {
                Ok(conn) => {
                    // A live process serves this path: keep it. The
                    // probe's connection is dropped here; the server
                    // (a relay) sees one instantly-closed connection.
                    drop(conn);
                    *kept += 1;
                    info!(
                        "keeping {}: served by a live sidecar sharing the \
                         instance dir",
                        path.display()
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    // A stale socket of a dead server: remove it.
                    let _ = std::fs::remove_file(&path);
                }
                Err(e) => {
                    warn!("cannot liveness-probe {} ({e}); keeping it", path.display());
                    *kept += 1;
                }
            }
        } else if meta.file_type().is_dir() {
            sweep_runtime_dir(&path, own_tagged, kept);
            if let Err(e) = std::fs::remove_dir(&path)
                && e.kind() != std::io::ErrorKind::NotFound
                && e.kind() != std::io::ErrorKind::DirectoryNotEmpty
            {
                warn!(
                    "cleaning {}: rmdir {} failed: {e}",
                    dir.display(),
                    path.display()
                );
            }
        } else {
            // A regular file, symlink, or fifo: per-run app state —
            // gone, as before.
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Path equality that tolerates a symlinked ancestor: canonicalize
/// both sides when possible, fall back to a byte comparison.
fn same_path(a: &std::path::Path, b: &str) -> bool {
    match (a.canonicalize(), std::path::Path::new(b).canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == std::path::Path::new(b),
    }
}

/// The signals S was asked to stop on, as seen by the forwarder
/// thread (Phase 5.4): read by S after the app is reaped to choose
/// the exit status (HUP → 129; TERM/INT with no app → 0).
#[derive(Default)]
struct AppSignalFlags {
    term: AtomicBool,
    hup: AtomicBool,
}

/// The signal-forwarder thread (Phase 5.4).
///
/// S blocks SIGTERM/SIGINT/SIGHUP on every thread, so the kernel
/// delivers them to the signalfd. Each becomes a stop request for
/// the **app**: TERM/INT → [`terminate_app`] (the `term` flag is set
/// regardless — S exits 0 when no app was running); HUP → the same
/// termination plus the `hup` flag (S exits 129, 128+SIGHUP).
///
/// The thread exits when `stop` is set (the app is reaped); the
/// signalfd closes with the thread (`O_CLOEXEC`).
fn app_signal_forwarder(
    fd: nix::sys::signalfd::SignalFd,
    app_pid: Option<i32>,
    flags: Arc<AppSignalFlags>,
    stop: Arc<AtomicBool>,
) {
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let sig = match fd.read_signal() {
            Ok(Some(si)) => si.ssi_signo as i32,
            Ok(None) => {
                // EAGAIN (SFD_NONBLOCK): no signal yet.
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                log::warn!("signal forwarder: signalfd read failed: {e}");
                break;
            }
        };
        match sig {
            libc::SIGHUP => flags.hup.store(true, Ordering::Relaxed),
            libc::SIGTERM | libc::SIGINT => flags.term.store(true, Ordering::Relaxed),
            // Only the blocked set can arrive; anything else is a
            // programming error and ignored on purpose.
            _ => continue,
        }
        if let Some(pid) = app_pid {
            terminate_app(pid, &stop);
        }
    }
}

/// Stop the app: a courtesy TERM, then — because the app is PID 1
/// of its own pid namespace and ignores default-action signals from
/// outside it (decision #13) — a SIGKILL escalation after a 2s
/// grace, bounded by `stop` (the app was reaped meanwhile).
fn terminate_app(pid: i32, stop: &Arc<AtomicBool>) {
    // SAFETY: signalling a pid that was valid when reported; a
    // failure (ESRCH: already gone) is exactly the desired state.
    let _ = unsafe { libc::kill(pid, libc::SIGTERM) };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // SAFETY: as above; 0 = probe.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        if !alive {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                return; // gone
            }
            // A probe failure other than ESRCH (EPERM: should be
            // impossible — we created this process): keep polling
            // rather than escalating on a spurious error.
            if Instant::now() >= deadline {
                let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        if Instant::now() >= deadline {
            // The courtesy TERM was ignored (pid-ns init): escalate.
            let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// decision #42: set by A's SIGUSR1 handler (the pdeathsig: S has
/// died), consumed by A's loops and teardown. A plain `i32` is a
/// `sig_atomic_t` on this platform: the handler's single-word
/// store is atomic on this architecture, which is the whole of its
/// async-signal-safe work. A is single-threaded, so there is no
/// other writer and no synchronization beyond that.
static A_S_GONE: AtomicI32 = AtomicI32::new(0);

/// A's pdeathsig handler (decision #42): set the flag and return.
/// The teardown deliberately does *not* run here — a signal handler
/// may only do async-signal-safe work, and the teardown's logging
/// and `kill` sequence belongs in normal context. The delivery
/// interrupts A's blocking `waitpid` with `EINTR`, and that is the
/// wake-up. The only action is the single word store (a
/// `sig_atomic_t` on this platform), which is atomic on this
/// architecture.
extern "C" fn a_s_gone_handler(_sig: i32) {
    A_S_GONE.store(1, Ordering::Relaxed);
}

/// decision #42: check the pdeathsig flag (call sites: A's fast
/// operations, before its blocking wait). Never returns when the
/// flag is set.
fn a_pdeath_check(b_host_pid: i32) {
    if A_S_GONE.load(Ordering::Relaxed) != 0 {
        a_tear_down(b_host_pid);
    }
}

/// decision #42: A's answer to "S is gone": kill B and exit 137
/// (128+`SIGKILL`).
///
/// A `SIGKILL` from A reaches B both pre- and post-exec (decision
/// #13: a pid-ns init ignores *default-action* signals from outside
/// its namespace, but `SIGKILL` from an ancestor namespace is
/// delivered); B's descendants die with the pid namespace (the
/// kernel's `zap_pid_ns_processes`). A cannot sweep the instance
/// sub-cgroup itself — the fresh rootfs has no cgroup2 view — and
/// the process that can ([`AppKillGuard`]) is the one that is dead.
fn a_tear_down(b_host_pid: i32) -> ! {
    warn!(
        "A: the supervisor is gone (pdeathsig) — killing the app \
         (pid {b_host_pid}) and exiting: the run cannot survive S"
    );
    // SAFETY: signalling a pid that was valid at the second fork;
    // a failure (ESRCH: B died meanwhile) is the desired state.
    let _ = unsafe { libc::kill(b_host_pid, libc::SIGKILL) };
    std::process::exit(137);
}

/// A `waitpid` that retries `EINTR` (decision #41): a reaper that
/// must live must never die on an interrupted wait. Both reapers
/// block only the three forwarded signals, so any *other* signal —
/// a terminal session's `SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCHLD`,
/// even a `SIGSTOP`→`SIGCONT` cycle — interrupts the wait, and
/// either death orphans B; retrying turns the interrupt into a
/// non-event.
///
/// `interrupted` (decision #42): when `Some` and set by the time
/// an `EINTR` arrives, the retry loop stops and reports the
/// *unwrapped* `Errno::EINTR` to the caller instead of continuing
/// — the caller (A) distinguishes this from any other error and
/// tears down. `None` (S) retries every `EINTR` as before.
fn waitpid_retry(pid: Pid, what: &str, interrupted: Option<&AtomicI32>) -> Result<WaitStatus> {
    loop {
        // nix 0.31: `waitpid` returns `Result<WaitStatus, Errno>`
        // (`nix::Error` is a type alias for `Errno`).
        match waitpid(Some(pid), None) {
            Err(Errno::EINTR) => {
                if interrupted.is_some_and(|f| f.load(Ordering::Relaxed) != 0) {
                    // Deliberately not `with_context`'d: the caller
                    // must be able to tell this `EINTR` apart
                    // (`downcast_ref::<Errno>`).
                    return Err(anyhow!(Errno::EINTR));
                }
                continue;
            }
            other => return other.with_context(|| format!("waiting for {what}")),
        }
    }
}

/// The app-kill backstop (decision #41).
///
/// The supervision that keeps B finite (the forwarder's TERM→KILL
/// escalation) runs inside S, so *any* exit of S with the app still
/// alive (an error `?`, a panic) orphans the whole app — a reparented
/// B cannot be default-killed from outside its pid ns (decision
/// #13). Armed the moment the handoff completes, dropped at the end
/// of S's run: its sweep kills every process still in the instance
/// sub-cgroup (`cgroup.procs` is recursive: B and all of its
/// descendants, decision #20). The kernel's own zap of a dying pidns
/// init is *not* relied on (decision #14: it is a no-op on this
/// kernel). On the normal path the sweep is an empty no-op; it fires
/// — loudly — only when a live process is found.
struct AppKillGuard {
    /// `None` until the handoff completes (no armed guard, no app).
    sub_cgroup: Option<String>,
}

impl AppKillGuard {
    fn disarmed() -> Self {
        Self { sub_cgroup: None }
    }
}

impl Drop for AppKillGuard {
    fn drop(&mut self) {
        let Some(cg) = self.sub_cgroup.take() else {
            return;
        };
        let mut killed = 0usize;
        if let Ok(list) = std::fs::read_to_string(format!("{cg}/cgroup.procs")) {
            for line in list.lines() {
                let p = match line.trim().parse::<i32>() {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                // SAFETY: signalling a host pid read from the
                // kernel's own bookkeeping; a failure (ESRCH: it
                // exited between the read and the signal) is
                // exactly the desired state.
                if unsafe { libc::kill(p, libc::SIGKILL) } == 0 {
                    killed += 1;
                }
            }
        }
        if killed > 0 {
            warn!(
                "app-kill guard: the run is ending with {killed} process(es) \
                 still alive in {cg} — SIGKILL sent to all of them"
            );
        }
    }
}

/// Spawn the signal-forwarder thread (Phase 5.4). `None` when
/// forwarding is disabled (the signal block failed — the run keeps
/// the pre-5.4 behavior) or the signalfd could not be created.
fn arm_signal_forwarder(
    mask: Option<&nix::sys::signal::SigSet>,
    app_pid: Option<i32>,
    flags: Arc<AppSignalFlags>,
    stop: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let mask = mask?;
    let fd = match nix::sys::signalfd::SignalFd::with_flags(
        mask,
        nix::sys::signalfd::SfdFlags::SFD_CLOEXEC | nix::sys::signalfd::SfdFlags::SFD_NONBLOCK,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            log::warn!("signal forwarder: signalfd failed: {e}; forwarding disabled");
            return None;
        }
    };
    Some(std::thread::spawn(move || {
        app_signal_forwarder(fd, app_pid, flags, stop)
    }))
}

/// The app's environment (Phase 5.3 + security review S5): the
/// **whole** environment the app gets — nothing is inherited from
/// the launcher (the exec `env_clear`s). The base is a curated
/// allow-list carried from the session environment, then the
/// apse-set vars and finally the profile's `env` map layer on top
/// (a user override still wins).
///
/// The allow-list (`BASE_ALLOW`): the variables a GUI app needs to
/// function at all — `PATH`, the locale set (`LANG`/`LC_*`/`LANGUAGE`),
/// `TERM`, `HOME`/`USER`, and the display/XDG set. Everything else
/// the launcher exported — tokens, API keys, `SSH_AUTH_SOCK`,
/// `KRB5CCNAME`, `GNOME_KEYRING_CONTROL` — is dropped unless the
/// profile's `env` lists it. This kills S5: a shell rc or the systemd
/// user manager's environment can no longer leak into the app by
/// mere inheritance; an app that needs a variable gets it by name
/// in its profile.
///
/// `inherit_env = false` (the profile's opt-out) drops the base
/// entirely: the app's env is the profile's `env` plus the apse-set
/// vars and nothing else.
///
/// — when this run has a tagged Wayland socket — the per-instance
/// runtime dir as `XDG_RUNTIME_DIR` and the socket's name as
/// `WAYLAND_DISPLAY`. The app thereby reaches *only* the tagged
/// socket: the host's Wayland socket sits directly under the host
/// XDG dir, which the fresh (mostly empty) `/run` in the sandbox
/// hides.
///
/// `XDG_RUNTIME_DIR` is the *in-sandbox* instance dir (the
/// step-5 location, decision #28), so the bare socket name
/// resolves inside the sandbox even when the host's XDG is not
/// systemd's default.
///
/// Vulkan (decision #56): when `vulkan_icds` is non-empty, the
/// curated `VK_ICD_FILENAMES`/`VK_LAYER_PATH` are added — the
/// loader's search is *pinned* (the app's private home is writable;
/// the loader's default discovery would read `$HOME/.config/vulkan/
/// icd/`, letting the app inject its own "driver"). The profile's
/// `env` map layers on top, so a user override still wins.
///
/// The apse-set vars (XDG_RUNTIME_DIR, WAYLAND_DISPLAY, the Vulkan
/// pair, DBUS_SESSION_BUS_ADDRESS, LD_PRELOAD) are added **after**
/// the base and the profile's `env`, so they are never clobbered by
/// either.
///
/// The allow-list base. Carried from the session environment only
/// when the variable exists there; `LC_*` is a prefix match (the
/// locale set is open-ended: `LC_ALL`, `LC_CTYPE`, `LC_MESSAGES`, …).
const BASE_ALLOW: &[&str] = &[
    "PATH",
    "LANG",
    "LANGUAGE",
    "TERM",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
];

fn base_allow_match(key: &str) -> bool {
    BASE_ALLOW.contains(&key) || key.starts_with("LC_")
}

fn app_env(
    config: &SandboxConfig,
    runtime_dir: &str,
    vulkan_icds: &[String],
) -> std::collections::BTreeMap<String, String> {
    // S5: the base is the curated allow-list of the session
    // environment — or nothing at all when the profile opted out
    // (`inherit_env = false`).
    let mut env = std::collections::BTreeMap::new();
    if config.profile.inherit_env {
        for (k, v) in std::env::vars_os() {
            if let (Some(k), Some(v)) = (k.into_string().ok(), v.into_string().ok())
                && base_allow_match(&k)
            {
                env.insert(k, v);
            }
        }
    }
    // The profile's `env` layers on top of the base (a user override
    // wins); the apse-set vars are added after both, below.
    for (k, v) in &config.profile.env {
        env.insert(k.clone(), v.clone());
    }
    if let Some(spec) = &config.wayland {
        let host_path = crate::wayland::resolve_socket_path(runtime_dir, spec.listen.as_deref());
        let name = host_path.rsplit('/').next().unwrap_or("wayland-1");
        env.insert(
            "XDG_RUNTIME_DIR".into(),
            mounts::sandbox_instance_dir(config),
        );
        env.insert("WAYLAND_DISPLAY".into(), name.to_string());
    }
    for (k, v) in vulkan::vulkan_env(vulkan_icds) {
        env.insert(k, v);
    }
    // Task 6.6: point the app at the instance's private bus socket —
    // its `org.freedesktop.secrets` is then its *own* keyring, never
    // the desktop's. The sidecar normally binds the socket before the
    // app runs; the insert is unconditional (no existence check) — an
    // unbound socket just makes the app fail to connect.
    if config.keyring {
        let cfg = apse::keyring::Config::new(config.app_id.clone(), config.instance_id.clone());
        env.insert(
            "DBUS_SESSION_BUS_ADDRESS".into(),
            apse::keyring::bus_address(&cfg),
        );
    }
    env
}

/// Replace this (child) process with `command`, giving it exactly
/// `env` — the environment [`app_env`] built (security review S5:
/// `env_clear` first, so nothing the launcher exported is
/// inherited). Never returns on success; on failure the error is
/// logged and the child exits with 126.
fn exec_app(command: &[OsString], env: &std::collections::BTreeMap<String, String>) -> ! {
    let (program, args) = command
        .split_first()
        .expect("command is non-empty (checked in run_sandboxed)");
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    cmd.env_clear();
    cmd.envs(env);
    // On success exec(3) never returns: this process is replaced. The
    // returned error means the exec itself failed (bad path,
    // permissions, …).
    let e = cmd.exec();
    error!("exec of {command:?} failed: {e}");
    std::process::exit(126);
}

#[cfg(test)]
mod tests {
    use super::{
        A_S_GONE, SandboxConfig, WaylandSpec, a_pdeath_check, a_s_gone_handler, a_tear_down,
        app_env, base_allow_match, remove_owned_runtime_dir, remove_runtime_dir, run_sandboxed,
        teardown_runtime_dir, waitpid_retry,
    };
    use crate::sandbox::mounts;
    use crate::sandbox::namespaces::NetworkMode;
    use crate::sandbox::userns::tests::run_in_child;
    use nix::errno::Errno;
    use nix::unistd::ForkResult;
    use std::ffi::OsString;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    // A listener whose fd is closed behind the wrapper's back,
    // leaving the socket file in place — a sidecar (relay,
    // satellite) that died without unlinking.
    fn leave_stale_socket(listener: UnixListener) {
        let raw = listener.as_raw_fd();
        // SAFETY: `raw` is the listener's own fd; closing it out from
        // under the wrapper and forgetting the wrapper means the fd
        // is closed exactly once, and the (now dead) socket file
        // stays put.
        unsafe { libc::close(raw) };
        std::mem::forget(listener);
    }

    // ---- security review S5: the app's environment is the whole
    // environment — a curated allow-list base + the profile's `env`
    // + the apse-set vars, `env_clear`ed at the exec. ----

    /// The allow-list carries the functional set and the `LC_*`
    /// prefix; tokens and agent sockets are not on it.
    #[test]
    fn the_base_allow_list_covers_the_functional_set() {
        for k in [
            "PATH",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "LC_MESSAGES",
            "TERM",
            "HOME",
            "USER",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
        ] {
            assert!(base_allow_match(k), "{k} must be on the allow-list");
        }
        for k in [
            "SSH_AUTH_SOCK",
            "KRB5CCNAME",
            "GNOME_KEYRING_CONTROL",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "NOTIFY_SOCKET",
            "DBUS_SESSION_BUS_ADDRESS",
            "LD_PRELOAD",
            "DISPLAY",
        ] {
            assert!(!base_allow_match(k), "{k} must NOT be on the allow-list");
        }
    }

    /// A full-sandbox test's config: ad-hoc profile, no wayland, no
    /// keyring, no Vulkan.
    fn s5_config(inherit: bool) -> SandboxConfig {
        let mut p = crate::profile::Profile::adhoc();
        p.inherit_env = inherit;
        SandboxConfig {
            app_id: "s5".to_string(),
            instance_id: "1".to_string(),
            network: NetworkMode::Shared,
            profile: p,
            config: crate::profile::Config::default(),
            gpu: false,
            vulkan: false,
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        }
    }

    /// The base is the allow-list of the session environment: a
    /// planted token/agent variable is dropped, the functional set
    /// is carried.
    #[test]
    fn app_env_carries_the_allow_list_and_drops_the_secrets() {
        // `with_env` takes ENV_LOCK itself (the lock is not reentrant).
        crate::testutil::with_env(
            &[
                ("PATH", Some("/usr/bin:/bin")),
                ("LANG", Some("en_US.UTF-8")),
                ("LC_CTYPE", Some("en_US.UTF-8")),
                ("TERM", Some("xterm-256color")),
                ("SSH_AUTH_SOCK", Some("/run/user/1000/ssh-agent.sock")),
                ("GITHUB_TOKEN", Some("ghp_secret")),
                ("KRB5CCNAME", Some("FILE:/tmp/krb5cc")),
            ],
            || {
                let env = app_env(&s5_config(true), "/tmp/s5-runtime", &[]);
                assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
                assert_eq!(env.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
                assert_eq!(env.get("LC_CTYPE").map(String::as_str), Some("en_US.UTF-8"));
                assert_eq!(env.get("TERM").map(String::as_str), Some("xterm-256color"));
                assert!(
                    !env.contains_key("SSH_AUTH_SOCK"),
                    "SSH_AUTH_SOCK must not be inherited"
                );
                assert!(
                    !env.contains_key("GITHUB_TOKEN"),
                    "a token must not be inherited"
                );
                assert!(
                    !env.contains_key("KRB5CCNAME"),
                    "KRB5CCNAME must not be inherited"
                );
            },
        );
    }

    /// The profile's `env` layers on top of the base (a user override
    /// wins), and an app can declare a variable the allow-list does
    /// not carry — by name, in its profile.
    #[test]
    fn the_profile_env_layers_on_top_and_can_add_anything() {
        // `with_env` takes ENV_LOCK itself (the lock is not reentrant).
        let mut cfg = s5_config(true);
        cfg.profile
            .env
            .insert("PATH".to_string(), "/opt/app/bin".to_string());
        cfg.profile
            .env
            .insert("JAVA_TOOL_OPTIONS".to_string(), "-Dfoo=bar".to_string());
        crate::testutil::with_env(&[("PATH", Some("/usr/bin"))], || {
            let env = app_env(&cfg, "/tmp/s5-runtime", &[]);
            assert_eq!(env.get("PATH").map(String::as_str), Some("/opt/app/bin"));
            assert_eq!(
                env.get("JAVA_TOOL_OPTIONS").map(String::as_str),
                Some("-Dfoo=bar")
            );
        });
    }

    /// `inherit_env = false`: the base is dropped entirely — the app's
    /// env is the profile's `env` plus the apse-set vars only.
    #[test]
    fn inherit_env_false_drops_the_base() {
        // `with_env` takes ENV_LOCK itself (the lock is not reentrant).
        let mut cfg = s5_config(false);
        cfg.profile.env.insert("DEMO".to_string(), "1".to_string());
        crate::testutil::with_env(
            &[("PATH", Some("/usr/bin")), ("GITHUB_TOKEN", Some("x"))],
            || {
                let env = app_env(&cfg, "/tmp/s5-runtime", &[]);
                assert_eq!(env.get("DEMO").map(String::as_str), Some("1"));
                assert!(
                    !env.contains_key("PATH"),
                    "inherit_env = false must drop the base PATH"
                );
                assert!(
                    !env.contains_key("GITHUB_TOKEN"),
                    "inherit_env = false must drop everything else too"
                );
            },
        );
    }

    /// Decision #40: the run's teardown must not destroy a
    /// long-lived sidecar's socket that shares the instance dir —
    /// live ones are kept (the dir survives), stale ones and the
    /// app's state are removed.
    #[test]
    fn runtime_dir_cleanup_keeps_live_foreign_socket() {
        let dir = crate::testutil::TmpDir::new("runtime-cleanup");
        let inst = dir.path().join("inst");
        std::fs::create_dir(&inst).unwrap();
        let live = inst.join("wayland-1");
        let stale = inst.join("bus.sock");
        let regular = inst.join("app-state");
        let sub = inst.join("nested");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("f"), "x").unwrap();
        std::fs::write(&regular, "state").unwrap();
        let live_l = UnixListener::bind(&live).unwrap();
        let stale_l = UnixListener::bind(&stale).unwrap();
        leave_stale_socket(stale_l);

        remove_runtime_dir(inst.to_str().unwrap(), None);

        assert!(
            live.exists(),
            "a live sidecar's socket must survive the run's teardown"
        );
        UnixStream::connect(&live)
            .unwrap_or_else(|e| panic!("the kept socket must still serve: {e}"));
        assert!(!stale.exists(), "a stale socket must be removed");
        assert!(!regular.exists(), "the app's per-run state must be removed");
        assert!(!sub.exists(), "nested app state must be removed");
        assert!(
            inst.exists(),
            "the dir must remain while a live socket is in it"
        );
        drop(live_l);
    }

    /// The run's *own* tagged socket is served by the compositor's
    /// dup, not by this process: the liveness probe would keep it,
    /// so it is removed by path instead (the untag already happened
    /// with the listener drop).
    #[test]
    fn runtime_dir_cleanup_removes_own_tagged_even_if_served() {
        let dir = crate::testutil::TmpDir::new("runtime-cleanup-own");
        let inst = dir.path().join("inst");
        std::fs::create_dir(&inst).unwrap();
        let own = inst.join("wayland-1");
        let _l = UnixListener::bind(&own).unwrap();

        remove_runtime_dir(inst.to_str().unwrap(), Some(own.to_str().unwrap()));

        assert!(
            !own.exists(),
            "the run's own tagged socket is removed by path, not probed"
        );
        assert!(!inst.exists(), "the now-empty dir must go with it");
    }

    /// With nothing live left, the lazy cleanup removes the dir
    /// itself.
    #[test]
    fn runtime_dir_cleanup_removes_dir_when_nothing_live() {
        let dir = crate::testutil::TmpDir::new("runtime-cleanup-empty");
        let inst = dir.path().join("inst");
        std::fs::create_dir(&inst).unwrap();
        let stale = inst.join("wayland-1");
        let l = UnixListener::bind(&stale).unwrap();
        leave_stale_socket(l);
        std::fs::write(inst.join("state"), "x").unwrap();

        remove_runtime_dir(inst.to_str().unwrap(), None);

        assert!(!inst.exists(), "with nothing live the dir itself must go");
    }

    #[test]
    fn runtime_dir_cleanup_missing_dir_is_a_noop() {
        let dir = crate::testutil::TmpDir::new("runtime-cleanup-missing");
        remove_runtime_dir(dir.path().join("nope").to_str().unwrap(), None);
    }

    // Decision #49: the pre-fork failure path cleans up only a dir
    // this run created, and only its own artifacts (non-destroying).

    #[test]
    fn owned_runtime_dir_cleanup_removes_the_run_own_artifacts() {
        let tmp = crate::testutil::TmpDir::new("runtime-owned");
        let inst = tmp.path().join("inst");
        std::fs::create_dir(&inst).unwrap();
        // A `listen` with a directory component: the intermediate
        // dir (the socket file itself is already unlinked by the
        // preparation's `inspect_err`).
        let sub = inst.join("sub");
        std::fs::create_dir(&sub).unwrap();

        remove_owned_runtime_dir(inst.to_str().unwrap(), Some("sub/wl-x"));

        assert!(!sub.exists(), "the empty intermediate dir must go");
        assert!(!inst.exists(), "the now-empty dir itself must go");
    }

    #[test]
    fn owned_runtime_dir_cleanup_spares_a_concurrent_sidecar() {
        let tmp = crate::testutil::TmpDir::new("runtime-owned-race");
        let inst = tmp.path().join("inst");
        std::fs::create_dir(&inst).unwrap();
        // (The race) a sidecar that created the same dir
        // concurrently: a live socket.
        let live = inst.join("wayland-1");
        let live_l = UnixListener::bind(&live).unwrap();

        remove_owned_runtime_dir(inst.to_str().unwrap(), None);

        assert!(live.exists(), "a racing sidecar's live socket must survive");
        UnixStream::connect(&live)
            .unwrap_or_else(|e| panic!("the kept socket must still serve: {e}"));
        assert!(inst.exists(), "the dir must survive while its files remain");
        drop(live_l);
    }

    #[test]
    fn owned_runtime_dir_cleanup_absolute_listen_outside_is_untouched() {
        let tmp = crate::testutil::TmpDir::new("runtime-owned-abs");
        let inst = tmp.path().join("inst");
        std::fs::create_dir(&inst).unwrap();
        // An absolute `listen` outside the instance dir: a file in
        // its own tree, which must not be removed (the loop breaks
        // at the first parent that is not under the instance dir).
        let outside = tmp.path().join("elsewhere");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("wl-abs"), "x").unwrap();

        remove_owned_runtime_dir(
            inst.to_str().unwrap(),
            Some(outside.join("wl-abs").to_str().unwrap()),
        );

        assert!(
            outside.join("wl-abs").exists(),
            "a file outside the instance dir must survive"
        );
        assert!(!inst.exists(), "the empty instance dir itself must go");
    }

    /// Decision #51: a run that found the instance dir already
    /// there must leave it (and its contents) at teardown — only
    /// its own tagged socket is unlinked; a dir it created is
    /// swept as before (decision #40).
    #[test]
    fn teardown_runtime_dir_by_ownership() {
        let tmp = crate::testutil::TmpDir::new("teardown-ownership");

        // Pre-existing dir: the owner's files survive, the run's
        // own tagged socket goes.
        let inst = tmp.path().join("inst");
        std::fs::create_dir_all(inst.join("etc")).unwrap();
        std::fs::write(inst.join("etc/hosts"), "owner\n").unwrap();
        std::fs::write(inst.join("pdeathsig-restore-10.so"), "shim\n").unwrap();
        std::fs::write(inst.join("wayland-1"), "sock\n").unwrap();

        teardown_runtime_dir(
            inst.to_str().unwrap(),
            Some(inst.join("wayland-1").to_str().unwrap()),
            true,
        );

        assert!(
            !inst.join("wayland-1").exists(),
            "the run's own socket is unlinked"
        );
        assert!(
            inst.join("etc/hosts").exists(),
            "the owner's etc/ carry must survive"
        );
        assert!(
            inst.join("pdeathsig-restore-10.so").exists(),
            "the owner's shim must survive"
        );
        assert!(inst.exists(), "the dir itself must survive");

        // Pre-existing dir, no tagged socket (a --wayland-less run):
        // nothing is removed at all.
        let inst2 = tmp.path().join("inst2");
        std::fs::create_dir_all(inst2.join("etc")).unwrap();
        std::fs::write(inst2.join("etc/hostname"), "owner\n").unwrap();

        teardown_runtime_dir(inst2.to_str().unwrap(), None, true);

        assert!(inst2.join("etc/hostname").exists(), "nothing is removed");

        // A dir this run created: full sweep (the decision #40
        // behaviour, dead socket and files removed, dir rmdir'd).
        let inst3 = tmp.path().join("inst3");
        std::fs::create_dir_all(inst3.join("etc")).unwrap();
        std::fs::write(inst3.join("etc/hosts"), "ours\n").unwrap();
        std::fs::write(inst3.join("wayland-1"), "sock\n").unwrap();

        teardown_runtime_dir(
            inst3.to_str().unwrap(),
            Some(inst3.join("wayland-1").to_str().unwrap()),
            false,
        );

        assert!(!inst3.exists(), "a dir this run created is swept");
    }

    fn tagged_config() -> SandboxConfig {
        SandboxConfig {
            app_id: "wlt".to_string(),
            instance_id: "1".to_string(),
            network: NetworkMode::Shared,
            profile: crate::profile::Profile::adhoc(),
            config: crate::profile::Config::default(),
            gpu: false,
            vulkan: false,
            wayland: Some(WaylandSpec {
                listen: Some("wl-probe".to_string()),
                socket_activation: false,
                sandbox_engine: "apse-test".to_string(),
            }),
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        }
    }

    /// End to end against the running compositor: the tagged socket
    /// is created ahead of the fork, carried into the sandbox, and
    /// the app reaches only it; on teardown the socket is untagged
    /// and the runtime dir swept.
    ///
    /// Needs a running wlroots compositor providing
    /// `wp_security_context_v1`; otherwise it skips via the same
    /// three checks the integration suite applies (CI runners are
    /// headless).
    #[test]
    fn tagged_socket_is_carried_reachable_and_untagged() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        // The test relies on the session's real XDG/WAYLAND
        // environment; serialise against env-mutating tests and
        // against other full-sandbox runs (per-instance host state).
        let _env_lock = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _sb_lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        // The tag exchange runs against the session's live
        // compositor, so this test needs the session's real Wayland
        // environment (read under the env lock). A headless machine
        // (a CI runner) has none: skip, with the same three checks
        // the integration suite applies
        // (`wayland_tagged_socket_is_the_only_socket`).
        let wd = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
        if wd.is_empty() {
            eprintln!("    skipped: no running wlroots compositor in this environment");
            return;
        }
        let uid = nix::unistd::getuid().as_raw();
        let std_xdg = format!("/run/user/{uid}");
        let xdg = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
        if xdg != std_xdg {
            eprintln!(
                "    skipped: the session XDG {xdg:?} is not the systemd-standard \
                 {std_xdg:?} the in-sandbox path translation (decision #28) assumes"
            );
            return;
        }
        let upstream = format!("{xdg}/{wd}");
        if !std::path::Path::new(&upstream).exists() {
            eprintln!("    skipped: the session Wayland socket {upstream:?} is absent");
            return;
        }

        let config = tagged_config();
        let host_runtime = mounts::instance_runtime_dir(&config);
        let host_socket = format!("{host_runtime}/wl-probe");
        let sandbox_runtime = mounts::sandbox_instance_dir(&config);

        // A fresh start: no stale dir or socket from a previous run.
        let _ = std::fs::remove_dir_all(&host_runtime);
        assert!(
            !std::path::Path::new(&host_socket).exists(),
            "{host_socket} exists before the run (stale state?)"
        );

        // The app: report the environment `run` set, then connect to
        // the tagged socket (`connect(2)`; a bare `open(2)` on a unix
        // socket is not a connect on this kernel).
        let script = "\
import os, socket, stat\n\
print('WD=%s' % os.environ['WAYLAND_DISPLAY'])\n\
print('XDG=%s' % os.environ['XDG_RUNTIME_DIR'])\n\
p = os.path.join(os.environ['XDG_RUNTIME_DIR'], os.environ['WAYLAND_DISPLAY'])\n\
print('FILE-OK' if stat.S_ISSOCK(os.lstat(p).st_mode) else 'FILE-NO')\n\
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
s.connect(p)\n\
print('CONNECT-OK')";
        let command = vec![
            OsString::from("/usr/bin/python3"),
            OsString::from("-c"),
            OsString::from(script),
        ];
        let (code, out, err) = run_in_child(move |o| match run_sandboxed(&command, &config) {
            Ok(code) => code,
            Err(e) => {
                let _ = writeln!(o.err(), "run_sandboxed: {e:#}");
                2
            }
        });
        match code {
            Some(0) => {}
            Some(other) => panic!(
                "the tagged-socket run exited with {other} — with no running \
                 compositor the tagging fails before the fork and the \
                 error below says so:\n{out}\n{err}"
            ),
            None => panic!("the test harness failed:\n{out}\n{err}"),
        }
        // 5.3: the environment `run` gave the app.
        assert!(
            out.contains("WD=wl-probe\n") && out.contains(&format!("XDG={sandbox_runtime}\n")),
            "the app's WAYLAND_DISPLAY/XDG_RUNTIME_DIR are not what run sets \
             (expected WD=wl-probe, XDG={sandbox_runtime}):\n{out}\n{err}"
        );
        // 5.1: the socket file is in the sandbox, at the in-sandbox
        // instance dir.
        assert!(
            out.contains("FILE-OK\n"),
            "the tagged socket file is not in the sandbox:\n{out}\n{err}"
        );
        // The app's connect reached the listener the compositor holds
        // (the tag succeeded pre-fork) and the supervisor let it
        // through.
        assert!(
            out.contains("CONNECT-OK\n"),
            "the app could not connect to the tagged socket:\n{out}\n{err}"
        );

        // 5.2/5.4: the run is over and with it S's listener copy and
        // the reference pipe: the compositor's untag (the pipe's
        // EOF) happened when S dropped them, and the run's cleanup
        // removed the per-instance runtime dir — the socket file is
        // gone (it was carried by a *bind*, decision #28, so the
        // host-side copy is the one that is removed).
        assert!(
            !std::path::Path::new(&host_runtime).exists(),
            "the per-instance runtime dir {host_runtime} remains after the run \
             (5.4 cleanup failed)"
        );
    }

    /// Phase 5.4: run a long-lived app and, from *inside* the run
    /// (standing in for the user), send `sig` to the S process once
    /// the app is up. The in-run killer thread blocks the
    /// forwardable signals on itself (no thread may hold a
    /// default-action disposition, or the kernel would pick it
    /// instead of the signalfd); every other thread in the process
    /// inherits the block from the pre-fork block in `run_sandboxed`
    /// (Phase 6), so the forwarder's signalfd is the sole consumer. The app signals "up" by
    /// touching a marker in its (in-sandbox) runtime dir — a bind
    /// chain, so the same file appears at the host path the killer
    /// polls (decision #28).
    fn signal_run(sig: i32) -> (Option<i32>, String, String) {
        let _env_lock = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _sb_lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let config = SandboxConfig {
            app_id: "sig".to_string(),
            instance_id: "1".to_string(),
            network: NetworkMode::Shared,
            profile: {
                let mut p = crate::profile::Profile::adhoc();
                p.env.insert(
                    "MARKER".to_string(),
                    format!(
                        "{}/ready",
                        mounts::sandbox_instance_dir(&SandboxConfig {
                            app_id: "sig".to_string(),
                            instance_id: "1".to_string(),
                            network: NetworkMode::Shared,
                            profile: crate::profile::Profile::adhoc(),
                            config: crate::profile::Config::default(),
                            gpu: false,
                            vulkan: false,
                            wayland: None,
                            debug: false,
                            machine_id: Default::default(),
                            keyring: false,
                        })
                    ),
                );
                p
            },
            config: crate::profile::Config::default(),
            gpu: false,
            vulkan: false,
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        };
        let host_marker = format!("{}/ready", mounts::instance_runtime_dir(&config));
        let _ = std::fs::remove_dir_all(mounts::instance_runtime_dir(&config));

        // A *single* process (the `exec` replaces sh): killing it
        // kills the whole pid ns, so nothing strays out of the
        // namespace to hold the run_in_child pipes (or the test
        // harness' stdout) open — decision #14 says the kernel's
        // zap of a dead pid ns's strays is a no-op on this kernel.
        let command = vec![
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from("echo ok > \"$MARKER\"; exec sleep 30"),
        ];
        let host_marker2 = host_marker.clone();
        run_in_child(move |o| {
            // The "user": block the forwardable signals on this
            // thread, wait for the app's marker, signal S.
            std::thread::spawn(move || {
                let mut mask = nix::sys::signal::SigSet::empty();
                for s in [
                    nix::sys::signal::Signal::SIGTERM,
                    nix::sys::signal::Signal::SIGINT,
                    nix::sys::signal::Signal::SIGHUP,
                ] {
                    mask.add(s);
                }
                let _ = mask.thread_block();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while !std::path::Path::new(&host_marker2).exists() {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
                // SAFETY: signalling our own process.
                unsafe { libc::kill(std::process::id() as i32, sig) };
                // We die with the process; no join required.
                std::thread::sleep(std::time::Duration::from_secs(60));
            });
            match run_sandboxed(&command, &config) {
                Ok(code) => code,
                Err(e) => {
                    let _ = writeln!(o.err(), "run_sandboxed: {e:#}");
                    2
                }
            }
        })
    }

    /// Phase 5.4: a TERM to the `apse` process stops the app. The
    /// app is PID 1 of its own pid namespace, so the courtesy TERM
    /// from outside the ns is ignored (decision #13) and the stop
    /// lands as the SIGKILL escalation — S (and this child) reports
    /// 128+9. The per-instance runtime dir is cleaned up.
    #[test]
    fn term_is_forwarded_to_the_app_and_exits_137() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let (code, out, err) = signal_run(libc::SIGTERM);
        assert_eq!(
            code,
            Some(137),
            "the app was not stopped by the forwarded TERM (escalates \
             to SIGKILL, 128+9):\n{out}\n{err}"
        );
        let config = SandboxConfig {
            app_id: "sig".to_string(),
            instance_id: "1".to_string(),
            network: NetworkMode::Shared,
            profile: crate::profile::Profile::adhoc(),
            config: crate::profile::Config::default(),
            gpu: false,
            vulkan: false,
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        };
        assert!(
            !std::path::Path::new(&mounts::instance_runtime_dir(&config)).exists(),
            "the runtime dir remains after the run (5.4 cleanup failed)"
        );
    }

    /// Phase 5.4: a HUP keeps the historical `apse` semantics —
    /// the app is killed and the process exits with 129
    /// (128+SIGHUP), no restart.
    #[test]
    fn hup_is_forwarded_to_the_app_and_exits_129() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let (code, out, err) = signal_run(libc::SIGHUP);
        assert_eq!(
            code,
            Some(129),
            "HUP must exit 129 (128+SIGHUP), the historical apse \
             semantics:\n{out}\n{err}"
        );
    }

    /// Phase 5.4: sd-notify — with `$NOTIFY_SOCKET` set (as systemd
    /// does), the run sends `READY=1` when the app is up.
    #[test]
    fn sd_notify_reports_ready_when_the_app_runs() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let tmp = crate::testutil::TmpDir::new("sd-notify");
        let sock_path = tmp.path().join("notify.sock");
        let datagram = std::os::unix::net::UnixDatagram::bind(&sock_path)
            .expect("binding the notify datagram");

        let config = SandboxConfig {
            app_id: "sdr".to_string(),
            instance_id: "1".to_string(),
            network: NetworkMode::Shared,
            profile: crate::profile::Profile::adhoc(),
            config: crate::profile::Config::default(),
            gpu: false,
            vulkan: false,
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        };
        let command = vec![OsString::from("/bin/true")];
        let sock_str = sock_path.to_string_lossy().into_owned();
        // `with_env` takes `ENV_LOCK` itself (the lock is not
        // reentrant), so it is the *outer* guard here: every
        // full-sandbox test orders the locks ENV_LOCK → SANDBOX_LOCK,
        // and taking them in the opposite order across parallel tests
        // deadlocks (ABBA).
        let mut result: (Option<i32>, String, String) = (None, String::new(), String::new());
        crate::testutil::with_env(&[("NOTIFY_SOCKET", Some(&sock_str))], || {
            let _sb_lock = crate::testutil::SANDBOX_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            result = run_in_child(move |o| match run_sandboxed(&command, &config) {
                Ok(code) => code,
                Err(e) => {
                    let _ = writeln!(o.err(), "run_sandboxed: {e:#}");
                    2
                }
            });
        });
        let (code, out, err) = result;
        assert_eq!(code, Some(0), "the trivial run failed:\n{out}\n{err}");
        let mut buf = [0u8; 128];
        let (n, _from) = datagram
            .recv_from(&mut buf)
            .expect("receiving the sd-notify datagram");
        let msg = String::from_utf8_lossy(&buf[..n]);
        assert!(
            msg.contains("READY=1"),
            "the notify message is not READY=1: {msg:?}"
        );
    }

    /// decision #42: the A-side teardown path,
    /// driven end to end inside one test child: the production
    /// handler install (the same `SigAction`/`sigaction` call A
    /// makes), a *kernel-initiated* USR1 at a process blocked in
    /// `waitpid` (a one-shot `timer_create` — the pdeathsig's own
    /// delivery shape: the kernel queues the signal, no other
    /// process sends it, and no pid namespace is involved — a raw
    /// pidns probe is never run in a live session, LESSONS #39),
    /// the `waitpid_retry` escape, and `a_tear_down` (kill the app
    /// child, exit 137). The pdeathsig *delivery itself* (S dying)
    /// is covered by the field verification, not here.
    #[test]
    fn a_tear_down_on_s_death_flag() {
        let (code, out, err) = run_in_child(|o| {
            // Play A: the production handler install (empty block:
            // this flat test child has none to preserve).
            let act = nix::sys::signal::SigAction::new(
                nix::sys::signal::SigHandler::Handler(a_s_gone_handler),
                nix::sys::signal::SaFlags::empty(),
                nix::sys::signal::SigSet::empty(),
            );
            // SAFETY: valid handler and mask; no SA_SIGINFO.
            if unsafe { nix::sys::signal::sigaction(nix::sys::signal::Signal::SIGUSR1, &act) }
                .is_err()
            {
                let _ = writeln!(o, "sigaction: failed");
                return 3;
            }
            // Play B: a grandchild that lives until killed.
            // SAFETY: fork(2) in a test child; it only sleeps.
            match unsafe { nix::unistd::fork() } {
                Ok(ForkResult::Child) => loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                },
                Ok(ForkResult::Parent { child }) => {
                    let _ = writeln!(o, "bpid: {}", child.as_raw());
                    // One-shot timer 500 ms out, delivering USR1 to
                    // this process (kernel-initiated).
                    // SAFETY: fixed `timer_create`/`timer_settime`;
                    // both structs are fully initialized.
                    let mut sev: libc::sigevent = unsafe { std::mem::zeroed() };
                    sev.sigev_notify = libc::SIGEV_SIGNAL;
                    sev.sigev_signo = libc::SIGUSR1;
                    let spec = libc::itimerspec {
                        it_interval: libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        },
                        it_value: libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 500_000_000,
                        },
                    };
                    let mut t: libc::timer_t = std::ptr::null_mut();
                    if unsafe { libc::timer_create(libc::CLOCK_MONOTONIC, &mut sev, &mut t) } != 0
                        || unsafe { libc::timer_settime(t, 0, &spec, std::ptr::null_mut()) } != 0
                    {
                        let _ = writeln!(o, "timer: failed");
                        return 4;
                    }
                    // If the USR1 was already delivered (early,
                    // before the wait — the same race A covers with
                    // its pre-wait check), tear down without
                    // waiting; the handler has set the flag.
                    a_pdeath_check(child.as_raw());
                    let r = waitpid_retry(child, "test app", Some(&A_S_GONE));
                    let is_eintr = r.as_ref().err().and_then(|e| e.downcast_ref::<Errno>())
                        == Some(&Errno::EINTR);
                    let _ = writeln!(o, "escape: {is_eintr}");
                    if is_eintr {
                        a_tear_down(child.as_raw());
                    }
                    5
                }
                Err(e) => {
                    let _ = writeln!(o, "fork: {e}");
                    2
                }
            }
        });
        assert_eq!(
            code,
            Some(137),
            "the teardown must exit 137 (128+SIGKILL):\n{out}\n{err}"
        );
        // The USR1 may have been consumed *before* the blocking wait
        // (the pre-wait check tore down — correct behaviour, no
        // escape line to report); if a wait was entered, its only
        // way out is the pdeathsig escape.
        if let Some(line) = out.lines().find(|l| l.starts_with("escape: ")) {
            assert_eq!(
                line, "escape: true",
                "an interrupted wait must be the pdeathsig escape:\n{out}"
            );
        }
        // B must be dead. The test process is not a child subreaper,
        // so the SIGKILL'd grandchild is a *zombie* until init reaps
        // it after the child's death — tolerate that window: dead
        // means ESRCH on the probe or state `Z` in `/proc`.
        let bpid = out
            .lines()
            .find_map(|l| l.strip_prefix("bpid: "))
            .and_then(|s| s.trim().parse::<i32>().ok())
            .expect("the child reported B's pid");
        let mut dead = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            // SAFETY: liveness probe of a pid this test created.
            dead = unsafe { libc::kill(bpid, 0) } != 0
                || std::fs::read_to_string(format!("/proc/{bpid}/status"))
                    .ok()
                    .is_some_and(|s| {
                        s.lines().any(|l| {
                            l.strip_prefix("State:")
                                .is_some_and(|v| v.trim().starts_with('Z'))
                        })
                    });
            if dead {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(dead, "B must be dead after the teardown (pid {bpid})");
    }
}

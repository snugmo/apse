//! The Xwayland satellite (Phase 7.3, decision #37): a per-instance
//! rootless X server run on the *host* as an ordinary Wayland client
//! of the compositor; `apse xwayland` owns it from spawn to child exit
//! and shares only its X socket into the sandbox through the instance
//! dir (the app points at it with `DISPLAY=unix:…/x/xwayland.sock`,
//! `XAUTHORITY=…/x/xwayland-auth` — the *in-sandbox* paths, decisions
//! #28/#47).
//!
//! The sidecar owns the child exactly like the `dbus-proxy` sidecar:
//! block the proxy signal mask, spawn, and park on a `poll(2)` loop
//! over the signalfd and the child's pidfd. SIGTERM/SIGINT/SIGHUP stop
//! the child (TERM, then KILL after 2 s) and exit with its status; a
//! child that dies on its own is reaped and the sidecar exits with
//! its status. No in-place rebuild (a manual run, like `dbus-proxy`).
//!
//! Invariants the code must hold:
//!
//! - **fd 4, `-listenfd`**: the X socket the *sidecar* creates, binds
//!   and **listens** (`<instance-dir>/x/xwayland.sock`, owner-only).
//!   The `listen(2)` is ours: Xwayland's `-listenfd` path (libXtrans
//!   `SocketReopen`) adopts the fd *as-is* and never listens — an
//!   unlistened fd makes its `accept(2)` fail `EINVAL` on every
//!   readiness wake (a 100%-CPU hot spin; sway's spawn listens first).
//! - **fd 5, `-displayfd`**: one end of a private socketpair; Xwayland
//!   writes the display number in use when ready to take clients and
//!   closes it — the readiness gate, cross-checked against
//!   `--display` (a mismatch is a hard error: the profile must name a
//!   stable display). Both fds are handed over *non*-CLOEXEC —
//!   `execve(2)` closes CLOEXEC descriptors (the decision-#36 fd
//!   contract).
//! - **Lifetime backstop**: `PR_SET_PDEATHSIG` SIGTERM set in
//!   `pre_exec` and re-armed inside the child by the `LD_PRELOAD` shim
//!   (`crate::pdeathsig::ensure_shim`) for the SID-changing
//!   `xserver_t` exec. Xwayland has no lifetime fd of its own, so
//!   without this a SIGKILL'd satellite would leave an idle X server
//!   holding the instance socket (decision #37; the full mechanism is
//!   decision #42, LESSONS #19-#20).
//! - **`x/` subdir** (decision #47): the socket and MIT auth file
//!   live in a dedicated `x/` of the instance dir; in confined mode
//!   the module gives that dir its own `apse_xsocket_t` type (a named
//!   filetrans) and the satellite relabels it to the instance's MCS
//!   category (decision #48), so the auth file Xwayland creates
//!   beneath it is a per-instance `cN` file.
//! - **`umask(0077)`** before creating anything: the instance dir (if
//!   new), the socket and the auth file are owner-only from birth
//!   (the auth file is tightened once it exists).
//!
//! The *why* (host-side vs in-sandbox trust tier, the `-once`
//! rejection, the absent `/tmp/.X11-unix` socket, kernel-source
//! detail, field verification) lives in `PLAN.md` (decisions #36,
//! #37, #40, #42, #47, #50), `selinux/README.md` ("Per-instance MCS")
//! and `LESSONS.md` (#19-#20, #45-#46); keep this module doc a map,
//! not a re-statement.
//!
//! [`Xwayland`]: https://www.x.org/archive/commission/xace/docs/xwayland/

use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt as _;
use std::process;

use anyhow::{Context, Result};
use log::{debug, info, warn};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use rustix::event::{PollFd, PollFlags, poll};

/// The name of the `x/` subdir of the per-instance runtime dir that
/// holds the X socket and the MIT auth file (decision #47).
/// **Structural, not configurable**: in confined mode the SELinux
/// module gives a dir named exactly `x` under the `user_tmp_t`
/// instance dir its own `apse_xsocket_t` type by a named filetrans,
/// and the module's grants (and its filecon) target that label — a
/// differently-named dir would be born `user_tmp_t`, and under the
/// current module nothing may write the auth file into it.
/// `--socket-name`/`--auth-name` change only the file names *inside*
/// `x/`.
const X_DIR: &str = "x";

/// The fd number the sidecar hands Xwayland as `-listenfd` (the X
/// socket). Fixed, mirrored by `pre_exec` below.
const LISTEN_FD: i32 = 4;
/// The fd number the sidecar hands Xwayland as `-displayfd` (the
/// readiness socketpair end). Fixed, mirrored by `pre_exec` below.
const DISPLAY_FD: i32 = 5;

/// How the satellite runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Application id (part of the instance name).
    pub app_id: String,
    /// Instance id (part of the instance name).
    pub instance_id: String,
    /// The X display number (e.g. 97 → `:97`). Kept clear of the
    /// compositor's auto-spawned Xwayland.
    pub display: u16,
    /// The X socket's file name inside the instance runtime dir's
    /// `x/` subdir (default `xwayland.sock`). The subdir itself is
    /// structural (decision #47) — only the file name is
    /// configurable.
    pub socket_name: String,
    /// The auth file's name inside the instance runtime dir's `x/`
    /// subdir (default `xwayland-auth`). See `socket_name`.
    pub auth_name: String,
    /// The host compositor's Wayland display; defaults to the
    /// `WAYLAND_DISPLAY` environment variable.
    pub wayland_display: String,
    /// The Xwayland binary (default `Xwayland`, resolved on `PATH`).
    pub xwayland_bin: String,
    /// Run rootless (the only mode the CLI exposes).
    pub rootless: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            app_id: "app".into(),
            instance_id: "1".into(),
            display: 97,
            socket_name: "xwayland.sock".into(),
            auth_name: "xwayland-auth".into(),
            wayland_display: String::new(),
            xwayland_bin: "Xwayland".into(),
            rootless: true,
        }
    }
}

/// The X socket's path: the instance runtime dir's `x/` subdir
/// (decision #47) plus the (configurable) socket file name.
pub fn listen_socket_path(cfg: &Config) -> String {
    format!(
        "{}/{}/{}",
        crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id),
        X_DIR,
        cfg.socket_name
    )
}

/// The MIT auth file's path: the instance runtime dir's `x/`
/// subdir (decision #47) plus the (configurable) auth file name.
pub fn auth_path(cfg: &Config) -> String {
    format!(
        "{}/{}/{}",
        crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id),
        X_DIR,
        cfg.auth_name
    )
}

pub fn wayland_display(cfg: &Config) -> Result<String> {
    if !cfg.wayland_display.is_empty() {
        return Ok(cfg.wayland_display.clone());
    }
    std::env::var("WAYLAND_DISPLAY").context(
        "no --wayland-display given and no WAYLAND_DISPLAY in the environment; \
         Xwayland needs the host compositor",
    )
}

/// Display numbers are conventional 0–9999; 0 is the "real" display
/// and is what sway's auto-Xwayland takes on many setups, so the
/// satellite requires 1–9999.
pub fn validate_display(display: u16) -> Result<()> {
    if !(1..=9999).contains(&display) {
        anyhow::bail!("--display must be 1..=9999 (0 is the conventional real display): {display}");
    }
    Ok(())
}

/// Create, bind, *listen*, and return the X socket (owner-only from
/// birth).
///
/// The `listen(2)` is ours, not Xwayland's: the `-listenfd` path in
/// the X transport (`SocketReopen`) adopts the fd *as-is* — only the
/// create-from-scratch path (`SocketUNIXCreate`) listens. A bound
/// but un-listened socket makes Xwayland's accept loop fail with
/// `EINVAL` on every wake (a hot spin at 100% CPU).
///
/// A stale socket file from a crashed run is removed first (a
/// `bind(2)` onto an existing unix socket path is `EADDRINUSE`).
fn create_listen_socket(path: &str) -> Result<OwnedFd> {
    // The shared probe (decision #40, #50 for X): a path a *live*
    // process serves — a satellite already running for this instance
    // (a failed duplicate must not unlink it: the live X server's
    // listener fd outlives the file, but every X client connecting
    // by path breaks) — or a non-socket file, is rejected without
    // touching the file; a *stale* socket of a dead server is
    // removed.
    crate::sockets::prepare_bind_path(path)?;
    let fd = socket_cloexec()?;
    if let Err(e) = bind_unix(&fd.as_fd(), path) {
        drop(fd);
        // A failed bind creates no file (the path was verified
        // absent above, or its stale socket was removed): a file
        // appearing here belongs to a racing process and must not
        // be removed.
        return Err(e);
    }
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    // SAFETY: our own listening socket; backlog 16 is plenty for a
    // per-instance X server.
    let rc = unsafe { libc::listen(fd.as_fd().as_raw_fd(), 16) };
    if rc < 0 {
        drop(fd);
        let _ = std::fs::remove_file(path);
        return Err(io::Error::last_os_error()).with_context(|| format!("listen({path})"));
    }
    Ok(fd)
}

fn socket_cloexec() -> Result<OwnedFd> {
    // SAFETY: socket(2) with valid family/type/protocol; returns a
    // new fd or -1.
    let r = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error()).context("socket(2) for the X socket");
    }
    // SAFETY: the syscall returned a fresh fd we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(r) })
}

/// `bind(2)` a unix socket fd to a path; removes a stale socket file
/// first. The path is NUL-terminated (decision #17).
fn bind_unix(fd: &std::os::fd::BorrowedFd<'_>, path: &str) -> Result<()> {
    let _ = std::fs::remove_file(path); // stale socket from a crashed run
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as u16;
    let bytes = path.as_bytes();
    if bytes.len() > addr.sun_path.len() {
        anyhow::bail!("socket path too long (>{})", addr.sun_path.len());
    }
    // SAFETY: `addr` is zeroed; `sun_path` (a `[i8]` in this libc) is
    // filled with the path bytes, and the zero-init padding supplies
    // the trailing NUL (decision #17: every path handed to C is
    // NUL-terminated).
    unsafe {
        for (slot, &b) in addr.sun_path[..bytes.len()].iter_mut().zip(bytes) {
            *slot = b as i8;
        }
        let r = libc::bind(
            fd.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as u32,
        );
        if r < 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("bind({path})"));
        }
    }
    Ok(())
}

/// The `Xwayland` command line: `BIN :N -listenfd 4 -displayfd 5
/// -auth <path> -nolisten tcp [-rootless]`.
///
/// `-listenfd`/`-displayfd` name the two fds handed over in
/// `pre_exec` (decision #36's fd contract — non-CLOEXEC, since
/// `execve(2)` closes CLOEXEC descriptors). The lifetime backstop for
/// a SIGKILL'd satellite is `PR_SET_PDEATHSIG` in `pre_exec`, not an
/// X flag: `-once` is XDMCP *session* semantics (terminate on XDMCP
/// retransmission timeout) and a no-op for a non-XDMCP rootless
/// Xwayland — it does *not* exit when the last X client goes away.
fn xwayland_argv(cfg: &Config, auth: &str) -> Vec<String> {
    let mut argv = vec![
        cfg.xwayland_bin.clone(),
        format!(":{}", cfg.display),
        "-listenfd".to_string(),
        LISTEN_FD.to_string(),
        "-displayfd".to_string(),
        DISPLAY_FD.to_string(),
        "-auth".to_string(),
        auth.to_string(),
        "-nolisten".to_string(),
        "tcp".to_string(),
    ];
    if cfg.rootless {
        argv.push("-rootless".to_string());
    }
    argv
}

/// Run the satellite: block signals, create the X socket, spawn
/// Xwayland, gate on its display number, and park until a stop
/// signal or the child's exit.
pub fn run(cfg: Config) -> Result<()> {
    crate::sidecar::validate_id(&cfg.app_id, "--app-id")?;
    crate::sidecar::validate_id(&cfg.instance_id, "--instance-id")?;
    validate_display(cfg.display)?;

    // Phase 8.2 (MCS): narrow our range to the instance's category
    // before creating anything (instance dir, X socket), so they
    // carry the category and the post-re-exec pass starts clean.
    // No-op in unconfined mode.
    crate::mcs::self_reexec_with_category(&cfg.app_id, &cfg.instance_id)?;

    let sigfd = crate::fds::setup_signalfd().context("creating the signalfd")?;

    let dir = crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id);
    let socket = listen_socket_path(&cfg);
    let auth = auth_path(&cfg);

    // Tight umask before creating anything: the instance dir (if new)
    // and the socket are owner-only from birth, and the auth file
    // Xwayland creates inherits it. Restored after the spawn below.
    let old_umask = unsafe { libc::umask(0o077) };
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating the per-instance runtime dir {dir:?}"))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

    // The `x/` subdir (decision #47), created before the socket so
    // the socket's dentry (and, in confined mode, its graft) land
    // under the module's `apse_xsocket_t`.
    let xdir = format!("{dir}/{X_DIR}");
    ensure_xdir(&xdir, &cfg)?;

    let listen = create_listen_socket(&socket)?;
    let (df_side, df_child) = crate::sidecar::lifetime_socketpair("the displayfd")?;
    let listen_fd = listen.as_fd().as_raw_fd();
    let df_child_fd = df_child.as_fd().as_raw_fd();

    // The pdeathsig-restore shim (decision #37; see
    // `crate::pdeathsig`), if it builds.
    let shim = crate::pdeathsig::ensure_shim(&dir, libc::SIGTERM);

    let argv = xwayland_argv(&cfg, &auth);
    let wl_display = wayland_display(&cfg)?;

    // A stable owned copy of the program name (same note as the
    // `dbus-proxy` sidecar): `Command::new(&argv[0])` would
    // deref-coerce the `String` into a *temporary* `OsStr` that dies
    // at the end of the statement, while the `Command` outlives it.
    // The `Command` is a named binding, not a chained temporary.
    let mut cmd = process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env("WAYLAND_DISPLAY", &wl_display)
        .stdin(process::Stdio::null())
        .stdout(process::Stdio::inherit())
        .stderr(process::Stdio::inherit());
    // Re-arm the lifetime backstop inside the child (see
    // `crate::pdeathsig`): append to any inherited LD_PRELOAD.
    if let Some(shim) = &shim {
        let shim_s = shim.to_string_lossy().into_owned();
        match std::env::var("LD_PRELOAD") {
            Ok(existing) if !existing.is_empty() => {
                cmd.env("LD_PRELOAD", format!("{existing}:{shim_s}"))
            }
            _ => cmd.env("LD_PRELOAD", shim_s),
        };
    }
    // Hand Xwayland its two fds: dup each onto its fixed number and
    // *remove* CLOEXEC — `execve(2)` closes CLOEXEC descriptors, so
    // both must be unmarked to reach Xwayland.
    // SAFETY: pre_exec runs in the forked child before exec; the
    // closure calls dup2/fcntl (async-signal-safe) plus the
    // pdeathsig and MCS exec-context writes, which allocate — sound
    // only because the satellite is single-threaded at spawn (nothing
    // else can race the child's heap). An Err aborts the child
    // without exec.
    unsafe {
        cmd.pre_exec(move || {
            // The satellite runs with its full mask blocked; the
            // child must not inherit that: an orphaned Xwayland with
            // every signal blocked could only be killed with
            // SIGKILL. Reset to the default disposition.
            nix::sys::signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
                .map_err(io::Error::other)?;
            // Lifetime backstop: whenever the satellite dies (TERM,
            // KILL, crash, OOM), exec's parent-death signal reaches
            // Xwayland as SIGTERM and it shuts down cleanly. Without
            // this, a SIGKILL'd satellite would leave an idle X
            // server holding the instance socket (Xwayland has no
            // lifetime fd of its own).
            if !crate::pdeathsig::set(libc::SIGTERM) {
                return Err(io::Error::last_os_error());
            }
            // Phase 8.2 (MCS): carry the instance's category into the
            // xserver_t exec, so the X socket and MIT auth file the
            // server creates in the instance dir carry it. A write
            // failure just drops the range (noted on stderr; the
            // child's stderr is inherited); the exec goes on.
            if let Err(e) = crate::mcs::set_exec_context("xserver_t") {
                let _ = writeln!(io::stderr(), "apse: {e}");
            }
            let rc = libc::dup2(listen_fd, LISTEN_FD);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::fcntl(
                LISTEN_FD,
                libc::F_SETFD,
                libc::fcntl(LISTEN_FD, libc::F_GETFD, 0) & !libc::FD_CLOEXEC,
            );
            let rc = libc::dup2(df_child_fd, DISPLAY_FD);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::fcntl(
                DISPLAY_FD,
                libc::F_SETFD,
                libc::fcntl(DISPLAY_FD, libc::F_GETFD, 0) & !libc::FD_CLOEXEC,
            );
            // Close the originals: the child must hold *exactly one*
            // reference to each fd it was handed.
            if listen_fd != LISTEN_FD {
                libc::close(listen_fd);
            }
            if df_child_fd != DISPLAY_FD {
                libc::close(df_child_fd);
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning Xwayland {}", argv[0]))?;

    // The child holds its own copies; drop ours.
    drop(df_child);

    // Readiness gate: Xwayland writes the display number in use to
    // its `-displayfd` when it can take clients, then closes it.
    // Consuming through to EOF proves the exec succeeded and Xwayland
    // reached the listener; a peer that died before writing gives EOF
    // with nothing and we bail.
    let raw = read_to_eof(&df_side, &sigfd)?;
    // The number may be followed by a newline/whitespace.
    let num: String = raw
        .iter()
        .take_while(|&b| b.is_ascii_digit())
        .map(|&b| b as char)
        .collect();
    if num.is_empty() {
        anyhow::bail!("Xwayland closed its displayfd without a display number (read {raw:?})");
    }
    let reported: u32 = num
        .parse()
        .with_context(|| format!("displayfd payload {raw:?}"))?;
    if reported != u32::from(cfg.display) {
        anyhow::bail!(
            "Xwayland reports display :{reported}, but :{} was requested; \
             is that display already taken on the host?",
            cfg.display
        );
    }

    // Xwayland created its auth file during startup (our umask made
    // it 0600); tighten it explicitly, matching the wayland
    // listener's pattern.
    let _ = std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600));
    let _ = unsafe { libc::umask(old_umask) };

    let pidfd = crate::fds::pidfd_open(child.id() as i32, true)
        .with_context(|| format!("opening a pidfd for Xwayland (pid {})", child.id()))?;

    let sand = crate::sidecar::sandbox_instance_dir(&cfg.app_id, &cfg.instance_id);
    info!(
        "xwayland: ready — display :{}, socket {}, auth {} (rootless: {})",
        cfg.display, socket, auth, cfg.rootless
    );
    let sand_x = format!("{sand}/{X_DIR}");
    info!(
        "xwayland: profile [env] → DISPLAY=unix:{}/{}, XAUTHORITY={}/{}",
        sand_x, cfg.socket_name, sand_x, cfg.auth_name
    );

    loop {
        let mut polls = [
            PollFd::new(&sigfd, PollFlags::IN),
            PollFd::new(&pidfd, PollFlags::IN),
        ];
        match poll(&mut polls, None) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(anyhow::anyhow!("poll(2) in the xwayland loop: {e}")),
        }

        // A signal asked us to stop?
        if polls[0].revents().intersects(PollFlags::IN) {
            // `poll` reported the signalfd readable, but the record
            // can be gone by the time we read (a concurrent read on
            // the same fd, or the kernel's poll/read race): a
            // nonblocking signalfd read then returns EAGAIN → `None`.
            // That is "nothing to act on", not a failure — just
            // re-poll.
            let Some(siginfo) = sigfd
                .read_signal()
                .map_err(|e| anyhow::anyhow!("reading the signalfd: {e}"))?
            else {
                continue;
            };
            let action = match Signal::try_from(siginfo.ssi_signo as i32) {
                Ok(signal) => crate::sidecar::action(signal),
                // A signal number outside nix's enum (the real-time
                // range 34-64): blocked, routed here, ignored.
                Err(_) => {
                    debug!(
                        "ignoring signal number {} (real-time range)",
                        siginfo.ssi_signo
                    );
                    "continue"
                }
            };
            if action == "stop" {
                info!("xwayland: stop signal; terminating the child and exiting");
                crate::sidecar::terminate_child(&mut child);
                return Ok(());
            }
        }

        // Xwayland exited on its own?
        if polls[1].revents().intersects(PollFlags::IN) {
            match child.wait() {
                Ok(status) => {
                    // `None` = killed by a signal (exit 0 would
                    // read as a clean exit and hide the crash).
                    let code = status.code().unwrap_or(1);
                    info!("xwayland: child exited with {code}; exiting");
                    if code != 0 {
                        std::process::exit(code);
                    }
                    return Ok(());
                }
                Err(e) => return Err(anyhow::anyhow!("waiting on the Xwayland child: {e}")),
            }
        }
    }
}

/// Ensure the `x/` subdir (socket + auth home, decision #47) exists
/// and — in confined mode — carries `apse_xsocket_t` at the
/// instance's MCS category (decision #48).
///
/// A fresh dir is born the right *type* (the module's named
/// filetrans) but only the parent's low level `s0`; the *level* needs
/// a `setxattr` (the relabel below). A stale dir left by a
/// pre-filetrans satellite is removed and recreated (the fresh inode
/// takes the filetrans label — LESSONS #86). A dir a *live* X socket
/// serves is never touched (the decision-#40 liveness probe).
fn ensure_xdir(xdir: &str, cfg: &Config) -> Result<()> {
    let path = std::path::Path::new(xdir);
    if path.exists()
        && crate::mcs::is_confined()
        && let Some(want) = xsocket_context(cfg)
        && let Some(cur) = crate::pdeathsig::current_label(path)
        && cur != want
    {
        match std::os::unix::net::UnixStream::connect(listen_socket_path(cfg)) {
            Ok(conn) => {
                // A live process serves the socket: keep the dir.
                drop(conn);
                warn!(
                    "xwayland: the {xdir} dir is labeled {cur} (expected {want}) \
                     but serves a live X socket; leaving it in place — \
                     restart the satellite (the dir is relabeled on a \
                     non-live start)"
                );
                return Ok(());
            }
            Err(_) => {
                // Stale or absent socket: safe to remove+recreate.
                info!(
                    "xwayland: removing stale {xdir} dir (labeled {cur}, \
                     expected {want}); recreating it"
                );
                let _ = std::fs::remove_dir_all(xdir);
            }
        }
    }
    std::fs::create_dir_all(xdir)
        .with_context(|| format!("creating the x/ socket dir {xdir:?}"))?;
    let _ = std::fs::set_permissions(xdir, std::fs::Permissions::from_mode(0o700));
    relabel_xdir(path, xdir, cfg);
    Ok(())
}

/// Decision #48: best-effort relabel of the `x/` dir to the
/// instance's MCS category (confined mode only). The MIT auth file
/// Xwayland creates beneath it inherits the dir's level (target-low:
/// no filetrans of its own, so the level is the parent's low), making
/// the cookie a per-instance `cN` file — readable by the same `cN`,
/// by `s0` and full-range subjects, and by no other instance's `cM`
/// (incomparable categories). A failed relabel (mixed-version window:
/// old module without the `relabelto` grant) only warns — the
/// degradation is the status quo (`s0`). See `selinux/README.md`
/// ("Per-instance MCS") and decision #48 for the mechanics.
fn relabel_xdir(path: &std::path::Path, xdir: &str, cfg: &Config) {
    if !crate::mcs::is_confined() {
        return;
    }
    let want = match xsocket_context(cfg) {
        Some(w) => w,
        None => return, // no readable current context; nothing to do
    };
    if crate::pdeathsig::current_label(path).as_deref() == Some(want.as_str()) {
        return;
    }
    if let Err(e) = crate::pdeathsig::set_label(path, &want) {
        warn!(
            "xwayland: could not relabel the {xdir} dir to {want} ({e}); \
             the dir (and the MIT auth file beneath it) stay at the \
             parent's low level `s0`, readable by every instance's \
             apse family — the status quo (install the module version \
             with the apse_xsocket_t relabel grants and restart)"
        );
    }
}

/// The SELinux context the `x/` dir must carry in confined mode:
/// the module's `apse_xsocket_t` at the instance's MCS category
/// (`s0:cN`, decision #48) under the current user (the dir's user
/// is its parent's). The category is computed from the same
/// (app-id, instance-id) the satellite narrowed to before
/// creating anything, so it is this process's own level.
fn xsocket_context(cfg: &Config) -> Option<String> {
    let user = std::fs::read_to_string("/proc/self/attr/current")
        .ok()?
        .split(':')
        .next()?
        .trim()
        .to_string();
    Some(format!(
        "{user}:object_r:apse_xsocket_t:{}",
        xsocket_level(cfg)
    ))
}

/// The level the `x/` dir (and, through the target-low
/// inheritance, the MIT auth file beneath it) must carry in
/// confined mode: the instance's MCS category (decision #48).
fn xsocket_level(cfg: &Config) -> String {
    format!(
        "s0:c{}",
        crate::mcs::instance_category(&cfg.app_id, &cfg.instance_id)
    )
}

/// How long the readiness gate waits for Xwayland's displayfd before
/// giving up. Xwayland writes the display number within milliseconds
/// of exec; a child that hangs before its handshake (a wedged GPU
/// driver, a blocked exec) would otherwise make the sidecar deaf to
/// `systemctl stop` — the stop signals are blocked (the event-loop
/// mask) until the gate is done (quality-sweep-B #17).
const READINESS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Read `fd` until EOF (or 256 bytes, whatever comes first), bounded
/// by `deadline` and wakeable by a stop signal on `sigfd`.
///
/// Xwayland's displayfd payload is a few ASCII digits; a blocking
/// read loop would hang forever if the child wrote but never closed,
/// so the side read is made non-blocking first, and on `EAGAIN` the
/// loop parks on `poll(2)` — jointly on the displayfd *and* the stop
/// signalfd, with a deadline — instead of spinning (quality-sweep-B
/// #17: a child that hangs before its handshake must not make the
/// sidecar deaf to `systemctl stop`).
fn read_to_eof(fd: &OwnedFd, sigfd: &nix::sys::signalfd::SignalFd) -> Result<Vec<u8>> {
    let raw = fd.as_fd().as_raw_fd();
    // SAFETY: our own fd; O_NONBLOCK is a safe flag combination.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL, 0) };
    if flags < 0 {
        return Err(io::Error::last_os_error()).context("F_GETFL on the displayfd side end");
    }
    // SAFETY: as above; keep every existing flag.
    let _ = unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };

    let deadline = std::time::Instant::now() + READINESS_DEADLINE;
    let mut buf = Vec::new();
    loop {
        let mut b = [0u8; 64];
        // SAFETY: our own fd; a read into a valid buffer.
        let n = unsafe { libc::read(raw, b.as_mut_ptr().cast(), b.len()) };
        if n > 0 {
            buf.extend_from_slice(&b[..n as usize]);
            if buf.len() > 256 {
                break;
            }
        } else if n == 0 {
            break; // EOF: Xwayland closed its end
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                // Not all of it yet: park until the fd is readable
                // again, the child died, a stop signal arrived, or
                // the deadline passed — don't spin, don't hang.
                match crate::fds::poll_readable_until_stop(fd, sigfd, deadline) {
                    Ok(()) => continue,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                        anyhow::bail!(
                            "Xwayland did not report its display number within {}s \
                             (read {buf:?})",
                            READINESS_DEADLINE.as_secs()
                        );
                    }
                    Err(_) => {
                        // A stop signal: the caller tears the child
                        // down and exits (the sidecar is single-
                        // threaded; nothing else can be mid-startup).
                        anyhow::bail!("stop signal while waiting for Xwayland's display number");
                    }
                }
            } else {
                return Err(err).context("reading Xwayland's display number");
            }
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_socket_and_auth_land_in_the_x_subdir() {
        // Decision #47: the socket and auth file live in the
        // dedicated `x/` subdir of the instance dir (the module's
        // filetrans names it; `X_DIR` above), so their labels land
        // on `apse_xsocket_t`, never the instance dir's
        // `user_tmp_t`.
        let cfg = Config {
            app_id: "firefox".into(),
            instance_id: "1".into(),
            ..Default::default()
        };
        assert_eq!(
            listen_socket_path(&cfg),
            format!(
                "{}/x/xwayland.sock",
                crate::sidecar::host_instance_dir("firefox", "1")
            )
        );
        assert_eq!(
            auth_path(&cfg),
            format!(
                "{}/x/xwayland-auth",
                crate::sidecar::host_instance_dir("firefox", "1")
            )
        );
    }

    #[test]
    fn xsocket_level_is_the_instance_category() {
        // Decision #48: the `x/` dir (and, through the target-low
        // inheritance, the MIT auth file beneath it) carries the
        // instance's MCS category — the same (app-id, instance-id)
        // hash the satellite narrowed to before creating anything.
        let cfg = Config {
            app_id: "firefox".into(),
            instance_id: "1".into(),
            ..Default::default()
        };
        assert_eq!(
            xsocket_level(&cfg),
            format!("s0:c{}", crate::mcs::instance_category("firefox", "1"))
        );
    }

    #[test]
    fn display_validation_bounds() {
        assert!(validate_display(0).is_err());
        assert!(validate_display(1).is_ok());
        assert!(validate_display(97).is_ok());
        assert!(validate_display(9999).is_ok());
        assert!(validate_display(10000).is_err());
    }

    #[test]
    fn argv_is_listendf_displayfd_auth_nolisten_rootless() {
        // Rootless (the default): the trailing -rootless is present.
        let cfg = Config {
            xwayland_bin: "Xwayland".into(),
            display: 97,
            rootless: true,
            ..Default::default()
        };
        let expected: Vec<String> = vec![
            "Xwayland".into(),
            ":97".into(),
            "-listenfd".into(),
            "4".into(),
            "-displayfd".into(),
            "5".into(),
            "-auth".into(),
            "/a/xwayland-auth".into(),
            "-nolisten".into(),
            "tcp".into(),
            "-rootless".into(),
        ];
        assert_eq!(xwayland_argv(&cfg, "/a/xwayland-auth"), expected);
        // Rootful: no trailing -rootless.
        let rootful = Config {
            rootless: false,
            ..cfg
        };
        let argv = xwayland_argv(&rootful, "/a/xwayland-auth");
        assert!(!argv.contains(&"-rootless".to_string()));
        assert_eq!(argv.len(), 10);
    }

    // Decision #50: a failed satellite start must not destroy the
    // live satellite's X socket (decision #40's probe, applied to
    // the satellite's own bind).

    /// A removed-on-drop temp dir (`testutil::TmpDir` is a
    /// binary-only module; this module is library-only, so a
    /// minimal local copy).
    struct TmpDir(std::path::PathBuf);

    impl TmpDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("apse-xwayland-test-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TmpDir(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Close a listener behind the wrapper's back, leaving the
    /// socket file in place — a satellite that died without
    /// unlinking.
    fn leave_stale_socket(listener: std::os::unix::net::UnixListener) {
        let raw = listener.as_raw_fd();
        // SAFETY: `raw` is the listener's own fd; closing it out
        // from under the wrapper and forgetting the wrapper means
        // the fd is closed exactly once.
        unsafe { libc::close(raw) };
        std::mem::forget(listener);
    }

    #[test]
    fn listen_socket_refuses_a_live_one_without_removing_it() {
        let tmp = TmpDir::new("xwayland-live");
        let path = tmp.path().join("xwayland.sock");
        let live = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // The duplicate must be rejected …
        let err = create_listen_socket(path.to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("served by a live process"));
        // … without touching the live satellite's socket.
        assert!(
            path.exists(),
            "a live satellite's X socket must survive a duplicate start"
        );
        std::os::unix::net::UnixStream::connect(&path)
            .unwrap_or_else(|e| panic!("the kept socket must still serve: {e}"));
        drop(live);
    }

    #[test]
    fn listen_socket_replaces_a_stale_one() {
        let tmp = TmpDir::new("xwayland-stale");
        let path = tmp.path().join("xwayland.sock");
        let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
        leave_stale_socket(stale);
        // A dead server's socket is removed and the bind proceeds.
        let fd = create_listen_socket(path.to_str().unwrap()).unwrap();
        std::os::unix::net::UnixStream::connect(&path)
            .unwrap_or_else(|e| panic!("the new socket must serve: {e}"));
        drop(fd);
    }

    #[test]
    fn listen_socket_refuses_a_non_socket_file_without_removing_it() {
        let tmp = TmpDir::new("xwayland-nonsock");
        let path = tmp.path().join("xwayland.sock");
        std::fs::write(&path, "not a socket").unwrap();
        let err = create_listen_socket(path.to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("not a socket"));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "not a socket",
            "a non-socket file must survive"
        );
    }
}

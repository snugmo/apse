//! The D-Bus session-bus sidecar (Phase 7.2, decision #36): a
//! host-side [`xdg-dbus-proxy`] (the standalone tool the flatpak
//! project broke out) bridging a *public* unix socket in the
//! per-instance runtime dir — the app points at it with
//! `DBUS_SESSION_BUS_ADDRESS=unix:path=…/bus.sock` — to the session
//! bus. The sidecar owns the child: block the proxy signal mask,
//! spawn, and park on a `poll(2)` loop over the signalfd and the
//! child's pidfd; SIGTERM/SIGINT/SIGHUP stop the child (TERM, then
//! KILL after 2 s) and exit with its status; a child that dies on
//! its own is reaped and the sidecar exits with its status. No
//! in-place rebuild (a documented manual run, not a systemd unit).
//!
//! Invariants the code must hold:
//!
//! - **Lifetime is by fd**: the sidecar hands the proxy one end of a
//!   private socketpair as `--fd=3` — *non*-CLOEXEC (the inverse of
//!   the reflex: `execve(2)` *closes* CLOEXEC descriptors) — and
//!   keeps the other end open for its own life; the proxy exits when
//!   that fd sees the peer close (G_IO_HUP), so even a SIGKILL'd
//!   sidecar tears the proxy down. A socketpair, not a pipe: the
//!   installed GLib fires that watch on a socket peer close (what
//!   flatpak passes) but not on pipe EOF — the full quirk is
//!   decision #36.
//! - **Readiness gate**: the proxy writes a single `x` byte to fd 3
//!   on startup; the sidecar reads it (EOF with nothing = bail). The
//!   fd is deliberately non-CLOEXEC in the child: `xdg-dbus-proxy`
//!   does not fork, so it cannot leak into grandchildren.
//! - **`umask(0077)`** before creating anything: the instance dir (if
//!   new) and the socket the proxy creates are owner-only from birth;
//!   the socket is `chmod 0600`ed once it exists.
//! - **Policy**: pass-through unless given `--see` / `--talk` /
//!   `--own` / `--call` / `--broadcast` rules (forwarded verbatim);
//!   once a rule is present the proxy fails closed on anything not
//!   explicitly allowed.
//!
//! The *why* (the fd-lifetime contract, the GLib 2.90 POLLHUP quirk,
//! the Phase-7.2 fd-misrouting incident) lives in `PLAN.md` (decision
//! #36) and `docs/postmortems/`; keep this module doc a map, not a
//! re-statement.
//!
//! [`xdg-dbus-proxy`]: https://github.com/flatpak/xdg-dbus-proxy

use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt as _;
use std::process;

use anyhow::{Context, Result};
use log::{debug, info};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use rustix::event::{PollFd, PollFlags, poll};

/// How long the readiness gate waits for the proxy's sync byte
/// before giving up (quality-sweep-B #17 — a proxy that hangs before
/// its handshake must not make the sidecar deaf to `systemctl stop`).
const SYNC_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// One forwarding rule passed to `xdg-dbus-proxy` verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// `see`, `talk`, `own`, `call`, or `broadcast`.
    pub kind: &'static str,
    /// The rule body after `=` (a bus name, or `name=rule` for
    /// call/broadcast).
    pub body: String,
}

/// How the sidecar runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Application id (part of the instance name).
    pub app_id: String,
    /// Instance id (part of the instance name).
    pub instance_id: String,
    /// The session bus address (`ADDRESS`); defaults to the
    /// `DBUS_SESSION_BUS_ADDRESS` environment variable when empty.
    pub bus_address: String,
    /// The public socket's file name inside the instance runtime dir
    /// (default `bus.sock`).
    pub socket_name: String,
    /// Forwarding rules (empty = pass-through).
    pub rules: Vec<Rule>,
    /// The proxy binary (default `xdg-dbus-proxy`, resolved on `PATH`).
    pub proxy_bin: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            app_id: "app".into(),
            instance_id: "1".into(),
            bus_address: String::new(),
            socket_name: "bus.sock".into(),
            rules: Vec::new(),
            proxy_bin: "xdg-dbus-proxy".into(),
        }
    }
}

pub fn public_socket_path(cfg: &Config) -> String {
    format!(
        "{}/{}",
        crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id),
        cfg.socket_name
    )
}

pub fn bus_address(cfg: &Config) -> String {
    if cfg.bus_address.is_empty() {
        std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_else(|_| {
            format!("unix:path=/run/user/{}/bus", nix::unistd::getuid().as_raw())
        })
    } else {
        cfg.bus_address.clone()
    }
}

/// The `xdg-dbus-proxy` command line: `BIN ADDRESS PATH --fd=3
/// [--filter] [--kind=body ...]`.
///
/// `--fd=3` is *always* present: it names the sidecar's socketpair end
/// (handed over in `pre_exec`) as the proxy's lifetime fd — the proxy
/// writes its sync byte there and exits when it sees the peer close.
/// `--filter` is added exactly when rules are present: without it the
/// proxy is a pure pass-through (the default, which is what an
/// unfiltered bridge should be), and the see/talk/own/call/broadcast
/// rules only take effect once filtering is on — with it, anything not
/// explicitly allowed is refused (fail-closed).
fn proxy_argv(cfg: &Config, socket: &str) -> Vec<String> {
    let mut argv = vec![
        cfg.proxy_bin.clone(),
        bus_address(cfg),
        socket.to_string(),
        "--fd=3".to_string(),
    ];
    if !cfg.rules.is_empty() {
        argv.push("--filter".to_string());
    }
    for r in &cfg.rules {
        argv.push(format!("--{}={}", r.kind, r.body));
    }
    argv
}

/// Run the sidecar: block signals, spawn the proxy, and park until a
/// stop signal or the child's exit.
pub fn run(cfg: Config) -> Result<()> {
    crate::sidecar::validate_id(&cfg.app_id, "--app-id")?;
    crate::sidecar::validate_id(&cfg.instance_id, "--instance-id")?;

    // Phase 8.2 (MCS): narrow our range to the instance's category
    // before creating anything (instance dir, bus socket), so they
    // carry the category and the post-re-exec pass starts clean.
    // No-op in unconfined mode.
    crate::mcs::self_reexec_with_category(&cfg.app_id, &cfg.instance_id)?;

    let sigfd = crate::fds::setup_signalfd().context("creating the signalfd")?;

    let dir = crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id);
    let socket = public_socket_path(&cfg);

    // Tight umask before creating anything: the instance dir (if new)
    // and the socket the proxy creates are owner-only from birth.
    // Restored after the spawn below.
    let old_umask = unsafe { libc::umask(0o077) };
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating the per-instance runtime dir {dir:?}"))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

    // The child (xdg-dbus-proxy) binds the public socket, and it will
    // not remove a pre-existing file: a stale socket left by a sidecar
    // that died without a clean teardown (a SIGKILL) makes the child's
    // bind fail `EADDRINUSE`. The shared probe (decision #40) removes
    // a stale socket and refuses one a live process serves, so the
    // child binds a fresh file.
    crate::sockets::prepare_bind_path(&socket)?;

    let (side_end, child_end) = crate::sidecar::lifetime_socketpair("the proxy lifetime")?;
    let child_end_fd = child_end.as_fd().as_raw_fd();

    let argv = proxy_argv(&cfg, &socket);

    // A stable owned copy of the program name: `Command::new(&argv[0])`
    // would deref-coerce the `String` into a *temporary* `OsStr` that
    // dies at the end of the statement, while the `Command` outlives
    // it.
    // The `Command` is a named binding, not a chained temporary: the
    // builder methods return `&mut Command`, and binding that into a
    // let statement over a chained `Command::new(...)` would borrow a
    // temporary that dies at the end of the statement.
    let mut cmd = process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(process::Stdio::null())
        .stdout(process::Stdio::inherit())
        .stderr(process::Stdio::inherit());
    // Hand the proxy its lifetime fd: dup the socketpair end onto fd
    // 3, then *remove* CLOEXEC — `execve(2)` closes CLOEXEC
    // descriptors, so the fd must be unmarked to reach the proxy
    // (adding the flag here would silently kill the mechanism).
    // SAFETY: pre_exec runs in the forked child before exec; the
    // closure calls dup2/fcntl (async-signal-safe) plus the MCS
    // exec-context write, which allocates — sound only because the
    // sidecar is single-threaded at spawn (nothing else can race the
    // child's heap). An Err aborts the child without exec.
    // SAFETY: fd 3 exists (just dup'd in the same closure); F_GETFD/
    // F_SETFD are non-failing.
    unsafe {
        cmd.pre_exec(move || {
            // The sidecar runs with its full mask blocked; the child
            // must not inherit that: a proxy orphaned with every
            // signal blocked could only be killed with SIGKILL.
            // Reset to the default disposition.
            nix::sys::signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
                .map_err(io::Error::other)?;
            // Phase 8.2 (MCS): carry the instance's category into the
            // apse_app_t exec, so the bus socket the proxy creates
            // in the instance dir carries it. A write failure just
            // drops the range (noted on stderr; the child's stderr is
            // inherited); the exec goes on.
            if let Err(e) = crate::mcs::set_exec_context("apse_app_t") {
                let _ = writeln!(io::stderr(), "apse: {e}");
            }
            let rc = libc::dup2(child_end_fd, 3);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::fcntl(
                3,
                libc::F_SETFD,
                libc::fcntl(3, libc::F_GETFD, 0) & !libc::FD_CLOEXEC,
            );
            // Close the original: the child must hold *exactly one*
            // reference to its socket end. A second fd for the same
            // end (this process's inherited copy of the dup'd end)
            // prevents the GLib HUP watch from firing when the peer
            // closes — verified against xdg-dbus-proxy 0.1.9.
            if child_end_fd != 3 {
                libc::close(child_end_fd);
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning the D-Bus proxy {}", argv[0]))?;

    // The child holds its own copy (fd 3); drop ours.
    drop(child_end);

    // Readiness gate: the proxy writes a single `x` to its fd 3 on
    // startup. Consuming it proves the exec succeeded and the proxy
    // reached its main loop; a peer that died before writing gives
    // EOF (0 bytes) and we bail. The wait is bounded and wakeable by
    // a stop signal: the sidecar blocks signals (the event-loop mask)
    // from birth, so a proxy that hangs before its handshake would
    // otherwise make the sidecar deaf to `systemctl stop`
    // (quality-sweep-B #17).
    const SYNC_BYTE: u8 = b'x';
    let mut sync = [0u8; 1];
    let deadline = std::time::Instant::now() + SYNC_DEADLINE;
    // The side end must be nonblocking for the gate's poll/read
    // dance (a blocking read would hang past the deadline; the child
    // holds its own copy of the end, so this flag dies at its exec).
    // SAFETY: our own fd; O_NONBLOCK is a safe flag combination.
    let flags = unsafe { libc::fcntl(side_end.as_fd().as_raw_fd(), libc::F_GETFL, 0) };
    if flags < 0 {
        return Err(io::Error::last_os_error()).context("F_GETFL on the sync-byte side end");
    }
    // SAFETY: as above; keep every existing flag.
    let _ = unsafe {
        libc::fcntl(
            side_end.as_fd().as_raw_fd(),
            libc::F_SETFL,
            flags | libc::O_NONBLOCK,
        )
    };
    loop {
        // SAFETY: our own fd; a one-byte read into a valid buffer.
        let n = unsafe { libc::read(side_end.as_fd().as_raw_fd(), sync.as_mut_ptr().cast(), 1) };
        match n {
            0 => anyhow::bail!("the D-Bus proxy exited before its sync handshake"),
            1 if sync[0] == SYNC_BYTE => break,
            1 => anyhow::bail!(
                "unexpected sync byte from the proxy ({:#04x}, expected {SYNC_BYTE:#04x})",
                sync[0]
            ),
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    // Not yet: park until the fd is readable, a stop
                    // signal arrives, or the deadline passes.
                    match crate::fds::poll_readable_until_stop(&side_end, &sigfd, deadline) {
                        Ok(()) => continue,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            anyhow::bail!(
                                "the D-Bus proxy did not complete its sync handshake within {}s",
                                SYNC_DEADLINE.as_secs()
                            );
                        }
                        Err(_) => {
                            anyhow::bail!("stop signal while waiting for the proxy's sync byte");
                        }
                    }
                }
                return Err(anyhow::anyhow!("reading the proxy's sync byte: {err}"));
            }
        }
    }

    // The proxy created its socket during the spawn; tighten it now.
    let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600));
    let _ = unsafe { libc::umask(old_umask) };

    let pidfd = crate::fds::pidfd_open(child.id() as i32, true)
        .with_context(|| format!("opening a pidfd for the proxy (pid {})", child.id()))?;

    let mode = if cfg.rules.is_empty() {
        "pass-through".to_string()
    } else {
        format!("{} rule(s)", cfg.rules.len())
    };
    info!("D-Bus proxy: {} -> {} ({mode})", socket, bus_address(&cfg));

    match supervise_fds(&sigfd, &pidfd, &mut child) {
        // Clean stop or a clean child exit: the sidecar exits 0.
        Ok(LoopOutcome::Stopped) | Ok(LoopOutcome::Exited(0)) => Ok(()),
        // The child failed: the sidecar exits with its code. The
        // `exit` lives here, *outside* the seam, so the harness
        // tests can drive the loop without taking the test process
        // with it (a pure move — same process behavior).
        Ok(LoopOutcome::Exited(code)) => {
            std::process::exit(code);
        }
        Err(e) => Err(e),
    }
}

/// What [`supervise_fds`] decided.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoopOutcome {
    /// A stop signal: the child was terminated and reaped.
    Stopped,
    /// The child exited on its own with this exit code (a
    /// signal-killed child reports 1 — `code().unwrap_or(1)`; a
    /// signal death must never read as a clean exit 0).
    Exited(i32),
}

/// The poll-loop core of [`run`], extracted behind its own seam so
/// the fork-based harness tests can drive it against a fake child: block on
/// `poll(signalfd, pidfd)` until a stop signal or the child's exit,
/// terminating the child on the stop path and returning the
/// decision. The `process::exit` on a failed child exit stays in
/// the caller — the seam never takes the process down. The fds
/// belong to the caller.
pub(crate) fn supervise_fds(
    sigfd: &nix::sys::signalfd::SignalFd,
    pidfd: &std::os::fd::OwnedFd,
    child: &mut process::Child,
) -> Result<LoopOutcome> {
    loop {
        let mut polls = [
            PollFd::new(sigfd, PollFlags::IN),
            PollFd::new(pidfd, PollFlags::IN),
        ];
        match poll(&mut polls, None) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(anyhow::anyhow!("poll(2) in the D-Bus proxy loop: {e}")),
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
                info!("D-Bus proxy: stop signal; terminating the child and exiting");
                crate::sidecar::terminate_child(child);
                return Ok(LoopOutcome::Stopped);
            }
        }

        // The proxy exited on its own?
        if polls[1].revents().intersects(PollFlags::IN) {
            match child.wait() {
                Ok(status) => {
                    // `None` = killed by a signal (exit 0 would
                    // read as a clean exit and hide the crash).
                    let code = status.code().unwrap_or(1);
                    info!("D-Bus proxy: child exited with {code}; exiting");
                    return Ok(LoopOutcome::Exited(code));
                }
                Err(e) => return Err(anyhow::anyhow!("waiting on the D-Bus proxy child: {e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_socket_lands_in_instance_dir() {
        let cfg = Config {
            app_id: "firefox".into(),
            instance_id: "1".into(),
            ..Default::default()
        };
        assert_eq!(
            public_socket_path(&cfg),
            format!(
                "{}/bus.sock",
                crate::sidecar::host_instance_dir("firefox", "1")
            )
        );
    }

    #[test]
    fn bus_address_prefers_explicit() {
        let cfg = Config {
            bus_address: "unix:path=/run/user/1000/bus".into(),
            ..Default::default()
        };
        assert_eq!(bus_address(&cfg), "unix:path=/run/user/1000/bus");
    }

    // ---------------------------------------------------------------
    // The fork-based harness for `supervise_fds`: a fake proxy is a
    // plain `process::Child` (`/bin/sh -c '…'`), no dbus involved —
    // the loop's fd/child *shape* is what is under test.
    // ---------------------------------------------------------------

    /// Spawn a fake proxy child: `/bin/sh -c script` as a
    /// `process::Child`.
    fn fake_child(script: &str) -> process::Child {
        let mut cmd = process::Command::new("/bin/sh");
        cmd.arg("-c").arg(script);
        // The mask is cleared *before* the spawn (never in the
        // child): a blocked mask inherited by the child would make it
        // ignore the teardown's SIGTERM. See `testutil::unblock_all`.
        let saved = crate::testutil::unblock_all();
        let spawned = cmd.spawn();
        crate::testutil::restore_mask(&saved);
        spawned.expect("spawning the fake proxy")
    }

    /// The loop's fds: a signalfd + a pidfd on the child, built
    /// exactly as production does. `setup_signalfd` blocks the
    /// event-loop mask on the calling thread — the block is what
    /// routes the stop-signal test's `tgkill` to the signalfd
    /// instead of killing the test binary; `MaskGuard` (armed by
    /// each test) restores it afterwards.
    fn loop_fds(child: &process::Child) -> (nix::sys::signalfd::SignalFd, std::os::fd::OwnedFd) {
        let sigfd = crate::fds::setup_signalfd().expect("the signalfd builds");
        let pidfd = crate::fds::pidfd_open(child.id() as i32, true).expect("the pidfd opens");
        (sigfd, pidfd)
    }

    /// This thread's tid (`gettid(2)`) — the `tgkill` target for the
    /// stop-signal test (a thread-directed signal, so only this
    /// thread's blocked mask/signalfd sees it).
    fn tid_of_self() -> libc::pid_t {
        // SAFETY: gettid(2) takes no arguments and always succeeds.
        unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t }
    }

    /// The child exits cleanly (code passthrough, exit-0 arm):
    /// `LoopOutcome::Exited(0)`.
    #[test]
    fn supervise_fds_reports_a_clean_child_exit() {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _mask = crate::testutil::MaskGuard::arm();
        let mut child = fake_child("exit 0");
        let _wd = crate::testutil::Watchdog::arm(&[child.id() as i32]);
        let (sigfd, pidfd) = loop_fds(&child);
        let outcome = supervise_fds(&sigfd, &pidfd, &mut child).expect("the loop returns");
        assert_eq!(outcome, LoopOutcome::Exited(0));
        assert!(child.wait().unwrap().success(), "the child was reaped");
    }

    /// A child killed by a signal must **not** read as exit 0 — the
    /// mapped code is 1.
    #[test]
    fn supervise_fds_reports_a_signaled_child_as_nonzero() {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _mask = crate::testutil::MaskGuard::arm();
        // The trailing `; exit` is load-bearing: a single
        // `kill -SEGV $$` lets bash exec-replace the `kill` builtin,
        // racing the signaled process against `$$`.
        let mut child = fake_child("kill -SEGV $$; exit");
        let _wd = crate::testutil::Watchdog::arm(&[child.id() as i32]);
        let (sigfd, pidfd) = loop_fds(&child);
        let outcome = supervise_fds(&sigfd, &pidfd, &mut child).expect("the loop returns");
        assert_ne!(
            outcome,
            LoopOutcome::Exited(0),
            "a signaled child must not read as a clean exit"
        );
        assert_eq!(outcome, LoopOutcome::Exited(1));
    }

    /// A non-zero clean exit passes through as-is (the caller turns
    /// it into the sidecar's own exit code).
    #[test]
    fn supervise_fds_passes_a_nonzero_exit_code_through() {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _mask = crate::testutil::MaskGuard::arm();
        let mut child = fake_child("exit 42");
        let _wd = crate::testutil::Watchdog::arm(&[child.id() as i32]);
        let (sigfd, pidfd) = loop_fds(&child);
        let outcome = supervise_fds(&sigfd, &pidfd, &mut child).expect("the loop returns");
        assert_eq!(outcome, LoopOutcome::Exited(42));
    }

    /// The stop-signal path: a SIGTERM to the loop's thread (routed
    /// through the signalfd — `tgkill`, thread-directed, so no other
    /// thread of the test binary can pick it up) terminates the
    /// child and returns `Stopped`.
    #[test]
    fn supervise_fds_stop_signal_terminates_the_child() {
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _mask = crate::testutil::MaskGuard::arm();
        let mut child = fake_child("sleep 30");
        let _wd = crate::testutil::Watchdog::arm(&[child.id() as i32]);
        let (sigfd, pidfd) = loop_fds(&child);
        let tid = tid_of_self();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            // SAFETY: tgkill(tgid, tid, sig) with both ids from this
            // process; SIGTERM to the loop's own thread, blocked on
            // it and queued on the signalfd.
            let _ = unsafe { libc::tgkill(libc::getpid(), tid, libc::SIGTERM) };
        });
        let outcome = supervise_fds(&sigfd, &pidfd, &mut child).expect("the loop returns");
        assert_eq!(outcome, LoopOutcome::Stopped);
        // terminate_child TERMs, waits the 2 s grace, KILLs and
        // reaps — a `sleep 30` never exits on its own, so the
        // reaped status must be the kill's.
        let status = child.wait().expect("terminate_child reaped the child");
        use std::os::unix::process::ExitStatusExt as _;
        assert!(
            status.signal().is_some(),
            "the child died by signal, not by exiting: {status:?}"
        );
    }

    #[test]
    fn rules_format_as_proxy_arguments() {
        // The sidecar forwards rules verbatim as --kind=body, and
        // enables --filter exactly when rules are present (the proxy
        // only applies them with filtering on).
        let cfg = Config {
            proxy_bin: "proxy".into(),
            bus_address: "unix:u".into(),
            rules: vec![
                Rule {
                    kind: "see",
                    body: "org.freedesktop.DBus".into(),
                },
                Rule {
                    kind: "talk",
                    body: "org.freedesktop.portal.*".into(),
                },
            ],
            ..Default::default()
        };
        let expected: Vec<String> = vec![
            "proxy".into(),
            "unix:u".into(),
            "/p".into(),
            // --fd=3 is always present (the proxy's lifetime fd).
            "--fd=3".into(),
            "--filter".into(),
            "--see=org.freedesktop.DBus".into(),
            "--talk=org.freedesktop.portal.*".into(),
        ];
        assert_eq!(proxy_argv(&cfg, "/p"), expected);

        // No rules: pure pass-through, no --filter, but --fd=3 stays.
        let passthrough = Config {
            proxy_bin: "proxy".into(),
            bus_address: "unix:u".into(),
            ..Default::default()
        };
        let expected: Vec<String> = vec![
            "proxy".into(),
            "unix:u".into(),
            "/p".into(),
            "--fd=3".into(),
        ];
        assert_eq!(proxy_argv(&passthrough, "/p"), expected);
    }
}

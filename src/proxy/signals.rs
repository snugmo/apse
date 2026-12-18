//! The production signalfd entry and the signal machinery both proxy
//! loops share: [`run_signal_loop`] is the tag-and-park main loop
//! (the "block until stop or rebuild" side of the binary), while the
//! event loop ([`super::event_loop`]) serves the same signals on its
//! own poll set.
//!
//! SIGHUP semantics are mode-dependent — the loop only *reports*
//! (`[`SignalAction::ReExec`]`); the caller decides: `run` forwards
//! SIGHUP to the app and exits 129 (there is no in-place rebuild of a
//! live sandbox, decision #33), the `wayland` modes rebuild — an
//! in-place re-exec in `--listen` mode ([`re_exec`]) or a clean exit
//! for a systemd restart when socket-activated.
//!
//! The mask contract (the builder is [`crate::fds::signal_mask`],
//! shared with the satellites and the supervisor): the loop's mask is
//! built from `SigSet::all()` minus the seven kernel-generated fatal
//! faults — **never** by iterating nix's `Signal` enum, which stops at
//! 31 and would leave the real-time range (34-64) at its
//! default-terminate disposition, letting a same-uid process kill apse
//! with `kill -34`. The contract tests below pin it.

use std::ffi::{CString, OsString};
use std::io;

use log::{debug, info, warn};
use nix::sys::signal::{Signal, Signal::*};
use nix::sys::signalfd::SignalFd;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;

/// What a signal asks the loops to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalAction {
    /// Keep serving: SIGCHLD (reap), the stop-signal trio, and every
    /// other (ignored) signal.
    Continue,
    /// Exit cleanly: SIGTERM/SIGINT.
    Exit,
    /// Rebuild: SIGHUP. The loop returns; the caller releases its
    /// state and rebuilds (in-place re-exec in `--listen` mode, clean
    /// exit in a socket-activated run; see [`re_exec`]).
    ReExec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopEnd {
    /// Asked to stop: SIGTERM/SIGINT, or the test stop flag.
    Stopped,
    /// SIGHUP: after releasing its state the caller rebuilds
    /// (in-place re-exec in `--listen` mode, clean exit for a systemd
    /// restart in a socket-activated run).
    ReExec,
}

/// Map one signal to the loop's action.
///
/// SIGHUP asks for a **rebuild**, not an exit: apse has no config
/// file to reload (everything is a CLI argument fixed at spawn), so
/// "reload" means rebuilding the whole state — the compositor
/// connection, the security context on the tagged listener, the
/// listeners themselves. How the caller rebuilds depends on how the
/// listener was obtained:
///
/// - `--listen` path mode: an in-place re-exec ([`re_exec`]).
///   `execve` keeps the pid (systemd sees a continuous service) and
///   the blocked-signal mask (the signalfd contract survives); the
///   freed socket path is re-bound and re-tagged by the new process.
/// - Socket-activated mode: the caller exits cleanly instead. The
///   activated fd may carry `FD_CLOEXEC` (in which case `execve`
///   closes it anyway), and in tag-and-park mode the tag sits on that
///   very fd, which the compositor may refuse to re-stamp. With
///   `Restart=always` systemd restarts the service and re-passes a
///   fresh socket, which the new process tags fresh.
///
/// In proxy mode the rebuild severs in-flight app connections (the
/// relay is per-connection); tag-and-park is unaffected — apps
/// talk to the socket directly and a re-tag is transparent to them.
pub fn interpret_signal(signal: Signal) -> SignalAction {
    debug!("Signal: {signal:?}");
    match signal {
        SIGTERM | SIGINT => {
            debug!("Stopping");
            SignalAction::Exit
        }
        SIGHUP => {
            info!(
                "SIGHUP received: rebuilding — fresh compositor connection, fresh \
                 security context, re-bound listeners"
            );
            SignalAction::ReExec
        }
        SIGCHLD => {
            debug!("Reap zombies");
            // WNOHANG yields StillAlive for children that have not
            // exited yet (and Stopped/Continued if WUNTRACED were set),
            // so the loop must stop on those, not only on error.
            while let Ok(status) = waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                match status {
                    WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _) => {
                        debug!("reaped: {status:?}")
                    }
                    _ => break,
                }
            }
            SignalAction::Continue
        }
        SIGTSTP | SIGTTOU | SIGTTIN => {
            debug!("ignoring {signal:?} (the kernel tried to stop us: tty has TOSTOP set)");
            SignalAction::Continue
        }
        sig => {
            warn!("Unexpected signal ignored ({sig:#?})");
            SignalAction::Continue
        }
    }
}

/// One step of the two signalfd consumers (`run_signal_loop` and
/// [`super::event_loop`]'s poll branch): read one record and map it
/// to the loop's action.
///
/// `Ok(None)` is **not** an error: the signalfd is built with
/// `SFD_NONBLOCK` (LESSONS #127), and both loops `poll(2)` before
/// reading, so a record consumed between the poll and the read (or
/// drained by any other reader on the same fd) makes the read return
/// `EAGAIN` → `None` — "nothing to act on", the loop re-polls. The
/// fd being closed can only be told apart by an `EBADF` read error,
/// which surfaces as `Err`.
pub(super) fn handle_signal(sigfd: &SignalFd) -> io::Result<Option<SignalAction>> {
    let Some(siginfo) = sigfd
        .read_signal()
        .map_err(|e| io::Error::other(format!("reading the signalfd: {e}")))?
    else {
        debug!("signalfd: no record to read (poll/read race); re-polling");
        return Ok(None);
    };
    let signal = Signal::try_from(siginfo.ssi_signo as i32).map_err(|e| {
        io::Error::other(format!("unknown signal number {}: {e}", siginfo.ssi_signo))
    })?;
    Ok(Some(interpret_signal(signal)))
}

/// Turn raw bytes (an `OsStr` or a `NAME=value` pair) into a
/// NUL-terminated `CString`. The NUL is appended here; the input must
/// not contain any. (Note the std asymmetry: `CString::new` rejects a
/// trailing NUL as "interior", while `from_vec_with_nul` requires the
/// last byte to already be NUL and does not append one — so append
/// first, then convert.) Valid `execve` arguments never contain
/// interior NULs; if one is found that is a caller bug, not a
/// recoverable condition, so it surfaces as `InvalidInput`.
fn osstring_bytes_to_cstring(bytes: &[u8]) -> io::Result<CString> {
    let mut nul = bytes.to_vec();
    nul.push(0);
    CString::from_vec_with_nul(nul).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a re-exec argument or environment variable contains an interior NUL",
        )
    })
}

/// Re-exec the running binary with its original argv and the current
/// process environment.
///
/// The target is `/proc/self/exe` — the very image that is running,
/// independent of how it was launched (it need not be on `PATH`). On
/// success this never returns; on failure
/// it returns an error so the caller can exit with a distinguishable
/// status rather than carry on in the stale state the HUP asked to
/// rebuild.
///
/// This is only called in `--listen` path mode: in a socket-activated
/// run the caller exits instead (the activated fd may not survive an
/// `execve`), so no `LISTEN_*` restoration is needed — there the
/// variables are not in the environment at all.
pub fn re_exec() -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let os_argv: Vec<OsString> = std::env::args_os().collect();
    if os_argv.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no argv to re-exec with",
        ));
    }
    let argv: Vec<CString> = os_argv
        .iter()
        .map(|a| osstring_bytes_to_cstring(a.as_bytes()))
        .collect::<io::Result<_>>()?;
    let env: Vec<CString> = std::env::vars_os()
        .map(|(k, v)| {
            let mut pair = k.as_bytes().to_vec();
            pair.push(b'=');
            pair.extend_from_slice(v.as_bytes());
            osstring_bytes_to_cstring(&pair)
        })
        .collect::<io::Result<_>>()?;
    let exe = c"/proc/self/exe";
    // Phase 8.2 (MCS): without an exec context this execve would
    // reset the process's range to the file context's s0, silently
    // dropping the instance's category (and with it the isolation);
    // preserve it across the exec (no-op in unconfined mode, and it
    // skips a context a pending MCS narrowing already wrote).
    crate::mcs::preserve_range().map_err(|e| {
        io::Error::other(format!("preserving the MCS range across the re-exec: {e}"))
    })?;
    // execve returns Result<Infallible>: success never returns, so only
    // the error path continues (the match is the function's tail).
    match nix::unistd::execve(exe, &argv, &env) {
        Err(e) => Err(io::Error::other(format!(
            "re-exec (execve of /proc/self/exe) failed: {e}"
        ))),
        Ok(_) => unreachable!("execve succeeded, but it never returns"),
    }
}

/// Block on a signalfd until the process should stop or rebuild.
///
/// This is the "tag-and-park" main loop. SIGTERM/SIGINT end it with
/// [`LoopEnd::Stopped`]; SIGHUP ends it with [`LoopEnd::ReExec`] —
/// the caller (the binary) releases its state and rebuilds: an
/// in-place re-exec in `--listen` mode (the same pid comes back with
/// a fresh compositor connection and a fresh tag on the re-bound
/// listen socket), or a clean exit in a socket-activated run
/// (systemd restarts and re-passes a fresh socket).
///
/// This signal handler is inspired by the implementation in catatonit:
/// <https://github.com/openSUSE/catatonit/blob/56579adbb42c0c7ad94fc12d844b38fc5b3ce/catatonit.c#L538-L588>
pub fn run_signal_loop() -> anyhow::Result<LoopEnd> {
    let sigfd = crate::fds::setup_signalfd()
        .map_err(|e| anyhow::anyhow!("setting up the signalfd failed: {e}"))?;
    let mut polls = [PollFd::new(&sigfd, PollFlags::IN)];
    loop {
        match poll(&mut polls, None) {
            Err(Errno::INTR) => continue,
            Err(e) => return Err(anyhow::anyhow!("poll(2) in the signal loop: {e}")),
            Ok(_) => {}
        }
        // The signalfd is nonblocking (LESSONS #127): poll-then-read
        // can still race, so `None` is "nothing to act on" — re-poll.
        match handle_signal(&sigfd)? {
            Some(SignalAction::Continue) => {}
            Some(SignalAction::Exit) => return Ok(LoopEnd::Stopped),
            Some(SignalAction::ReExec) => return Ok(LoopEnd::ReExec),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::SigSet;

    #[test]
    fn interpret_term_and_int_exit() {
        assert_eq!(interpret_signal(SIGTERM), SignalAction::Exit);
        assert_eq!(interpret_signal(SIGINT), SignalAction::Exit);
    }

    #[test]
    fn interpret_hup_reexecs() {
        assert_eq!(interpret_signal(SIGHUP), SignalAction::ReExec);
    }

    /// An empty (but valid, nonblocking) signalfd must read as
    /// `Ok(None)` — "nothing to act on", the re-poll contract — and
    /// never as an error (LESSONS #127: treating the poll/read race's
    /// `None` as a closed fd killed both loops; the field run's
    /// 6.5.9 relay died on it before the tag-and-park loop even got a
    /// chance to serve).
    #[test]
    fn handle_signal_on_an_empty_signalfd_is_none_not_an_error() {
        let sigfd = crate::fds::setup_signalfd().unwrap();
        assert_eq!(handle_signal(&sigfd).unwrap(), None);
    }

    /// A blocked signal delivered to the process must be read back as
    /// its action (the positive leg: `None` above is the empty case,
    /// this pins the non-empty one through the same function).
    #[test]
    #[cfg(target_os = "linux")]
    fn handle_signal_maps_a_delivered_blocked_signal() {
        let sigfd = crate::fds::setup_signalfd().unwrap();
        // SIGUSR1 is in the blocked mask (routed to the signalfd),
        // so the delivery is harmless — its default disposition
        // (terminate) never runs.
        nix::sys::signal::raise(SIGUSR1).unwrap();
        assert_eq!(handle_signal(&sigfd).unwrap(), Some(SignalAction::Continue));
    }

    #[test]
    fn interpret_others_continue() {
        // SIGCHLD: this test process has no children, so the reap
        // loop finds nothing; the action is Continue regardless.
        assert_eq!(interpret_signal(SIGCHLD), SignalAction::Continue);
        assert_eq!(interpret_signal(SIGTSTP), SignalAction::Continue);
        assert_eq!(interpret_signal(SIGUSR1), SignalAction::Continue);
    }

    #[test]
    fn signal_mask_keeps_fatal_kernel_faults_unblocked() {
        let mask = crate::fds::signal_mask();
        for sig in [SIGFPE, SIGILL, SIGSEGV, SIGBUS, SIGABRT, SIGTRAP, SIGSYS] {
            assert!(!mask.contains(sig), "{sig:?} must stay unblocked");
        }
    }

    #[test]
    fn signal_mask_blocks_every_signal_the_loop_handles() {
        let mask = crate::fds::signal_mask();
        for sig in [
            SIGTERM, SIGINT, SIGHUP, SIGCHLD, SIGTSTP, SIGTTOU, SIGTTIN, SIGUSR1, SIGPIPE,
        ] {
            assert!(
                mask.contains(sig),
                "{sig:?} must be blocked and routed to the signalfd"
            );
        }
    }

    // The real-time range can only be checked on the raw bits: nix's
    // Signal enum stops at 31, so a mask built by iterating Signal values
    // would silently drop these bits, leaving the default-terminate
    // disposition in place.
    #[cfg(target_os = "linux")]
    fn raw_mask(mask: SigSet) -> libc::sigset_t {
        // SAFETY: SigSet is #[repr(transparent)] over libc::sigset_t, so
        // the transmute is a bit-for-bit read of the same words.
        unsafe { std::mem::transmute::<SigSet, libc::sigset_t>(mask) }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn signal_mask_blocks_the_realtime_range() {
        let raw = raw_mask(crate::fds::signal_mask());
        for signo in 34..=64 {
            assert_ne!(
                unsafe { libc::sigismember(&raw, signo) },
                0,
                "signal {signo} (real-time range) must be blocked"
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn signal_mask_raw_bits_cover_the_standard_range_exactly() {
        // The full sigfillset minus exactly the seven fatal faults:
        // every other standard signal (1-31) must be blocked.
        let raw = raw_mask(crate::fds::signal_mask());
        let fatal = [SIGFPE, SIGILL, SIGSEGV, SIGBUS, SIGABRT, SIGTRAP, SIGSYS]
            .iter()
            .map(|s| *s as i32)
            .collect::<Vec<_>>();
        for signo in 1..=31 {
            let blocked = unsafe { libc::sigismember(&raw, signo) } != 0;
            assert_eq!(
                blocked,
                !fatal.contains(&{ signo }),
                "signal {signo}: expected blocked={}",
                !fatal.contains(&{ signo })
            );
        }
    }

    #[test]
    fn osstring_bytes_to_cstring_appends_the_single_nul() {
        // The std conversion pair is easy to get wrong: `CString::new`
        // rejects a trailing NUL as "interior", and
        // `from_vec_with_nul` requires the last byte to already be
        // NUL. This helper appends, then converts.
        let c = osstring_bytes_to_cstring(b"LISTEN_FDS=3").unwrap();
        assert_eq!(c.to_bytes_with_nul(), b"LISTEN_FDS=3\0");
        assert!(osstring_bytes_to_cstring(b"has\0nul").is_err());
    }
}

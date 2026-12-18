//! Shared raw-fd plumbing: the `signalfd`, `pidfd_open(2)`, and
//! `socketpair(2)` calls that the proxy relay, the sandbox pipeline,
//! and the phase-7.2/7.3 satellites all need. Raw `libc` — the
//! higher-level crates do not expose them on this target.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

use nix::sys::signal::{SigSet, Signal::*};
use nix::sys::signalfd::{SfdFlags, SignalFd};

/// The signal mask every apse event loop blocks: every signal except
/// the seven kernel-generated fatal faults, which must keep their
/// default disposition.
///
/// Built from `SigSet::all()` (sigfillset, all 64 bits) minus the
/// seven fatal faults — **not** by iterating the `Signal` enum,
/// which stops at 31 and would leave the real-time range (34-64) at
/// its default-terminate disposition (a same-uid `kill -34` would
/// then bypass the clean-shutdown path; see AGENTS.md, Facts).
pub fn signal_mask() -> SigSet {
    let fatal = [SIGFPE, SIGILL, SIGSEGV, SIGBUS, SIGABRT, SIGTRAP, SIGSYS];
    let mut mask = SigSet::all();
    for sig in fatal {
        mask.remove(sig);
    }
    mask
}

/// Block [`signal_mask`] on the calling thread and create the
/// signalfd that receives it (`CLOEXEC`, nonblocking).
///
/// `SFD_NONBLOCK` is required, not optional: every consumer reads
/// with nix's `SignalFd::read_signal`, which is a **blocking** `read`
/// that only returns `Ok(None)` on `EAGAIN` — on a blocking signalfd
/// it parks until a signal arrives, so a single non-stop signal
/// (e.g. the `SIGCHLD` a forked child raises) would hang a `poll`
/// loop that expected `read_signal` to report "nothing" and fall
/// through to its other fds. The sandbox's signal forwarder builds
/// its own `SFD_NONBLOCK` signalfd for the same reason (`sandbox::
/// mod`'s `signal_forwarder`).
pub fn setup_signalfd() -> io::Result<SignalFd> {
    let mask = signal_mask();
    mask.thread_block().map_err(io::Error::other)?;
    SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
        .map_err(io::Error::other)
}

/// `pidfd_open(2)` via the raw syscall (the `libc` crate exposes the
/// number but no wrapper for this target).
///
/// The explicit zero `flags` argument is **required**, not stylistic:
/// the kernel rejects any flags it does not know (`find_get_pid`
/// resolves the pid *globally*, so the caller's own pid namespace is
/// irrelevant — the host pid is correct from inside a pidns), and an
/// uninitialised `rsi` from a one-argument `syscall(2)` call is
/// exactly how we get a spurious `EINVAL`.
///
/// `cloexec`: `true` for the satellites (the pidfd stays in the
/// sidecar's own fd table and must never leak into a later spawn);
/// `false` for the sandbox pipeline (the pidfd is opened by A, used
/// for the `pidfd_getfd`, and closed — never handed on).
pub fn pidfd_open(pid: i32, cloexec: bool) -> io::Result<OwnedFd> {
    // SAFETY: syscall(2) with a valid pid and zero flags; returns a
    // new fd or -1.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open as libc::c_long,
            pid as libc::c_long,
            0 as libc::c_long,
        )
    };
    if r < 0 {
        return Err(io::Error::other(format!(
            "pidfd_open({pid}): {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: the syscall returned a fresh fd we now own; it cannot
    // alias any other descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(r as i32) };
    if cloexec {
        // SAFETY: our own fd; F_SETFD is non-failing.
        let _ = unsafe { libc::fcntl(fd.as_fd().as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(fd)
}

/// A `SOCK_STREAM` unix socketpair (both ends `CLOEXEC`).
pub fn create_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid 2-slot out array for socketpair(2); on
    // success it writes both fds, which we take ownership of.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::other(format!(
            "socketpair: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: socketpair(2) returned two valid fds we now own.
    let a = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let b = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((a, b))
}

/// A `pipe(2)` `(read, write)` pair, both ends `O_CLOEXEC` (the same
/// shape as [`create_socketpair`]: the caller dups the end it needs
/// onto a fixed fd in a forked child and the leftover CLOEXEC end dies
/// at the exec). Used by the keyring-daemon micro-sandbox's manual
/// daemon forks (the bus address pipe, the keyring stdin pipe).
pub fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid 2-slot out array for pipe2(2); on
    // success it writes both fds, which we take ownership of.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::other(format!(
            "pipe2: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: pipe2(2) returned two valid fds we now own.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read, write))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The mask contract the two host-side sidecars and the proxy
    // relay all rely on (see the `signal_mask` doc): the seven fatal
    // faults unblocked, everything the event loops act on blocked.
    #[test]
    fn signal_mask_matches_the_event_loop_contract() {
        let mask = signal_mask();
        // The seven kernel fatal faults must stay unblocked.
        for sig in [SIGFPE, SIGILL, SIGSEGV, SIGBUS, SIGABRT, SIGTRAP, SIGSYS] {
            assert!(!mask.contains(sig), "{sig:?} must stay unblocked");
        }
        // Everything the event loops act on must be blocked.
        for sig in [SIGTERM, SIGINT, SIGHUP, SIGCHLD] {
            assert!(mask.contains(sig), "{sig:?} must be blocked");
        }
    }
}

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

/// Close every fd `>= first` (security review S4): the exec sweep
/// the sandbox's `exec_app` runs right before the app's `execve`, so
/// no non-CLOEXEC fd the launcher left in apse's table (a terminal's
/// log fd, a systemd manager's inherited pipe, …) reaches the app —
/// an open *file* fd would be readable with no layer in the way
/// (Landlock checks at open time), and an inherited *dir* fd would
/// allow `fchdir` + `..` out of the chroot.
///
/// `close_range(2)` (kernel ≥ 5.9) is the mechanism: one syscall, no
/// per-fd `fcntl` round trip. `first` is never closed (the caller
/// keeps stdio); fds below it are left alone.
///
/// Returns the number of descriptors closed, or `None` when the
/// syscall is unavailable (older kernel: `ENOSYS`) — the caller
/// decides what a missing sweep means; the sandbox treats it as
/// degradation, not failure.
pub fn close_range_from(first: i32) -> io::Result<Option<usize>> {
    // SAFETY: `first` is a plain fd number and the flags 0 (close
    // every fd in the range, CLOEXEC included — the sweep must not
    // spare anything); `closed` is a valid out pointer. The kernel
    // itself validates the range.
    let mut closed: libc::c_uint = 0;
    let r = unsafe {
        libc::syscall(
            libc::SYS_close_range as libc::c_long,
            first as libc::c_uint,
            u32::MAX,
            0u32,
            &mut closed as *mut libc::c_uint,
        )
    };
    if r != 0 {
        let e = io::Error::last_os_error();
        // A kernel without `close_range` (pre-5.9): report it as
        // "no sweep possible", never as an error the run must carry.
        if e.raw_os_error() == Some(libc::ENOSYS) {
            return Ok(None);
        }
        return Err(e);
    }
    Ok(Some(closed as usize))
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

/// The satellites' readiness gate: wait until `fd` is readable or
/// the stop signalfd fires, at most until `deadline`. The sidecars
/// block signals (the event-loop mask) from birth, so a blocking
/// `read` of the readiness fd would be deaf to `systemctl stop`
/// while a child hangs before its handshake (quality-sweep-B #17).
///
/// Returns `Ok(())` when `fd` is readable (the caller reads — the
/// readiness fds are `O_NONBLOCK`, so the read cannot block),
/// `Err` when the stop signalfd fires first (the caller tears the
/// child down and exits — the event-loop mask stays in place, as
/// the rest of the sidecar expects), or `Err` on timeout or a poll
/// error (the mask is restored to what it was on entry, since the
/// caller's error handling may unblock signals).
pub fn poll_readable_until_stop(
    fd: &OwnedFd,
    sigfd: &SignalFd,
    deadline: std::time::Instant,
) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    // The sidecar's event-loop mask must stay in place while we poll
    // (a delivered stop signal would kill the sidecar before it can
    // tear the child down); remember it so a timeout/error path can
    // put it back.
    let saved_mask = SigSet::thread_get_mask().map_err(io::Error::other)?;

    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            let _ = saved_mask.thread_set_mask();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the child never became ready",
            ));
        }
        // The poll carries the *remaining* time as its timeout: a
        // `None` timeout would block forever on a readiness fd that
        // never becomes readable (the deadline check below would
        // never run). `EINTR` just loops — the deadline still
        // bounds the whole wait.
        let ts = Timespec {
            tv_sec: remaining.as_secs() as i64,
            tv_nsec: remaining.as_nanos() as i64 % 1_000_000_000,
        };
        let mut pfds = [
            PollFd::new(fd, PollFlags::IN),
            PollFd::new(sigfd, PollFlags::IN),
        ];
        match poll(&mut pfds, Some(&ts)) {
            Ok(_) => {}
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(e) => {
                let _ = saved_mask.thread_set_mask();
                return Err(io::Error::from(e));
            }
        }
        let sig_revents = pfds[1].revents();
        if sig_revents != PollFlags::empty() {
            // Drain the signalfd record before returning: leaving a
            // stop signal *pending* would have it delivered the
            // moment the caller's mask changes (the default
            // disposition of SIGTERM is terminate). The poll/read
            // race (record consumed between poll and read) returns
            // EAGAIN → `None`: nothing to act on, re-poll.
            match sigfd.read_signal() {
                Ok(Some(_)) => {}
                Ok(None) => continue,
                Err(e) => {
                    let _ = saved_mask.thread_set_mask();
                    return Err(io::Error::from(e));
                }
            }
            // A stop signal: leave the mask as-is — the caller
            // exits through the normal path.
            return Err(io::Error::other("stop signal"));
        }
        if pfds[0].revents() & PollFlags::IN != PollFlags::empty() {
            return Ok(());
        }
        // A timeout tick (nothing ready, deadline not yet reached):
        // loop and recompute the remaining time. POLLHUP/POLLERR
        // with no IN also lands here — the deadline bounds it, and
        // an hup'd readiness fd reads 0/EOF, which the caller
        // treats as the child dying before the handshake.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The S4 exec sweep: a planted non-CLOEXEC fd above `first` is
    // closed, stdio and everything below `first` survive.
    #[test]
    fn close_range_from_closes_the_planted_fd_and_spares_stdio() {
        // A plain (non-CLOEXEC) fd, like a launcher's inherited one.
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid 2-slot out array for pipe(2).
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let planted = fds[1];
        // Deliberately NOT wrapped in `OwnedFd`: the sweep below
        // closes the fd by number (that is the whole test), so an
        // owning guard would double-close and abort the process.
        // The close is the assertion's subject, not a leak to paper
        // over.
        // `first` = 3: stdio (0/1/2) must survive, the plant must die.
        // The *count* is not asserted: a kernel without `close_range`
        // (ENOSYS → `None`) skips the sweep legitimately, and even on
        // a working kernel the count may be 0 if the test binary
        // itself holds no fds above stdio. The real assertion is the
        // EBADF check below.
        let r = close_range_from(3).expect("close_range works on this kernel");
        // SAFETY: a closed fd fails with EBADF; a surviving one does
        // not (we only check the error kind).
        let e = unsafe { libc::fcntl(planted, libc::F_GETFD) };
        assert!(
            e == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF),
            "the planted fd must be closed by the sweep"
        );
        // stdio survives: fd 0/1/2 are below `first`.
        assert!(unsafe { libc::fcntl(1, libc::F_GETFD) } >= 0);
        // Close the plant by hand if the sweep was skipped (old
        // kernel): the raw fd is the test's to clean up.
        if r.is_none() {
            // SAFETY: `planted` is the raw fd this test opened with
            // `pipe(2)` and nothing else has closed.
            assert_eq!(unsafe { libc::close(planted) }, 0);
        }
    }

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

    // The readiness gate's three outcomes (quality-sweep-B #17): a
    // readable fd returns Ok, a stop signal on the signalfd returns
    // Err with the mask left in place, and a quiet fd times out with
    // the mask restored.

    /// A signalfd carrying the event-loop mask, like the sidecars'.
    fn test_signalfd() -> SignalFd {
        let mask = signal_mask();
        mask.thread_block().expect("thread_block");
        SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
            .expect("signalfd builds")
    }

    /// Run one gate case on a fresh thread with a clean mask, so a
    /// test's signal-mask edits never leak into the harness's other
    /// threads (the suite runs single-threaded, but the mask is
    /// per-thread state the harness relies on).
    fn with_clean_mask(f: impl FnOnce() + Send + 'static) {
        let saved = crate::testutil::save_mask();
        let h = std::thread::spawn(move || {
            f();
            crate::testutil::restore_mask(&saved);
        });
        h.join().expect("the gate test thread panicked");
    }

    #[test]
    fn readiness_gate_returns_when_the_fd_is_readable() {
        with_clean_mask(|| {
            let (side, peer) = create_socketpair().unwrap();
            // The byte must arrive on the *peer's* end: writing to
            // `side` and polling `side` is a self-pipe that never
            // reads readable (a socketpair's ends are peers — data
            // written to one is only readable on the other).
            // SAFETY: our own fd; one-byte write into a valid buffer.
            let n = unsafe { libc::write(peer.as_fd().as_raw_fd(), b"x".as_ptr().cast(), 1) };
            assert_eq!(n, 1);
            let sigfd = test_signalfd();
            let r = poll_readable_until_stop(&side, &sigfd, std::time::Instant::now() + SECS_5);
            assert!(r.is_ok(), "{r:?}");
            // The mask must be untouched on the success path (the
            // caller keeps polling with it).
            assert!(SigSet::thread_get_mask().unwrap().contains(SIGTERM));
        });
    }

    #[test]
    fn readiness_gate_times_out_and_restores_the_mask() {
        with_clean_mask(|| {
            let (side, _child) = create_socketpair().unwrap();
            let sigfd = test_signalfd();
            // Block everything except the fatal faults (the
            // event-loop mask) so the gate starts from a known
            // state.
            signal_mask().thread_block().unwrap();
            let r = poll_readable_until_stop(&side, &sigfd, std::time::Instant::now() + MS_50);

            assert!(r.is_err());
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
            // The timeout path restores the entry mask: SIGTERM
            // blocked again (the gate saved it on entry).
            assert!(SigSet::thread_get_mask().unwrap().contains(SIGTERM));
        });
    }

    #[test]
    fn readiness_gate_wakes_on_a_stop_signal() {
        // The signal must be queued *before* the gate polls, and
        // thread-directed (`tgkill`): a racing sender thread could
        // fire after the gate returned and the mask was restored,
        // delivering SIGTERM to an unblocked thread (default
        // disposition: terminate the test binary). SIGTERM is
        // blocked on this thread (the event-loop mask), so it
        // queues pending and the signalfd reports it on the first
        // poll — the gate must return the "stop signal" error.
        let _lock = crate::testutil::SANDBOX_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _mask = crate::testutil::MaskGuard::arm();
        let (side, _child) = create_socketpair().unwrap();
        let sigfd = test_signalfd();
        // Block the event-loop mask on *this* thread (the gate's
        // caller), so the tgkill'd SIGTERM queues here.
        signal_mask().thread_block().unwrap();
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t };
        // SAFETY: tgkill(tgid, tid, sig) with both ids from this
        // process; SIGTERM to this thread, blocked on it and queued
        // on the signalfd. Done synchronously so there is no race.
        let rc = unsafe { libc::tgkill(libc::getpid(), tid, libc::SIGTERM) };
        assert_eq!(rc, 0, "tgkill failed: {}", io::Error::last_os_error());
        let r = poll_readable_until_stop(&side, &sigfd, std::time::Instant::now() + SECS_5);
        assert!(r.is_err());
        assert_ne!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // The stop path leaves the mask in place (the caller exits
        // through the normal path with it).
        assert!(SigSet::thread_get_mask().unwrap().contains(SIGTERM));
    }

    const SECS_5: std::time::Duration = std::time::Duration::from_secs(5);
    const MS_50: std::time::Duration = std::time::Duration::from_millis(50);
}

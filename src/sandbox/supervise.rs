//! The supervisor loop and the notify-listener handoff (PLAN.md
//! Phase 4, decisions #22–#27).
//!
//! B's combined seccomp-notify filter + Landlock floor
//! ([`crate::sandbox::policy::apply`]) yields a single notify-listener
//! fd that S must service. B's `sendmsg` is itself trapped, so B
//! cannot `SCM_RIGHTS` it to anyone: B writes the listener's *fd
//! number* to a pre-made B→A pipe; A (B's direct parent — the only
//! process Yama `ptrace_scope=1` lets `pidfd_getfd` B) extracts it
//! into its own fd table and `SCM_RIGHTS`es it to S over a pre-made
//! S↔A socketpair; S then runs the supervisor loop (the full flow:
//! `PLAN.md`, decision #23).
//!
//! The supervisor's role is *mediation and logging, never expansion*
//! (#25): `openat`/`openat2` are checked against the same
//! `CapabilitySet` that built the Landlock floor (so the two cannot
//! disagree), and the socket syscalls are mediated for AF_UNIX only;
//! it never opens a path on the app's behalf or injects an fd, so it
//! can never widen what the floor already allows (and a failed
//! verdict answers EPERM rather than hanging the app — #32).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, anyhow};
use nono::capability::{AccessMode, CapabilitySet, UnixSocketOp};
use nono::sandbox::{
    SYS_BIND, SYS_CONNECT, SYS_OPENAT, SYS_OPENAT2, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO,
    SeccompNotif, UnixSocketKind, classify_access_from_flags, continue_notif, notif_id_valid,
    read_mmsghdr_dests, read_msghdr_dest, read_notif_path, read_notif_sockaddr, read_open_how,
    recv_notif, resolve_notif_path, respond_notif_errno, validate_openat2_size,
};

/// A seccomp-notify listener has exactly one reader at a time; the
/// supervisor's poll loop therefore wakes at most this often when the
/// app is idle, bounding how long the "stop" flag takes to be noticed
/// when the app dies.
const POLL_TIMEOUT_MS: i32 = 50;

// ---------------------------------------------------------------------
// Channel construction
// ---------------------------------------------------------------------

/// `O_CLOEXEC` is set so neither end can leak across an `exec` into
/// the app; B closes its write end explicitly before exec anyway.
pub(crate) fn create_pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid 2-slot out array for pipe(2).
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io_err("pipe2"));
    }
    // SAFETY: pipe2(2) returned two valid fds we now own.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((r, w))
}

/// Leak an `OwnedFd`, returning its raw number. The raw fd stays open in
/// every forked copy until a branch closes it explicitly; `forget`ing
/// the wrapper means no later drop (on either side of a fork) can close
/// a shared end.
pub(crate) fn leak(fd: OwnedFd) -> RawFd {
    let raw = fd.as_raw_fd();
    std::mem::forget(fd);
    raw
}

// ---------------------------------------------------------------------
// The fd-number pipe (B → A)
// ---------------------------------------------------------------------

/// Write `fdnum` to the pipe as a little-endian `i32`.
///
/// B calls this with the notify listener's fd number.
pub(crate) fn write_fdnum(w: RawFd, fdnum: i32) -> Result<()> {
    let buf = fdnum.to_le_bytes();
    // SAFETY: a single write(2) of a 4-byte stack buffer; a partial
    // write of 4 bytes from an in-memory buffer cannot occur on a
    // pipe (writes are at most the buffer size, and 4 < PIPE_BUF).
    let n = unsafe { libc::write(w, buf.as_ptr().cast(), buf.len()) };
    if n as usize != buf.len() {
        return Err(io_err("writing the fd number to the B→A pipe"));
    }
    Ok(())
}

/// Returns `None` on EOF (the writer closed without sending — B died
/// before the handoff) so the caller can fall back to a plain wait.
pub(crate) fn read_fdnum(r: RawFd) -> Result<Option<i32>> {
    let mut buf = [0u8; 4];
    // SAFETY: read(2) into a valid 4-byte stack buffer, in a loop to
    // absorb short reads; `n == 0` is EOF.
    let mut got = 0;
    while got < buf.len() {
        let n = unsafe { libc::read(r, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if n == 0 {
            return Ok(None);
        }
        got += n as usize;
    }
    Ok(Some(i32::from_le_bytes(buf)))
}

// ---------------------------------------------------------------------
// The handoff verdict (A → B)
// ---------------------------------------------------------------------

/// A: send B the handoff verdict — `1` = the listener is in S's hands
/// (B may exec) or `0` = the handoff failed (B must not exec).
pub(crate) fn send_ack(w: RawFd, ack: u8) -> Result<()> {
    // SAFETY: a single 1-byte write(2) from a stack value; a partial
    // write of one byte cannot occur on a pipe.
    let n = unsafe { libc::write(w, &ack as *const u8 as *const libc::c_void, 1) };
    if n as usize != 1 {
        return Err(io_err("writing the handoff verdict to B"));
    }
    Ok(())
}

/// A: report B's **host-visible** pid to S, right after the listener
/// message on the S↔A socketpair (Phase 5.4).
///
/// A is *outside* the new pid namespace (it is the one that
/// unshared it), so the pid it reports is the one S — the host
/// process — can `kill(2)`: S can signal the app directly, and the
/// TERM→SIGKILL escalation (decision #13: the pid-ns init ignores
/// default-action signals from outside the ns) needs no
/// namespace-local sender.
pub(crate) fn send_app_pid(sock: RawFd, b_pid: i32) -> Result<()> {
    let buf = b_pid.to_ne_bytes();
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: a byte slice we own; the stream socketpair cannot
        // interleave (A is the only writer).
        let n = unsafe {
            libc::write(
                sock,
                buf[off..].as_ptr() as *const libc::c_void,
                buf.len() - off,
            )
        };
        if n <= 0 {
            return Err(io_err("sending the app pid to the supervisor"));
        }
        off += n as usize;
    }
    Ok(())
}

/// S: read the app pid A reported, immediately after the listener
/// `SCM_RIGHTS` message (same socket, same order). `None` = A is
/// gone (EOF or a short read) — nothing to forward to.
pub(crate) fn recv_app_pid(sock: RawFd) -> Result<Option<i32>> {
    let mut buf = [0u8; 4];
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: a buffer we own.
        let n = unsafe {
            libc::read(
                sock,
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
            )
        };
        if n == 0 {
            return Ok(None);
        }
        if n < 0 {
            return Err(io_err("reading the app pid from the handoff child"));
        }
        off += n as usize;
    }
    Ok(Some(i32::from_ne_bytes(buf)))
}

/// B: block (up to `timeout_ms`) for A's handoff verdict.
///
/// The verdict must be deterministic (decision #26): the listener is
/// `O_CLOEXEC` in B's table, and `pidfd_getfd` on B succeeds only
/// while B is the still-dumpable *pre-exec* process, so B may not
/// start its exec until A has extracted the listener and handed it to
/// S.
pub(crate) fn wait_ack(r: RawFd, timeout_ms: i32) -> Result<u8> {
    let mut pfd = libc::pollfd {
        fd: r,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: a single pollfd we own; the timeout bounds each call.
        let n = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if n == 0 {
            return Err(anyhow!("timed out waiting for the handoff verdict"));
        }
        if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        let mut b = 0u8;
        // SAFETY: read(2) into a valid 1-byte stack buffer.
        let n = unsafe { libc::read(r, &mut b as *mut u8 as *mut libc::c_void, 1) };
        if n == 1 {
            return Ok(b);
        }
        if n == 0 {
            return Err(anyhow!("the verdict pipe closed before a verdict arrived"));
        }
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
    }
}

// ---------------------------------------------------------------------
// SCM_RIGHTS over the S↔A socketpair (A → S)
// ---------------------------------------------------------------------

/// Send `fd` to the peer of `sock` as an out-of-band `SCM_RIGHTS`
/// message (with one byte of payload, as the kernel requires a
/// non-empty `msg_iov`).
pub(crate) fn send_fd(sock: RawFd, fd: RawFd) -> Result<()> {
    let payload = *b"F";
    let mut iov = libc::iovec {
        iov_base: &payload as *const u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let space = unsafe { libc::CMSG_SPACE(4) } as libc::socklen_t;
    let mut control = vec![0u8; space as usize];
    let msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut libc::c_void,
        msg_controllen: space as usize,
        msg_flags: 0,
    };
    // SAFETY: the msghdr/iovec/control buffer are all valid and
    // properly sized; CMSG_FIRSTHDR is valid because
    // msg_controllen >= CMSG_SPACE(4).
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(anyhow!("no control-message space for SCM_RIGHTS"));
    }
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(4) as usize;
        // The fd travels as a 4-byte integer in the control data.
        let data = libc::CMSG_DATA(cmsg) as *mut i32;
        std::ptr::write(data, fd);
        let n = libc::sendmsg(sock, &msg, 0);
        if n < 0 {
            return Err(io_err("sendmsg(SCM_RIGHTS) to the supervisor"));
        }
    }
    Ok(())
}

/// Returns `None` on EOF (the sender closed without sending — the
/// handoff did not happen) so the caller can skip the supervisor.
pub(crate) fn recv_fd(sock: RawFd) -> Result<Option<OwnedFd>> {
    let mut payload = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let space = unsafe { libc::CMSG_SPACE(4) } as libc::socklen_t;
    let mut control = vec![0u8; space as usize];
    let mut msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut libc::c_void,
        msg_controllen: space as usize,
        msg_flags: 0,
    };
    // `MSG_CMSG_CLOEXEC`: the received descriptor must carry
    // `O_CLOEXEC` in *this* process from birth (quality-sweep-
    // 2026-12-b.md #7). Without it the SCM_RIGHTS fd is created
    // without the flag, and any `exec` in S's future would leak the
    // app's seccomp listener fd into the child.
    let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io_err("recvmsg(SCM_RIGHTS) from the handoff child"));
    }
    if n == 0 {
        return Ok(None);
    }
    // SAFETY: a non-EOF recvmsg with control space present.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() || unsafe { (*cmsg).cmsg_type } != libc::SCM_RIGHTS {
        return Err(anyhow!("handoff message carried no SCM_RIGHTS descriptor"));
    }
    let fd = unsafe { *(libc::CMSG_DATA(cmsg) as *const i32) };
    // SAFETY: the kernel validated and duplicated the descriptor into a
    // new fd in our table; we now own it.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

// ---------------------------------------------------------------------
// The A-side handoff: B's fd number -> A's own fd -> S
// ---------------------------------------------------------------------

/// Open `b_pid` by pidfd (a direct child of A, so Yama `restricted`
/// permits it) and copy the fd numbered `fdnum` from B's table into
/// ours, then `SCM_RIGHTS` that copy to `sock_to_s`.
///
/// Returns the extracted listener as an `OwnedFd` (A closes it after
/// the send; S's is the one that gets serviced).
pub(crate) fn extract_and_send(b_pid: i32, fdnum: i32, sock_to_s: RawFd) -> Result<OwnedFd> {
    // Not CLOEXEC: A owns the pidfd only to `pidfd_getfd` through it
    // and closes it (see `apse::fds::pidfd_open` for the flag rule).
    let pidfd = apse::fds::pidfd_open(b_pid, false)?;
    let listener = pidfd_getfd(pidfd.as_raw_fd(), fdnum)?;
    send_fd(sock_to_s, listener.as_raw_fd())?;
    Ok(listener)
}

/// `pidfd_getfd(2)` via the raw syscall: duplicate `target_fd` from
/// the target process (reached by `pidfd`) into our own table.
///
/// Again the explicit zero `flags` is required: the kernel does
/// `if (flags) return -EINVAL`, so a garbage `rdx` fails the call.
fn pidfd_getfd(pidfd: RawFd, target_fd: i32) -> Result<OwnedFd> {
    // SAFETY: syscall(2) with valid pidfd/fd and zero flags; returns
    // a new fd or -1.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd as libc::c_long,
            pidfd as libc::c_long,
            target_fd as libc::c_long,
            0 as libc::c_long,
        )
    };
    if r < 0 {
        return Err(io_err(&format!("pidfd_getfd(fd {target_fd})")));
    }
    // SAFETY: the syscall returned a valid fd we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(r as i32) })
}

// ---------------------------------------------------------------------
// The S-side supervisor loop
// ---------------------------------------------------------------------

/// Service the app's seccomp-notify listener until `stop` is set.
///
/// Runs on its own thread so the caller (S) can block in `waitpid`
/// for the app to die; when it does, the caller sets `stop` and joins
/// this thread. Each notification is dispatched by syscall number
/// ([`handle_notif`]); a notification for a dead/already-reaped app
/// is dropped.
pub(crate) fn supervisor(
    notify: OwnedFd,
    caps: CapabilitySet,
    stop: Arc<AtomicBool>,
    scratch_root: std::path::PathBuf,
) {
    let fd = notify.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // SAFETY: a single pollfd we own; the timeout bounds each call
        // so a dead app cannot block us past one tick.
        let n = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log::warn!("supervisor: poll: {e}");
            break;
        }
        if n == 0 {
            continue;
        }
        if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        match recv_notif(fd) {
            Ok(notif) => {
                if let Err(e) = handle_notif(fd, &notif, &caps, &scratch_root) {
                    log::warn!("supervisor: handling notification {}: {e:#}", notif.id);
                    // A failed verdict must not hang the app: fail
                    // closed with EPERM.
                    let _ = respond_notif_errno(fd, notif.id, libc::EPERM);
                }
            }
            Err(e) => {
                // `SECCOMP_IOCTL_NOTIF_RECV` returns `ENOENT` when
                // the trapped thread died (or was interrupted between
                // `poll` and `recv`) and its pending notification was
                // dropped — routine in signal-heavy apps, and NOT a
                // reason to stop servicing: the fd stays open and a
                // later notification can still arrive (quality-sweep-B
                // #8; the old comment claiming it "never becomes
                // readable again" was wrong). `EINTR` is likewise
                // transient. Only a genuinely broken listener (any
                // other error) ends the loop.
                let msg = e.to_string();
                if msg.contains("ENOENT") || msg.contains("EINTR") || msg.contains("Interrupted") {
                    log::debug!("supervisor: recv_notif transient ({e}); continuing");
                    continue;
                }
                log::debug!("supervisor: notification queue drained ({e}); stopping");
                break;
            }
        }
    }
}

fn handle_notif(
    fd: RawFd,
    notif: &SeccompNotif,
    caps: &CapabilitySet,
    scratch_root: &Path,
) -> Result<()> {
    match notif.data.nr {
        SYS_OPENAT | SYS_OPENAT2 => handle_open(fd, notif, caps, scratch_root),
        SYS_CONNECT | SYS_BIND => handle_connect_bind(fd, notif, caps),
        SYS_SENDTO | SYS_SENDMSG | SYS_SENDMMSG => handle_send(fd, notif, caps),
        // The combined filter traps exactly the syscalls above; any
        // other number is a surprise (a kernel/BPF drift) — let it run
        // so the Landlock floor remains the last line of defence.
        other => {
            log::debug!(
                "supervisor: untrapped syscall {other} (pid {}): continuing",
                notif.pid
            );
            continue_notif(fd, notif.id).map_err(anyhow::Error::from)
        }
    }
}

/// The TOCTOU liveness re-check (quality-sweep-2026-12-b.md #7): the
/// verdict arguments (path, sockaddr, msghdr, `open_how`) were read
/// from the app's memory via `/proc/<pid>/mem`, and the app could
/// have died between the trap and the read. `notif_id_valid` reports
/// whether the notification is still pending; when it is not, the
/// syscall already completed or failed on its own and answering it
/// would fail (ESRCH) — the verdict is dropped.
///
/// Returns `Ok(false)` when the notification is gone (drop the
/// verdict), `Ok(true)` when still pending, or `Err` when the check
/// itself failed — the caller then fails closed with EPERM rather
/// than act on a verdict whose liveness is unknown.
///
/// The check narrows the window, it does not close it (the kernel
/// re-resolves the syscall's own arguments at continue time); that
/// residual is inherent to seccomp-user-notify without fd injection,
/// and the Landlock floor (inode-based, not path-string-based) holds
/// regardless.
fn verdict_valid(fd: RawFd, notif: &SeccompNotif) -> Result<bool> {
    match notif_id_valid(fd, notif.id).map_err(anyhow::Error::from)? {
        true => Ok(true),
        false => {
            log::debug!(
                "supervisor: notification {} (pid {}) is no longer pending; verdict dropped",
                notif.id,
                notif.pid
            );
            Ok(false)
        }
    }
}

/// `openat`/`openat2`: resolve the target path, classify the access
/// mode, and confirm it lies inside a granted subtree.
fn handle_open(
    fd: RawFd,
    notif: &SeccompNotif,
    caps: &CapabilitySet,
    scratch_root: &Path,
) -> Result<()> {
    let pid = notif.pid;
    let dirfd = notif.data.args[0];
    let path_ptr = notif.data.args[1];

    let raw = read_notif_path(pid, path_ptr)
        .with_context(|| format!("reading the open path from pid {pid} (notif {})", notif.id))?;
    // The path was read from the app's memory after the trap: the
    // app could have died (or rewritten the buffer) meanwhile (#7).
    // The liveness re-check gates the verdict; a failed check fails
    // closed (the caller's error arm answers EPERM).
    if !verdict_valid(fd, notif)? {
        return Ok(());
    }
    let resolved = resolve_notif_path(pid, dirfd, &raw)?;
    // The chroot path-translation (decision #63): the app runs
    // root-swapped (pivot_root) into the new root, so a *relative* openat resolves
    // through `/proc/<pid>/...` to the host-side scratch path
    // (`{scratch}/root/...`) — a string no grant contains, which
    // would false-deny a path the Landlock floor (inode-based)
    // allows. Translate the scratch-root prefix away before the
    // coverage check; the translation can only narrow what is
    // allowed (see `strip_scratch_root`).
    let checked = strip_scratch_root(&resolved, scratch_root).unwrap_or_else(|| resolved.clone());

    let access = if notif.data.nr == SYS_OPENAT2 {
        let size = notif.data.args[3] as usize;
        if !validate_openat2_size(size) {
            // A malformed openat2 — refuse to read a partial struct.
            log::info!("supervisor: deny openat2 {resolved:?} (bad how size {size}): EACCES");
            return respond_notif_errno(fd, notif.id, libc::EACCES).map_err(anyhow::Error::from);
        }
        let how = read_open_how(pid, notif.data.args[2])
            .with_context(|| format!("reading open_how from pid {pid}"))?;
        classify_access_from_flags(how.flags as i32)
    } else {
        classify_access_from_flags(notif.data.args[2] as i32)
    };

    if caps.path_covered_with_access(&checked, access) {
        log::debug!("supervisor: allow {access} {checked:?}");
        continue_notif(fd, notif.id).map_err(anyhow::Error::from)
    } else {
        log::info!("supervisor: deny {access} {checked:?} (not a granted subtree): EACCES");
        respond_notif_errno(fd, notif.id, libc::EACCES).map_err(anyhow::Error::from)
    }
}

/// The chroot path translation (decision #63): strip this run's
/// scratch-root prefix (`{scratch}/root`) from a resolved path, so
/// the host-side string the app's root-swapped `openat`s resolve to is
/// checked as the sandbox-side path the grants were built for.
///
/// **The translation can only narrow, never widen**: it fires only on
/// a literal, component-aligned `{scratch}/root/` prefix (the app
/// cannot create or name paths under that `0700` dir); what replaces
/// it is strictly the suffix — the same dentry seen from inside the
/// root — which is then checked against the grants exactly like any
/// other path. The Landlock floor is unchanged (inode-based); this
/// only stops the *supervisor's* string check from false-denying.
///
/// `None` when the path does not carry the prefix (the common case).
fn strip_scratch_root(path: &Path, scratch_root: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(scratch_root).ok()?;
    let s = rest.to_string_lossy().into_owned();
    // Component-aligned: an empty suffix would be the root itself
    // (not a path the app can present), and a suffix starting mid-
    // component is not the prefix at all.
    if s.is_empty() {
        return None;
    }
    let stripped = std::path::PathBuf::from(format!("/{s}"));
    Some(stripped)
}

/// `connect`/`bind`: only AF_UNIX is mediated (by pathname, against
/// the granted socket list); non-UNIX families pass through.
fn handle_connect_bind(fd: RawFd, notif: &SeccompNotif, caps: &CapabilitySet) -> Result<()> {
    let pid = notif.pid;
    let addr_ptr = notif.data.args[1];
    let addrlen = notif.data.args[2];
    let op = if notif.data.nr == SYS_BIND {
        UnixSocketOp::Bind
    } else {
        UnixSocketOp::Connect
    };
    let op_name = if notif.data.nr == SYS_BIND {
        "bind"
    } else {
        "connect"
    };

    match read_notif_sockaddr(pid, addr_ptr, addrlen) {
        Ok(sa) => match sa.family as i32 {
            libc::AF_UNIX => {
                // The sockaddr was read from the app's memory after
                // the trap: re-check liveness before the verdict
                // (quality-sweep-2026-12-b.md #7 — pathname AF_UNIX
                // is the mediation Landlock does not back). A failed
                // check fails closed through the caller's error arm.
                if !verdict_valid(fd, notif)? {
                    return Ok(());
                }
                // Only a *pathname* AF_UNIX socket is mediatable;
                // abstract and unnamed are denied (#25).
                match (sa.unix_kind, sa.unix_path.as_ref()) {
                    (Some(UnixSocketKind::Pathname), Some(path)) => {
                        if socket_op_allowed(caps, path, op) {
                            log::debug!("supervisor: allow {op_name} {path:?}");
                            continue_notif(fd, notif.id).map_err(anyhow::Error::from)
                        } else {
                            log::info!("supervisor: deny {op_name} {path:?} (not granted): EACCES");
                            respond_notif_errno(fd, notif.id, libc::EACCES)
                                .map_err(anyhow::Error::from)
                        }
                    }
                    (kind, _) => {
                        let k = kind
                            .map(|k| match k {
                                UnixSocketKind::Abstract => "abstract",
                                UnixSocketKind::Unnamed => "unnamed",
                                UnixSocketKind::Pathname => "pathname",
                            })
                            .unwrap_or("unclassified");
                        log::info!("supervisor: deny {op_name} (non-pathname {k} AF_UNIX): EACCES");
                        respond_notif_errno(fd, notif.id, libc::EACCES).map_err(anyhow::Error::from)
                    }
                }
            }
            // Non-UNIX (TCP/UDP/…): the network mode governs it — pass.
            family => {
                log::debug!("supervisor: pass {op_name} (af {family})");
                continue_notif(fd, notif.id).map_err(anyhow::Error::from)
            }
        },
        Err(e) => {
            // Fail closed: we could not even tell what it was.
            log::info!("supervisor: deny {op_name} (unreadable sockaddr: {e}): EACCES");
            respond_notif_errno(fd, notif.id, libc::EACCES).map_err(anyhow::Error::from)
        }
    }
}

/// Is `op` on the pathname AF_UNIX socket `path` allowed?
///
/// Two grant sources, in order: the explicit socket grants
/// (`caps.unix_socket_allowed`), then the **filesystem grants** — a
/// pathname socket the app may *write* is the app's **own** socket
/// (decision #59a: without this fallback every `bind(2)` is denied,
/// since no apse grant has `ConnectBind` mode), and `Send` follows
/// the same rule. Landlock already enforces the write side of the
/// same grants, so the fallback only stops the supervisor from
/// contradicting the floor.
///
/// The path is matched as the app presents it (the sandbox-side
/// string); the fs grants are canonicalised at construction, so a
/// divergent canonicalisation would under-match.
fn socket_op_allowed(caps: &CapabilitySet, path: &Path, op: UnixSocketOp) -> bool {
    if caps.unix_socket_allowed(path, op) {
        return true;
    }
    if op == UnixSocketOp::Bind {
        // bind creates the socket file: the app must be able to
        // write at the path.
        return caps.path_covered_with_access(path, AccessMode::Write);
    }
    // connect/send: the app must be able to write the socket's
    // *directory* (connect unlinks/creates nothing on Linux for
    // AF_UNIX, but the file must be writable for the peer-side
    // checks some daemons do; the write grant on the path itself is
    // the conservative test — an existing socket inside a granted
    // dir is covered because the dir grant is recursive).
    caps.path_covered_with_access(path, AccessMode::Write)
}

/// `sendto`/`sendmsg`/`sendmmsg`: gather the destination address(es),
/// and for AF_UNIX require the target to be a granted pathname socket.
/// Non-UNIX or unnamed (connected) sends pass through.
fn handle_send(fd: RawFd, notif: &SeccompNotif, caps: &CapabilitySet) -> Result<()> {
    let pid = notif.pid;
    let op_name = match notif.data.nr {
        SYS_SENDTO => "sendto",
        SYS_SENDMSG => "sendmsg",
        _ => "sendmmsg",
    };
    // One or more (name_ptr, namelen) pairs; a `None` entry means the
    // send carried no destination (a connected socket) and is fine.
    // A *read error* is not "no destination" — the destination exists
    // but is unreadable, so fail closed like the connect/bind path
    // does, never fail open.
    let dests: Vec<Option<(u64, u64)>> = match notif.data.nr {
        SYS_SENDTO => vec![Some((notif.data.args[3], notif.data.args[4]))],
        SYS_SENDMSG => match read_msghdr_dest(pid, notif.data.args[1]) {
            Ok(dest) => vec![dest],
            Err(e) => {
                log::info!("supervisor: deny {op_name} (unreadable msghdr: {e}): EACCES");
                return respond_notif_errno(fd, notif.id, libc::EACCES)
                    .map_err(anyhow::Error::from);
            }
        },
        SYS_SENDMMSG => match read_mmsghdr_dests(pid, notif.data.args[1], notif.data.args[2]) {
            Ok(dests) => dests,
            Err(e) => {
                log::info!("supervisor: deny {op_name} (unreadable msgvec: {e}): EACCES");
                return respond_notif_errno(fd, notif.id, libc::EACCES)
                    .map_err(anyhow::Error::from);
            }
        },
        _ => Vec::new(),
    };

    // The destination(s) were read from the app's memory after the
    // trap: re-check liveness before the verdict (#7 — same TOCTOU
    // window as connect/bind; a failed check fails closed through the
    // caller's error arm).
    if !verdict_valid(fd, notif)? {
        return Ok(());
    }

    for dest in &dests {
        let Some((name_ptr, namelen)) = dest else {
            continue;
        };
        // A zero-length "address" is an unnamed socket — fine.
        if *namelen == 0 {
            continue;
        }
        // The family `match` is a deliberate `if AF_UNIX` shape: the
        // fallthrough arm is the "pass" case (non-UNIX sends are
        // governed by network mode) and its comment is load-bearing,
        // so the single-match lint is opted out rather than the
        // structure rewritten.
        #[allow(clippy::single_match)]
        match read_notif_sockaddr(pid, *name_ptr, *namelen) {
            Ok(sa) => match sa.family as i32 {
                libc::AF_UNIX => match (sa.unix_kind, sa.unix_path.as_ref()) {
                    (Some(UnixSocketKind::Pathname), Some(path)) => {
                        if !socket_op_allowed(caps, path, UnixSocketOp::Send) {
                            log::info!("supervisor: deny {op_name} {path:?} (not granted): EACCES");
                            return respond_notif_errno(fd, notif.id, libc::EACCES)
                                .map_err(anyhow::Error::from);
                        }
                    }
                    _ => {
                        // Non-pathname AF_UNIX send: denied (#25).
                        log::info!("supervisor: deny {op_name} (non-pathname AF_UNIX): EACCES");
                        return respond_notif_errno(fd, notif.id, libc::EACCES)
                            .map_err(anyhow::Error::from);
                    }
                },
                // Non-UNIX send: pass (network mode governs it).
                _ => {}
            },
            Err(e) => {
                // We cannot even read the address: fail closed.
                log::info!("supervisor: deny {op_name} (unreadable sockaddr: {e}): EACCES");
                return respond_notif_errno(fd, notif.id, libc::EACCES)
                    .map_err(anyhow::Error::from);
            }
        }
    }
    log::debug!("supervisor: pass {op_name}");
    continue_notif(fd, notif.id).map_err(anyhow::Error::from)
}

fn io_err(what: &str) -> anyhow::Error {
    let e = std::io::Error::last_os_error();
    anyhow!(format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::mounts;
    use crate::sandbox::namespaces::NetworkMode;
    use crate::sandbox::userns::tests::{ChildOut, run_in_child};
    use crate::sandbox::{SandboxConfig, run_sandboxed};
    use std::ffi::OsString;
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixListener;

    /// A minimal `log` sink on stderr (first test to run installs it;
    /// `set_logger` is once-per-process, the rest no-op). Makes the
    /// supervisor's verdicts visible with `--nocapture`.
    struct ErrLog;
    impl log::Log for ErrLog {
        fn enabled(&self, _m: &log::Metadata) -> bool {
            true
        }
        fn log(&self, r: &log::Record) {
            let _ = writeln!(
                std::io::stderr(),
                "[{}] {} {}",
                r.level(),
                r.target(),
                r.args()
            );
        }
        fn flush(&self) {}
    }
    static TEST_LOGGER: ErrLog = ErrLog;

    fn install_test_logger() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = log::set_logger(&TEST_LOGGER);
            log::set_max_level(log::LevelFilter::Debug);
        });
    }

    fn cfg(app: &str, inst: &str, net: NetworkMode) -> SandboxConfig {
        SandboxConfig {
            app_id: app.to_string(),
            instance_id: inst.to_string(),
            network: net,
            gpu: false,
            vulkan: false,
            profile: crate::profile::Profile::adhoc(),
            config: crate::profile::Config::default(),
            wayland: None,
            debug: false,
            machine_id: Default::default(),
            keyring: false,
        }
    }

    /// Run a command through `run_sandboxed` from inside a forked
    /// capture child (the multithreaded test process itself never
    /// enters a namespace).
    fn run_cmd(command: &[String], config: &SandboxConfig) -> (Option<i32>, String, String) {
        install_test_logger();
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

    /// True when the failure is "the environment cannot create the
    /// namespaces" (the test must `return`); panics when the kernel
    /// rejected our map (a design failure, never a skip).
    fn skip_if_unsupported(err: &str) -> bool {
        if err.contains("uid_map") || err.contains("gid_map") {
            panic!(
                "the kernel rejected the single-extent map (design failure, not an environment skip):\n{err}"
            );
        }
        if err.contains("rootfs construction failed") || err.contains("sandbox setup failed") {
            panic!(
                "a setup step failed inside the namespaces (a real failure, not an environment skip):\n{err}"
            );
        }
        eprintln!("skipping (environment cannot create the namespaces):\n{err}");
        true
    }

    /// Classify a `run_cmd` result for a command that must exit 0;
    /// `Ok` = it did, `Err` = environment skip (return from the test).
    fn expect_ok(code: Option<i32>, out: &str, err: &str, what: &str) -> Result<(), ()> {
        match code {
            Some(0) => Ok(()),
            Some(126) => {
                if skip_if_unsupported(err) {
                    Err(())
                } else {
                    panic!("{what} failed (exit 126):\n{out}\n{err}")
                }
            }
            Some(other) => panic!("{what} failed (exit {other}, expected 0):\n{out}\n{err}"),
            None => panic!("test harness failed"),
        }
    }

    /// A write outside every granted subtree is denied by the sandbox
    /// itself (DAC alone would allow it), while a write into the
    /// granted instance subtree succeeds and lands on the host through
    /// the bind mount.
    #[test]
    fn openat_write_denied_outside_granted_subtrees() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let uid = nix::unistd::getuid().as_raw();
        let config = cfg("app", "1", NetworkMode::Shared);
        let denied = format!("/run/user/{uid}/apse-p4-deny-file");
        // The app writes to the instance dir's *in-sandbox* path
        // (the fresh /run's systemd-standard location, decision #28)
        // — equal to the host path for the default XDG — and the
        // write crosses the bind mount to the host dir. The app is
        // the *only* process issuing trapped syscalls: no `$(...)`
        // subshell, because a child of the app (PID 1 of the pidns)
        // is not the process the supervisor's mediation is armed for
        // (decision #25) and its openat would deadlock the handoff.
        // `cat` runs as a plain top-level command instead.
        let sandbox_inst = mounts::sandbox_instance_dir(&config);
        let ctrl_app = format!("{sandbox_inst}/p4-ctrl");
        // The success/failure is normalised *in the script*: the
        // exit status of a *failed redirection* is shell-specific
        // (bash: 1, dash — Ubuntu's /bin/sh: 2; POSIX only
        // guarantees "non-zero"), so `$?` here is not the probe —
        // the `&&`/`||` mapping is (LESSONS #51). The assertion
        // targets denial (non-zero), never the code itself.
        let script = format!(
            "echo x > {denied} 2>/dev/null && a=0 || a=1; echo ctrl > {ctrl_app} 2>/dev/null && b=0 || b=1; cat {ctrl_app} 2>/dev/null; echo a=$a b=$b"
        );
        let (code, out, err) = run_cmd(&["/bin/sh".into(), "-c".into(), script], &config);
        if expect_ok(code, &out, &err, "openat write probe").is_err() {
            return;
        }
        // The fresh /run dir is ours (DAC allows both writes); only
        // the instance subtree is granted — so exactly one may pass.
        assert!(
            out.contains("a=1"),
            "the write outside the granted subtrees must be denied (EACCES), got:\n{out}\n{err}"
        );
        assert!(
            out.contains("b=0"),
            "the write into the instance dir must be allowed, got:\n{out}\n{err}"
        );
        // The instance-dir write is readable back by the app itself
        // (the 5.4 cleanup removes the host dir after the run, so
        // the readback must happen in-run, as a plain `cat`).
        assert!(
            out.contains("ctrl"),
            "the instance-dir write must be readable back from the app, got:\n{out}\n{err}"
        );
        assert!(
            !std::path::Path::new(&denied).exists(),
            "the denied write must not have created {denied}"
        );
    }

    /// A read of a base-granted path goes through the openat
    /// notification and is allowed — the app sees the host's file.
    ///
    /// decision #63: the chroot path translation. The scratch-root
    /// prefix is stripped component-aligned; a suffix outside every
    /// grant is still denied (the translation narrows, never widens);
    /// `..` in the suffix resolves to nothing the grants contain.
    #[test]
    fn strip_scratch_root_narrows_but_never_widens() {
        let root = std::path::Path::new("/var/tmp/.apse/Goose-1/root");
        // The field case: the app's root-swapped openat resolved through
        // /proc to the host-side scratch path.
        assert_eq!(
            strip_scratch_root(
                std::path::Path::new(
                    "/var/tmp/.apse/Goose-1/root/var/home/jnohlgard/.local/state/goose/logs/x.jsonl"
                ),
                root,
            )
            .as_deref(),
            Some(std::path::Path::new(
                "/var/home/jnohlgard/.local/state/goose/logs/x.jsonl"
            )),
        );
        // Not the prefix: no translation.
        assert_eq!(
            strip_scratch_root(std::path::Path::new("/etc/hosts"), root),
            None,
        );
        // Component-aligned only: `/rootx/...` is NOT the prefix.
        assert_eq!(
            strip_scratch_root(
                std::path::Path::new("/var/tmp/.apse/Goose-1/rootx/etc/hosts"),
                root,
            ),
            None,
        );
        // The root itself: no suffix, no translation.
        assert_eq!(
            strip_scratch_root(std::path::Path::new("/var/tmp/.apse/Goose-1/root"), root),
            None,
        );
        // `..` in the suffix: kept verbatim — the coverage check
        // matches it component-wise against the grants and finds
        // nothing (a denied path stays denied).
        assert_eq!(
            strip_scratch_root(
                std::path::Path::new("/var/tmp/.apse/Goose-1/root/../../etc/shadow"),
                root,
            )
            .as_deref(),
            Some(std::path::Path::new("/../../etc/shadow")),
        );
    }

    /// The probe is `/etc/os-release` (granted via the base `/etc`
    /// read grant), not `/etc/hostname`: the latter is a bare newline
    /// on this host, which would make any content assertion vacuous.
    #[test]
    fn openat_read_of_granted_path_is_allowed() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let (code, out, err) = run_cmd(
            &["/bin/sh".into(), "-c".into(), "cat /etc/os-release".into()],
            &cfg("app", "4", NetworkMode::Shared),
        );
        if expect_ok(code, &out, &err, "openat read probe").is_err() {
            return;
        }
        let host = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        assert!(
            !host.trim().is_empty(),
            "the probe file is empty on the host; the test itself is broken"
        );
        assert_eq!(
            out.trim(),
            host.trim(),
            "the sandbox must read the host's /etc/os-release verbatim:\n{out}\n--- host ---\n{host}\n{err}"
        );
    }

    /// `bind(2)` inside a granted writable subtree is allowed: the
    /// fs-grant fallback ([`socket_op_allowed`]) — the app's own
    /// socket (Chromium's SingletonSocket shape: bind, then connect
    /// from a sibling process). Before the fallback every bind was
    /// denied everywhere (no apse socket grant ever had bind mode).
    #[test]
    fn bind_inside_a_granted_dir_is_allowed() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let config = cfg("app", "5", NetworkMode::Shared);
        // The instance dir is granted RW (and its socket subtree
        // connect-granted): the bind must go through on the fs grant.
        let inst = mounts::instance_runtime_dir(&config);
        std::fs::create_dir_all(&inst).unwrap_or_else(|e| panic!("creating {inst:?}: {e}"));
        let sock = format!("{inst}/p5-own.sock");
        let _ = std::fs::remove_file(&sock);
        let sandbox_sock = format!("{}/p5-own.sock", mounts::sandbox_instance_dir(&config));
        let script = format!(
            "import socket, os; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); \
             s.bind({sandbox_sock:?}); s.listen(1); print('BOUND', flush=True); \
             os.unlink({sandbox_sock:?})"
        );
        let (code, out, err) = run_cmd(&["/usr/bin/python3".into(), "-c".into(), script], &config);
        if expect_ok(code, &out, &err, "bind probe").is_err() {
            return;
        }
        assert!(
            out.contains("BOUND"),
            "the bind must be allowed:\n{out}\n{err}"
        );
    }

    /// Classify a trapped send's result for the fail-closed probe:
    /// `EACCES` = the supervisor denied; `EFAULT` = the notification
    /// was continued and the kernel tripped over the bogus pointer
    /// (a fail-open regression); anything else = the unexpected.
    fn classify_send_result(rc: isize) -> String {
        if rc >= 0 {
            return "PASSED-THROUGH".to_string();
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EACCES) {
            "EACCES".to_string()
        } else if e.raw_os_error() == Some(libc::EFAULT) {
            "EFAULT".to_string()
        } else {
            format!("OTHER-ERRNO {}", e.raw_os_error().unwrap_or(-1))
        }
    }

    /// A `sendmsg`/`sendmmsg` whose msghdr/msgvec the supervisor
    /// cannot read must fail closed (EACCES), not degrade to "no
    /// destination" (the fail-open shape —
    /// `docs/quality-sweep-2026-12.md` finding #5).
    ///
    /// End-to-end: a forked child installs a `SECCOMP_RET_USER_NOTIF`
    /// filter trapping sendmsg/sendmmsg and forks a sender that issues
    /// both syscalls with a **deliberately unmapped** msghdr/msgvec
    /// pointer (address 1 — no `/proc/<pid>/mem` read of it can
    /// succeed, whatever the ambient ptrace rules). The child's main
    /// thread services each notification with `handle_send` — exactly
    /// the production call — and the sender reports what the syscall
    /// returned: `EACCES` = the supervisor denied (correct);
    /// `EFAULT` = the notification was continued and the kernel
    /// tripped over the bogus pointer — the fail-open this test
    /// guards against.
    #[test]
    fn sendmsg_with_unreadable_msghdr_is_denied_not_passed() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let (code, out, err) = run_in_child(|o: &mut ChildOut| -> i32 {
            // Trap sendmsg/sendmmsg with USER_NOTIF; allow the rest.
            // Jump offsets are relative to the *following*
            // instruction (nono's own convention).
            const SECCOMP_DATA_NR_OFFSET: u32 = 0;
            const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
            const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
            const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
            const SECCOMP_SET_MODE_FILTER: u32 = 1;
            let mut prog: Vec<libc::sock_filter> = vec![
                libc::sock_filter {
                    code: libc::BPF_LD as u16 | libc::BPF_W as u16 | libc::BPF_ABS as u16,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_DATA_NR_OFFSET,
                },
                libc::sock_filter {
                    code: libc::BPF_JMP as u16 | libc::BPF_JEQ as u16 | libc::BPF_K as u16,
                    jt: 2,
                    jf: 0,
                    k: libc::SYS_sendmsg as u32,
                },
                libc::sock_filter {
                    code: libc::BPF_JMP as u16 | libc::BPF_JEQ as u16 | libc::BPF_K as u16,
                    jt: 1,
                    jf: 0,
                    k: libc::SYS_sendmmsg as u32,
                },
                libc::sock_filter {
                    code: libc::BPF_RET as u16 | libc::BPF_K as u16,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_ALLOW,
                },
                libc::sock_filter {
                    code: libc::BPF_RET as u16 | libc::BPF_K as u16,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_USER_NOTIF,
                },
            ];
            let fprog = libc::sock_fprog {
                len: prog.len() as u16,
                // SAFETY: the kernel copies the program out before
                // `seccomp(2)` returns; `prog` outlives the call.
                filter: prog.as_mut_ptr() as *mut libc::sock_filter,
            };
            // `seccomp(2)` requires NO_NEW_PRIVS first (exactly like
            // the production filter install).
            // SAFETY: a plain prctl on this thread.
            let nnp: libc::c_int = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if nnp != 0 {
                let _ = writeln!(o, "PROBE-UNSUPPORTED prctl");
                return 0;
            }
            // SAFETY: `fprog` references the live `prog` vector; the
            // seccomp syscall copies the program into the kernel.
            let listener: i32 = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    &fprog as *const libc::sock_fprog,
                ) as i32
            };
            if listener < 0 {
                let _ = writeln!(
                    o,
                    "PROBE-UNSUPPORTED seccomp {}",
                    io::Error::last_os_error()
                );
                return 0;
            }
            let sock: libc::c_int = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            if sock < 0 {
                let _ = writeln!(o, "PROBE-UNSUPPORTED socket {}", io::Error::last_os_error());
                return 0;
            }
            // The sender: a forked grandchild (fork-of-fork keeps
            // the seccomp filter — NO_NEW_PRIVS is inherited). The
            // pointer 1 is non-null (a null msg_name would mean
            // "connected socket") and mapped nowhere, so every read
            // of the msghdr — the supervisor's `/proc/<pid>/mem`
            // included — fails.
            // SAFETY: fork(2); the child below only exits.
            let sender = unsafe { libc::fork() };
            if sender == 0 {
                // The sender: one bogus sendmsg, one bogus sendmmsg.
                // SAFETY: the kernel traps each syscall *before*
                // touching the bogus pointer (USER_NOTIF); the
                // pointer is only ever dereferenced by the
                // supervisor's /proc-mem read, which fails.
                let rc = unsafe {
                    libc::sendmsg(sock, std::ptr::without_provenance_mut::<libc::msghdr>(1), 0)
                };
                let _ = writeln!(o, "sendmsg {}", classify_send_result(rc as isize));
                // SAFETY: same reasoning as `sendmsg` above; vlen 1
                // so the trap fires before the kernel reads the
                // bogus msgvec.
                let rc = unsafe {
                    libc::sendmmsg(
                        sock,
                        std::ptr::without_provenance_mut::<libc::mmsghdr>(1),
                        1,
                        0,
                    )
                };
                let _ = writeln!(o, "sendmmsg {}", classify_send_result(rc as isize));
                std::process::exit(0);
            }
            if sender < 0 {
                let _ = writeln!(o, "PROBE-UNSUPPORTED fork {}", io::Error::last_os_error());
                return 0;
            }
            // Service exactly the two notifications the sender
            // raises (the sender blocks on each until the verdict
            // arrives, so the order is deterministic).
            for _ in 0..2 {
                let notif = match recv_notif(listener) {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = writeln!(o, "PROBE-UNSUPPORTED recv {e}");
                        break;
                    }
                };
                let _ = handle_send(listener, &notif, &CapabilitySet::new());
            }
            // SAFETY: `sender` is the pid of the forked grandchild
            // (the harness child's own child); reap it.
            let mut status = 0;
            unsafe { libc::waitpid(sender, &mut status, 0) };
            0
        });
        if out.contains("PROBE-UNSUPPORTED") {
            eprintln!(
                "    skipped: the environment does not run the probe as designed:\n{out}\n{err}"
            );
            return;
        }
        assert_eq!(code, Some(0), "the child harness failed:\n{out}\n{err}");
        for op in ["sendmsg", "sendmmsg"] {
            assert!(
                out.contains(&format!("{op} EACCES")),
                "{op} with an unreadable msghdr must be denied EACCES, got:\n{out}\n{err}"
            );
            assert!(
                !out.contains(&format!("{op} EFAULT"))
                    && !out.contains(&format!("{op} PASSED-THROUGH")),
                "a fail-open regression continued the {op} notification:\n{out}\n{err}"
            );
        }
    }

    /// A connect to an AF_UNIX socket **outside every granted
    /// subtree** is still denied (the fs-grant fallback must not
    /// over-grant): the listener lives in a host dir the sandbox's
    /// grants do not cover, and the supervisor answers EACCES.
    #[test]
    fn connect_outside_every_grant_is_denied() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let uid = nix::unistd::getuid().as_raw();
        // A dir outside every grant: `/run/user/<uid>` itself is not
        // granted (only its `apse/<inst>` subtree is).
        let sock = format!("/run/user/{uid}/apse-p4-deny.sock");
        let _ = std::fs::remove_file(&sock);
        let _listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("binding {sock}: {e}"));
        let script = format!(
            "import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); \
             s.connect({sock:?}); print('CONNECTED')",
        );
        let (code, out, err) = run_cmd(
            &["/usr/bin/python3".into(), "-c".into(), script],
            &cfg("app", "2", NetworkMode::Shared),
        );
        let _ = std::fs::remove_file(&sock);
        match code {
            Some(0) => panic!("connect outside every grant was allowed:\n{out}\n{err}"),
            Some(126) => {
                if skip_if_unsupported(&err) {
                    return;
                }
                panic!("sandbox setup failed:\n{out}\n{err}")
            }
            Some(_) => {} // denied: the expected non-zero exit
            None => panic!("test harness failed"),
        }
        assert!(
            out.contains("PermissionError")
                || out.contains("Permission denied")
                || err.contains("PermissionError")
                || err.contains("Permission denied"),
            "the denial must be EACCES from the supervisor, got:\n{out}\n{err}"
        );
        assert!(!out.contains("CONNECTED"), "got:\n{out}");
    }

    /// The tagged-socket flow: `connect(2)` to a socket inside the
    /// granted instance subtree is mediated *allow* — the connection
    /// reaches the host-side listener and the payload crosses.
    ///
    /// The app connects to the instance dir's *in-sandbox* path
    /// (decision #28); the socket file itself is the host-side
    /// listener's, carried by the instance dir's bind mount.
    #[test]
    fn connect_to_instance_dir_socket_is_allowed() {
        if !crate::sandbox::userns::tests::unprivileged_userns_supported() {
            eprintln!("    skipped: unprivileged userns unavailable in this environment");
            return;
        }
        let config = cfg("app", "3", NetworkMode::Shared);
        let inst = mounts::instance_runtime_dir(&config);
        std::fs::create_dir_all(&inst).unwrap_or_else(|e| panic!("creating {inst:?}: {e}"));
        let sock = format!("{inst}/wayland-0");
        let _ = std::fs::remove_file(&sock);
        let listener =
            UnixListener::bind(&sock).unwrap_or_else(|e| panic!("binding {sock:?}: {e}"));
        let sock_in_sandbox = format!("{}/wayland-0", mounts::sandbox_instance_dir(&config));
        let script = format!(
            "import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); \
             s.connect({sock_in_sandbox:?}); s.sendall(b'P4-OK'); print('CONNECTED')"
        );
        let (code, out, err) = run_cmd(&["/usr/bin/python3".into(), "-c".into(), script], &config);
        let _ = std::fs::remove_file(&sock);
        if expect_ok(code, &out, &err, "instance-dir connect").is_err() {
            return;
        }
        assert!(out.contains("CONNECTED"), "the app side:\n{out}\n{err}");
        // We (S, the listener's owner) must be able to accept the
        // connection the supervisor let through, and read the payload.
        let fd = listener.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `fd` is a valid fd of this process.
        let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
        assert_eq!(
            rc, 1,
            "no pending connection after the app's connect: the supervisor did not mediate an allow"
        );
        let (mut conn, _) = listener.accept().expect("accepting the app's connection");
        let mut buf = [0u8; 5];
        conn.read_exact(&mut buf)
            .expect("reading the app's payload over the mediated connection");
        assert_eq!(
            &buf, b"P4-OK",
            "the payload must cross the sandbox boundary"
        );
    }
}

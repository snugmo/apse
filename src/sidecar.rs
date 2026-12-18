//! Helpers shared by the two host-side sidecars: the D-Bus proxy
//! ([`crate::dbus_proxy`], decision #36) and the Xwayland satellite
//! ([`crate::xwayland`], decision #37).
//!
//! What lives here (PLAN.md phase 9, task 9.1): the instance-naming
//! trio (`instance_name` / `host_instance_dir` / `sandbox_instance_dir`),
//! `validate_id`, the signal → action mapping, `terminate_child`, and
//! the lifetime socketpair. What stays in the satellites on purpose:
//! the `poll(signalfd, pidfd)` loops — their readiness gates genuinely
//! differ (the D-Bus sync byte vs the displayfd cross-check), and a
//! generic loop would need callbacks for two call sites. Extract the
//! helpers, not the loop.

use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::process;

use anyhow::{Context, Result};
use log::debug;
use nix::sys::signal::Signal;

/// The instance name: `<app>-<instance>`.
///
/// Must stay in sync with `sandbox::namespaces::cgroup_name_for`
/// (binary-only, unreachable from the library) — the instance runtime
/// dir, cgroup and hostname all use this same form.
fn instance_name(app_id: &str, instance_id: &str) -> String {
    format!("{app_id}-{instance_id}")
}

/// The per-instance runtime dir on the host
/// (`$XDG_RUNTIME_DIR/apse/<app>-<inst>`).
pub fn host_instance_dir(app_id: &str, instance_id: &str) -> String {
    let uid = nix::unistd::getuid().as_raw();
    let xdg = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{uid}"));
    format!("{xdg}/apse/{}", instance_name(app_id, instance_id))
}

/// The per-instance runtime dir's path *inside the sandbox*: the
/// systemd-standard location, regardless of the host's
/// `XDG_RUNTIME_DIR` (decision #28). This is the path the app's
/// `DISPLAY`/`XAUTHORITY` env must use.
pub fn sandbox_instance_dir(app_id: &str, instance_id: &str) -> String {
    let uid = nix::unistd::getuid().as_raw();
    format!(
        "/run/user/{uid}/apse/{}",
        instance_name(app_id, instance_id)
    )
}

/// Ids become directory components under `$XDG_RUNTIME_DIR/apse`,
/// so reject anything that could climb out (mirrors the sandbox's
/// `validate_id`, which enforces the same charset for the hostname and
/// cgroup names).
///
/// `.` and `..` are rejected on top of the charset: the charset alone
/// would admit them, and as a path component they alias the apse state
/// root (`.`) or its parent (`..`) — every app's private home under one
/// app id. A leading `.` is rejected too (hidden dir, and it is how
/// `.foo` sneaks past the "first char is alphanumeric" intuition).
pub fn validate_id(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.starts_with('.')
        || value == ".."
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        anyhow::bail!(
            "{field} must be non-empty, may not start with '.' or be '..', and \
             contain only [A-Za-z0-9._-]: {value:?}"
        );
    }
    Ok(())
}

/// What a trapped signal asks a sidecar to do.
///
/// Deliberately *not* `proxy::interpret_signal`: its SIGCHLD arm
/// reaps with `waitpid(None, WNOHANG)`, which would steal a
/// sidecar's only child away from the pidfd-based reap in its event
/// loop. Here SIGCHLD is pure "continue" (the pidfd is the reliable
/// notification), and SIGHUP stops like SIGTERM — the sidecars have
/// nothing to rebuild in place.
pub fn action(signal: Signal) -> &'static str {
    match signal {
        Signal::SIGTERM | Signal::SIGINT | Signal::SIGHUP => "stop",
        Signal::SIGCHLD => {
            debug!("SIGCHLD: the pidfd is the authoritative notification; continuing");
            "continue"
        }
        sig => {
            debug!("ignoring {sig:?}");
            "continue"
        }
    }
}

/// SIGTERM the child, SIGKILL it after a 2 s grace period, and reap
/// it so nothing is left behind.
pub fn terminate_child(child: &mut process::Child) {
    let pid = child.id() as i32;
    // SIGTERM first; SIGKILL after a grace period (the child may be
    // mid-frame). The wait reaps it so nothing is left behind.
    // SAFETY: a valid pid we own; kill(2) of our own child.
    let _ = unsafe { libc::kill(pid, libc::SIGTERM) };
    std::thread::sleep(std::time::Duration::from_secs(2));
    // SAFETY: as above.
    let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = child.wait();
}

/// A lifetime socketpair `(side, child)`: the sidecar keeps `side`
/// (CLOEXEC) and parks on it; the child's `pre_exec` dups `child`
/// onto its fixed fd and *clears* CLOEXEC so `execve` keeps it (the
/// decision-#36 fd contract: `execve(2)` closes CLOEXEC descriptors).
/// When the sidecar dies (any way) `side` is closed — the child's
/// exit condition (D-Bus) or its readiness close (Xwayland). `what`
/// names the use in the error context.
pub fn lifetime_socketpair(what: &str) -> Result<(OwnedFd, OwnedFd)> {
    let (side, child) =
        crate::fds::create_socketpair().with_context(|| format!("socketpair(2) for {what}"))?;
    // The child's end must survive execve: remove the flag.
    // SAFETY: our own fresh fd; F_SETFD is non-failing.
    let _ = unsafe { libc::fcntl(child.as_fd().as_raw_fd(), libc::F_SETFD, 0) };
    Ok((side, child))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_name_is_app_dash_instance() {
        let dir = host_instance_dir("firefox", "1");
        let base = dir.rsplit('/').next().unwrap();
        assert_eq!(base, "firefox-1");
        assert!(dir.ends_with("apse/firefox-1"));
        // The sandbox path is the systemd-standard location,
        // regardless of the host's XDG_RUNTIME_DIR (decision #28).
        let uid = nix::unistd::getuid().as_raw();
        assert_eq!(
            sandbox_instance_dir("firefox", "1"),
            format!("/run/user/{uid}/apse/firefox-1")
        );
    }

    #[test]
    fn id_validation_rejects_path_climbers() {
        assert!(validate_id("firefox", "app").is_ok());
        assert!(validate_id("app-1", "instance").is_ok());
        assert!(validate_id("", "app").is_err());
        assert!(validate_id("../..", "app").is_err());
        assert!(validate_id("a/b", "app").is_err());
        // `.` and `..` pass the charset but alias the state root or
        // its parent as a path component — reject them (S12).
        assert!(validate_id(".", "app").is_err());
        assert!(validate_id("..", "app").is_err());
        assert!(validate_id(".hidden", "app").is_err());
    }

    #[test]
    fn lifetime_socketpair_ends_are_connected_with_opposite_cloexec() {
        let (side, child) = lifetime_socketpair("test").unwrap();
        // The ends are peers: a write on one arrives on the other.
        // SAFETY: our own fds; one-byte writes/reads into valid buffers.
        let sfd = side.as_fd().as_raw_fd();
        let cfd = child.as_fd().as_raw_fd();
        // SAFETY: as above.
        let _ = unsafe { libc::write(cfd, b"x".as_ptr().cast(), 1) };
        let mut buf = [0u8; 1];
        // SAFETY: as above.
        let n = unsafe { libc::read(sfd, buf.as_mut_ptr().cast(), 1) };
        assert_eq!(n, 1);
        assert_eq!(buf, [b'x']);
        // Ours is CLOEXEC (never crosses a spawn); the child's end is
        // unmarked so `execve` keeps it alive past the exec.
        // SAFETY: F_GETFD is non-failing on our own fds.
        let side_flags = unsafe { libc::fcntl(sfd, libc::F_GETFD, 0) };
        let child_flags = unsafe { libc::fcntl(cfd, libc::F_GETFD, 0) };
        assert_ne!(side_flags & libc::FD_CLOEXEC, 0);
        assert_eq!(child_flags & libc::FD_CLOEXEC, 0);
    }
}

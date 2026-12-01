//! The Unix-socket bind skeleton shared by every listener apse
//! creates: the tagged Wayland socket, the proxy's per-instance arm
//! socket, the broker's two sockets, and the Xwayland X socket (the
//! D-Bus proxy's bus socket gets the probe; the `xdg-dbus-proxy`
//! child binds it).
//!
//! Two rules, both fail-closed:
//!
//! * **No stealing.** A path a *live* process serves is never
//!   touched. The liveness probe is a `connect(2)`: success means
//!   the path is actively served — including a previous hung apse
//!   that is still alive, or a name collision with a socket owned
//!   by another service (e.g. the compositor's own wayland-1) — and
//!   unlinking the file would break that owner (the live listener's
//!   fd outlives the file, but every new connection by path dies).
//!   A *stale* socket — connect refused, no process holds it — is
//!   removed instead (a `bind(2)` onto an existing socket path is
//!   `EADDRINUSE`). The probe itself creates one pending connection
//!   on a live listener, which is closed immediately. (Decision
//!   #40's probe, decision #50 for X.)
//! * **Owner-only from birth.** A listener apse binds is tightened
//!   to `0600` as part of the bind, and a failed tightening is a
//!   bind failure: these sockets carry per-app security identity
//!   (the tagged socket) or per-instance control channels (the arm
//!   socket, the broker's), so the umask fallback the old
//!   hand-rolled versions tolerated (a world-connectable file) is
//!   refused.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use log::{error, info};

/// Refuse a path a live process serves, remove a stale socket, and
/// leave `path` free for a `bind(2)` (the module docs spell out why
/// a live socket is refused rather than stolen).
pub fn prepare_bind_path<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = path.as_ref();
    match fs::metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(path) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "{path:?} is served by a live process (connect succeeded); \
                     stop that process first (a previous apse still running, or a \
                     name collision with a socket owned by another service, e.g. \
                     the compositor's own wayland-1)"
                ),
            )),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                info!("Removing stale socket {path:?}");
                if let Err(e) = fs::remove_file(path) {
                    // The bind that follows will fail with EADDRINUSE;
                    // this names the step that actually failed.
                    error!("Failed to remove stale socket {path:?}: {e}");
                }
                Ok(())
            }
            Err(e) => Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("probing {path:?} failed: {e}"),
            )),
        },
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "{path:?} already exists and is not a socket; move or delete \
                 it before starting apse"
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Bind a **listening**, owner-only (`0600`) Unix socket at `path`
/// after [`prepare_bind_path`].
///
/// The `0600` tightening is part of the contract (the module
/// docs): a failure to tighten is a bind failure, not a warning.
/// Callers that need the listener nonblocking set it on the result.
pub fn bind_listener<P: AsRef<Path>>(path: P) -> io::Result<UnixListener> {
    let path = path.as_ref();
    prepare_bind_path(path)?;
    let listener = UnixListener::bind(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "binding {path:?} failed (a stale socket could not be \
                 removed, or the path is not writable)"
            ),
        )
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the listener {path:?} must be owner-only (0600), but the \
                 tightening failed: {e} (the file is left behind; remove \
                 it and retry)"
            ),
        )
    })?;
    Ok(listener)
}

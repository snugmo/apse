//! Task 11.2 (decision #58): the duplicate-instance collision error
//! must name the fix — `--instance-id <name>` and `apse ps` — instead
//! of the old generic "stop that process first". One integration test:
//! bind a *live* socket (a listener left connected — `connect`
//! succeeds), then assert `prepare_bind_path` refuses it with a
//! message that carries both pointers. The liveness agreement itself
//! (what `ps` calls live is what `run` would collide with) is unit-
//! covered in `src/ps.rs`.

use std::os::unix::net::{UnixListener, UnixStream};

use apse::sockets::prepare_bind_path;

#[test]
fn the_live_socket_error_names_the_instance_id_fix() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("wayland-1");

    let listener = UnixListener::bind(&sock).unwrap();
    // A connected peer makes the socket *live* (connect succeeds).
    let _peer = UnixStream::connect(&sock).unwrap();
    let _accepted = listener.accept().unwrap();

    let err = prepare_bind_path(&sock).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    let msg = err.to_string();
    assert!(
        msg.contains("--instance-id <name>"),
        "error must point at the fix, got: {msg}"
    );
    assert!(
        msg.contains("apse ps"),
        "error must point at `apse ps`, got: {msg}"
    );
    assert!(
        msg.contains(&format!("{sock:?}")),
        "error must name the path, got: {msg}"
    );
}

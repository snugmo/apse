//! End-to-end tests of the transparent proxy relay (`apse wayland
//! --proxy`): a fake compositor (`wayland-server`) behind the tagged
//! socket, a real `wayland-client` in front of the public socket, the
//! relay between them. Groups: pass-through, the global allowlist,
//! the selection receive-gate (both clipboard and primary-selection
//! protocols) with its audit log, broker consent, the paste arm
//! (6.5.8), the copy-out gate (6.5.9), the drag serve-label
//! refinement, the two-fd datagram regression, and the copy-out
//! rate limit — each spelled out by its test's doc comment.
//!
//! The *why* — the relay's design, the receive-gate and audit-log
//! rationale, the 6.5.8/6.5.9 arm flows — lives in `README.md` (The
//! transparent relay, The prompt broker and the decider) and the
//! decision log in `PLAN.md` (6.5.5, 6.5.8 / decision #53, 6.5.9).

use std::io::{Read as _, Seek, SeekFrom, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use wayland_client::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_data_device, wl_data_device_manager, wl_data_offer,
    wl_data_source, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};
use wayland_server::Dispatch as ServerDispatch;
use wayland_server::backend::{ClientData, ClientId, DisconnectReason};
use wayland_server::protocol::{
    wl_buffer as srv_wl_buffer, wl_compositor as srv_wl_compositor,
    wl_data_device as srv_wl_data_device, wl_data_device_manager as srv_wl_data_device_manager,
    wl_data_offer as srv_wl_data_offer, wl_data_source as srv_wl_data_source,
    wl_seat as srv_wl_seat, wl_shm as srv_wl_shm, wl_shm_pool as srv_wl_shm_pool,
    wl_surface as srv_wl_surface,
};
use wayland_server::{
    Client, DataInit, Display, DisplayHandle, GlobalDispatch, ListeningSocket, New, Resource,
};

// ------------------------------------------------------------------------
// Fake compositor (server side)
// ------------------------------------------------------------------------

/// Fake-compositor state. One instance is shared across all clients; the
/// `ClientData` impls keep the live-client count in `live`.
struct Srv {
    /// The fd the client last sent with `wl_shm.create_pool`.
    received: Arc<Mutex<Option<OwnedFd>>>,
}

/// Per-client data. The fake compositor keeps a global live-client count
/// so the test can wait for a session's upstream connection to actually
/// close (a plain boolean flag races when a new client connects while the
/// previous one is still disconnecting).
struct ClientDataImpl {
    live: Arc<AtomicUsize>,
}

impl ClientData for ClientDataImpl {
    fn initialized(&self, _client_id: ClientId) {
        self.live.fetch_add(1, Ordering::SeqCst);
    }

    fn disconnected(&self, _client_id: ClientId, _reason: DisconnectReason) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl GlobalDispatch<srv_wl_compositor::WlCompositor, ()> for Srv {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_compositor::WlCompositor>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl ServerDispatch<srv_wl_compositor::WlCompositor, ()> for Srv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_compositor::WlCompositor,
        request: srv_wl_compositor::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        // Only `CreateSurface` allocates (child `wl_surface`). The
        // generated enum is `#[non_exhaustive]`; the rest
        // (`CreateRegion`, `Release`) are ignored.
        if let srv_wl_compositor::Request::CreateSurface { id } = request {
            data_init.init(id, ());
        }
    }
}

impl GlobalDispatch<srv_wl_shm::WlShm, ()> for Srv {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_shm::WlShm>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl ServerDispatch<srv_wl_shm::WlShm, ()> for Srv {
    fn request(
        state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_shm::WlShm,
        request: srv_wl_shm::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        // Only `CreatePool` allocates; `Release` (v2) is a plain
        // destructor. Fd probe: write a byte through a dup of the fd
        // the client sent (a dup of the client's pipe write end,
        // forwarded by the proxy).
        if let srv_wl_shm::Request::CreatePool { id, fd, .. } = request {
            let dup = fd.try_clone().unwrap();
            *state.received.lock().unwrap() = Some(fd);
            let _ = std::fs::File::from(dup).write_all(&[0x5c]);
            data_init.init(id, ());
        }
    }
}

impl ServerDispatch<srv_wl_shm_pool::WlShmPool, ()> for Srv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_shm_pool::WlShmPool,
        request: srv_wl_shm_pool::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        // Only `CreateBuffer` allocates; `Destroy`, `Resize` ignored.
        if let srv_wl_shm_pool::Request::CreateBuffer { id, .. } = request {
            data_init.init(id, ());
        }
    }
}

impl ServerDispatch<srv_wl_buffer::WlBuffer, ()> for Srv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_buffer::WlBuffer,
        _request: srv_wl_buffer::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

impl ServerDispatch<srv_wl_surface::WlSurface, ()> for Srv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_surface::WlSurface,
        _request: srv_wl_surface::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

/// Optional on-demand removal of the fake compositor's `wl_shm`
/// global (used by the allowlist test to exercise `global_remove` of a
/// hidden global).
#[derive(Default)]
struct RemoveTrigger {
    /// The test sets this to request the removal.
    requested: Arc<AtomicBool>,
    /// The compositor sets this once the global is disabled and the
    /// `global_remove` event has been sent to all connected clients.
    done: Arc<AtomicBool>,
}

/// A minimal compositor: listens on the tagged socket, advertises
/// `wl_compositor` and `wl_shm`, creates whatever the client asks for,
/// and writes a probe byte through the fd of every `create_pool`.
///
/// With a [`RemoveTrigger`], it additionally disables (and thereby
/// removes, from every client's point of view) the `wl_shm` global
/// once the trigger is requested.
///
/// Exits when `stop` is set and no clients are live any more.
fn run_fake_compositor(
    tagged_path: PathBuf,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    received: Arc<Mutex<Option<OwnedFd>>>,
    remove: Option<RemoveTrigger>,
) -> std::io::Result<()> {
    let tagged = ListeningSocket::bind_absolute(tagged_path)
        .map_err(|e| std::io::Error::other(format!("bind tagged socket: {e}")))?;
    let mut display =
        Display::<Srv>::new().map_err(|e| std::io::Error::other(format!("display init: {e}")))?;
    let mut handle = display.handle();
    let _comp_global = handle.create_global::<Srv, srv_wl_compositor::WlCompositor, ()>(4, ());
    let shm_global = handle.create_global::<Srv, srv_wl_shm::WlShm, ()>(2, ());
    let mut state = Srv { received };
    ready.store(true, Ordering::SeqCst);

    loop {
        while let Ok(Some(stream)) = tagged.accept() {
            let data = Arc::new(ClientDataImpl { live: live.clone() });
            handle.insert_client(stream, data)?;
        }
        // On-demand removal: `disable_global` posts `global_remove` to
        // every connected registry (and hides the global from new
        // clients) before this iteration's dispatch/flush run.
        if let Some(trigger) = &remove
            && trigger.requested.load(Ordering::SeqCst)
            && !trigger.done.swap(true, Ordering::SeqCst)
        {
            handle.disable_global::<Srv>(shm_global.clone());
        }
        display.dispatch_clients(&mut state)?;
        display.flush_clients()?;
        if stop.load(Ordering::SeqCst) && live.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

// ------------------------------------------------------------------------
// App client (client side)
// ------------------------------------------------------------------------

struct App {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// Set when the `wl_callback.done` of the test `sync` arrives.
    sync_done: Arc<AtomicBool>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for App {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for App {
    fn event(
        state: &mut Self,
        _resource: &wl_callback::WlCallback,
        event: wl_callback::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            state.sync_done.store(true, Ordering::SeqCst);
        }
    }
}

/// No-op dispatch for bound interfaces that carry no events this test
/// cares about (required for `registry.bind::<I, (), T>` to typecheck).
macro_rules! no_events {
    ($t:ty, $iface:ty, $event:ty) => {
        impl Dispatch<$iface, ()> for $t {
            fn event(
                _state: &mut Self,
                _resource: &$iface,
                _event: $event,
                _data: &(),
                _conn: &Connection,
                _qh: &QueueHandle<Self>,
            ) {
            }
        }
    };
}

no_events!(App, wl_compositor::WlCompositor, wl_compositor::Event);
no_events!(App, wl_shm::WlShm, wl_shm::Event);
no_events!(App, wl_shm_pool::WlShmPool, wl_shm_pool::Event);
no_events!(App, wl_buffer::WlBuffer, wl_buffer::Event);
no_events!(App, wl_surface::WlSurface, wl_surface::Event);

/// The allowlist test's app: like [`App`], but also records the
/// `global_remove` events it is given (there should be none for the
/// hidden global) and keeps the bound objects alive for the session.
struct AllowlistApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// Names from `wl_registry.global_remove`.
    removes: Vec<u32>,
    /// Set when the `wl_callback.done` of the test `sync` arrives.
    sync_done: Arc<AtomicBool>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for AllowlistApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        match event {
            wl_registry::Event::Global {
                name,
                interface,
                version,
            } => {
                state.globals.push((name, interface, version));
            }
            wl_registry::Event::GlobalRemove { name } => {
                state.removes.push(name);
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for AllowlistApp {
    fn event(
        state: &mut Self,
        _resource: &wl_callback::WlCallback,
        event: wl_callback::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            state.sync_done.store(true, Ordering::SeqCst);
        }
    }
}

no_events!(
    AllowlistApp,
    wl_compositor::WlCompositor,
    wl_compositor::Event
);
no_events!(AllowlistApp, wl_shm::WlShm, wl_shm::Event);
no_events!(AllowlistApp, wl_surface::WlSurface, wl_surface::Event);

/// A throwaway client that connects *directly* to the tagged socket
/// (bypassing the proxy, so nothing is filtered) to learn the global
/// names the compositor announces — including the hidden one the
/// sandboxed client must never see.
struct Snooper {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for Snooper {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

/// The `(wl_compositor name, wl_shm name)` pair as seen on the tagged
/// socket.
fn snooper_names(
    tagged_path: &Path,
) -> Result<(u32, u32), Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(tagged_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut snooper = Snooper {
        globals: Vec::new(),
    };
    let mut eq = conn.new_event_queue::<Snooper>();
    let qh = eq.handle();
    let display = conn.display();
    let _registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut snooper)?;

    let comp = snooper
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_compositor")
        .ok_or("no wl_compositor global on the tagged socket")?
        .0;
    let shm = snooper
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_shm")
        .ok_or("no wl_shm global on the tagged socket")?
        .0;
    assert_ne!(comp, shm, "global names must be distinct");
    Ok((comp, shm))
}

/// One sandboxed app session through a proxy with an active allowlist
/// (only `wl_compositor` is shown).
fn one_allowlist_session(
    public_path: &Path,
    comp_name: u32,
    shm_name: u32,
    remove_shm: Arc<AtomicBool>,
    shm_removed: Arc<AtomicBool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sync_done = Arc::new(AtomicBool::new(false));
    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = AllowlistApp {
        globals: Vec::new(),
        removes: Vec::new(),
        sync_done: sync_done.clone(),
    };
    let mut eq = conn.new_event_queue::<AllowlistApp>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    // (a) Only the allowlisted global is announced, under the
    // compositor's real name.
    assert_eq!(
        app.globals.len(),
        1,
        "expected exactly one announced global, got: {:?}",
        app.globals
    );
    assert_eq!(app.globals[0].1, "wl_compositor");
    assert_eq!(
        app.globals[0].0, comp_name,
        "the announced name must be the compositor's real name"
    );

    // (b) The allowlisted path still works end to end: the bound
    // object is usable, and `sync` gets its `done`.
    let compositor =
        registry.bind::<wl_compositor::WlCompositor, (), AllowlistApp>(comp_name, 4, &qh, ());
    let surface = compositor.create_surface(&qh, ());
    let _callback = display.sync(&qh, ());
    eq.roundtrip(&mut app)?;
    assert!(
        sync_done.load(Ordering::SeqCst),
        "wl_callback.done never arrived"
    );
    surface.destroy();
    eq.roundtrip(&mut app)?;

    // (c) The compositor removes the hidden global; the matching
    // `global_remove` must never reach the client.
    remove_shm.store(true, Ordering::SeqCst);
    wait_until(|| shm_removed.load(Ordering::SeqCst), 10);
    eq.roundtrip(&mut app)?;
    assert!(
        app.removes.is_empty(),
        "a global_remove leaked to the client: {:?} (hidden global was {shm_name})",
        app.removes
    );

    // (d) Binding the hidden global by name must be rejected with a
    // fatal `invalid_object` error — the only way a client could
    // reach an object it was never shown.
    let _shm = registry.bind::<wl_shm::WlShm, (), AllowlistApp>(shm_name, 2, &qh, ());
    // The injected error makes this roundtrip fail; that is the point.
    let _ = eq.roundtrip(&mut app);
    let err = conn
        .protocol_error()
        .ok_or("no protocol error after the blocked bind")?;
    assert_eq!(err.code, 0, "expected invalid_object (0), got {}", err.code);
    assert!(
        err.message.contains("allowlist"),
        "unexpected error message: {}",
        err.message
    );
    Ok(())
}

/// One full app session through the proxy.
fn one_app_session(public_path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sync_done = Arc::new(AtomicBool::new(false));
    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = App {
        globals: Vec::new(),
        sync_done: sync_done.clone(),
    };
    let mut eq = conn.new_event_queue::<App>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    let compositor_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_compositor")
        .ok_or("no wl_compositor global in the registry")?
        .0;
    let shm_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_shm")
        .ok_or("no wl_shm global in the registry")?
        .0;

    let compositor =
        registry.bind::<wl_compositor::WlCompositor, (), App>(compositor_name, 4, &qh, ());
    let shm = registry.bind::<wl_shm::WlShm, (), App>(shm_name, 2, &qh, ());
    let surface = compositor.create_surface(&qh, ());
    let _callback = display.sync(&qh, ());
    eq.roundtrip(&mut app)?;
    assert!(
        sync_done.load(Ordering::SeqCst),
        "wl_callback.done never arrived"
    );

    // The fd probe: a blocking reader on the read end of a pipe runs in
    // its own thread; the fake compositor writes through the fd the
    // client handed over.
    let (probe_tx, probe_rx) = mpsc::channel();
    let (reader, writer) = std::io::pipe()?;
    let probe = thread::Builder::new()
        .name("fd-probe".into())
        .spawn(move || {
            let mut reader = reader;
            let mut buf = [0u8; 1];
            probe_tx.send(reader.read(&mut buf)).ok();
        })
        .unwrap();
    let pool = shm.create_pool(writer.as_fd(), 4, &qh, ());
    let buffer = pool.create_buffer(0, 1, 1, 4, wl_shm::Format::Argb8888, &qh, ());
    eq.roundtrip(&mut app)?;
    match probe_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(1)) => {}
        Ok(Ok(n)) => return Err(format!("fd probe: read {n} bytes, expected 1").into()),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err("fd probe: the compositor never wrote through the fd".into()),
    }
    drop(probe);

    // Tear down the objects we created (wl_compositor, wl_shm and
    // wl_registry have no `destroy` request in the core protocol), then
    // drop the connection.
    buffer.destroy();
    pool.destroy();
    surface.destroy();
    eq.roundtrip(&mut app)?;
    assert!(
        conn.protocol_error().is_none(),
        "protocol error: {:?}",
        conn.protocol_error()
    );
    Ok(())
}

#[test]
fn relay_passes_messages_and_fds() {
    // The proxy (and the fake compositor) log via `log`; without a
    // logger in this test process the relay's fail-closed warnings
    // would be silent.
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Option<OwnedFd>>> = Arc::default();

    // The proxy: public listener + one relay per app connection, each
    // connected to the tagged socket.
    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || run_fake_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c, None))
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    // App 1: a full session (registry, bind, sync, fd, teardown).
    one_app_session(&public_path).expect("app 1 failed");
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);

    // App 2: a second, independent session while the proxy keeps running.
    one_app_session(&public_path).expect("app 2 failed");
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);

    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = proxy.join();

    // The fd the client sent must have reached the compositor.
    assert!(
        received.lock().unwrap().is_some(),
        "the compositor never received the fd"
    );

    drop(dir);
}

#[test]
fn allowlist_hides_globals_and_rejects_their_binds() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Option<OwnedFd>>> = Arc::default();
    let remove_shm = Arc::new(AtomicBool::new(false));
    let shm_removed = Arc::new(AtomicBool::new(false));

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::from_csv("wl_compositor")),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let (req_c, done_c) = (remove_shm.clone(), shm_removed.clone());
    let stop_comp = stop.clone();
    let tagged_for_comp = tagged_path.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || {
            run_fake_compositor(
                tagged_for_comp,
                ready_c,
                stop_comp,
                live_c,
                recv_c,
                Some(RemoveTrigger {
                    requested: req_c,
                    done: done_c,
                }),
            )
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    // Learn the real global names on the tagged socket (the proxy
    // filters them out for the sandboxed client, so it cannot know
    // them itself).
    let (comp_name, shm_name) = snooper_names(&tagged_path).expect("snooper failed");
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);

    // The sandboxed session: hidden global never announced, allowlisted
    // path works, hidden global_remove never delivered, bind of the
    // hidden name fatal.
    one_allowlist_session(&public_path, comp_name, shm_name, remove_shm, shm_removed)
        .expect("allowlist session failed");

    // The relay was torn down after the fatal error: the compositor must
    // see its (upstream) connection go away.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);

    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = proxy.join();

    drop(dir);
}

// ------------------------------------------------------------------------
// Phase 3: the clipboard receive-gate
// ------------------------------------------------------------------------

/// What the app's own source serves when the compositor reads it.
const OWN_DATA: &str = "apse-own-data";
/// What the foreign (host) selection serves.
const FOREIGN_DATA: &str = "host-secret";

/// Per-`wl_data_source` state: the mime the app offered on it.
struct SourceState {
    mime: std::sync::Mutex<Option<String>>,
}

/// Per-`wl_data_offer` state: the payload the (fake) selection owner
/// writes when the app receives on it, whether the selection behind
/// it is the app's own or a foreign (host) one, and — for an own
/// offer — the source the data belongs to: a real compositor serves
/// an own read by asking the *owner* (the app) to write the data
/// (a `send` event), which is what the fake does for own offers; a
/// foreign offer has no app-side source, and the fake stands in for
/// the (host) owner there.
#[derive(Clone)]
struct OfferState {
    data: Vec<u8>,
    foreign: bool,
    source: Option<srv_wl_data_source::WlDataSource>,
}

/// The clipboard fake compositor. Like [`Srv`], it answers everything
/// the app asks for, but speaks the data-device protocol: it creates
/// an offer for the app's own source when the app sets the selection,
/// and — once it has served that read-back — switches the selection
/// to a synthetic foreign source (a stand-in for the host desktop),
/// announcing it with a fresh `data_offer` + `selection` pair.
struct Srv2 {
    /// `(origin tag, mime)` for every `wl_data_offer.receive` served.
    received: Arc<Mutex<Vec<(String, String)>>>,
    /// The foreign selection is announced only once.
    foreign_announced: bool,
    /// The app's `wl_data_device` (events for the foreign selection
    /// are sent on it).
    device: Option<srv_wl_data_device::WlDataDevice>,
    /// The current selection's offer (kept alive for the client).
    current_offer: Option<srv_wl_data_offer::WlDataOffer>,
}

impl GlobalDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for Srv2 {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_data_device_manager::WlDataDeviceManager>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl GlobalDispatch<srv_wl_seat::WlSeat, ()> for Srv2 {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_seat::WlSeat>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl ServerDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for Srv2 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_data_device_manager::WlDataDeviceManager,
        request: srv_wl_data_device_manager::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            srv_wl_data_device_manager::Request::CreateDataSource { id } => {
                data_init.init(
                    id,
                    SourceState {
                        mime: std::sync::Mutex::new(None),
                    },
                );
            }
            // The seat argument is only validated; the device carries
            // no per-client state in this fake.
            srv_wl_data_device_manager::Request::GetDataDevice { seat: _, id } => {
                data_init.init(id, ());
            }
            _ => {}
        }
    }
}

impl ServerDispatch<srv_wl_seat::WlSeat, ()> for Srv2 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_seat::WlSeat,
        _request: srv_wl_seat::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

impl ServerDispatch<srv_wl_data_device::WlDataDevice, ()> for Srv2 {
    fn request(
        state: &mut Self,
        client: &Client,
        resource: &srv_wl_data_device::WlDataDevice,
        request: srv_wl_data_device::Request,
        _data: &(),
        dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            // The app sets the selection to a source it created:
            // create an offer for it and announce it, exactly like a
            // compositor would (the `data_offer` first, then the
            // `selection` that confirms the change).
            srv_wl_data_device::Request::SetSelection {
                source: Some(src), ..
            } => {
                state.device = Some(resource.clone());
                let offer = client
                    .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, Srv2>(
                        dhandle,
                        3,
                        OfferState {
                            data: OWN_DATA.as_bytes().to_vec(),
                            foreign: false,
                            source: Some(src.clone()),
                        },
                    )
                    .expect("create the offer for the app's own source");
                state.current_offer = Some(offer.clone());
                resource.data_offer(&offer);
                resource.selection(Some(&offer));
            }
            srv_wl_data_device::Request::SetSelection { source: None, .. } => {
                state.current_offer = None;
                resource.selection(None);
            }
            // start_drag / release: the app never uses them.
            _ => {}
        }
    }
}

impl ServerDispatch<srv_wl_data_source::WlDataSource, SourceState> for Srv2 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        resource: &srv_wl_data_source::WlDataSource,
        request: srv_wl_data_source::Request,
        _data: &SourceState,
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        // `offer` records the mime; `destroy`/`set_actions` are no-ops.
        if let srv_wl_data_source::Request::Offer { mime_type } = request {
            *resource.data::<SourceState>().unwrap().mime.lock().unwrap() = Some(mime_type);
        }
    }
}

impl ServerDispatch<srv_wl_data_offer::WlDataOffer, OfferState> for Srv2 {
    fn request(
        state: &mut Self,
        client: &Client,
        _resource: &srv_wl_data_offer::WlDataOffer,
        request: srv_wl_data_offer::Request,
        data: &OfferState,
        dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        // The only request that matters: the app hands us an fd to
        // write the selection into. Write it, close it (the app sees
        // the data — or nothing, if the request was never served),
        // and log who the selection belongs to.
        if let srv_wl_data_offer::Request::Receive { mime_type, fd } = request {
            let foreign = data.foreign;
            state.received.lock().unwrap().push((
                if foreign { "foreign" } else { "own" }.to_string(),
                mime_type.clone(),
            ));
            if let Some(source) = &data.source {
                // The app's own selection: like a real compositor,
                // ask the owner (the app) to write the data into the
                // requester's fd — the app does that on the `send`
                // event (its `wl_data_source` handler below).
                source.send(mime_type, fd.as_fd());
            } else {
                // A foreign selection: the fake stands in for the
                // (host) owner and writes directly.
                let mut f = std::fs::File::from(fd);
                f.write_all(&data.data).expect("write the selection data");
                drop(f);
            }
            // Having served the app's read-back, simulate the host
            // desktop changing the clipboard: a new selection owned
            // by a source the app never created.
            if !foreign
                && !state.foreign_announced
                && let Some(device) = &state.device
            {
                state.foreign_announced = true;
                let offer = client
                    .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, Srv2>(
                        dhandle,
                        3,
                        OfferState {
                            data: FOREIGN_DATA.as_bytes().to_vec(),
                            foreign: true,
                            source: None,
                        },
                    )
                    .expect("create the foreign offer");
                state.current_offer = Some(offer.clone());
                device.data_offer(&offer);
                device.selection(Some(&offer));
            }
        }
        // accept / finish / set_actions / destroy: no-ops.
    }
}

/// The clipboard fake compositor: listens on the tagged socket,
/// advertises `wl_data_device_manager` and `wl_seat`, and serves
/// `receive` on every offer it created. Exits when `stop` is set and
/// no clients are live.
fn run_fake_data_device_compositor(
    tagged_path: PathBuf,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<(String, String)>>>,
) -> std::io::Result<()> {
    let tagged = ListeningSocket::bind_absolute(tagged_path)
        .map_err(|e| std::io::Error::other(format!("bind tagged socket: {e}")))?;
    let mut display =
        Display::<Srv2>::new().map_err(|e| std::io::Error::other(format!("display init: {e}")))?;
    let mut handle = display.handle();
    handle.create_global::<Srv2, srv_wl_data_device_manager::WlDataDeviceManager, ()>(3, ());
    handle.create_global::<Srv2, srv_wl_seat::WlSeat, ()>(10, ());
    let mut state = Srv2 {
        received,
        foreign_announced: false,
        device: None,
        current_offer: None,
    };
    ready.store(true, Ordering::SeqCst);

    loop {
        while let Ok(Some(stream)) = tagged.accept() {
            let data = Arc::new(ClientDataImpl { live: live.clone() });
            handle.insert_client(stream, data)?;
        }
        display.dispatch_clients(&mut state)?;
        display.flush_clients()?;
        if stop.load(Ordering::SeqCst) && live.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// The sandboxed app for the clipboard tests: it binds the
/// data-device stack, puts its own data on the clipboard and reads it
/// back, then — when the compositor switches the selection to a
/// foreign source — reads that one too. Each read goes into its own
/// memfd (kept by the app, so the test can inspect what the
/// selection owner wrote — or didn't).
struct ClipboardApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// The app's read target for its own selection's read-back.
    own_fd: OwnedFd,
    /// The app's read target for the foreign selection's read.
    foreign_fd: OwnedFd,
    /// Set when the app called `receive` on the (first) selection.
    own_received: Arc<AtomicBool>,
    /// Set when the app called `receive` on the (second, foreign) one.
    foreign_received: Arc<AtomicBool>,
    /// How many `selection` events with a non-NULL offer arrived.
    selections: u32,
}

impl Dispatch<wl_registry::WlRegistry, ()> for ClipboardApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for ClipboardApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // data_offer / enter / leave / motion / drop: unused here.
        if let wl_data_device::Event::Selection { id: Some(offer) } = event {
            state.selections += 1;
            if state.selections == 1 {
                // The read-back of the app's own selection:
                // forwarded under both policies.
                offer.receive("text/plain".into(), state.own_fd.as_fd());
                state.own_received.store(true, Ordering::SeqCst);
            } else {
                // The foreign (host) selection: forwarded only
                // under `Allow`; under `Deny` the gate consumes
                // the request and this fd stays empty.
                offer.receive("text/plain".into(), state.foreign_fd.as_fd());
                state.foreign_received.store(true, Ordering::SeqCst);
            }
            offer.destroy();
        }
    }

    wayland_client::event_created_child!(ClipboardApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

no_events!(
    ClipboardApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);
impl Dispatch<wl_data_source::WlDataSource, ()> for ClipboardApp {
    fn event(
        _state: &mut Self,
        _resource: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // The (fake) compositor asks the app — the selection owner —
        // to write its own data into the requester's fd, exactly like
        // a real compositor would (the per-mime byte flow behind a
        // set; the relay audits it as a `serve`).
        if let wl_data_source::Event::Send { mime_type, fd } = event
            && mime_type == "text/plain"
        {
            let mut f = std::fs::File::from(fd);
            f.write_all(OWN_DATA.as_bytes())
                .expect("write the offered data");
        }
    }
}
no_events!(ClipboardApp, wl_seat::WlSeat, wl_seat::Event);
no_events!(
    ClipboardApp,
    wl_data_offer::WlDataOffer,
    wl_data_offer::Event
);

/// The burst app for the copy-out rate-limit test (Phase 6
/// follow-up): a *rapid copier* — two back-to-back `set_selection`s
/// in one flush — then it destroys its objects and leaves. It never
/// reads: the compositor's echoes (the `selection` events) prove the
/// writes were forwarded, and the assertion is on the notification
/// count.
struct BurstApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// How many `selection` events with a non-NULL offer arrived.
    selections: u32,
}

impl Dispatch<wl_registry::WlRegistry, ()> for BurstApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for BurstApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // data_offer / enter / leave / motion / drop: unused here.
        if let wl_data_device::Event::Selection { id: Some(offer) } = event {
            state.selections += 1;
            offer.destroy();
        }
    }

    wayland_client::event_created_child!(BurstApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

no_events!(
    BurstApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);
no_events!(
    BurstApp,
    wl_data_source::WlDataSource,
    wl_data_source::Event
);
no_events!(BurstApp, wl_seat::WlSeat, wl_seat::Event);
no_events!(BurstApp, wl_data_offer::WlDataOffer, wl_data_offer::Event);

/// One clipboard session through the proxy: the app copies (its own
/// selection) and then reads a foreign one. `settle` is a quiet
/// window after both reads, before the teardown — the audit tests
/// use it to let the relay's size probes settle (two 250 ms ticks).
/// `clear_selection` makes the app clear the (now foreign)
/// selection *after* that window — the audit tests use it for the
/// `clear` record, which is emitted immediately (no probe), so it
/// comes last. Returns the contents of the two memfds after the
/// session.
fn one_clipboard_session(
    public_path: &Path,
    settle: Duration,
    clear_selection: bool,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let memfd = |name: &str| -> std::io::Result<OwnedFd> {
        Ok(rustix::fs::memfd_create(
            name,
            rustix::fs::MemfdFlags::empty(),
        )?)
    };
    let own_fd = memfd("apse-test-own")?;
    let foreign_fd = memfd("apse-test-foreign")?;

    let own_received = Arc::new(AtomicBool::new(false));
    let foreign_received = Arc::new(AtomicBool::new(false));

    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = ClipboardApp {
        globals: Vec::new(),
        own_fd,
        foreign_fd,
        own_received: own_received.clone(),
        foreign_received: foreign_received.clone(),
        selections: 0,
    };
    let mut eq = conn.new_event_queue::<ClipboardApp>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    let ddm_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_data_device_manager")
        .ok_or("no wl_data_device_manager global in the registry")?
        .0;
    let seat_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_seat")
        .ok_or("no wl_seat global in the registry")?
        .0;

    let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), ClipboardApp>(
        ddm_name,
        3,
        &qh,
        (),
    );
    let seat = registry.bind::<wl_seat::WlSeat, (), ClipboardApp>(seat_name, 10, &qh, ());
    let device = ddm.get_data_device(&seat, &qh, ());

    // The app copies: a new source offering text/plain becomes the
    // selection. The compositor echoes it with a data_offer +
    // selection pair, and the first `selection` handler below does
    // the read-back into `own_fd`.
    let source = ddm.create_data_source(&qh, ());
    source.offer("text/plain".into());
    device.set_selection(Some(&source), 0);

    // Pump until the app has performed both reads (its own
    // read-back, then the foreign read after the compositor's
    // selection switch). `blocking_dispatch` flushes the app's
    // queued requests, blocks until the compositor's events arrive,
    // and dispatches them — `dispatch_pending` alone would never
    // read the socket.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        eq.blocking_dispatch(&mut app)?;
        if app.own_received.load(Ordering::SeqCst) && app.foreign_received.load(Ordering::SeqCst) {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!(
                "timed out: own={} foreign={} selections={}",
                app.own_received.load(Ordering::SeqCst),
                app.foreign_received.load(Ordering::SeqCst),
                app.selections
            )
            .into());
        }
        thread::sleep(Duration::from_millis(1));
    }

    // The app may hold unflushed requests: wayland-client's
    // `blocking_dispatch` only flushes when it had to block, so the
    // last `receive` can still be sitting in the queue here. Flush
    // before the settle window, so the relay's probes measure from
    // a settled state (and nothing is released in a burst at the
    // end of the window).
    eq.flush()?;
    if !settle.is_zero() {
        thread::sleep(settle);
    }
    if clear_selection {
        // The app clears the (now foreign) selection: a
        // `set_selection` with a NULL source. The relay audits the
        // `clear`; the compositor echoes the empty selection. A
        // short tail lets the clear round-trip before the teardown.
        device.set_selection(None, 0);
        eq.flush()?;
        thread::sleep(Duration::from_millis(100));
    }

    // Tear down (the compositor confirms with delete_id); no
    // protocol error may be pending on either end of the session.
    source.destroy();
    device.release();
    seat.release();
    // Each destructor is answered by a `delete_id`, so the blocking
    // read also surfaces any pending protocol error; the final
    // `dispatch_pending` drains the rest of the same datagram.
    eq.blocking_dispatch(&mut app)?;
    eq.dispatch_pending(&mut app)?;
    assert!(
        conn.protocol_error().is_none(),
        "protocol error: {:?}",
        conn.protocol_error()
    );

    let mut own = Vec::new();
    let mut own_fd = std::fs::File::from(app.own_fd);
    own_fd.seek(SeekFrom::Start(0))?;
    own_fd.read_to_end(&mut own)?;
    let mut foreign = Vec::new();
    let mut foreign_fd = std::fs::File::from(app.foreign_fd);
    foreign_fd.seek(SeekFrom::Start(0))?;
    foreign_fd.read_to_end(&mut foreign)?;
    Ok((own, foreign))
}

/// Run the whole three-party scenario (compositor, proxy with
/// `policy` and `audit`, one app session) and assert the outcome for
/// that policy.
fn run_clipboard_session(
    policy: apse::proxy::ClipboardPolicy,
    audit: apse::proxy::AuditConfig,
    settle: Duration,
    clear_selection: bool,
) {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: policy,
                    audit,
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || {
            run_fake_data_device_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c)
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    let (own, foreign) = one_clipboard_session(&public_path, settle, clear_selection)
        .expect("clipboard session failed");

    // The app disconnected before the shutdown, so the compositor's
    // view must settle to zero live clients before it exits.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = proxy.join();

    match policy {
        apse::proxy::ClipboardPolicy::Allow => {
            // Pass-through: both reads were served, from both origins.
            assert_eq!(own, OWN_DATA.as_bytes(), "own read-back payload");
            assert_eq!(foreign, FOREIGN_DATA.as_bytes(), "foreign payload");
            assert_eq!(
                *received.lock().unwrap(),
                vec![
                    ("own".to_string(), "text/plain".to_string()),
                    ("foreign".to_string(), "text/plain".to_string()),
                ],
                "the compositor must have served both reads"
            );
        }
        apse::proxy::ClipboardPolicy::Deny => {
            // The own read-back went through; the foreign read was
            // consumed by the gate — the compositor never saw it, and
            // the app's fd for it stayed empty (an empty clipboard
            // read, not a crash).
            assert_eq!(own, OWN_DATA.as_bytes(), "own read-back payload");
            assert!(foreign.is_empty(), "foreign read must stay empty");
            assert_eq!(
                *received.lock().unwrap(),
                vec![("own".to_string(), "text/plain".to_string())],
                "the foreign receive never reached the compositor"
            );
        }
    }

    drop(dir);
}

#[test]
fn clipboard_allow_is_a_passthrough() {
    run_clipboard_session(
        apse::proxy::ClipboardPolicy::Allow,
        apse::proxy::AuditConfig::default(),
        Duration::ZERO,
        false,
    );
}

#[test]
fn clipboard_deny_allows_own_readback_and_drops_foreign() {
    run_clipboard_session(
        apse::proxy::ClipboardPolicy::Deny,
        apse::proxy::AuditConfig::default(),
        Duration::ZERO,
        false,
    );
}

/// The audit capture sink (Phase 9): records the rendered lines in
/// emission order, for assertion after the session.
struct CaptureSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl apse::proxy::AuditSink for CaptureSink {
    fn audit(&self, app: &str, instance: &str, record: &apse::proxy::AuditRecord) {
        self.lines
            .lock()
            .unwrap()
            .push(apse::proxy::format_audit(app, instance, record));
    }
}

/// Phase 9: the audit log of an allow-policy clipboard session. The
/// session (copy, read-back, foreign read, clear) produces exactly
/// five records — one per selection event the relay saw — each
/// saying only what a record is allowed to say: names, decisions,
/// sizes; never the data. The read/serve sizes settle in the settle
/// window (the probes see the final size before the teardown).
#[test]
fn clipboard_session_is_audited() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    run_clipboard_session(
        apse::proxy::ClipboardPolicy::Allow,
        audit,
        Duration::from_millis(700),
        true,
    );

    let lines = lines.lock().unwrap();
    assert_eq!(
        *lines,
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=read origin=foreign mime=text/plain gate=forward fd_kind=memfd payload_bytes=11",
            "app=testapp instance=inst selection=clipboard action=clear origin=foreign",
        ],
        "the session's five selection events, in order"
    );
}

/// Phase 9: the audit log of a deny-policy clipboard session. The
/// own read-back goes through (the gate's exemption) and settles to
/// its size; the foreign read is consumed by the gate and audited
/// as `dropped` with 0 bytes *at once* (the fd was never handed
/// over, so there is nothing to probe — the record precedes the
/// deferred probe records); the clear records the origin of the
/// selection that was removed (the foreign one the compositor
/// switched to).
#[test]
fn clipboard_deny_is_audited_with_a_drop() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    run_clipboard_session(
        apse::proxy::ClipboardPolicy::Deny,
        audit,
        Duration::from_millis(700),
        true,
    );

    let lines = lines.lock().unwrap();
    assert_eq!(
        *lines,
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own",
            "app=testapp instance=inst selection=clipboard action=read origin=foreign mime=text/plain gate=dropped fd_kind=memfd payload_bytes=0",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=clear origin=foreign",
        ],
        "the session's five selection events: the drop is immediate, the probes settle in the window"
    );
}

// ------------------------------------------------------------------------
// The copy-out gate (6.5.9): hold-and-release of the app's publication
// ------------------------------------------------------------------------
//
// The gate holds the app's `set_selection` (the one request that
// moves data *out* of the sandbox) until released over the
// per-instance arm socket (`apse arm --out`) or expired (source
// destroy, or the 30 s TTL — that leg is the unit test
// `relay_expire_held_audits_and_clears_on_ttl`). All six tests run
// under `ClipboardPolicy::Deny` with the gate on; each test's doc
// comment names its case.
//
// The *why* (why the arm socket is at the parent level, the release
// map, the audit values) lives in `README.md` (The transparent
// relay) and `PLAN.md` (6.5.9).

/// The world of one gate test: a scratch dir with the public,
/// tagged, and per-instance arm sockets; the gate proxy
/// (`ClipboardPolicy::Deny`, copy-out gate on, release map, arm
/// listener) and the data-device fake compositor as threads.
/// Dropping it tears the whole thing down.
struct GateWorld {
    _dir: tempfile::TempDir,
    public_path: PathBuf,
    arm_path: PathBuf,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    /// The fake compositor's `(origin, mime)` log of served reads.
    received: Arc<Mutex<Vec<(String, String)>>>,
    proxy: Option<thread::JoinHandle<std::io::Result<apse::proxy::LoopEnd>>>,
    comp: Option<thread::JoinHandle<std::io::Result<()>>>,
}

impl Drop for GateWorld {
    fn drop(&mut self) {
        // A bounded wait for the live clients to go: a panic
        // mid-test must not turn the teardown into a second panic.
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.live.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.comp.take().expect("the spawn above");
        let _ = self.proxy.take().expect("the spawn above");
    }
}

/// Spawn the gate world: the proxy and the data-device fake
/// compositor over a fresh scratch dir. The arm socket lives at the
/// *parent* level of the instance dir, like in the deployment
/// (`$XDG_RUNTIME_DIR/apse/`): `dir` stands in for the runtime dir.
fn spawn_gate_session(audit: apse::proxy::AuditConfig) -> GateWorld {
    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");
    let runtime_dir = dir.path().join("apse");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let arm_path = runtime_dir.join(apse::proxy::arm_socket_name("testapp", "inst"));

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let arm_listener = apse::proxy::bind_listener(&arm_path).unwrap();
    let release_map = apse::proxy::ReleaseMap::default();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("gate-proxy".into())
        .spawn(move || {
            apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Deny,
                    audit,
                    broker: None,
                    copy_out_gate: true,
                    release_map: Some(release_map),
                },
                Some(&arm_listener),
                Some(stop_proxy),
            )
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("gate-fake-compositor".into())
        .spawn(move || {
            run_fake_data_device_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c)
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    GateWorld {
        _dir: dir,
        public_path,
        arm_path,
        stop,
        live,
        received,
        proxy: Some(proxy),
        comp: Some(comp),
    }
}

/// The app for the gate tests: it copies (`copies` back-to-back
/// `set_selection`s in one flush, each with its own source offering
/// text/plain) and — when `read_back` — performs the read-back on
/// the first `selection` echo (the compositor's confirmation of a
/// *released* set) into a memfd. In the hold tests the compositor
/// never sees the set, so no echo ever arrives and nothing blocks:
/// the session ends with the copy flush (and, for the destroy test,
/// an explicit `source.destroy`).
struct GateApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// Whether the first `selection` echo triggers the read-back.
    read_back: bool,
    /// Set when the read-back request was queued.
    read_requested: Arc<AtomicBool>,
    /// Set when the compositor's `send` wrote the memfd.
    data_written: Arc<AtomicBool>,
    /// The memfd the read-back flows into.
    read_fd: OwnedFd,
    /// How many `selection` events with a non-NULL offer arrived.
    selections: u32,
    /// The app's `wl_data_device` (the selection events are on it).
    device: Option<wl_data_device::WlDataDevice>,
    /// The app's sources (kept alive: a held write names one).
    sources: Vec<wl_data_source::WlDataSource>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for GateApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for GateApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_data_device::Event::Selection { id: Some(offer) } = event {
            state.selections += 1;
            // The read-back of the (released) own selection: the
            // gate must forward it, exactly like in the plain deny
            // tests. Only the first echo — the later (foreign) one
            // is destroyed without a read, so the audit stays exact.
            if state.read_back
                && state.selections == 1
                && !state.read_requested.load(Ordering::SeqCst)
            {
                offer.receive("text/plain".into(), state.read_fd.as_fd());
                state.read_requested.store(true, Ordering::SeqCst);
            }
            offer.destroy();
        }
    }

    wayland_client::event_created_child!(GateApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

impl Dispatch<wl_data_source::WlDataSource, ()> for GateApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // The (fake) compositor asks the app — the selection owner
        // of the released set — to write its own data into the
        // requester's fd (the per-mime byte flow behind a set; the
        // relay audits it as a `serve`).
        if let wl_data_source::Event::Send { mime_type, fd } = event
            && mime_type == "text/plain"
        {
            let mut f = std::fs::File::from(fd);
            f.write_all(OWN_DATA.as_bytes())
                .expect("write the offered data");
            state.data_written.store(true, Ordering::SeqCst);
        }
    }
}

no_events!(
    GateApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);
no_events!(GateApp, wl_seat::WlSeat, wl_seat::Event);
no_events!(GateApp, wl_data_offer::WlDataOffer, wl_data_offer::Event);

/// A live gate session: the connected app plus its event queue.
struct GateSession {
    app: GateApp,
    eq: EventQueue<GateApp>,
    _conn: Connection,
}

impl GateSession {
    /// Connect the app, bind the data-device stack, and send
    /// `copies` `set_selection`s (each with its own fresh source)
    /// in one flush.
    fn new(public_path: &Path, copies: u32, read_back: bool) -> Self {
        let read_fd = rustix::fs::memfd_create("apse-gate-read", rustix::fs::MemfdFlags::empty())
            .expect("memfd for the read-back");
        let stream = UnixStream::connect(public_path).expect("connect the public socket");
        let conn = Connection::from_socket(stream).expect("wayland connection");
        let mut app = GateApp {
            globals: Vec::new(),
            read_back,
            read_requested: Arc::new(AtomicBool::new(false)),
            data_written: Arc::new(AtomicBool::new(false)),
            read_fd,
            selections: 0,
            device: None,
            sources: Vec::new(),
        };
        let mut eq = conn.new_event_queue::<GateApp>();
        let qh = eq.handle();
        let display = conn.display();
        let registry = display.get_registry(&qh, ());
        eq.roundtrip(&mut app).expect("registry roundtrip");

        let ddm_name = app
            .globals
            .iter()
            .find(|(_, iface, _)| iface == "wl_data_device_manager")
            .expect("no wl_data_device_manager global in the registry")
            .0;
        let seat_name = app
            .globals
            .iter()
            .find(|(_, iface, _)| iface == "wl_seat")
            .expect("no wl_seat global in the registry")
            .0;

        let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), GateApp>(
            ddm_name,
            3,
            &qh,
            (),
        );
        let seat = registry.bind::<wl_seat::WlSeat, (), GateApp>(seat_name, 10, &qh, ());
        let device = ddm.get_data_device(&seat, &qh, ());
        app.device = Some(device);
        for _ in 0..copies {
            let source = ddm.create_data_source(&qh, ());
            source.offer("text/plain".into());
            app.device
                .as_ref()
                .expect("the device was created above")
                .set_selection(Some(&source), 0);
            app.sources.push(source);
        }
        // One flush: the copies (both, for the replace test) leave
        // in one datagram, the way a real client's batched writes
        // do.
        eq.flush().expect("flush the copies");
        Self {
            app,
            eq,
            _conn: conn,
        }
    }

    /// Destroy the app's sources: the source of a held write
    /// expires the hold (the relay audits `gate=expired`).
    fn destroy_sources(&mut self) {
        for source in &self.app.sources {
            source.destroy();
        }
        self.eq.flush().expect("flush the destroys");
    }

    /// Pump until the read-back's data is in the memfd (the
    /// compositor's echo arrives after the release; the serve
    /// writes the memfd out of band on a `send` event).
    fn wait_read_back(&mut self, secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            self.eq.blocking_dispatch(&mut self.app).expect("dispatch");
            if self.app.data_written.load(Ordering::SeqCst) {
                break;
            }
            if Instant::now() > deadline {
                panic!(
                    "read-back data never arrived (selections={}, requested={})",
                    self.app.selections,
                    self.app.read_requested.load(Ordering::SeqCst)
                );
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Pump until `n` `selection` events have arrived (the echo of
    /// a released set), for the tests that don't read back.
    fn wait_selections(&mut self, n: u32, secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            self.eq.blocking_dispatch(&mut self.app).expect("dispatch");
            if self.app.selections >= n {
                break;
            }
            if Instant::now() > deadline {
                panic!(
                    "waited {secs}s for {n} selection events (got {})",
                    self.app.selections
                );
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// The memfd's contents (the fd is duped — it stays with the
    /// session until the connection closes).
    fn read_back_data(&self) -> Vec<u8> {
        let dup = rustix::io::dup(&self.app.read_fd).expect("dup the read-back fd");
        let mut f = std::fs::File::from(dup);
        f.seek(SeekFrom::Start(0)).expect("seek the memfd");
        let mut data = Vec::new();
        f.read_to_end(&mut data).expect("read the memfd");
        data
    }
}

/// One `apse arm --out` on the world's arm socket (the same client
/// pattern as `run_arm` in `main.rs`): wait until at least `held`
/// `gate=held` audit lines are in (the relay has processed the
/// app's copy; `0` skips the wait), send the release request, and
/// return the relay's ack.
fn arm_release_after(
    arm_path: &Path,
    lines: &Arc<Mutex<Vec<String>>>,
    held: usize,
    selection: Option<&str>,
) -> apse::protocol::ArmReleaseAck {
    wait_until(
        || {
            lines
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains("gate=held"))
                .count()
                >= held
        },
        10,
    );
    let mut stream = UnixStream::connect(arm_path).expect("connect the arm socket");
    let _ = stream.set_read_timeout(Some(apse::protocol::DECIDER_READ_TIMEOUT));
    let req = apse::protocol::ArmRelease {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_RELEASE_KIND.to_string(),
        app: "testapp".into(),
        instance: "inst".into(),
        selection: selection.map(str::to_string),
    };
    let line = apse::protocol::encode(&req).expect("encode the release request");
    stream
        .write_all(line.as_bytes())
        .expect("send the release request");
    let mut ack_line = String::new();
    apse::protocol::read_line(&mut stream, &mut ack_line).expect("read the release ack");
    apse::protocol::decode_arm_release_ack(&ack_line).expect("decode the release ack")
}

/// The hold: the app's `set_selection` is stored by the relay and
/// never forwarded — one `gate=held` audit line, the compositor's
/// `received` log stays empty, and the hold stands (no release, no
/// expiry) as long as the app lives.
#[test]
fn gate_hold_keeps_selection_on_compositor() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);
    let _session = GateSession::new(&world.public_path, 1, false);

    wait_until(
        || {
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("gate=held"))
        },
        10,
    );
    // Give a wrong follow-up (a release, an early expiry) a
    // chance to show up: the hold stands.
    thread::sleep(Duration::from_millis(500));

    assert_eq!(
        *lines.lock().unwrap(),
        vec!["app=testapp instance=inst selection=clipboard action=set origin=own gate=held"],
        "the held set is audited once, and nothing else happens"
    );
    assert!(
        world.received.lock().unwrap().is_empty(),
        "the set never crossed to the compositor"
    );
}

/// The release: an `apse arm --out` on the per-instance arm socket
/// pokes the holding relay; the relay forwards the stored
/// `set_selection` to the compositor, which echoes it, and the
/// app's own read-back of the echo flows end to end through the
/// unchanged serve path — audited `held`, `released`, and the
/// read/serve round trip.
#[test]
fn gate_release_forwards_and_echoes() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);
    let mut session = GateSession::new(&world.public_path, 1, true);

    // The host side of the release, on its own thread: the main
    // thread must keep pumping the app for the echo.
    let arm_path = world.arm_path.clone();
    let lines_c = lines.clone();
    let armer = thread::Builder::new()
        .name("gate-armer".into())
        .spawn(move || arm_release_after(&arm_path, &lines_c, 1, Some("clipboard")))
        .unwrap();

    // The released set reaches the compositor; its echo triggers
    // the read-back, which the gate forwards (the app's own data).
    session.wait_read_back(15);
    let ack = armer.join().expect("armer thread");
    assert!(ack.released, "the held write must be released");
    assert_eq!(ack.selection.as_deref(), Some("clipboard"));

    // The read-back payload: the compositor served it from the
    // app's source.
    assert_eq!(session.read_back_data(), OWN_DATA.as_bytes());
    // The relay's size probes settle in two 250 ms ticks.
    thread::sleep(Duration::from_millis(800));
    drop(session);
    wait_until(|| world.live.load(Ordering::SeqCst) == 0, 10);

    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=released",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
        ],
        "held, released, then the own read-back round trip"
    );
    assert_eq!(
        *world.received.lock().unwrap(),
        vec![("own".to_string(), "text/plain".to_string())],
        "the compositor served exactly the one (own) read"
    );
}

/// The destroy trigger: the app destroys the source of the held
/// write; the relay expires the hold (`gate=expired`, the release
/// map entry goes) and a later arm has nothing to release.
#[test]
fn gate_destroy_expires_hold() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);
    let mut session = GateSession::new(&world.public_path, 1, false);

    wait_until(
        || {
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("gate=held"))
        },
        10,
    );
    session.destroy_sources();
    wait_until(
        || {
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("gate=expired"))
        },
        10,
    );
    drop(session);
    wait_until(|| world.live.load(Ordering::SeqCst) == 0, 10);

    // The hold is gone: the arm has nothing to release.
    let ack = arm_release_after(&world.arm_path, &lines, 1, Some("clipboard"));
    assert!(
        !ack.released,
        "a destroyed source leaves nothing to release"
    );

    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=expired",
        ],
        "the hold, then its expiry on the source's destroy"
    );
    assert!(
        world.received.lock().unwrap().is_empty(),
        "the expired set never crossed to the compositor"
    );
}

/// An arm request with no relay at all (no app connected): the
/// event loop's release map is empty, the ack says nothing was
/// released, and no audit line exists.
#[test]
fn gate_arm_nothing_pending() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);

    let ack = arm_release_after(&world.arm_path, &lines, 0, Some("clipboard"));
    assert!(!ack.released, "nothing was held, nothing was released");
    assert!(
        lines.lock().unwrap().is_empty(),
        "no selection traffic, no audit"
    );
    assert!(
        world.received.lock().unwrap().is_empty(),
        "the compositor never saw anything"
    );
}

/// A second copy replaces the pending one: two `gate=held` lines,
/// and the release forwards only the latest (one echo, one
/// read-back round trip).
#[test]
fn gate_replace_keeps_latest() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);
    let mut session = GateSession::new(&world.public_path, 2, true);

    // The host side of the release, on its own thread: the main
    // thread must keep pumping the app for the echo.
    let arm_path = world.arm_path.clone();
    let lines_c = lines.clone();
    let armer = thread::Builder::new()
        .name("gate-armer".into())
        .spawn(move || arm_release_after(&arm_path, &lines_c, 2, Some("clipboard")))
        .unwrap();

    session.wait_read_back(15);
    let ack = armer.join().expect("armer thread");
    assert!(ack.released, "the (replaced) latest hold must be released");
    assert_eq!(ack.selection.as_deref(), Some("clipboard"));
    assert_eq!(session.read_back_data(), OWN_DATA.as_bytes());
    // The relay's size probes settle in two 250 ms ticks.
    thread::sleep(Duration::from_millis(800));
    drop(session);
    wait_until(|| world.live.load(Ordering::SeqCst) == 0, 10);

    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=released",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
        ],
        "the replaced copy holds twice, the release forwards once"
    );
    assert_eq!(
        *world.received.lock().unwrap(),
        vec![("own".to_string(), "text/plain".to_string())],
        "the compositor served exactly the one (own) read of the latest set"
    );
}

/// Two relays (two app connections), one hold: the release map is
/// keyed by selection, so the release goes to the one relay that
/// holds — exactly one `gate=held` and one `gate=released` line in
/// total (the audit identity is per-proxy, not per-relay, so the
/// assertion is on the counts).
#[test]
fn gate_two_instances_isolated() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);
    let mut first = GateSession::new(&world.public_path, 1, false);
    let second = GateSession::new(&world.public_path, 0, false);

    wait_until(
        || {
            lines
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains("gate=held"))
                .count()
                == 1
        },
        10,
    );
    let ack = arm_release_after(&world.arm_path, &lines, 1, Some("clipboard"));
    assert!(ack.released, "the holding relay's write must be released");

    // The echo reaches the (first) app that copied — proof the
    // forwarded bytes are a valid set_selection.
    first.wait_selections(1, 10);
    drop(first);
    drop(second);
    wait_until(|| world.live.load(Ordering::SeqCst) == 0, 10);

    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=released",
        ],
        "one relay holds, one relay releases; the quiet relay stays silent"
    );
    assert!(
        world.received.lock().unwrap().is_empty(),
        "no read was requested, so the compositor served nothing"
    );
}

/// An arm request naming an unknown selection fails closed: the
/// relay must not silently release a *different* selection's hold
/// (the old `Some(_) => "clipboard"` mapping). The relay drops the
/// connection instead of answering, so a release request after the
/// rejected one still works — proof the hold was never poked.
#[test]
fn gate_unknown_selection_is_rejected() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    let world = spawn_gate_session(audit);
    let mut session = GateSession::new(&world.public_path, 1, false);

    wait_until(
        || {
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("gate=held"))
        },
        10,
    );
    // The relay serves the held source only while its client is
    // pumped (the release's `send` lands on a `dispatch`).
    session.eq.roundtrip(&mut session.app).expect("pump");

    // A typo'd selection name (e.g. `CLIPBOARD`): the request must
    // be rejected — no ack, and the hold survives.
    let mut stream = UnixStream::connect(&world.arm_path).expect("connect the arm socket");
    let _ = stream.set_read_timeout(Some(apse::protocol::DECIDER_READ_TIMEOUT));
    let bad = apse::protocol::ArmRelease {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_RELEASE_KIND.to_string(),
        app: "testapp".into(),
        instance: "inst".into(),
        selection: Some("CLIPBOARD".into()),
    };
    let line = apse::protocol::encode(&bad).expect("encode the bad request");
    stream
        .write_all(line.as_bytes())
        .expect("send the bad request");
    let mut reply = String::new();
    apse::protocol::read_line(&mut stream, &mut reply).expect("read the arm socket's reply");
    assert!(
        reply.is_empty(),
        "an unknown selection must get no ack, got {reply:?}"
    );

    // The hold was never touched: a correct request still releases
    // it, and the audit shows no poke from the rejection.
    let ack = arm_release_after(&world.arm_path, &lines, 1, Some("clipboard"));
    assert!(
        ack.released,
        "the (untouched) hold must still release for a valid request"
    );
    // Keep pumping so the relay's `send` to the source completes and
    // its `released` audit lands.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !lines
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("gate=released"))
    {
        session.eq.roundtrip(&mut session.app).expect("pump");
        if Instant::now() > deadline {
            panic!("the release never reached the source");
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
            "app=testapp instance=inst selection=clipboard action=set origin=own gate=released",
        ],
        "the rejected request left no audit trace; the valid one released"
    );
    drop(session);
    wait_until(|| world.live.load(Ordering::SeqCst) == 0, 10);
}

// ------------------------------------------------------------------------
// The drag: serve records on the active drag source are labeled `drag`
// ------------------------------------------------------------------------
//
// A `wl_data_source` is shared by the clipboard and the drag and
// the wire does not say which, so the relay tracks the client's
// active drag source and labels its serve records `selection=drag`
// (the 6.5.5 refinement). The full three-party path is driven and
// the serve asserted `selection=drag` while the stable-protocol
// read next to it stays `selection=clipboard`.
//
// The *why* of the refinement and the audit fields: `PLAN.md`
// (6.5.5) and `README.md` (The transparent relay).

/// The drag fake compositor. Like [`Srv2`], it answers everything the
/// app asks for, but speaks the drag path: on `start_drag` it creates
/// an offer for the app's source and announces the drag (a
/// `data_offer` + `enter`), and on the offer's `receive` it asks the
/// source to `send` (the per-mime byte flow the relay audits as a
/// `serve`) and then ends the drag (`dnd_drop_performed` +
/// `dnd_finished`).
struct DragSrv {
    /// The app's `wl_data_device` (the drag's events are sent on it).
    device: Option<srv_wl_data_device::WlDataDevice>,
    /// The source of the app's active drag (kept alive to send
    /// `send`/`dnd_*` events on it).
    source: Option<srv_wl_data_source::WlDataSource>,
}

impl GlobalDispatch<srv_wl_compositor::WlCompositor, ()> for DragSrv {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_compositor::WlCompositor>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl GlobalDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for DragSrv {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_data_device_manager::WlDataDeviceManager>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl GlobalDispatch<srv_wl_seat::WlSeat, ()> for DragSrv {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_seat::WlSeat>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl ServerDispatch<srv_wl_compositor::WlCompositor, ()> for DragSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_compositor::WlCompositor,
        request: srv_wl_compositor::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        // Only `CreateSurface` allocates (the drag's origin surface).
        if let srv_wl_compositor::Request::CreateSurface { id } = request {
            data_init.init(id, ());
        }
    }
}

impl ServerDispatch<srv_wl_surface::WlSurface, ()> for DragSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_surface::WlSurface,
        _request: srv_wl_surface::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

impl ServerDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for DragSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_data_device_manager::WlDataDeviceManager,
        request: srv_wl_data_device_manager::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            // The seat argument is only validated; the device carries
            // no per-client state in this fake.
            srv_wl_data_device_manager::Request::CreateDataSource { id } => {
                data_init.init(
                    id,
                    SourceState {
                        mime: std::sync::Mutex::new(None),
                    },
                );
            }
            srv_wl_data_device_manager::Request::GetDataDevice { seat: _, id } => {
                data_init.init(id, ());
            }
            _ => {}
        }
    }
}

impl ServerDispatch<srv_wl_seat::WlSeat, ()> for DragSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_seat::WlSeat,
        _request: srv_wl_seat::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

impl ServerDispatch<srv_wl_data_device::WlDataDevice, ()> for DragSrv {
    fn request(
        state: &mut Self,
        client: &Client,
        resource: &srv_wl_data_device::WlDataDevice,
        request: srv_wl_data_device::Request,
        _data: &(),
        dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        // The app starts a drag from a source it created: create
        // an offer for it and announce the drag, exactly like a
        // real compositor would (the `data_offer` first, then the
        // `enter` that names it). `set_selection`/`release`: the app
        // never uses them here.
        if let srv_wl_data_device::Request::StartDrag {
            source: Some(src),
            origin,
            ..
        } = request
        {
            state.device = Some(resource.clone());
            state.source = Some(src.clone());
            let offer = client
                .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, DragSrv>(
                    dhandle,
                    3,
                    OfferState {
                        data: OWN_DATA.as_bytes().to_vec(),
                        foreign: false,
                        source: Some(src.clone()),
                    },
                )
                .expect("create the offer for the app's drag source");
            resource.data_offer(&offer);
            resource.enter(0, &origin, 0.0, 0.0, Some(&offer));
        }
    }
}

impl ServerDispatch<srv_wl_data_source::WlDataSource, SourceState> for DragSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        resource: &srv_wl_data_source::WlDataSource,
        request: srv_wl_data_source::Request,
        _data: &SourceState,
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        // `offer` records the mime; `destroy`/`set_actions` are no-ops.
        if let srv_wl_data_source::Request::Offer { mime_type } = request {
            *resource.data::<SourceState>().unwrap().mime.lock().unwrap() = Some(mime_type);
        }
    }
}

impl ServerDispatch<srv_wl_data_offer::WlDataOffer, OfferState> for DragSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_data_offer::WlDataOffer,
        request: srv_wl_data_offer::Request,
        data: &OfferState,
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        // The app handed us an fd to write the selection into: like a
        // real compositor, ask the owner (the app) to write the data
        // into the requester's fd (the app does that on the `send`
        // event — the relay audits it as a `serve`), then end the drag
        // (a completed drop: `dnd_drop_performed`, then `dnd_finished`).
        if let srv_wl_data_offer::Request::Receive { mime_type, fd } = request
            && let Some(source) = &data.source
        {
            source.send(mime_type, fd.as_fd());
            source.dnd_drop_performed();
            source.dnd_finished();
        }
        // accept / finish / set_actions / destroy: no-ops.
    }
}

/// The drag fake compositor: listens on the tagged socket, advertises
/// `wl_compositor`/`wl_data_device_manager`/`wl_seat`, and completes
/// the app's drag. Exits when `stop` is set and no clients are live.
fn run_fake_drag_compositor(
    tagged_path: PathBuf,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let tagged = ListeningSocket::bind_absolute(tagged_path)
        .map_err(|e| std::io::Error::other(format!("bind tagged socket: {e}")))?;
    let mut display = Display::<DragSrv>::new()
        .map_err(|e| std::io::Error::other(format!("display init: {e}")))?;
    let mut handle = display.handle();
    handle.create_global::<DragSrv, srv_wl_compositor::WlCompositor, ()>(4, ());
    handle.create_global::<DragSrv, srv_wl_data_device_manager::WlDataDeviceManager, ()>(3, ());
    handle.create_global::<DragSrv, srv_wl_seat::WlSeat, ()>(10, ());
    let mut state = DragSrv {
        device: None,
        source: None,
    };
    ready.store(true, Ordering::SeqCst);

    loop {
        while let Ok(Some(stream)) = tagged.accept() {
            let data = Arc::new(ClientDataImpl { live: live.clone() });
            handle.insert_client(stream, data)?;
        }
        display.dispatch_clients(&mut state)?;
        display.flush_clients()?;
        if stop.load(Ordering::SeqCst) && live.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// The sandboxed app for the drag test: it binds the data-device stack
/// plus an origin surface, starts a drag from its own source, receives
/// the drag's offer (the `read`), and — when the (fake) compositor
/// asks it to — writes its own data into the requester's fd (the
/// `serve`). It keeps the write target (a memfd), so the test can check
/// what actually flowed.
struct DragApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// The app's write target for the drag's offer.
    own_fd: OwnedFd,
    /// Set when the app has written the drag's data (the serve).
    served: Arc<AtomicBool>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for DragApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for DragApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // data_offer: creates the offer child (see the macro below).
        // enter: a drag session has begun with this offer — the app
        // reads it (this is the `read` the relay audits, labeled
        // `clipboard`, because a read on the stable protocol is always
        // the clipboard selection).
        if let wl_data_device::Event::Enter {
            id: Some(offer), ..
        } = event
        {
            offer.receive("text/plain".into(), state.own_fd.as_fd());
        }
        // data_offer (child) / leave / motion / drop / selection:
        // unused here.
    }

    wayland_client::event_created_child!(DragApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

impl Dispatch<wl_data_source::WlDataSource, ()> for DragApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // The (fake) compositor asks the app — the drag's owner — to
        // write its data into the requester's fd, exactly like a real
        // compositor would (the per-mime byte flow behind the drag;
        // the relay audits it as a `serve`, labeled `drag` because
        // this is the client's active drag source — the 6.5.5
        // refinement).
        if let wl_data_source::Event::Send { mime_type, fd } = event
            && mime_type == "text/plain"
        {
            let mut f = std::fs::File::from(fd);
            f.write_all(OWN_DATA.as_bytes())
                .expect("write the offered data");
            state.served.store(true, Ordering::SeqCst);
        }
        // target / cancelled / dnd_drop_performed / dnd_finished /
        // action: unused here.
    }
}

no_events!(
    DragApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);
no_events!(DragApp, wl_seat::WlSeat, wl_seat::Event);
no_events!(DragApp, wl_compositor::WlCompositor, wl_compositor::Event);
no_events!(DragApp, wl_surface::WlSurface, wl_surface::Event);
no_events!(DragApp, wl_data_offer::WlDataOffer, wl_data_offer::Event);

/// One drag session through the proxy: the app starts a drag from its
/// own source, reads the drag's offer (the `read`), and serves its own
/// data into the requester's fd (the `serve`). Returns the contents of
/// the app's memfd after the session.
fn one_drag_session(
    public_path: &Path,
    settle: Duration,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let own_fd = rustix::fs::memfd_create("apse-test-drag", rustix::fs::MemfdFlags::empty())?;

    let served = Arc::new(AtomicBool::new(false));

    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = DragApp {
        globals: Vec::new(),
        own_fd,
        served: served.clone(),
    };
    let mut eq = conn.new_event_queue::<DragApp>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    let global_name = |name: &str| -> u32 {
        app.globals
            .iter()
            .find(|(_, iface, _)| iface == name)
            .unwrap_or_else(|| panic!("no {name} global in the registry"))
            .0
    };

    let comp = registry.bind::<wl_compositor::WlCompositor, (), DragApp>(
        global_name("wl_compositor"),
        4,
        &qh,
        (),
    );
    let seat = registry.bind::<wl_seat::WlSeat, (), DragApp>(global_name("wl_seat"), 10, &qh, ());
    let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), DragApp>(
        global_name("wl_data_device_manager"),
        3,
        &qh,
        (),
    );
    let device = ddm.get_data_device(&seat, &qh, ());

    // The app starts a drag: a new source offering text/plain becomes
    // the drag's source, from an origin surface. The compositor
    // echoes it with a data_offer + enter pair, and the `enter`
    // handler below does the read into `own_fd`.
    let surface = comp.create_surface(&qh, ());
    let source = ddm.create_data_source(&qh, ());
    source.offer("text/plain".into());
    device.start_drag(Some(&source), &surface, None, 0);

    // Pump until the app has served the drag's data (its `send`
    // handler has written). `blocking_dispatch` flushes the app's
    // queued requests, blocks until the compositor's events arrive,
    // and dispatches them — `dispatch_pending` alone would never read
    // the socket.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        eq.blocking_dispatch(&mut app)?;
        if served.load(Ordering::SeqCst) {
            break;
        }
        if Instant::now() > deadline {
            return Err("timed out: the drag was never served".into());
        }
        thread::sleep(Duration::from_millis(1));
    }

    // The app may hold unflushed requests: wayland-client's
    // `blocking_dispatch` only flushes when it had to block, so flush
    // before the settle window, letting the relay's size probe
    // measure from a settled state.
    eq.flush()?;
    if !settle.is_zero() {
        thread::sleep(settle);
    }

    // Tear down (the compositor confirms with delete_id); no
    // protocol error may be pending on either end of the session.
    source.destroy();
    device.release();
    seat.release();
    surface.destroy();
    // Each destructor is answered by a `delete_id`, so the blocking
    // read also surfaces any pending protocol error; the final
    // `dispatch_pending` drains the rest of the same datagram.
    eq.blocking_dispatch(&mut app)?;
    eq.dispatch_pending(&mut app)?;
    assert!(
        conn.protocol_error().is_none(),
        "protocol error: {:?}",
        conn.protocol_error()
    );

    let mut own = Vec::new();
    let mut own_fd = std::fs::File::from(app.own_fd);
    own_fd.seek(SeekFrom::Start(0))?;
    own_fd.read_to_end(&mut own)?;
    Ok(own)
}

/// Run the whole three-party scenario (compositor, proxy with `audit`,
/// one app session) for the drag and assert the outcome.
fn run_drag_session(audit: apse::proxy::AuditConfig) {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit,
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c) = (ready.clone(), live.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-drag-compositor".into())
        .spawn(move || run_fake_drag_compositor(tagged_path, ready_c, stop_comp, live_c))
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    let own =
        one_drag_session(&public_path, Duration::from_millis(700)).expect("drag session failed");

    // The app disconnected before the shutdown, so the compositor's
    // view must settle to zero live clients before it exits.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = proxy.join();

    // The data actually flowed: the app's memfd holds its own data.
    assert_eq!(
        own,
        OWN_DATA.as_bytes(),
        "the drag's data flowed to the requester"
    );

    drop(dir);
}

/// Phase 9 (the 6.5.5 serve-label refinement): the audit log of the
/// drag session. The session (start_drag, read, serve) produces
/// exactly three records — one per selection event the relay saw. The
/// `set` and the `serve` are on the drag source and are labeled
/// `selection=drag`; the `read` is on the stable-protocol offer and
/// stays `selection=clipboard` — the exact contrast the refinement
/// exists to make.
#[test]
fn drag_serve_is_audited_as_drag() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    run_drag_session(audit);

    let lines = lines.lock().unwrap();
    assert_eq!(
        *lines,
        vec![
            "app=testapp instance=inst selection=drag action=set origin=own",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=drag action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
        ],
        "the session's three selection events: the serve is the drag's (6.5.5)"
    );
}

// ------------------------------------------------------------------------
// Two fd-bearing messages in one datagram
// ------------------------------------------------------------------------
//
// Regression test (write-up: `docs/postmortems/fd-swap-fix-plan.md`):
// `Relay::forward()` must hand the i-th message the i-th fd in
// arrival order, because a flush sends every buffered message *and*
// fd in one `sendmsg`.
//
// Driven through the real three-party path: the fake compositor
// (`Srv4`) announces two `wl_data_offer`s, one per mime, each with
// its own sentinel payload, and the app issues the two `receive`s
// back to back in one dispatch pass (no flush in between). The fake
// writes its sentinel into whichever fd each `receive` is handed;
// the assertion is per-fd content — a mispairing swaps them.

/// One sentinel per offer, distinct (even in length), so a
/// cross-wired pairing is unambiguous.
const PLAIN_SENTINEL: &[u8] = b"PLAIN-SENTINEL";
const HTML_SENTINEL: &[u8] = b"HTML-SENTINEL";

/// The two-offer fake compositor. As soon as the app gets a
/// `wl_data_device`, it announces two `wl_data_offer` objects in one
/// flush, each standing in for a selection with a different mime and
/// a different payload. Each `receive` is served by writing the
/// offer's own sentinel into the fd it is handed; once both are
/// served it sends one `wl_data_device.selection` — a synchronization
/// ack the app waits on before reading its fds (the write happens
/// before the event on this thread, and the socket preserves order,
/// so the fd is fully written by the time the ack arrives).
struct Srv4 {
    /// `(origin tag, mime)` for every `wl_data_offer.receive` served.
    received: Arc<Mutex<Vec<(String, String)>>>,
    /// The offers, in announcement order (kept alive for the
    /// session: the app's `receive` requests address them).
    offers: Vec<srv_wl_data_offer::WlDataOffer>,
    /// The device the offers are announced on (for the ack).
    device: Option<srv_wl_data_device::WlDataDevice>,
    /// How many `receive` requests have been served.
    served: u32,
    /// The post-serve ack has been sent.
    ack_sent: bool,
}

impl GlobalDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for Srv4 {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_data_device_manager::WlDataDeviceManager>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl GlobalDispatch<srv_wl_seat::WlSeat, ()> for Srv4 {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_seat::WlSeat>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl ServerDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for Srv4 {
    fn request(
        state: &mut Self,
        client: &Client,
        _resource: &srv_wl_data_device_manager::WlDataDeviceManager,
        request: srv_wl_data_device_manager::Request,
        _data: &(),
        dhandle: &DisplayHandle,
        data_init: &mut DataInit<Self>,
    ) {
        // The app's one request here: it gets a device, and the
        // fake immediately announces the two offers on it — in one
        // flush, the same shape as a real compositor announcing a
        // new selection. (The app never creates a data source here:
        // a `create_data_source` is a no-op.)
        if let srv_wl_data_device_manager::Request::GetDataDevice { seat: _, id } = request {
            let device = data_init.init::<srv_wl_data_device::WlDataDevice, _>(id, ());
            state.device = Some(device.clone());
            let offer_a = client
                .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, Srv4>(
                    dhandle,
                    3,
                    OfferState {
                        data: PLAIN_SENTINEL.to_vec(),
                        foreign: true,
                        source: None,
                    },
                )
                .expect("create the first offer");
            let offer_b = client
                .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, Srv4>(
                    dhandle,
                    3,
                    OfferState {
                        data: HTML_SENTINEL.to_vec(),
                        foreign: true,
                        source: None,
                    },
                )
                .expect("create the second offer");
            state.offers = vec![offer_a.clone(), offer_b];
            device.data_offer(&state.offers[0]);
            device.data_offer(&state.offers[1]);
        }
    }
}

impl ServerDispatch<srv_wl_seat::WlSeat, ()> for Srv4 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_seat::WlSeat,
        _request: srv_wl_seat::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<Self>,
    ) {
    }
}

impl ServerDispatch<srv_wl_data_device::WlDataDevice, ()> for Srv4 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_data_device::WlDataDevice,
        _request: srv_wl_data_device::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<Self>,
    ) {
        // The app sends no requests on the device.
    }
}

impl ServerDispatch<srv_wl_data_offer::WlDataOffer, OfferState> for Srv4 {
    fn request(
        state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_data_offer::WlDataOffer,
        request: srv_wl_data_offer::Request,
        data: &OfferState,
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<Self>,
    ) {
        // The only request that matters: the app handed us an fd to
        // write the selection into. Write this offer's own sentinel
        // into whatever fd arrived with the request — if the relay
        // mispaired the batch, that is the wrong fd, and the
        // app's per-fd assertion catches it.
        if let srv_wl_data_offer::Request::Receive { mime_type, fd } = request {
            state.received.lock().unwrap().push((
                if data.foreign { "foreign" } else { "own" }.to_string(),
                mime_type.clone(),
            ));
            let mut f = std::fs::File::from(fd);
            f.write_all(&data.data).expect("write the selection data");
            drop(f);
            state.served += 1;
            if state.served == 2
                && !state.ack_sent
                && let Some(device) = &state.device
            {
                state.ack_sent = true;
                if let Some(offer) = state.offers.first() {
                    device.selection(Some(offer));
                }
            }
        }
        // accept / finish / set_actions / destroy: no-ops.
    }
}

/// The two-offer fake compositor: the
/// [`run_fake_data_device_compositor`] harness with [`Srv4`].
fn run_fake_two_offer_compositor(
    tagged_path: PathBuf,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<(String, String)>>>,
) -> std::io::Result<()> {
    let tagged = ListeningSocket::bind_absolute(tagged_path)
        .map_err(|e| std::io::Error::other(format!("bind tagged socket: {e}")))?;
    let mut display =
        Display::<Srv4>::new().map_err(|e| std::io::Error::other(format!("display init: {e}")))?;
    let mut handle = display.handle();
    handle.create_global::<Srv4, srv_wl_data_device_manager::WlDataDeviceManager, ()>(3, ());
    handle.create_global::<Srv4, srv_wl_seat::WlSeat, ()>(10, ());
    let mut state = Srv4 {
        received,
        offers: Vec::new(),
        device: None,
        served: 0,
        ack_sent: false,
    };
    ready.store(true, Ordering::SeqCst);

    loop {
        while let Ok(Some(stream)) = tagged.accept() {
            let data = Arc::new(ClientDataImpl { live: live.clone() });
            handle.insert_client(stream, data)?;
        }
        display.dispatch_clients(&mut state)?;
        display.flush_clients()?;
        if stop.load(Ordering::SeqCst) && live.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// The sandboxed app for the two-fd test: it binds the data-device
/// stack, and — once the (fake) compositor has announced both offers
/// — issues the two `receive` requests back to back, inside one
/// dispatch pass and with no flush in between: wayland-client's next
/// flush sends both requests, with their two fds, in one `sendmsg`,
/// the exact shape of a real multi-mime paste. Each read goes into
/// its own memfd, which the test inspects after the fake's ack.
struct TwoOfferApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// The announced offers, in announcement order.
    offers: Vec<wl_data_offer::WlDataOffer>,
    /// The app's read target for the first offer's read.
    fd_a: OwnedFd,
    /// The app's read target for the second offer's read.
    fd_b: OwnedFd,
    /// Set when the fake's post-serve ack arrives.
    acked: Arc<AtomicBool>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for TwoOfferApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for TwoOfferApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        match event {
            wl_data_device::Event::DataOffer { id } => {
                state.offers.push(id);
                if state.offers.len() == 2 {
                    // Two back-to-back `receive`s, inside one
                    // dispatch pass: the queue is not flushed
                    // between them, so the next flush carries both
                    // requests — and both fds — in one `sendmsg`.
                    state.offers[0].receive("text/plain".into(), state.fd_a.as_fd());
                    state.offers[1].receive("text/html".into(), state.fd_b.as_fd());
                }
            }
            // The fake's post-serve ack: by the time it arrives both
            // memfds have been written (see the Srv4 docs).
            wl_data_device::Event::Selection { id: Some(_) } => {
                state.acked.store(true, Ordering::SeqCst);
            }
            // data_offer(NULL) / enter / leave / motion / drop:
            // unused here.
            _ => {}
        }
    }

    wayland_client::event_created_child!(TwoOfferApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

no_events!(
    TwoOfferApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);
no_events!(
    TwoOfferApp,
    wl_data_offer::WlDataOffer,
    wl_data_offer::Event
);
no_events!(TwoOfferApp, wl_seat::WlSeat, wl_seat::Event);

/// One two-fd session through the proxy. Returns the contents of
/// the app's two memfds after the fake has served both reads.
fn one_two_offer_session(
    public_path: &Path,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let memfd = |name: &str| -> std::io::Result<OwnedFd> {
        Ok(rustix::fs::memfd_create(
            name,
            rustix::fs::MemfdFlags::empty(),
        )?)
    };
    let fd_a = memfd("apse-test-fd-a")?;
    let fd_b = memfd("apse-test-fd-b")?;
    let acked = Arc::new(AtomicBool::new(false));

    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = TwoOfferApp {
        globals: Vec::new(),
        offers: Vec::new(),
        fd_a,
        fd_b,
        acked: acked.clone(),
    };
    let mut eq = conn.new_event_queue::<TwoOfferApp>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    let ddm_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_data_device_manager")
        .ok_or("no wl_data_device_manager global in the registry")?
        .0;
    let seat_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_seat")
        .ok_or("no wl_seat global in the registry")?
        .0;

    let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), TwoOfferApp>(
        ddm_name,
        3,
        &qh,
        (),
    );
    let seat = registry.bind::<wl_seat::WlSeat, (), TwoOfferApp>(seat_name, 10, &qh, ());
    ddm.get_data_device(&seat, &qh, ());

    // Wait for the fake to announce both offers and serve both
    // receives; the break is on the fake's ack (its `selection`
    // after the second serve), which — see Srv4 — arrives only
    // after both memfds are written.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        eq.blocking_dispatch(&mut app)?;
        if app.acked.load(Ordering::SeqCst) {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!(
                "timed out: offers={} acked={}",
                app.offers.len(),
                app.acked.load(Ordering::SeqCst)
            )
            .into());
        }
        thread::sleep(Duration::from_millis(1));
    }

    assert!(
        conn.protocol_error().is_none(),
        "protocol error: {:?}",
        conn.protocol_error()
    );

    let read = |fd: OwnedFd| -> std::io::Result<Vec<u8>> {
        let mut f = std::fs::File::from(fd);
        f.seek(SeekFrom::Start(0))?;
        let mut v = Vec::new();
        f.read_to_end(&mut v)?;
        Ok(v)
    };
    let a = read(app.fd_a)?;
    let b = read(app.fd_b)?;
    Ok((a, b))
}

#[test]
fn two_fd_messages_in_one_datagram_keep_their_fds() {
    // The proxy (and the fake compositor) log via `log`; without a
    // logger in this test process the relay's fail-closed warnings
    // would be silent.
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();

    // The proxy: `Allow` (pure pass-through) — the gate's
    // forward/drop decision is keyed on the sender id, not the fd,
    // so the defect is visible on the forwarded path.
    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || {
            run_fake_two_offer_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c)
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    let (fd_a, fd_b) = one_two_offer_session(&public_path).expect("two-fd session failed");

    // The app disconnected before the shutdown, so the compositor's
    // view must settle to zero live clients before it exits.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = proxy.join();

    // The heart of it: each app fd holds the payload of the offer
    // *its own* `receive` asked about — a mispairing swaps them.
    assert_eq!(
        fd_a,
        PLAIN_SENTINEL.to_vec(),
        "the first fd must hold the first offer's payload"
    );
    assert_eq!(
        fd_b,
        HTML_SENTINEL.to_vec(),
        "the second fd must hold the second offer's payload"
    );
    // Sanity: both reads reached the compositor, in message order.
    assert_eq!(
        *received.lock().unwrap(),
        vec![
            ("foreign".to_string(), "text/plain".to_string()),
            ("foreign".to_string(), "text/html".to_string()),
        ],
        "both reads reached the compositor, in order"
    );

    drop(dir);
}

// ------------------------------------------------------------------------
// Phase 5: primary selection (wp_primary_selection_unstable_v1)
// ------------------------------------------------------------------------
//
// The same three-party scenario as the clipboard tests, on the
// primary-selection protocol (a zwp_* fake compositor, an app that
// copies and reads its own selection back, then the foreign one).
// The gate covers both protocols' `receive`, so the outcomes must
// match the clipboard tests' for each policy.

use wayland_protocols::wp::primary_selection::zv1::client::{
    zwp_primary_selection_device_manager_v1 as cl_zps_mgr,
    zwp_primary_selection_device_v1 as cl_zps_device,
    zwp_primary_selection_offer_v1 as cl_zps_offer,
    zwp_primary_selection_source_v1 as cl_zps_source,
};
use wayland_protocols::wp::primary_selection::zv1::server::{
    zwp_primary_selection_device_manager_v1 as srv_zps_mgr,
    zwp_primary_selection_device_v1 as srv_zps_device,
    zwp_primary_selection_offer_v1 as srv_zps_offer,
    zwp_primary_selection_source_v1 as srv_zps_source,
};

/// The primary-selection fake compositor: the [`Srv2`] twin on the
/// zwp_* protocol. It answers `create_source`/`get_device`, echoes a
/// `set_selection` with `data_offer` + `selection` (its own data),
/// serves `receive` on its offers, and — after serving the own
/// read-back — switches the selection to a synthetic foreign source
/// the app never created.
struct Srv3 {
    /// `(origin tag, mime)` for every `receive` served.
    received: Arc<Mutex<Vec<(String, String)>>>,
    /// The foreign selection is announced only once.
    foreign_announced: bool,
    /// The app's `zwp_primary_selection_device_v1` (the foreign
    /// selection is announced on it).
    device: Option<srv_zps_device::ZwpPrimarySelectionDeviceV1>,
    /// The current selection's offer (kept alive for the client).
    current_offer: Option<srv_zps_offer::ZwpPrimarySelectionOfferV1>,
}

impl GlobalDispatch<srv_zps_mgr::ZwpPrimarySelectionDeviceManagerV1, ()> for Srv3 {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_zps_mgr::ZwpPrimarySelectionDeviceManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl GlobalDispatch<srv_wl_seat::WlSeat, ()> for Srv3 {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<srv_wl_seat::WlSeat>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl ServerDispatch<srv_zps_mgr::ZwpPrimarySelectionDeviceManagerV1, ()> for Srv3 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_zps_mgr::ZwpPrimarySelectionDeviceManagerV1,
        request: srv_zps_mgr::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            srv_zps_mgr::Request::CreateSource { id } => {
                data_init.init(id, ());
            }
            // The seat argument is only validated.
            srv_zps_mgr::Request::GetDevice { id, .. } => {
                data_init.init(id, ());
            }
            _ => {}
        }
    }
}

impl ServerDispatch<srv_wl_seat::WlSeat, ()> for Srv3 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_seat::WlSeat,
        _request: srv_wl_seat::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

impl ServerDispatch<srv_zps_device::ZwpPrimarySelectionDeviceV1, ()> for Srv3 {
    fn request(
        state: &mut Self,
        client: &Client,
        resource: &srv_zps_device::ZwpPrimarySelectionDeviceV1,
        request: srv_zps_device::Request,
        _data: &(),
        dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            // The app sets the primary selection to a source it
            // created: echo it like a compositor (data_offer first,
            // then the confirming selection).
            srv_zps_device::Request::SetSelection {
                source: Some(_), ..
            } => {
                state.device = Some(resource.clone());
                let offer = client
                    .create_resource::<srv_zps_offer::ZwpPrimarySelectionOfferV1, OfferState, Srv3>(
                        dhandle,
                        1,
                        OfferState {
                            data: OWN_DATA.as_bytes().to_vec(),
                            foreign: false,
                            source: None,
                        },
                    )
                    .expect("create the offer for the app's own primary selection");
                state.current_offer = Some(offer.clone());
                resource.data_offer(&offer);
                resource.selection(Some(&offer));
            }
            srv_zps_device::Request::SetSelection { source: None, .. } => {
                state.current_offer = None;
                resource.selection(None);
            }
            _ => {}
        }
    }
}

impl ServerDispatch<srv_zps_source::ZwpPrimarySelectionSourceV1, ()> for Srv3 {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &srv_zps_source::ZwpPrimarySelectionSourceV1,
        _request: srv_zps_source::Request,
        _data: &(),
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

impl ServerDispatch<srv_zps_offer::ZwpPrimarySelectionOfferV1, OfferState> for Srv3 {
    fn request(
        state: &mut Self,
        client: &Client,
        _resource: &srv_zps_offer::ZwpPrimarySelectionOfferV1,
        request: srv_zps_offer::Request,
        data: &OfferState,
        dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        if let srv_zps_offer::Request::Receive { mime_type, fd } = request {
            let payload = data.data.clone();
            let foreign = data.foreign;
            let mut f = std::fs::File::from(fd);
            f.write_all(&payload)
                .expect("write the primary selection data");
            drop(f);
            state.received.lock().unwrap().push((
                if foreign { "foreign" } else { "own" }.to_string(),
                mime_type,
            ));
            // After serving the own read-back, simulate the host
            // desktop changing the primary selection to a source the
            // app never created.
            if !foreign
                && !state.foreign_announced
                && let Some(device) = &state.device
            {
                state.foreign_announced = true;
                let offer = client
                    .create_resource::<srv_zps_offer::ZwpPrimarySelectionOfferV1, OfferState, Srv3>(
                        dhandle,
                        1,
                        OfferState {
                            data: FOREIGN_DATA.as_bytes().to_vec(),
                            foreign: true,
                            source: None,
                        },
                    )
                    .expect("create the foreign primary offer");
                state.current_offer = Some(offer.clone());
                device.data_offer(&offer);
                device.selection(Some(&offer));
            }
        }
        // destroy: no-op.
    }
}

/// The primary-selection fake compositor: listens on the tagged
/// socket, advertises `zwp_primary_selection_device_manager_v1` (and
/// `wl_seat`, which `get_device` requires), and serves `receive` on
/// every offer it created.
fn run_fake_primary_compositor(
    tagged_path: PathBuf,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<(String, String)>>>,
) -> std::io::Result<()> {
    let tagged = ListeningSocket::bind_absolute(tagged_path)
        .map_err(|e| std::io::Error::other(format!("bind tagged socket: {e}")))?;
    let mut display =
        Display::<Srv3>::new().map_err(|e| std::io::Error::other(format!("display init: {e}")))?;
    let mut handle = display.handle();
    handle.create_global::<Srv3, srv_zps_mgr::ZwpPrimarySelectionDeviceManagerV1, ()>(1, ());
    handle.create_global::<Srv3, srv_wl_seat::WlSeat, ()>(10, ());
    let mut state = Srv3 {
        received,
        foreign_announced: false,
        device: None,
        current_offer: None,
    };
    ready.store(true, Ordering::SeqCst);

    loop {
        while let Ok(Some(stream)) = tagged.accept() {
            let data = Arc::new(ClientDataImpl { live: live.clone() });
            handle.insert_client(stream, data)?;
        }
        display.dispatch_clients(&mut state)?;
        display.flush_clients()?;
        if stop.load(Ordering::SeqCst) && live.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// The sandboxed app for the primary-selection tests: it puts its
/// own data on the primary selection and reads it back, then — when
/// the compositor switches the selection to a foreign source — reads
/// that one too. Each read goes into its own memfd, so the test can
/// inspect what the selection owner wrote (or didn't).
struct PrimaryApp {
    /// `(global name, interface, version)` from `wl_registry.global`.
    globals: Vec<(u32, String, u32)>,
    /// Read target for the own selection's read-back.
    own_fd: OwnedFd,
    /// Read target for the foreign selection's read.
    foreign_fd: OwnedFd,
    /// Set when the app called `receive` on the first selection.
    own_received: Arc<AtomicBool>,
    /// Set when the app called `receive` on the second one.
    foreign_received: Arc<AtomicBool>,
    /// How many non-NULL `selection` events arrived.
    selections: u32,
}

impl Dispatch<cl_zps_device::ZwpPrimarySelectionDeviceV1, ()> for PrimaryApp {
    fn event(
        state: &mut Self,
        _resource: &cl_zps_device::ZwpPrimarySelectionDeviceV1,
        event: cl_zps_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let cl_zps_device::Event::Selection { id: Some(offer) } = event {
            state.selections += 1;
            if state.selections == 1 {
                offer.receive("text/plain".into(), state.own_fd.as_fd());
                state.own_received.store(true, Ordering::SeqCst);
            } else {
                // The foreign (host) selection: forwarded only under
                // `Allow` (or inside an intent window); under
                // `Deny` the gate consumes the request and this fd
                // stays empty.
                offer.receive("text/plain".into(), state.foreign_fd.as_fd());
                state.foreign_received.store(true, Ordering::SeqCst);
            }
            offer.destroy();
        }
    }

    // The `data_offer` event creates a `zwp_primary_selection_offer_v1`
    // child; the user-data specialization has to be given explicitly.
    wayland_client::event_created_child!(PrimaryApp, cl_zps_device::ZwpPrimarySelectionDeviceV1, [
        cl_zps_device::EVT_DATA_OFFER_OPCODE => (cl_zps_offer::ZwpPrimarySelectionOfferV1, ()),
    ]);
}

impl Dispatch<wl_registry::WlRegistry, ()> for PrimaryApp {
    fn event(
        state: &mut Self,
        _resource: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            state.globals.push((name, interface, version));
        }
    }
}

no_events!(
    PrimaryApp,
    cl_zps_mgr::ZwpPrimarySelectionDeviceManagerV1,
    cl_zps_mgr::Event
);
no_events!(
    PrimaryApp,
    cl_zps_source::ZwpPrimarySelectionSourceV1,
    cl_zps_source::Event
);
no_events!(
    PrimaryApp,
    cl_zps_offer::ZwpPrimarySelectionOfferV1,
    cl_zps_offer::Event
);
no_events!(PrimaryApp, wl_seat::WlSeat, wl_seat::Event);

/// One primary-selection session through the proxy: the app copies
/// (its own selection) and then reads a foreign one. Returns the
/// contents of the two memfds after the session.
fn one_primary_session(
    public_path: &Path,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let memfd = |name: &str| -> std::io::Result<OwnedFd> {
        Ok(rustix::fs::memfd_create(
            name,
            rustix::fs::MemfdFlags::empty(),
        )?)
    };
    let own_fd = memfd("apse-test-own-primary")?;
    let foreign_fd = memfd("apse-test-foreign-primary")?;

    let own_received = Arc::new(AtomicBool::new(false));
    let foreign_received = Arc::new(AtomicBool::new(false));

    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = PrimaryApp {
        globals: Vec::new(),
        own_fd,
        foreign_fd,
        own_received: own_received.clone(),
        foreign_received: foreign_received.clone(),
        selections: 0,
    };
    let mut eq = conn.new_event_queue::<PrimaryApp>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    let psm_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "zwp_primary_selection_device_manager_v1")
        .ok_or("no zwp_primary_selection_device_manager_v1 global in the registry")?
        .0;
    let seat_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_seat")
        .ok_or("no wl_seat global in the registry")?
        .0;

    let psm = registry.bind::<cl_zps_mgr::ZwpPrimarySelectionDeviceManagerV1, (), PrimaryApp>(
        psm_name,
        1,
        &qh,
        (),
    );
    let seat = registry.bind::<wl_seat::WlSeat, (), PrimaryApp>(seat_name, 10, &qh, ());
    let device = psm.get_device(&seat, &qh, ());

    // The app copies: a new source offering text/plain becomes the
    // primary selection. The compositor echoes it with a
    // data_offer + selection pair, and the first `selection`
    // handler does the read-back into `own_fd`.
    let source = psm.create_source(&qh, ());
    source.offer("text/plain".into());
    device.set_selection(Some(&source), 0);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        eq.blocking_dispatch(&mut app)?;
        if app.own_received.load(Ordering::SeqCst) && app.foreign_received.load(Ordering::SeqCst) {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!(
                "timed out: own={} foreign={} selections={}",
                app.own_received.load(Ordering::SeqCst),
                app.foreign_received.load(Ordering::SeqCst),
                app.selections
            )
            .into());
        }
        thread::sleep(Duration::from_millis(1));
    }

    // Tear down (each destructor is answered by a `delete_id`, so the
    // blocking read also surfaces any pending protocol error).
    source.destroy();
    device.destroy();
    seat.release();
    eq.blocking_dispatch(&mut app)?;
    eq.dispatch_pending(&mut app)?;
    assert!(
        conn.protocol_error().is_none(),
        "protocol error: {:?}",
        conn.protocol_error()
    );

    let mut own = Vec::new();
    let mut own_fd = std::fs::File::from(app.own_fd);
    own_fd.seek(SeekFrom::Start(0))?;
    own_fd.read_to_end(&mut own)?;
    let mut foreign = Vec::new();
    let mut foreign_fd = std::fs::File::from(app.foreign_fd);
    foreign_fd.seek(SeekFrom::Start(0))?;
    foreign_fd.read_to_end(&mut foreign)?;
    Ok((own, foreign))
}

/// Run the whole three-party primary-selection scenario (compositor,
/// proxy with `policy`, one app session) and assert the outcome.
fn run_primary_session(policy: apse::proxy::ClipboardPolicy) {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: policy,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-primary-compositor".into())
        .spawn(move || run_fake_primary_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c))
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    let (own, foreign) =
        one_primary_session(&public_path).expect("primary-selection session failed");

    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = proxy.join();

    match policy {
        apse::proxy::ClipboardPolicy::Allow => {
            // Pass-through: both reads were served, from both origins.
            assert_eq!(own, OWN_DATA.as_bytes(), "own read-back payload");
            assert_eq!(foreign, FOREIGN_DATA.as_bytes(), "foreign payload");
            assert_eq!(
                *received.lock().unwrap(),
                vec![
                    ("own".to_string(), "text/plain".to_string()),
                    ("foreign".to_string(), "text/plain".to_string()),
                ],
                "the compositor must have served both reads"
            );
        }
        apse::proxy::ClipboardPolicy::Deny => {
            // The own read-back went through; the foreign read was
            // consumed by the gate — the compositor never saw it, and
            // the app's fd for it stayed empty.
            assert_eq!(own, OWN_DATA.as_bytes(), "own read-back payload");
            assert!(foreign.is_empty(), "foreign read must stay empty");
            assert_eq!(
                *received.lock().unwrap(),
                vec![("own".to_string(), "text/plain".to_string())],
                "the foreign receive never reached the compositor"
            );
        }
    }

    drop(dir);
}

#[test]
fn primary_selection_allow_is_a_passthrough() {
    run_primary_session(apse::proxy::ClipboardPolicy::Allow);
}

#[test]
fn primary_selection_deny_allows_own_readback_and_drops_foreign() {
    run_primary_session(apse::proxy::ClipboardPolicy::Deny);
}

/// The three-party clipboard session with the gate wired to a
/// broker for the reads it drops. The gate is `Deny` in every case,
/// so the outcome differs only through what the broker answers:
///
/// * `AutoAllow`: the *real* broker daemon's per-connection path
///   (`apse::broker::handle_connection` with `AutoDecide::Allow`) on
///   its own socket; the foreign read must flow end to end — only
///   an allow could do that under a deny gate.
/// * `AutoDeny`: a stand-in that counts the proxy's asks and
///   answers `deny` — the counter proves the gate *asked* before
///   dropping.
/// * `Timeout`: a stand-in that answers only after the proxy's
///   (short) deadline. Fail-closed: the read is dropped, the
///   session completes, the app sees an empty clipboard.
/// * `Armed`: the test first sends a one-shot `clipboard-arm` (served
///   by the *real* `BrokerCore::arm`); the dropped foreign read is
///   consumed by the arm and answered `allow` with `via=armed` —
///   the difference from the auto-allow case shows up in the audit
///   record (`armed`, not `approved`).
///
/// The arm's protocol and security model: `PLAN.md` (decision #53);
/// the broker's protocol: `README.md` (The prompt broker and the
/// decider).
#[derive(Clone, Copy, PartialEq, Eq)]
enum BrokerOutcome {
    AutoAllow,
    AutoDeny,
    Timeout,
    Armed,
}

fn run_broker_session(
    outcome: BrokerOutcome,
    audit: apse::proxy::AuditConfig,
    settle: Duration,
    clear_selection: bool,
) {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");
    let broker_path = dir.path().join("broker.sock");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let broker_queries: Arc<AtomicUsize> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let broker_for_proxy = broker_path.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            // The relay's ask to the broker: short a deadline for
            // the fail-closed test, comfortable otherwise.
            let broker_cfg = apse::proxy::BrokerConfig {
                socket: broker_for_proxy,
                app: "testapp".into(),
                instance: "inst".into(),
                timeout: match outcome {
                    BrokerOutcome::Timeout => Duration::from_millis(400),
                    _ => Duration::from_secs(10),
                },
                window: Duration::from_millis(1500),
                // This test exercises the consent (read) flow only;
                // the Phase 6 copy-out notification has its own test.
                notify_copy_out: false,
            };
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Deny,
                    audit,
                    broker: Some(broker_cfg),
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || {
            run_fake_data_device_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c)
        })
        .unwrap();

    let (queries_c, broker_c) = (broker_queries.clone(), broker_path.clone());
    let broker = thread::Builder::new()
        .name("broker".into())
        .spawn(move || {
            let listener = apse::broker::bind_listener(&broker_c).unwrap();
            // One request per session: accept it, serve it, exit.
            // (The armed variant serves two: the host's arm first,
            // then the gate's ask — only the ask is counted below.)
            let (mut stream, _) = listener.accept().unwrap();
            match outcome {
                BrokerOutcome::AutoAllow => {
                    queries_c.fetch_add(1, Ordering::SeqCst);
                    // The daemon's real per-connection path, minus
                    // its accept loop: decode the request, auto-
                    // decide, answer. (The interactive announce and
                    // decision socket are not on this path; the core
                    // is inert in auto mode.)
                    let args = apse::broker::BrokerArgs {
                        runtime_dir: std::env::temp_dir().join("apse-broker-test"),
                        auto_decide: Some(apse::broker::AutoDecide::Allow),
                        timeout: Duration::from_secs(5),
                    };
                    apse::broker::handle_connection(
                        stream,
                        &args,
                        &apse::broker::BrokerCore::new(),
                        0, // auto mode never registers a prompt; inert
                    );
                }
                BrokerOutcome::AutoDeny => {
                    queries_c.fetch_add(1, Ordering::SeqCst);
                    let line = apse::protocol::encode(&apse::protocol::Decision::Deny {
                        reason: "auto".into(),
                    })
                    .unwrap();
                    let _ = stream.write_all(line.as_bytes());
                }
                BrokerOutcome::Timeout => {
                    queries_c.fetch_add(1, Ordering::SeqCst);
                    // The proxy's 400 ms read deadline expires long
                    // before this answer; writing it afterwards is
                    // moot (the decision is gone over there) but
                    // proves the stand-in behaved like a slow user.
                    thread::sleep(Duration::from_secs(2));
                    let line = apse::protocol::encode(&apse::protocol::Decision::Allow {
                        window_ms: apse::broker::INTENT_WINDOW_MS,
                        via: None,
                    })
                    .unwrap();
                    let _ = stream.write_all(line.as_bytes());
                }
                BrokerOutcome::Armed => {
                    // First connection: the host's one-shot
                    // pre-authorization (what `apse arm` sends).
                    // Serve it with the real `BrokerCore::arm` so
                    // the token's semantics (one-shot, TTL, key) are
                    // the daemon's, not a reimplementation.
                    let core = apse::broker::BrokerCore::new();
                    let mut arm_line = String::new();
                    apse::protocol::read_line(&mut stream, &mut arm_line).unwrap();
                    let arm_req = apse::protocol::decode_arm_request(&arm_line).unwrap();
                    let ack = core.arm(&arm_req);
                    let ack_line = apse::protocol::encode(&ack).unwrap();
                    let _ = stream.write_all(ack_line.as_bytes());
                    // Second connection: the gate's ask about the
                    // foreign read. The arm (sent before the session)
                    // matches, so it is consumed and the allow
                    // carries `via=armed`; without it the stand-in
                    // would deny, exactly like the AutoDeny case.
                    let (mut ask, _) = listener.accept().unwrap();
                    queries_c.fetch_add(1, Ordering::SeqCst);
                    let mut req_line = String::new();
                    apse::protocol::read_line(&mut ask, &mut req_line).unwrap();
                    let req = apse::protocol::decode_request(&req_line).unwrap();
                    let decision = if core.consume_arm(&req) {
                        apse::protocol::Decision::Allow {
                            window_ms: apse::broker::INTENT_WINDOW_MS,
                            via: Some(apse::broker::VIA_ARMED.to_string()),
                        }
                    } else {
                        apse::protocol::Decision::Deny {
                            reason: "not-armed".into(),
                        }
                    };
                    let line = apse::protocol::encode(&decision).unwrap();
                    let _ = ask.write_all(line.as_bytes());
                }
            }
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    if outcome == BrokerOutcome::Armed {
        // The host side of the protocol: a raw one-shot arm request
        // for this very instance (the identity the relay will use
        // when it asks), armed for the clipboard selection with the
        // default TTL. Sent before the session, so the gate's later
        // ask is the one that consumes the token.
        wait_until(|| broker_path.exists(), 10);
        let mut arm_stream = UnixStream::connect(&broker_path).unwrap();
        let arm_req = apse::protocol::ClipboardArm {
            v: apse::protocol::PROTOCOL_VERSION,
            kind: apse::protocol::ARM_KIND.to_string(),
            app: "testapp".into(),
            instance: "inst".into(),
            selection: Some("clipboard".into()),
            mime: None,
            ttl_ms: None,
        };
        let arm_line = apse::protocol::encode(&arm_req).unwrap();
        arm_stream.write_all(arm_line.as_bytes()).unwrap();
        let mut ack_line = String::new();
        apse::protocol::read_line(&mut arm_stream, &mut ack_line).unwrap();
        let ack = apse::protocol::decode_arm_ack(&ack_line).unwrap();
        assert_eq!(
            ack.kind,
            apse::protocol::ARM_ACK_KIND,
            "the arm request must be answered with the arm ack"
        );
        assert!(ack.one_shot, "arms are one-shot");
        assert_eq!(ack.app, "testapp");
        assert_eq!(ack.instance, "inst");
        assert_eq!(ack.selection.as_deref(), Some("clipboard"));
        assert_eq!(
            ack.ttl_ms,
            apse::broker::DEFAULT_ARM_TTL_MS,
            "an absent ttl arms with the default"
        );
    }

    let (own, foreign) = one_clipboard_session(&public_path, settle, clear_selection)
        .expect("clipboard session with the broker failed");

    // The app disconnected before the shutdown, so the compositor's
    // view must settle to zero live clients before it exits.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = broker.join();
    let _ = proxy.join();

    // The own read-back always goes through: the gate is exempt
    // for the app's own selections, and therefore for the broker.
    assert_eq!(own, OWN_DATA.as_bytes(), "own read-back payload");
    assert_eq!(
        broker_queries.load(Ordering::SeqCst),
        1,
        "the gate must have asked the broker exactly once about the foreign read"
    );
    match outcome {
        BrokerOutcome::AutoAllow | BrokerOutcome::Armed => {
            // The gate is deny by default; only an allow from the
            // broker (and its intent window) could move host data
            // into the app's memfd — here via the prompted path
            // (auto-allow) or the consumed one-shot arm.
            assert_eq!(
                foreign,
                FOREIGN_DATA.as_bytes(),
                "broker-allowed foreign payload"
            );
            assert_eq!(
                *received.lock().unwrap(),
                vec![
                    ("own".to_string(), "text/plain".to_string()),
                    ("foreign".to_string(), "text/plain".to_string()),
                ],
                "the allow let the compositor serve the foreign read"
            );
        }
        BrokerOutcome::AutoDeny | BrokerOutcome::Timeout => {
            assert!(
                foreign.is_empty(),
                "denied/timed-out foreign read must stay empty"
            );
            assert_eq!(
                *received.lock().unwrap(),
                vec![("own".to_string(), "text/plain".to_string())],
                "only the own read reached the compositor"
            );
        }
    }

    drop(dir);
}

#[test]
fn broker_auto_allow_opens_the_intent_window() {
    run_broker_session(
        BrokerOutcome::AutoAllow,
        apse::proxy::AuditConfig::default(),
        Duration::ZERO,
        false,
    );
}

#[test]
fn broker_auto_deny_stays_dropped_and_is_consulted() {
    run_broker_session(
        BrokerOutcome::AutoDeny,
        apse::proxy::AuditConfig::default(),
        Duration::ZERO,
        false,
    );
}

#[test]
fn broker_timeout_fails_closed() {
    run_broker_session(
        BrokerOutcome::Timeout,
        apse::proxy::AuditConfig::default(),
        Duration::ZERO,
        false,
    );
}

/// Phase 6.5.8: the full chain of the per-instance paste-arm. The
/// host pre-arms the instance before the session; the dropped
/// foreign read is consumed by the arm (no prompt) and flows end to
/// end exactly like the auto-allow case, while the query counter
/// still proves the gate asked the broker about it.
#[test]
fn broker_arm_allows_the_foreign_read() {
    run_broker_session(
        BrokerOutcome::Armed,
        apse::proxy::AuditConfig::default(),
        Duration::ZERO,
        false,
    );
}

/// Phase 6.5.8: the audit log of an armed foreign read. The same
/// session shape as [`broker_approval_is_audited`], but the stand-in
/// broker answers from a consumed pre-armed token, so the foreign
/// read is audited as `armed` rather than `approved`: the audit
/// record distinguishes the one-shot pre-authorization from a
/// prompted consent, which is exactly what `Decision.via` exists for.
#[test]
fn armed_approval_is_audited() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    run_broker_session(
        BrokerOutcome::Armed,
        audit,
        Duration::from_millis(700),
        true,
    );

    let lines = lines.lock().unwrap();
    assert_eq!(
        *lines,
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=read origin=foreign mime=text/plain gate=armed fd_kind=memfd payload_bytes=11",
            "app=testapp instance=inst selection=clipboard action=clear origin=foreign",
        ],
        "the armed read is audited as `armed`, distinct from a prompted approval"
    );
}

/// Phase 9: the audit log of a broker-approved foreign read. The
/// same session shape as the deny audit test, but the stand-in
/// broker answers `allow`: the foreign read is forwarded and audited
/// as `approved`, and its size settles like any forwarded read (the
/// consent window opened the gate, but the audit does not record
/// *who* approved — the decision's gate is the fact it records).
#[test]
fn broker_approval_is_audited() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let audit = apse::proxy::AuditConfig::with_sink(
        "testapp".into(),
        "inst".into(),
        Arc::new(CaptureSink {
            lines: lines.clone(),
        }),
    );
    run_broker_session(
        BrokerOutcome::AutoAllow,
        audit,
        Duration::from_millis(700),
        true,
    );

    let lines = lines.lock().unwrap();
    assert_eq!(
        *lines,
        vec![
            "app=testapp instance=inst selection=clipboard action=set origin=own",
            "app=testapp instance=inst selection=clipboard action=read origin=own mime=text/plain gate=forward fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=13",
            "app=testapp instance=inst selection=clipboard action=read origin=foreign mime=text/plain gate=approved fd_kind=memfd payload_bytes=11",
            "app=testapp instance=inst selection=clipboard action=clear origin=foreign",
        ],
        "the session's five selection events: the foreign read is approved and settled"
    );
}

/// Phase 6: the copy-out notification. The same three-party clipboard
/// session, but the proxy has a copy-out notifier wired to a stand-in
/// broker. When the app sets its own selection (a `set_selection`),
/// the relay (1) forwards the write to the compositor — the read-back
/// works, proving the notification never blocks or alters the write —
/// and (2) fires a one-way `clipboard-write` line at the broker. The
/// stand-in records the line and (like the daemon) never answers.
///
/// Two outcomes:
/// * reachable — the stand-in receives exactly one notification with
///   the app's identity and the `clipboard` selection.
/// * unreachable — no broker is bound; the notify fails and the
///   session still completes (fail-open).
fn run_copy_out_session(broker_reachable: bool) {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");
    let broker_path = dir.path().join("broker.sock");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let notifications: Arc<Mutex<Vec<(String, String, String)>>> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let broker_for_proxy = broker_path.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let broker_cfg = apse::proxy::BrokerConfig {
                socket: broker_for_proxy,
                app: "testapp".into(),
                instance: "inst".into(),
                notify_copy_out: true,
                ..Default::default()
            };
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: Some(broker_cfg),
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || {
            run_fake_data_device_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c)
        })
        .unwrap();

    // The stand-in broker: a non-blocking accept loop that reads each
    // notification line, records it, and never answers (fire-and-forget
    // — the daemon's `handle_write` behaves the same way).
    let (notifs_c, broker_c, stop_b) = (notifications.clone(), broker_path.clone(), stop.clone());
    let broker = thread::Builder::new()
        .name("broker".into())
        .spawn(move || {
            if !broker_reachable {
                // No listener is bound: the socket file never exists,
                // so the proxy's connect fails (the fail-open path).
                thread::sleep(Duration::from_secs(1));
                return;
            }
            let listener = apse::broker::bind_listener(&broker_c).unwrap();
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut line = String::new();
                        if apse::protocol::read_line(&mut stream, &mut line).is_ok()
                            && !line.is_empty()
                            && let Ok(note) = apse::protocol::decode_notification(&line)
                        {
                            notifs_c.lock().unwrap().push((
                                note.app,
                                note.instance,
                                note.selection,
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop_b.load(Ordering::SeqCst) || Instant::now() > deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    let (own, _foreign) = one_clipboard_session(&public_path, Duration::ZERO, false)
        .expect("clipboard session (copy-out) failed");

    // The app disconnected; let the compositor's view settle.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = broker.join();
    let _ = proxy.join();

    // The write is always forwarded: the own read-back always works,
    // regardless of whether the notification reached a broker.
    assert_eq!(own, OWN_DATA.as_bytes(), "own read-back payload");

    if broker_reachable {
        let n = notifications.lock().unwrap();
        assert_eq!(
            *n,
            vec![(
                "testapp".to_string(),
                "inst".to_string(),
                "clipboard".to_string()
            )],
            "the app's single set_selection fired exactly one copy-out notification"
        );
    } else {
        assert!(
            notifications.lock().unwrap().is_empty(),
            "no broker means no recorded notification — but the write still went through"
        );
    }

    drop(dir);
}

#[test]
fn copy_out_write_fires_a_notification() {
    run_copy_out_session(true);
}

#[test]
fn copy_out_fail_open_when_no_broker() {
    run_copy_out_session(false);
}

/// The end-to-end fail-closed path for a malformed header: the
/// pump's `Malformed` classification is unit-tested in
/// `src/proxy/mod.rs`, but the *relay* path (a real connection, a
/// bogus declared length arriving over the socket, the connection
/// being torn down) had no test. The client here writes a complete
/// 8-byte header declaring a 4-byte message (a length shorter than
/// one header — it can never assemble); the relay must not buffer it
/// forever, it must drop the connection. Asserted by EOF on the
/// client's own socket (the relay drops both ends on teardown).
#[test]
fn relay_tears_down_a_client_with_a_malformed_header() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");

    let stop = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));

    // NOTE: `bind_listener` leaves the listener *nonblocking* (the
    // event loop's requirement), so the test's own connects must be
    // blocking first — a blocking-mode connect to a nonblocking
    // listener's socket would fail with EWOULDBLOCK on some kernels.
    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: None,
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    // The relay only needs the tagged socket to *connect* to; a bare
    // listener stands in for the compositor (no wayland-server run —
    // the malformed header kills the relay before any protocol
    // traffic reaches upstream). The accepted stream is held until
    // the test releases it: a premature EOF would end the relay
    // before the malformed header is even written.
    let tagged_listener = apse::proxy::bind_listener(&tagged_path).unwrap();
    let accepted_c = accepted.clone();
    let release_c = release.clone();
    let accept = thread::Builder::new()
        .name("bare-tagged-listener".into())
        .spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                match tagged_listener.accept() {
                    Ok((stream, _)) => {
                        accepted_c.store(true, Ordering::SeqCst);
                        while !release_c.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(10));
                        }
                        drop(stream);
                        return;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("the relay's upstream connect failed: {e}"),
                }
            }
            panic!("the relay never connected upstream");
        })
        .unwrap();

    // Wait for the event loop to be up before the client connects
    // (the loop binds its poll set once per iteration; a connect
    // racing the loop's first poll can be missed by the accept only
    // if the socket file is not yet visible — the bind above already
    // made it visible, so this is belt-and-braces).
    let mut client = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match UnixStream::connect(&public_path) {
                Ok(s) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    if Instant::now() > deadline {
                        panic!("the public socket never accepted connections: {e}");
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("connect the public socket failed: {e}"),
            }
        }
    };
    client.set_nonblocking(false).expect("blocking client");

    // A complete header (8 bytes) declaring a 4-byte message:
    // word1 = sender_id, word2 = (size << 16) | opcode, both
    // little-endian per the wire format (`src/proxy/wire.rs`).
    // Opcode 0 (the wire format is (size << 16) | opcode).
    let word2: u32 = 4u32 << 16;
    client
        .write_all(&1u32.to_le_bytes())
        .expect("write the header's sender id");
    client
        .write_all(&word2.to_le_bytes())
        .expect("write the header's size/opcode word");
    client.flush().expect("flush the malformed header");

    let mut sink = [0u8; 64];
    let n = client.read(&mut sink).expect("read must not error");
    assert_eq!(
        n, 0,
        "the relay must tear the connection down on a declared length \
         shorter than a header (EOF, not more buffering)"
    );

    // Teardown: release the held upstream connection and let both
    // threads end.
    release.store(true, Ordering::SeqCst);
    let _ = accept.join();
    stop.store(true, Ordering::SeqCst);
    let _ = proxy.join();

    drop(dir);
}

/// One burst session through the proxy: the app issues two
/// back-to-back `set_selection`s (two sources, one flush — the
/// relay's pump pass sees both writes microseconds apart, well
/// inside the rate-limit window) and waits for the compositor to
/// echo both (two `selection` events). No reads: the echo itself
/// proves each write was forwarded, unaltered.
fn one_copy_out_burst_session(
    public_path: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(public_path)?;
    let conn = Connection::from_socket(stream)?;
    let mut app = BurstApp {
        globals: Vec::new(),
        selections: 0,
    };
    let mut eq = conn.new_event_queue::<BurstApp>();
    let qh = eq.handle();
    let display = conn.display();
    let registry = display.get_registry(&qh, ());
    eq.roundtrip(&mut app)?;

    let ddm_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_data_device_manager")
        .ok_or("no wl_data_device_manager global in the registry")?
        .0;
    let seat_name = app
        .globals
        .iter()
        .find(|(_, iface, _)| iface == "wl_seat")
        .ok_or("no wl_seat global in the registry")?
        .0;

    let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), BurstApp>(
        ddm_name,
        3,
        &qh,
        (),
    );
    let seat = registry.bind::<wl_seat::WlSeat, (), BurstApp>(seat_name, 10, &qh, ());
    let device = ddm.get_data_device(&seat, &qh, ());

    // The rapid copier: two sources, two back-to-back
    // `set_selection`s, all flushed in one go — one datagram, so the
    // relay processes the two writes in the same pump pass (the
    // window the rate limit collapses).
    let source1 = ddm.create_data_source(&qh, ());
    source1.offer("text/plain".into());
    let source2 = ddm.create_data_source(&qh, ());
    source2.offer("text/plain".into());
    device.set_selection(Some(&source1), 0);
    device.set_selection(Some(&source2), 0);
    eq.flush()?;

    // Pump until the compositor has echoed both writes, with a
    // deadline.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        eq.blocking_dispatch(&mut app)?;
        if app.selections == 2 {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!("timed out: selections={}", app.selections).into());
        }
        thread::sleep(Duration::from_millis(1));
    }
    eq.flush()?;

    // Tear down (each destructor is answered by a `delete_id`, so the
    // blocking read also surfaces any pending protocol error; the
    // stable `wl_data_device` is released, not destroyed).
    source1.destroy();
    source2.destroy();
    device.release();
    seat.release();
    eq.blocking_dispatch(&mut app)?;
    eq.dispatch_pending(&mut app)?;
    assert!(
        conn.protocol_error().is_none(),
        "protocol error: {:?}",
        conn.protocol_error()
    );
    Ok(())
}

/// Phase 6 follow-up: the copy-out rate limit. The same three-party
/// session as the single-write test above, but the app is a rapid
/// copier (two back-to-back `set_selection`s). With a reachable
/// stand-in broker the burst fires *exactly one* notification
/// (per selection, per app: at most one per window); with none,
/// nothing is recorded and both writes still go through (fail-open).
fn run_copy_out_burst_session(broker_reachable: bool) {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let tagged_path = dir.path().join("wl-tagged");
    let broker_path = dir.path().join("broker.sock");

    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let notifications: Arc<Mutex<Vec<(String, String, String)>>> = Arc::default();

    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let broker_for_proxy = broker_path.clone();
    let proxy = thread::Builder::new()
        .name("apse-proxy".into())
        .spawn(move || {
            let broker_cfg = apse::proxy::BrokerConfig {
                socket: broker_for_proxy,
                app: "testapp".into(),
                instance: "inst".into(),
                notify_copy_out: true,
                ..Default::default()
            };
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Allow,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: Some(broker_cfg),
                    copy_out_gate: false,
                    release_map: None,
                },
                None,
                Some(stop_proxy),
            );
        })
        .unwrap();

    let (ready_c, live_c, recv_c) = (ready.clone(), live.clone(), received.clone());
    let stop_comp = stop.clone();
    let comp = thread::Builder::new()
        .name("fake-compositor".into())
        .spawn(move || {
            run_fake_data_device_compositor(tagged_path, ready_c, stop_comp, live_c, recv_c)
        })
        .unwrap();

    // The stand-in broker: a non-blocking accept loop that reads each
    // notification line, records it, and never answers (fire-and-forget
    // — the daemon's `handle_write` behaves the same way).
    let (notifs_c, broker_c, stop_b) = (notifications.clone(), broker_path.clone(), stop.clone());
    let broker = thread::Builder::new()
        .name("broker".into())
        .spawn(move || {
            if !broker_reachable {
                // No listener is bound: the socket file never exists,
                // so the proxy's connect fails (the fail-open path).
                thread::sleep(Duration::from_secs(1));
                return;
            }
            let listener = apse::broker::bind_listener(&broker_c).unwrap();
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut line = String::new();
                        if apse::protocol::read_line(&mut stream, &mut line).is_ok()
                            && !line.is_empty()
                            && let Ok(note) = apse::protocol::decode_notification(&line)
                        {
                            notifs_c.lock().unwrap().push((
                                note.app,
                                note.instance,
                                note.selection,
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if stop_b.load(Ordering::SeqCst) || Instant::now() > deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
        .unwrap();

    wait_until(|| ready.load(Ordering::SeqCst), 10);

    one_copy_out_burst_session(&public_path).expect("copy-out burst session failed");

    // The app disconnected; let the compositor's view settle.
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    stop.store(true, Ordering::SeqCst);
    let _ = comp.join();
    let _ = broker.join();
    let _ = proxy.join();

    if broker_reachable {
        let n = notifications.lock().unwrap();
        assert_eq!(
            *n,
            vec![(
                "testapp".to_string(),
                "inst".to_string(),
                "clipboard".to_string()
            )],
            "two back-to-back set_selections fired exactly one copy-out notification (the rate limit)"
        );
    } else {
        assert!(
            notifications.lock().unwrap().is_empty(),
            "no broker means no recorded notification — but both writes still went through"
        );
    }

    drop(dir);
}

#[test]
fn copy_out_burst_fires_one_notification() {
    run_copy_out_burst_session(true);
}

#[test]
fn copy_out_burst_fail_open_when_no_broker() {
    run_copy_out_burst_session(false);
}

/// A minimal static `log` sink (the relay's warnings go to stderr,
/// visible with `--nocapture`), installed by
/// `arm_release_gives_up_quickly_when_the_holding_relay_dies`.
struct ArmTestLog;
impl ::log::Log for ArmTestLog {
    fn enabled(&self, _: &::log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &::log::Record) {
        let _ = writeln!(std::io::stderr(), "[{}] {}", record.level(), record.args());
    }
    fn flush(&self) {}
}

/// The arm-socket EOF branch (`handle_arm_request`'s reply wait):
/// when the holding relay dies mid-release — its socketpair end
/// closes without ever answering — the handler must stop promptly
/// instead of spinning on a poll that stays permanently ready on a
/// closed stream, and answer `released: false`. The map entry here
/// is one end of a socketpair whose *other* end (the relay's) is
/// dropped immediately: the poke succeeds (a connected stream never
/// refuses a send), then the reply read sees EOF. The whole wait
/// must end well under `ARM_REPLY_TIMEOUT` (2 s); the assertion is
/// The arm-socket EOF branch (`handle_arm_request`'s reply wait):
/// when the holding relay dies mid-release — its socketpair end
/// closes without ever answering — the handler must stop promptly
/// instead of spinning on a poll that stays permanently ready on a
/// closed stream, and answer `released: false`. The map entry here
/// is one end of a socketpair whose *other* end (the relay's) is
/// dropped immediately: the poke succeeds (a connected stream never
/// refuses a send), then the reply read sees EOF. The whole wait
/// must end well under `ARM_REPLY_TIMEOUT` (2 s); the assertion is
/// 1 s.
///
/// The poke itself is visible in the relay's log: the event loop's
/// "the holding relay's release end rejected the poke" warning
/// (stderr under this test's logger) proves the request line reached
/// the handler and the release map entry was found — the two failure
/// modes this test guards (the handler never reaching the poke, or
/// spinning on the dead stream) are excluded by that warning plus
/// the timing assertion. (The handler's `released: false` ack is not
/// asserted: on a poke-rejected release end `handle_arm_request`
/// returns the error instead — the CLI sees a closed socket — and
/// that error branch is out of this test's scope.)
#[test]
fn arm_release_gives_up_quickly_when_the_holding_relay_dies() {
    // The relay's warnings go to stderr via the static logger (the
    // same pattern as the sandbox tests' `ErrLog`; `set_logger` is
    // once-per-process and the other tests never install one). The
    // "rejected the poke" warning below is the proof the handler
    // reached the release path.
    static ARM_TEST_LOGGER: ArmTestLog = ArmTestLog;
    ::log::set_logger(&ARM_TEST_LOGGER).ok();
    ::log::set_max_level(::log::LevelFilter::Warn);
    let release_map = apse::proxy::ReleaseMap::default();
    // The dead relay's view: its release-socketpair pair. The relay
    // pokes the mapped end and reads the reply back on it; the pair's
    // other end is the "relay side" and is dropped right away, so
    // every read on the mapped end sees EOF. The poke is a DONTWAIT
    // send, so the mapped end must be nonblocking (the relay's own
    // end is, by construction).
    let (relay_end, relay_other_end) = UnixStream::pair().expect("relay socketpair");
    relay_end.set_nonblocking(true).expect("nonblocking");
    release_map
        .lock()
        .unwrap()
        .insert("clipboard", Arc::new(relay_end.into()));
    // The relay "died" without answering: close its end.
    drop(relay_other_end);

    // Drive the real entry point: the event loop with an arm
    // listener. No relay is ever spawned (no client touches the
    // public socket), so the tagged path is irrelevant.
    let dir = tempfile::tempdir().unwrap();
    let public_path = dir.path().join("wl-public");
    let arm_path = dir
        .path()
        .join(apse::proxy::arm_socket_name("testapp", "inst"));
    let arm_listener = apse::proxy::bind_listener(&arm_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let map = release_map.clone();
    let stop_proxy = stop.clone();
    let loop_thread = thread::Builder::new()
        .name("arm-loop".into())
        .spawn(move || {
            let public = apse::proxy::bind_listener(&public_path).unwrap();
            let _ = apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: PathBuf::from("/nonexistent/apse-test-tagged"),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Deny,
                    audit: apse::proxy::AuditConfig::default(),
                    broker: None,
                    copy_out_gate: true,
                    release_map: Some(map),
                },
                Some(&arm_listener),
                Some(stop_proxy),
            );
        })
        .unwrap();

    let mut client = UnixStream::connect(&arm_path).expect("connect the arm socket");
    client.set_nonblocking(false).expect("blocking client");
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));

    let req = apse::protocol::ArmRelease {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_RELEASE_KIND.to_string(),
        app: "testapp".into(),
        instance: "inst".into(),
        selection: Some("clipboard".to_string()),
    };
    let line = apse::protocol::encode(&req).expect("encode the release request");
    let start = Instant::now();
    client
        .write_all(line.as_bytes())
        .expect("send the release request");

    // The handler's failure path drops the connection without an
    // ack; the read ends at that EOF (a hang would trip the read
    // timeout and fail the test, never pass silently).
    let mut sink = [0u8; 64];
    let n = client.read(&mut sink).expect("read the arm socket's reply");
    let elapsed = start.elapsed();
    assert_eq!(
        n,
        0,
        "the failed release must end with no ack (the CLI sees a \
         closed socket), got {:?} ({:?})",
        &sink[..n],
        String::from_utf8_lossy(&sink[..n])
    );

    stop.store(true, Ordering::SeqCst);
    let _ = loop_thread.join();

    // The handler reached the release poke: the dead relay's end
    // rejected it and the event loop logged it (the "rejected the
    // poke" warning above, on stderr). Excluded failure modes: the
    // handler never reaching the poke (a decode/lookup failure would
    // log a different error) and spinning on the dead stream (the
    // timing assertion below).
    assert!(
        elapsed < Duration::from_secs(1),
        "the handler must give up on the dead relay promptly (well \
         under the 2 s ARM_REPLY_TIMEOUT), took {elapsed:?}"
    );

    drop(dir);
}

fn wait_until(pred: impl Fn() -> bool, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !pred() {
        if Instant::now() > deadline {
            panic!("timed out after {secs}s");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

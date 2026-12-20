//! The 6.5.9 test-plan leg the relay-level gate tests left open
//! (`gate_two_instances_isolated` asserts the *counts* on one
//! relay): the **full chain with two sandboxed instances** — source
//! `--out` → destination `--in`, while a third instance's read of
//! the same selection still prompts.
//!
//! The shape mirrors the field run: two gate relays (source,
//! destination), one shared fake compositor, the real `BrokerCore`
//! (the destination relay's broker), and three app sessions:
//!
//! 1. the source app copies; its relay holds the publication
//!    (audit `gate=held`) — the compositor never sees the set;
//! 2. the host releases it (`apse arm --out` equivalent: the
//!    per-instance arm socket) and arms the destination instance
//!    (`apse arm --in` equivalent: the broker's one-shot
//!    `clipboard-arm`, served by the real `BrokerCore::arm`);
//! 3. the destination app receives: the echo of the released
//!    selection reaches it (a real compositor announces the current
//!    selection to a client that binds its data device — the fake
//!    does too, or a *later* client would never see it), its
//!    `receive` hits its own read gate, the broker consumes the arm
//!    (`via=armed`, audited `gate=armed`) and the data flows end to
//!    end;
//! 4. a third instance (no arm) reads the same selection: its gate
//!    asks the broker, which denies (fail-closed) — the
//!    cross-instance auto-suckup stays closed.
//!
//! The protocol shapes (`ArmRelease`, `ClipboardArm`, the ack
//! frames) are the CLI's (`main.rs`'s `run_arm`).

mod common;
use common::{CaptureSink, wait_for_lines, wait_until};

use std::collections::HashMap;
use std::io::{Read as _, Seek, SeekFrom, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wayland_client::protocol::{
    wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source, wl_registry, wl_seat,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};
use wayland_server::protocol::{
    wl_data_device as srv_wl_data_device, wl_data_device_manager as srv_wl_data_device_manager,
    wl_data_offer as srv_wl_data_offer, wl_data_source as srv_wl_data_source,
    wl_seat as srv_wl_seat,
};
use wayland_server::{
    Client, DataInit, Display, DisplayHandle, GlobalDispatch, ListeningSocket, New, Resource,
};

/// The payload the source copies out (and the destination must end
/// up with).
const CHAIN_DATA: &[u8] = b"CHAIN-SECRET-659";

// ------------------------------------------------------------------------
// The fake compositor (data-device subset, shared by both relays)
//
// Like `proxy_integration.rs`'s `Srv2`, but with the one behaviour
// this chain needs and that fake lacks: a client that binds a
// `wl_data_device` *after* the selection was set is announced the
// current selection (a real compositor does; without it a late
// client would never see the selection — exactly the destination's
// situation here, which connects after the source's release).
//
// Per-client state (the device, its offer, the source behind the
// current selection) lives in a side map keyed by the client id;
// the dispatch impls are thin.
// ------------------------------------------------------------------------

struct ChainSrv {
    /// `(reader tag, mime)` for every `wl_data_offer.receive` served.
    received: Arc<Mutex<Vec<(String, String)>>>,
    /// The reader tag to log for the next served read (the test
    /// publishes which session is reading before it reads — the
    /// fake has no security context of its own).
    next_reader: Arc<Mutex<Option<String>>>,
    /// The *global* current selection: the source behind the
    /// clipboard (the one selection there is), if any. A client
    /// binding its data device after it was set is announced it
    /// (with a fresh offer resource on *that* client — the offer is
    /// a server object, one per client, all backed by the same
    /// source).
    current_source: Option<srv_wl_data_source::WlDataSource>,
    /// Per-client data-device state.
    clients: Mutex<HashMap<wayland_server::backend::ClientId, ChainClientState>>,
}

/// One client's data-device state: its `wl_data_device` and the
/// offer announced to it (kept alive for the client).
struct ChainClientState {
    device: Option<srv_wl_data_device::WlDataDevice>,
    offer: Option<srv_wl_data_offer::WlDataOffer>,
}

struct SourceState {
    mime: Mutex<Option<String>>,
}

struct OfferState {
    source: Option<srv_wl_data_source::WlDataSource>,
}

/// Announce the current selection (if any) to `client`: a fresh
/// offer (a server object on *that* client, backed by the global
/// current source) + a `selection` event — exactly the announcement
/// a compositor makes to a client that binds its data device after
/// the selection was set.
fn announce_current(state: &ChainSrv, client: &Client, dh: &DisplayHandle) {
    let mut clients = state.clients.lock().unwrap();
    let Some(cs) = clients.get_mut(&client.id()) else {
        return;
    };
    let (Some(device), Some(source)) = (cs.device.clone(), state.current_source.clone()) else {
        return;
    };
    let offer = client
        .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, ChainSrv>(
            dh,
            3,
            OfferState {
                source: Some(source),
            },
        )
        .expect("create the announcement offer");
    device.data_offer(&offer);
    device.selection(Some(&offer));
    cs.offer = Some(offer);
}

impl GlobalDispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for ChainSrv {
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

impl GlobalDispatch<srv_wl_seat::WlSeat, ()> for ChainSrv {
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

impl wayland_server::Dispatch<srv_wl_data_device_manager::WlDataDeviceManager, ()> for ChainSrv {
    fn request(
        state: &mut Self,
        client: &Client,
        _resource: &srv_wl_data_device_manager::WlDataDeviceManager,
        request: srv_wl_data_device_manager::Request,
        _data: &(),
        dhandle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            srv_wl_data_device_manager::Request::CreateDataSource { id } => {
                data_init.init(
                    id,
                    SourceState {
                        mime: Mutex::new(None),
                    },
                );
            }
            srv_wl_data_device_manager::Request::GetDataDevice { seat: _, id } => {
                let device: srv_wl_data_device::WlDataDevice = data_init.init(id, ());
                // A client binding its data device after the
                // selection was set is announced the current
                // selection (the destination's case).
                state.clients.lock().unwrap().insert(
                    client.id(),
                    ChainClientState {
                        device: Some(device.clone()),
                        offer: None,
                    },
                );
                announce_current(state, client, dhandle);
            }
            _ => {}
        }
    }
}

impl wayland_server::Dispatch<srv_wl_seat::WlSeat, ()> for ChainSrv {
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

impl wayland_server::Dispatch<srv_wl_data_device::WlDataDevice, ()> for ChainSrv {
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
            srv_wl_data_device::Request::SetSelection {
                source: Some(src), ..
            } => {
                let offer = client
                    .create_resource::<srv_wl_data_offer::WlDataOffer, OfferState, ChainSrv>(
                        dhandle,
                        3,
                        OfferState {
                            source: Some(src.clone()),
                        },
                    )
                    .expect("create the offer for the app's own source");
                resource.data_offer(&offer);
                resource.selection(Some(&offer));
                // The selection is global: record the source as
                // the current one (a client binding later is
                // announced it).
                state.current_source = Some(src);
                let mut clients = state.clients.lock().unwrap();
                if let Some(cs) = clients.get_mut(&client.id()) {
                    cs.device = Some(resource.clone());
                    cs.offer = Some(offer);
                }
            }
            srv_wl_data_device::Request::SetSelection { source: None, .. } => {
                resource.selection(None);
                state.current_source = None;
                let mut clients = state.clients.lock().unwrap();
                if let Some(cs) = clients.get_mut(&client.id()) {
                    cs.offer = None;
                }
            }
            _ => {}
        }
    }
}

impl wayland_server::Dispatch<srv_wl_data_source::WlDataSource, SourceState> for ChainSrv {
    fn request(
        _state: &mut Self,
        _client: &Client,
        resource: &srv_wl_data_source::WlDataSource,
        request: srv_wl_data_source::Request,
        _data: &SourceState,
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        if let srv_wl_data_source::Request::Offer { mime_type } = request {
            *resource.data::<SourceState>().unwrap().mime.lock().unwrap() = Some(mime_type);
        }
    }
}

impl wayland_server::Dispatch<srv_wl_data_offer::WlDataOffer, OfferState> for ChainSrv {
    fn request(
        state: &mut Self,
        _client: &Client,
        _resource: &srv_wl_data_offer::WlDataOffer,
        request: srv_wl_data_offer::Request,
        data: &OfferState,
        _dhandle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        if let srv_wl_data_offer::Request::Receive { mime_type, fd } = request {
            let reader = state
                .next_reader
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| "unknown".to_string());
            state
                .received
                .lock()
                .unwrap()
                .push((reader, mime_type.clone()));
            if let Some(source) = &data.source {
                // Like a real compositor: ask the owner (the source
                // app) to write the data into the requester's fd.
                source.send(mime_type, fd.as_fd());
            }
        }
        // accept / finish / set_actions / destroy: no-ops.
    }
}

/// The shared fake compositor: listens on the tagged socket (both
/// relays' upstream connections land here), advertises the two
/// globals, and serves `receive` on every offer. Exits when `stop`
/// is set and no clients are live.
struct ChainClientData {
    live: Arc<AtomicUsize>,
}

impl wayland_server::backend::ClientData for ChainClientData {
    fn initialized(&self, _client_id: wayland_server::backend::ClientId) {
        self.live.fetch_add(1, Ordering::SeqCst);
    }
    fn disconnected(
        &self,
        _client_id: wayland_server::backend::ClientId,
        _reason: wayland_server::backend::DisconnectReason,
    ) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn run_chain_compositor(
    tagged_path: PathBuf,
    ready: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    mut state: ChainSrv,
) -> std::io::Result<()> {
    let tagged = ListeningSocket::bind_absolute(tagged_path)
        .map_err(|e| std::io::Error::other(format!("bind tagged socket: {e}")))?;
    let mut display = Display::<ChainSrv>::new()
        .map_err(|e| std::io::Error::other(format!("display init: {e}")))?;
    let mut handle = display.handle();
    handle.create_global::<ChainSrv, srv_wl_data_device_manager::WlDataDeviceManager, ()>(3, ());
    handle.create_global::<ChainSrv, srv_wl_seat::WlSeat, ()>(10, ());
    ready.store(true, Ordering::SeqCst);

    loop {
        while let Ok(Some(stream)) = tagged.accept() {
            let data = Arc::new(ChainClientData { live: live.clone() });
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

// ------------------------------------------------------------------------
// The gate relays (one per sandboxed instance)
// ------------------------------------------------------------------------

struct ChainRelay {
    stop: Arc<AtomicBool>,
    proxy: Option<thread::JoinHandle<std::io::Result<apse::proxy::LoopEnd>>>,
}

impl Drop for ChainRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.proxy.take();
    }
}

fn spawn_chain_relay(
    public_path: PathBuf,
    arm_path: Option<PathBuf>,
    tagged_path: PathBuf,
    audit: apse::proxy::AuditConfig,
    broker: Option<apse::proxy::BrokerConfig>,
) -> ChainRelay {
    let stop = Arc::new(AtomicBool::new(false));
    let public = apse::proxy::bind_listener(&public_path).unwrap();
    let arm_listener = arm_path
        .as_ref()
        .map(|p| apse::proxy::bind_listener(p).unwrap());
    let release_map = apse::proxy::ReleaseMap::default();
    let tagged_for_proxy = tagged_path.clone();
    let stop_proxy = stop.clone();
    let proxy = thread::Builder::new()
        .name("chain-relay".into())
        .spawn(move || {
            apse::proxy::event_loop(
                &public,
                &apse::proxy::RelayConfig {
                    tagged_path: tagged_for_proxy.clone(),
                    policy: Arc::new(apse::proxy::Policy::all()),
                    clipboard: apse::proxy::ClipboardPolicy::Deny,
                    audit,
                    broker,
                    copy_out_gate: true,
                    release_map: Some(release_map),
                },
                arm_listener.as_ref(),
                Some(stop_proxy),
            )
        })
        .unwrap();
    ChainRelay {
        stop,
        proxy: Some(proxy),
    }
}

// ------------------------------------------------------------------------
// The app sessions
// ------------------------------------------------------------------------

/// No-op dispatch for bound interfaces that carry no events this
/// test cares about (required for `registry.bind::<I, (), T>` to
/// typecheck).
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

/// The source app: binds the data-device stack and copies
/// `CHAIN_DATA`. The held write names its source, so the source is
/// kept alive for the session's lifetime.
struct SourceApp {
    globals: Vec<(u32, String, u32)>,
    sources: Vec<wl_data_source::WlDataSource>,
    /// Set once the source app has written its data into a
    /// requester's fd (the serve the compositor's `send` triggers
    /// — the pump's exit condition).
    served: Arc<AtomicBool>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for SourceApp {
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

no_events!(SourceApp, wl_seat::WlSeat, wl_seat::Event);
no_events!(
    SourceApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);

impl Dispatch<wl_data_device::WlDataDevice, ()> for SourceApp {
    fn event(
        _state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        _event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // The source never reads; the echo of a released set is the
        // destination's business.
    }

    wayland_client::event_created_child!(SourceApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

no_events!(SourceApp, wl_data_offer::WlDataOffer, wl_data_offer::Event);

impl Dispatch<wl_data_source::WlDataSource, ()> for SourceApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        // The (fake) compositor asks the owner to write its data
        // into a requester's fd — the serve path behind a released
        // set.
        if let wl_data_source::Event::Send { mime_type, fd } = event
            && mime_type == "text/plain"
        {
            let mut f = std::fs::File::from(fd);
            f.write_all(CHAIN_DATA).expect("write the offered data");
            state.served.store(true, Ordering::SeqCst);
        }
    }
}

/// A live source session: the connected app plus its event queue
/// (the read's serve is dispatched here — the pump interleaves it).
struct SourceSession {
    app: SourceApp,
    eq: EventQueue<SourceApp>,
    _conn: Connection,
}

impl SourceSession {
    /// Connect, bind the data-device stack, and copy `CHAIN_DATA`:
    /// a fresh source offering text/plain becomes the selection.
    /// Under the copy-out gate the relay holds the publication —
    /// the compositor never sees the set until the host releases it.
    fn new(public_path: &Path, served: Arc<AtomicBool>) -> Self {
        let stream = UnixStream::connect(public_path).expect("connect the source relay");
        let conn = Connection::from_socket(stream).expect("source wayland connection");
        let mut app = SourceApp {
            globals: Vec::new(),
            sources: Vec::new(),
            served,
        };
        let mut eq = conn.new_event_queue::<SourceApp>();
        let qh = eq.handle();
        let registry = conn.display().get_registry(&qh, ());
        eq.roundtrip(&mut app).expect("registry roundtrip");

        let ddm_name = app
            .globals
            .iter()
            .find(|(_, iface, _)| iface == "wl_data_device_manager")
            .expect("no wl_data_device_manager global")
            .0;
        let seat_name = app
            .globals
            .iter()
            .find(|(_, iface, _)| iface == "wl_seat")
            .expect("no wl_seat global")
            .0;
        let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), SourceApp>(
            ddm_name,
            3,
            &qh,
            (),
        );
        let seat = registry.bind::<wl_seat::WlSeat, (), SourceApp>(seat_name, 10, &qh, ());
        let device = ddm.get_data_device(&seat, &qh, ());
        let source = ddm.create_data_source(&qh, ());
        source.offer("text/plain".into());
        device.set_selection(Some(&source), 0);
        app.sources.push(source);
        eq.flush().expect("flush the copy");
        Self {
            app,
            eq,
            _conn: conn,
        }
    }

    /// Read the connection's socket into the event queue and
    /// dispatch it (one non-blocking read; the caller polls the
    /// reader's fd and loops). The serve event the read triggers
    /// arrives here — out of band, on this connection — and carries
    /// the requester's fd the source writes the payload into.
    ///
    /// (`blocking_dispatch` is not usable here: it parks when the
    /// queue is empty and the compositor sends nothing more, and
    /// `dispatch_pending` alone never reads the socket.)
    fn read_events(&mut self) {
        let fd = self._conn.as_fd();
        let mut one = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        let ts = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 5_000_000,
        };
        match rustix::event::poll(&mut one, Some(&ts)) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if let Some(guard) = self._conn.prepare_read() {
            // The read errors only on a socket failure the next
            // dispatch would hit anyway; the pump's deadline catches
            // a dead connection either way.
            let _ = guard.read();
        }
        self.eq
            .dispatch_pending(&mut self.app)
            .expect("dispatch the source's events");
    }
}

/// The reader app (destination / third instance): binds the
/// data-device stack, waits for the selection echo, and `receive`s
/// it into its memfd. The gate decides whether the data lands.
struct ReaderApp {
    globals: Vec<(u32, String, u32)>,
    read_fd: OwnedFd,
    /// Set when the `receive` was issued (the pump's exit condition —
    /// the same shape as `proxy_integration.rs`'s `own_received`;
    /// the memfd's contents are the assertion, the flag only says
    /// the read happened).
    read_issued: Arc<AtomicBool>,
    device: Option<wl_data_device::WlDataDevice>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for ReaderApp {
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
    ReaderApp,
    wl_data_device_manager::WlDataDeviceManager,
    wl_data_device_manager::Event
);
no_events!(
    ReaderApp,
    wl_data_source::WlDataSource,
    wl_data_source::Event
);
no_events!(ReaderApp, wl_seat::WlSeat, wl_seat::Event);

impl Dispatch<wl_data_device::WlDataDevice, ()> for ReaderApp {
    fn event(
        state: &mut Self,
        _resource: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_data_device::Event::Selection { id: Some(offer) } = event {
            offer.receive("text/plain".into(), state.read_fd.as_fd());
            state.read_issued.store(true, Ordering::SeqCst);
            offer.destroy();
        }
        // (the echo's data_offer child arrives in the same datagram;
        // its dispatch is a no-op — the offer carries no events here)
    }

    wayland_client::event_created_child!(ReaderApp, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

no_events!(ReaderApp, wl_data_offer::WlDataOffer, wl_data_offer::Event);

struct ReaderSession {
    app: ReaderApp,
    eq: EventQueue<ReaderApp>,
    _conn: Connection,
}

impl ReaderSession {
    /// Connect, bind the data-device stack (and read the reply —
    /// the compositor's announcement of the current selection is
    /// triggered by `get_data_device`, so a flush-without-read would
    /// only deliver it later).
    fn new(public_path: &Path) -> Self {
        let read_fd = rustix::fs::memfd_create("apse-chain-read", rustix::fs::MemfdFlags::empty())
            .expect("memfd for the read");
        let stream = UnixStream::connect(public_path).expect("connect the public socket");
        let conn = Connection::from_socket(stream).expect("wayland connection");
        let mut app = ReaderApp {
            globals: Vec::new(),
            read_fd,
            read_issued: Arc::new(AtomicBool::new(false)),
            device: None,
        };
        let mut eq = conn.new_event_queue::<ReaderApp>();
        let qh = eq.handle();
        let display = conn.display();
        let registry = display.get_registry(&qh, ());
        eq.roundtrip(&mut app).expect("registry roundtrip");

        let ddm_name = app
            .globals
            .iter()
            .find(|(_, iface, _)| iface == "wl_data_device_manager")
            .expect("no wl_data_device_manager global")
            .0;
        let seat_name = app
            .globals
            .iter()
            .find(|(_, iface, _)| iface == "wl_seat")
            .expect("no wl_seat global")
            .0;
        let ddm = registry.bind::<wl_data_device_manager::WlDataDeviceManager, (), ReaderApp>(
            ddm_name,
            3,
            &qh,
            (),
        );
        let seat = registry.bind::<wl_seat::WlSeat, (), ReaderApp>(seat_name, 10, &qh, ());
        let device = ddm.get_data_device(&seat, &qh, ());
        app.device = Some(device);
        // One round trip: flush the binds *and* read the reply (the
        // selection announcement for a late-binding client).
        eq.roundtrip(&mut app).expect("bind roundtrip");
        Self {
            app,
            eq,
            _conn: conn,
        }
    }

    /// Pump until the read settled and the relay's size probes have
    /// had their settle window; returns the memfd's contents.
    ///
    /// Both queues are pumped every tick. The reader's pump is flush +
    /// non-blocking dispatch on a poll tick (the shape the fake
    /// compositor's loop uses): a blocking read would park forever
    /// once the selection echo is handled — the compositor sends
    /// nothing more to a client that never reads again. The source's
    /// queue is pumped *blocking* on its own connection: the read's
    /// data is served out of band — the compositor's `send` event
    /// lands on the source app, whose handler writes it into the
    /// requester's memfd — and `dispatch_pending` alone would never
    /// read the source's socket (the reader's tick only polls the
    /// reader's fd). On the drop path nothing ever arrives, so the
    /// exit is: the read was issued, a generous grace window passed,
    /// and the memfd is still empty (the caller asserts on that).
    fn pump_read(&mut self, src: &mut SourceSession, secs: u64) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let issued_at = loop {
            self.eq.flush().expect("flush");
            self.eq.dispatch_pending(&mut self.app).expect("dispatch");
            // The source's socket: the serve event (and its fd) is
            // read here and dispatched — the reader's own tick only
            // polls the reader's fd.
            src.read_events();
            if self.app.read_issued.load(Ordering::SeqCst) {
                break Instant::now();
            }
            assert!(
                Instant::now() < deadline,
                "the read never arrived (no selection echo)"
            );
            self.tick();
        };
        // The served read's data can take a moment (the relay's
        // probes tick at 250 ms); the drop path never produces it.
        let grace = Duration::from_secs(6);
        while Instant::now() - issued_at < grace {
            self.eq.flush().expect("flush");
            self.eq.dispatch_pending(&mut self.app).expect("dispatch");
            src.read_events();
            self.tick();
        }
        // The settle window: the relay's size probes measure the fd
        // as it fills; a dropped read never fills it, and the window
        // is what lets the audit's `payload_bytes` settle either way.
        // Instead of a blind 800 ms sleep, wait for the memfd's size
        // to stop changing (the actual settle condition — quality-
        // sweep-2026-12-b.md #24): the success path settles in one
        // or two probe ticks; the drop path never fills it, so the
        // size stays 0 and the wait ends at the first stable sample.
        let mut last_size = 0u64;
        let settle_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let size = rustix::fs::fstat(&self.app.read_fd)
                .map(|st| st.st_size as u64)
                .unwrap_or(0);
            if size == last_size && size > 0 {
                break; // settled (the success path)
            }
            if Instant::now() >= settle_deadline {
                break; // the drop path (or a pathological writer): give up
            }
            last_size = size;
            self.tick();
        }
        let dup = rustix::io::dup(&self.app.read_fd).expect("dup the read fd");
        let mut f = std::fs::File::from(dup);
        f.seek(SeekFrom::Start(0)).expect("seek the memfd");
        let mut data = Vec::new();
        f.read_to_end(&mut data).expect("read the memfd");
        data
    }

    /// One non-blocking tick on this session's connection.
    fn tick(&self) {
        let fd = self._conn.as_fd();
        let mut one = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        let ts = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 5_000_000,
        };
        let _ = rustix::event::poll(&mut one, Some(&ts));
    }
}

// ------------------------------------------------------------------------
// The host side: `--out` release and `--in` arm
// ------------------------------------------------------------------------

/// The `apse arm --out` equivalent: the one-byte-poke release on the
/// source relay's per-instance arm socket.
fn host_release(arm_path: &Path, app: &str, instance: &str) -> apse::protocol::ArmReleaseAck {
    let mut stream = UnixStream::connect(arm_path).expect("connect the arm socket");
    let _ = stream.set_read_timeout(Some(apse::protocol::DECIDER_READ_TIMEOUT));
    let req = apse::protocol::ArmRelease {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_RELEASE_KIND.to_string(),
        app: app.to_string(),
        instance: instance.to_string(),
        selection: Some("clipboard".to_string()),
    };
    let line = apse::protocol::encode(&req).expect("encode the release request");
    stream
        .write_all(line.as_bytes())
        .expect("send the release request");
    let mut ack_line = String::new();
    apse::protocol::read_line(&mut stream, &mut ack_line).expect("read the release ack");
    apse::protocol::decode_arm_release_ack(&ack_line).expect("decode the release ack")
}

/// The `apse arm --in` equivalent: the one-shot `clipboard-arm` on
/// the broker socket, keyed to the destination instance.
fn host_arm(broker_path: &Path, app: &str, instance: &str) -> apse::protocol::ArmAck {
    wait_until(|| broker_path.exists(), 10);
    let mut stream = UnixStream::connect(broker_path).expect("connect the broker socket");
    let _ = stream.set_read_timeout(Some(apse::protocol::DECIDER_READ_TIMEOUT));
    let req = apse::protocol::ClipboardArm {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_KIND.to_string(),
        app: app.to_string(),
        instance: instance.to_string(),
        selection: Some("clipboard".to_string()),
        mime: None,
        ttl_ms: None,
    };
    let line = apse::protocol::encode(&req).expect("encode the arm request");
    stream
        .write_all(line.as_bytes())
        .expect("send the arm request");
    let mut ack_line = String::new();
    apse::protocol::read_line(&mut stream, &mut ack_line).expect("read the arm ack");
    apse::protocol::decode_arm_ack(&ack_line).expect("decode the arm ack")
}

// ------------------------------------------------------------------------
// The broker stand-in: the real `BrokerCore`, the daemon's arm
// semantics; asks are answered through the same consume path the
// daemon uses.
// ------------------------------------------------------------------------

fn spawn_chain_broker(broker_path: PathBuf, stop: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::Builder::new()
        .name("chain-broker".into())
        .spawn(move || {
            let listener = apse::broker::bind_listener(&broker_path).unwrap();
            let core = apse::broker::BrokerCore::new();
            // The listener is blocking (the daemon's shape): poll
            // it with a timeout so the stop flag is honored — the
            // test's join must end the loop, not hang on an accept.
            loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let mut set = [rustix::event::PollFd::new(
                    &listener,
                    rustix::event::PollFlags::IN,
                )];
                let ts = rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 50_000_000,
                };
                match rustix::event::poll(&mut set, Some(&ts)) {
                    Ok(0) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("broker poll: {e}"),
                    Ok(_) => {}
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut line = String::new();
                if apse::protocol::read_line(&mut stream, &mut line).is_err() {
                    continue;
                }

                // The arm request (the host's `--in`) is served by
                // the real core; a `clipboard-read` ask is answered
                // through the core's consume path (allow with
                // `via=armed` when a token matches, deny otherwise —
                // exactly the daemon's armed semantics).
                if line.contains(apse::protocol::ARM_KIND) {
                    let arm_req = apse::protocol::decode_arm_request(line.trim())
                        .expect("decode the arm request");
                    let ack = core.arm(&arm_req);
                    let out = apse::protocol::encode(&ack).unwrap();
                    let _ = stream.write_all(out.as_bytes());
                    continue;
                }
                let req =
                    apse::protocol::decode_request(line.trim()).expect("decode the read request");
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
                let out = apse::protocol::encode(&decision).unwrap();
                let _ = stream.write_all(out.as_bytes());
            }
        })
        .unwrap()
}

// ------------------------------------------------------------------------
// The test
// ------------------------------------------------------------------------

#[test]
fn gate_two_sandboxed_instances_full_chain() {
    let _ = env_logger::Builder::new()
        .filter_level(::log::LevelFilter::Info)
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let tagged_path = dir.path().join("wl-tagged");
    let src_public = dir.path().join("src-public");
    let dst_public = dir.path().join("dst-public");
    let third_public = dir.path().join("third-public");
    let src_arm = dir.path().join("apse").join("arm-srcapp-src");
    let third_arm = dir.path().join("apse").join("arm-thirdapp-third");
    std::fs::create_dir_all(dir.path().join("apse")).unwrap();
    let broker_path = dir.path().join("apse-broker");

    // The audit sinks: one per relay identity.
    let src_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dst_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let third_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // The compositor's served-read log and the reader-tag side
    // channel.
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let next_reader: Arc<Mutex<Option<String>>> = Arc::default();
    let comp_ready = Arc::new(AtomicBool::new(false));
    let comp_stop = Arc::new(AtomicBool::new(false));
    let live: Arc<AtomicUsize> = Arc::default();

    let comp = {
        let (tagged_path, ready, stop, live, received, next_reader) = (
            tagged_path.clone(),
            comp_ready.clone(),
            comp_stop.clone(),
            live.clone(),
            received.clone(),
            next_reader.clone(),
        );
        thread::Builder::new()
            .name("chain-compositor".into())
            .spawn(move || {
                run_chain_compositor(
                    tagged_path,
                    ready,
                    stop,
                    live,
                    ChainSrv {
                        received,
                        next_reader,
                        clients: Mutex::new(HashMap::new()),
                        current_source: None,
                    },
                )
            })
            .unwrap()
    };
    wait_until(|| comp_ready.load(Ordering::SeqCst), 10);

    // The broker stand-in (one real `BrokerCore`, asked by both the
    // destination and the third relay).
    let broker_stop = Arc::new(AtomicBool::new(false));
    let broker = spawn_chain_broker(broker_path.clone(), broker_stop.clone());

    // The three gate relays: the source (with its arm socket), the
    // destination (with the broker wired in), and a third instance
    // (broker wired in, no arm — its read must be asked and denied).
    let _src_relay = spawn_chain_relay(
        src_public.clone(),
        Some(src_arm.clone()),
        tagged_path.clone(),
        apse::proxy::AuditConfig::with_sink(
            "srcapp".into(),
            "src".into(),
            Arc::new(CaptureSink {
                lines: src_lines.clone(),
            }),
        ),
        None,
    );
    let _dst_relay = spawn_chain_relay(
        dst_public.clone(),
        None,
        tagged_path.clone(),
        apse::proxy::AuditConfig::with_sink(
            "dstapp".into(),
            "dst".into(),
            Arc::new(CaptureSink {
                lines: dst_lines.clone(),
            }),
        ),
        Some(apse::proxy::BrokerConfig {
            socket: broker_path.clone(),
            app: "dstapp".into(),
            instance: "dst".into(),
            timeout: Duration::from_secs(10),
            window: Duration::from_millis(1500),
            notify_copy_out: false,
        }),
    );
    let _third_relay = spawn_chain_relay(
        third_public.clone(),
        Some(third_arm.clone()),
        tagged_path.clone(),
        apse::proxy::AuditConfig::with_sink(
            "thirdapp".into(),
            "third".into(),
            Arc::new(CaptureSink {
                lines: third_lines.clone(),
            }),
        ),
        Some(apse::proxy::BrokerConfig {
            socket: broker_path.clone(),
            app: "thirdapp".into(),
            instance: "third".into(),
            timeout: Duration::from_secs(10),
            window: Duration::from_millis(1500),
            notify_copy_out: false,
        }),
    );

    // ---- 1. the source copies; its relay holds the set. ----
    let served = Arc::new(AtomicBool::new(false));
    let mut src = SourceSession::new(&src_public, served.clone());

    wait_until(
        || {
            src_lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("gate=held"))
        },
        10,
    );
    // The hold stands: the compositor never saw the set.
    assert!(
        received.lock().unwrap().is_empty(),
        "the held set must never reach the compositor"
    );

    // ---- 2. the host releases it (--out) and arms the
    // destination (--in). ----
    let ack = host_release(&src_arm, "srcapp", "src");
    assert!(ack.released, "the held write must be released");
    assert_eq!(ack.selection.as_deref(), Some("clipboard"));
    let arm_ack = host_arm(&broker_path, "dstapp", "dst");
    assert!(arm_ack.one_shot, "arms are one-shot");

    // ---- 3. the destination receives: the echo of the released
    // selection reaches it (the compositor announces the current
    // selection to it); the arm covers its read. ----
    let mut dst = ReaderSession::new(&dst_public);
    *next_reader.lock().unwrap() = Some("dst".to_string());
    let data = dst.pump_read(&mut src, 15);
    assert_eq!(
        data, CHAIN_DATA,
        "the destination must end up with the released copy"
    );
    // The serve reached the source app (it wrote the payload into
    // the destination's memfd out of band).
    assert!(
        src.app.served.load(Ordering::SeqCst),
        "the source's serve handler must have run"
    );

    // ---- 4. a third instance (no arm) reads the same selection:
    // its gate asks the broker, which denies (fail-closed). ----
    let mut third = ReaderSession::new(&third_public);
    *next_reader.lock().unwrap() = Some("third".to_string());
    let third_data = third.pump_read(&mut src, 15);
    assert!(
        third_data.is_empty(),
        "the un-armed third instance's read must stay empty"
    );

    // The audit records: held → released on the source; armed read
    // on the destination; dropped read on the third. The source
    // relay's last record (the serve, with the settled payload size)
    // lags the transfer by the probe ticks — wait for it instead of
    // racing the assertion (quality-sweep-2026-12-b.md #24).
    wait_for_lines(&src_lines, 3, 10);
    let src_audit = src_lines.lock().unwrap().clone();
    assert_eq!(
        src_audit,
        vec![
            "app=srcapp instance=src selection=clipboard action=set origin=own gate=held",
            "app=srcapp instance=src selection=clipboard action=set origin=own gate=released",
            // The serve behind the destination's read: the relay
            // audits it (the copy-out byte flow behind the released
            // set), with the settled payload size.
            "app=srcapp instance=src selection=clipboard action=serve origin=own mime=text/plain fd_kind=memfd payload_bytes=16",
        ],
        "the source relay holds once, releases once, and serves once"
    );
    let dst_audit = dst_lines.lock().unwrap().clone();
    assert!(
        dst_audit
            .iter()
            .any(|l| l.contains("action=read") && l.contains("gate=armed")),
        "the destination's read must be audited as armed: {dst_audit:?}"
    );
    let third_audit = third_lines.lock().unwrap().clone();
    assert!(
        third_audit
            .iter()
            .any(|l| l.contains("action=read") && l.contains("gate=dropped")),
        "the third instance's read must be audited as dropped: {third_audit:?}"
    );

    // The served-read log: the destination's read was served (the
    // source's data); the third's was consumed by its own gate.
    assert_eq!(
        *received.lock().unwrap(),
        vec![("dst".to_string(), "text/plain".to_string())],
        "only the armed destination's read reached the compositor"
    );

    // Teardown: the sessions drop (their connections close), the
    // relays and the compositor wind down, then the broker (its
    // accept loop ends on the listener's EOF — which only happens
    // when its socket's last listener drops, i.e. with the relays).
    drop(third);
    drop(dst);
    drop(src);
    wait_until(|| live.load(Ordering::SeqCst) == 0, 10);
    comp_stop.store(true, Ordering::SeqCst);
    broker_stop.store(true, Ordering::SeqCst);
    drop(_src_relay);
    drop(_dst_relay);
    drop(_third_relay);
    let _ = comp.join();
    let _ = broker.join();
}

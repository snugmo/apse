//! The transparent Wayland proxy (`--proxy`): a per-connection relay between
//! the app's socket and the compositor.
//!
//! ## Topology
//!
//! Two listening sockets. The **public** one (`--listen`) is what the app
//! connects to as `WAYLAND_DISPLAY`; it carries no security context and only
//! this process accepts on it. The **tagged** one (`--tagged-socket`) is bound
//! by the proxy and handed to the compositor as a
//! `wp_security_context_manager_v1` listener (the tagging itself lives in
//! [`crate::wayland::context`]); the proxy never accepts on it. For each app
//! connection the relay dials the tagged path, and the compositor — which
//! holds the listener — accepts the other end and stamps it with the security
//! context (engine/app/instance).
//!
//! The relay is a raw, bidirectional pass-through: object IDs go through
//! unchanged (it allocates none) and fd arguments are forwarded out-of-band
//! (SCM_RIGHTS) in signature order. Each connection keeps
//! [`objects::ObjectTables`] bookkeeping so every message can be parsed —
//! that parseability is what the interceptors below build on. The relay is
//! convention-agnostic: a connection's first (display-addressed) message pins
//! which object-ID layout its peers use (C libwayland vs Rust wayland-backend),
//! and two ends that disagree fail closed (see [`objects`]).
//!
//! ## What it intercepts
//!
//! * **Global allowlist** ([`policy`]): with an active policy, `wl_registry`
//!   globals outside the list are hidden and a `bind` of a name the client was
//!   never shown is a synthetic `invalid_object` that tears the connection
//!   down; with the default policy the relay is pure pass-through.
//! * **Selection receive-gate** ([`clipboard`]): with the `deny` policy it
//!   gates `receive` on both selection protocols, relaying only reads of data
//!   the app set itself, and (with a broker) asks the user before dropping a
//!   read of host data. `deny` is the CLI default since S6 (the relay itself
//!   is policy-agnostic — the caller chooses), and the proxy defaults its
//!   broker socket to `$XDG_RUNTIME_DIR/apse-broker`.
//! * **Copy-out gate** (6.5.9, `--copy-out-gate`): holds the app's
//!   `set_selection` per selection and releases it on demand through the
//!   per-instance arm socket.
//! * **Selection audit** ([`audit`]): every selection event becomes one
//!   size-only record on the `audit` log target.
//!
//! The *why* behind these — the threat model, the consent and copy-out flows,
//! and the phase history — lives in `README.md` (The transparent relay, The
//! prompt broker and the decider, Threat model) and the decision log in
//! `PLAN.md`; keep this module doc a map, not a re-statement of them.
//!
//! ## Invariants
//!
//! * **Fail-closed.** Any error — a parse error, a protocol violation the
//!   bookkeeping detects (a message on an unknown object, an ID-range
//!   violation, reuse of a live ID, a `bind` of an interface the relay cannot
//!   parse), a partial send, or any I/O error — drops both ends of the
//!   affected connection (the peers see a clean EOF); a clean EOF (the app
//!   quit, or the compositor closed the tagged end) is the normal teardown.
//! * A `receive` whose fd is not an in-memory channel (memfd/pipe/socket) is a
//!   fatal protocol error: a compositor does not inspect the fd it is handed,
//!   so without the check an app could direct selection data to a path in its
//!   mount space.
//! * One OS thread per app connection; the main thread runs the accept loop
//!   on a signalfd (production) or a stop flag (tests).

pub mod audit;
pub mod broker;
pub mod clipboard;
pub(crate) mod copy_out_gate;
pub mod interfaces;
pub mod objects;
pub mod policy;
pub mod signals;
pub mod wire;

/// `wayland-scanner` tables for the vendored wlroots protocol XMLs
/// (`protocols/`); only the crate-internal `__interfaces` module is
/// consumed (by [`interfaces`]).
mod wlr_tables;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::atomic::{AtomicBool, Ordering};

use log::{debug, info, warn};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, send, sendmsg,
};
use std::ffi::CString;
use std::time::{Duration, Instant};

use wayland_backend::protocol::{Argument, ArgumentType, Interface, Message, MessageDesc};
use wayland_client::protocol::__interfaces::WL_DISPLAY_INTERFACE;

pub use self::audit::{AuditConfig, AuditRecord, AuditSink, JournalAuditSink, format_audit};
use self::broker::AskOutcome;
pub use self::broker::BrokerConfig;
pub use self::clipboard::{ClipboardGate, ClipboardPolicy};
use self::clipboard::{FdKind, SelectionWrite, fd_class};
use self::copy_out_gate::{
    CopyOutGate, HeldWrite, POKE_CLIPBOARD, POKE_PRIMARY, REPLY_NONE, REPLY_RELEASED,
    fire_copy_out_notification, gate_socketpair,
};
use self::objects::{BookkeepingError, Dir, ObjectState, ObjectTables};
pub use self::policy::Policy;
use self::signals::handle_signal;
pub use self::signals::{LoopEnd, SignalAction, interpret_signal, re_exec, run_signal_loop};

/// Max number of fds accepted in a single `recvmsg` (a Wayland message
/// carries a handful; 28 matches wayland-backend's socket).
const MAX_FDS: usize = 28;
/// Receive chunk size. Wayland messages may in principle be arbitrarily
/// large (str/array arguments); the per-direction reassembly buffer
/// handles whatever exceeds a chunk.
const READ_SIZE: usize = 4096;
/// Cap on fds received but not yet consumed by a parsed message
/// (quality-sweep-B #12). A well-behaved peer consumes every fd it
/// sends within a few messages, so the queue never approaches this;
/// a malicious one can drive the proxy process into `EMFILE` with
/// unconsumed `SCM_RIGHTS` fds otherwise. Exceeding the cap fails
/// the relay closed (the fds are dropped as the queue is cleared).
const MAX_QUEUED_FDS: usize = 256;

// ------------------------------------------------------------------------
// Socket I/O
// ------------------------------------------------------------------------

/// A connected Wayland socket with fd-passing I/O.
///
/// The proxy belongs to neither protocol side, so it cannot use
/// wayland-backend's client or server `Socket`; this mirrors the calls
/// wayland-backend's `rs/socket.rs` makes (rustix on both sides) on
/// top of the standalone codec in [`crate::proxy::wire`].
struct ProxySocket {
    fd: OwnedFd,
}

impl ProxySocket {
    fn new(stream: UnixStream) -> Self {
        // The stable `From<UnixStream>` moves the fd over — no
        // `from_raw_fd` (and no `unsafe`) needed.
        let fd = OwnedFd::from(stream);
        // Protocol sockets must not leak into child processes.
        if let Err(e) = rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC) {
            warn!("could not set CLOEXEC on the protocol socket: {e}");
        }
        Self { fd }
    }

    /// Send one complete Wayland message.
    ///
    /// Returns the number of bytes written; the caller must treat
    /// `n < bytes.len()` as fatal: a partial send cannot be retried
    /// (its fds were already handed to the kernel, and re-sending
    /// would deliver them twice). In practice it only occurs on a
    /// full send buffer — the release path can carry an arbitrary
    /// held payload, so a partial write is a real possibility.
    fn send(&self, bytes: &[u8], fds: &[OwnedFd]) -> io::Result<usize> {
        let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
        if fds.is_empty() {
            return send(self.fd.as_fd(), bytes, flags).map_err(Into::into);
        }
        let iov = [IoSlice::new(bytes)];
        let mut cmsg_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(fds.len()))];
        let mut cmsg_buffer = SendAncillaryBuffer::new(&mut cmsg_space);
        let borrowed: Vec<BorrowedFd> = fds.iter().map(|f| f.as_fd()).collect();
        cmsg_buffer.push(SendAncillaryMessage::ScmRights(&borrowed));
        // `send`/`sendmsg` return a rustix `Errno`, not `io::Error`; convert.
        sendmsg(self.fd.as_fd(), &iov, &mut cmsg_buffer, flags).map_err(Into::into)
    }

    /// Returns 0 on clean EOF.
    fn recv(&self, buf: &mut [u8], fds: &mut VecDeque<OwnedFd>) -> io::Result<usize> {
        let flags = RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC;
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut cmsg_buffer = RecvAncillaryBuffer::new(&mut cmsg_space);
        let mut iov = [IoSliceMut::new(buf)];
        let msg = recvmsg(self.fd.as_fd(), &mut iov, &mut cmsg_buffer, flags)?;
        // A truncated ancillary message means the kernel dropped an fd
        // the message stream expects — typically a SELinux
        // file-receive denial (`security_file_receive`), which is
        // otherwise silent data loss (the bytes arrive intact, the
        // missing fd surfaces one parse later). Fail at the point of
        // loss, with the actual cause.
        if msg.flags.intersects(ReturnFlags::CTRUNC) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "a received file descriptor was dropped by the kernel \
                 (MSG_CTRUNC) — usually a SELinux file-receive denial \
                 against this process; the message stream is corrupt",
            ));
        }
        for cmsg in cmsg_buffer.drain() {
            if let RecvAncillaryMessage::ScmRights(iter) = cmsg {
                // `CMSG_CLOEXEC` fds arrive exactly once and are exclusively
                // ours from here on; rustix hands them back as `OwnedFd`.
                fds.extend(iter);
            }
        }
        Ok(msg.bytes)
    }
}

// ------------------------------------------------------------------------
// Relay
// ------------------------------------------------------------------------

/// The three outcomes of looking for one message's length at the head
/// of a reassembly buffer.
#[derive(Debug, PartialEq, Eq)]
enum MessageState {
    /// The header is complete and the declared length is valid.
    Complete(usize),
    /// Fewer than [`wire::HEADER_SIZE`] bytes: more of the message is
    /// still in flight.
    Incomplete,
    /// The header is complete but the declared length is shorter than
    /// a header — a malformed message that can never assemble. The
    /// relay fails closed on it; buffering it would only grow the
    /// buffer unboundedly.
    Malformed,
}

/// Classify the message at the head of `buf` by its declared length.
///
/// [`wire::message_len`] returns `None` both for an incomplete header
/// and for a declared length below [`wire::HEADER_SIZE`]; conflating
/// the two lets a client grow the buffer forever, so the pump treats
/// the malformed case as a protocol error.
fn classify_message_len(buf: &[u8]) -> MessageState {
    match wire::message_len(buf) {
        Some(len) => MessageState::Complete(len),
        None if buf.len() < wire::HEADER_SIZE => MessageState::Incomplete,
        None => MessageState::Malformed,
    }
}

/// How a relay ends. Everything here results in both ends being
/// dropped (a clean EOF is the ordinary end of a connection; the rest
/// are fail-closed).
#[derive(Debug)]
pub enum RelayEnd {
    /// The peer closed the connection cleanly (the app quit, or the
    /// compositor closed the tagged connection).
    Eof,
    Io(io::Error),
    /// A protocol violation (parse/bookkeeping failure, partial send).
    Protocol(String),
}

/// What the interceptors (global allowlist, clipboard gate) do with
/// one parsed message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ForwardAction {
    /// The default action.
    Forward,
    /// Consume the message silently (a hidden global, or the matching
    /// `global_remove` of one); the client never sees it.
    Drop,
}

/// The per-connection global-allowlist interceptor state: the shared
/// policy plus the set of globals the proxy has shown vs. hidden to
/// this client (Phase 2).
struct GlobalInterceptor {
    /// The allowlist policy (shared, immutable across relays).
    policy: Arc<Policy>,
    /// Globals the compositor has announced that the proxy has *shown*
    /// to the client (allowlisted). A `bind` of one of these is
    /// forwarded; of anything else it is rejected.
    shown: HashSet<u32>,
    /// Globals the compositor has announced that the proxy has *hidden*
    /// from the client (not allowlisted). Tracked so the matching
    /// `global_remove` can be dropped (the client never saw it).
    hidden: HashSet<u32>,
    /// Globals that were shown but whose `global_remove` already
    /// arrived (quality-sweep-B #13): the client may still have a
    /// `bind` in flight for one — the race window between the
    /// compositor removing the global and the client processing the
    /// removal. A `bind` of one of these is forwarded (libwayland
    /// makes the bind fail harmlessly on the compositor side), not
    /// rejected with a fatal injected error.
    removed_but_shown: HashSet<u32>,
}

/// How often a pending size probe is re-measured (and the relay's
/// poll tick while one is pending): long enough that a settled size
/// is caught in one or two ticks, short enough that the record
/// lags the transfer by well under a second.
const PROBE_TICK: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 250_000_000,
};
/// A probe is resolved (its record emitted) after this long even if
/// the size never settles (the writer wrote nothing, or is pathologically
/// slow): the record carries whatever was measured (0 if nothing).
const PROBE_DEADLINE: Duration = Duration::from_secs(5);
/// Consecutive measurements at the same non-zero size before the
/// size is considered settled.
const PROBE_STABLE: u32 = 2;

/// The map the copy-out gate shares between the event loop and the
/// relays (Phase 6.5.9): a selection name (`"clipboard"` or
/// `"primary"`) to the *other* end of the release socketpair of the
/// relay that currently holds that selection. The event loop looks up
/// the entry when an `apse arm --out` arrives (it pokes that end), and
/// the relay keeps it current: a new hold (or replace) for a selection
/// re-points the entry at this relay's end, and a cleared slot
/// (release, expiry, or the app's destroy) removes it. One relay
/// holds at most one write per selection, and the arm is per-instance
/// (not per-connection), so a later relay holding the same selection
/// replaces the entry — an `arm --out` releases the most recent hold.
pub type ReleaseMap = Arc<Mutex<HashMap<&'static str, Arc<OwnedFd>>>>;

/// Lock the release map, recovering from a poisoned lock (decision #55).
///
/// The map is a routing table (selection → the holding relay's poke
/// end), not an invariant: a stale or missing entry is already handled
/// end to end — the poke finds no live holder, the arm reply is
/// `released: false`, and the caller (`apse arm --out`) re-copies and
/// re-arms. Only a relay thread that already panicked on one of its own
/// guarded invariants can poison this lock, and losing the whole proxy's
/// event loop to that is strictly worse than serving from the table as
/// it stands.
fn lock_release_map(map: &ReleaseMap) -> MutexGuard<'_, HashMap<&'static str, Arc<OwnedFd>>> {
    map.lock().unwrap_or_else(|e| {
        warn!(
            "release map lock poisoned by a panicking relay thread; \
             recovering (decision #55) — a stale entry only costs a failed poke"
        );
        e.into_inner()
    })
}

/// A pending payload-size measurement (Phase 9): a retained duplicate
/// of an fd that will carry selection payload across this
/// connection.
///
/// The writer fills the fd *after* the message, out of band, so the
/// relay re-measures it (`fstat`, never a read: the audit must not
/// touch the data) until it settles. A pipe/socket is not measurable
/// (the probe resolves at once); a writer that never writes leaves 0.
struct SizeProbe {
    fd: OwnedFd,
    /// Whether the size is measurable at all (a memfd: yes).
    measurable: bool,
    /// The audit fields captured at the decision point; the
    /// `payload_bytes` is filled in as the probe settles.
    record: AuditRecord,
    last_size: u64,
    /// Consecutive measurements at the current non-zero size.
    stable: u32,
    deadline: Instant,
}

impl SizeProbe {
    /// Retain a duplicate of `fd` and start measuring it. The first
    /// measurement is taken now (the writer may have already written
    /// some); the relay re-measures on every tick until it settles.
    /// A `dup` failure is surfaced to the caller, which then emits
    /// the record without a size (the audit must never break the
    /// relay over a measurement).
    fn new(fd: &OwnedFd, record: AuditRecord) -> io::Result<Self> {
        let probe_fd = fd.try_clone()?;
        let measurable = matches!(fd_class(fd), Some(FdKind::Memfd));
        let last_size = if measurable {
            rustix::fs::fstat(&probe_fd)
                .map(|st| st.st_size as u64)
                .unwrap_or(0)
        } else {
            0
        };
        Ok(Self {
            fd: probe_fd,
            measurable,
            record,
            last_size,
            stable: 0,
            deadline: Instant::now() + PROBE_DEADLINE,
        })
    }
}

/// One app connection and its tagged upstream, relayed bidirectionally
/// on the calling thread.
struct Relay {
    /// The app end: a plain connection accepted on the public socket.
    down: ProxySocket,
    /// The compositor end: a connection to the tagged listener, stamped
    /// with the security context.
    up: ProxySocket,
    /// Bytes from each peer, not yet part of a complete message.
    down_buf: Vec<u8>,
    up_buf: Vec<u8>,
    /// Fds received from each peer, in message order, not yet consumed
    /// by a parsed message.
    down_fds: VecDeque<OwnedFd>,
    up_fds: VecDeque<OwnedFd>,
    tables: ObjectTables,
    g: GlobalInterceptor,
    /// The clipboard receive-gate (Phase 3): origin state the proxy
    /// infers from the protocol traffic, deciding `wl_data_offer.
    /// receive` requests.
    clipboard: ClipboardGate,
    /// The audit identity and sink (Phase 9): every selection event
    /// the relay observes becomes one record under the `audit` target
    /// (the host journal in deployment).
    audit: AuditConfig,
    /// Pending payload-size probes (Phase 9): retained duplicates of
    /// fds that will carry selection payload, measured as they settle.
    probes: Vec<SizeProbe>,
    /// The optional prompt broker (Phase 4): consulted before a
    /// dropped foreign read is consumed; an approved answer unlocks
    /// the gate for its intent window.
    broker: Option<BrokerConfig>,
    /// The copy-out gate (Phase 6.5.9, `--copy-out-gate`): holds the
    /// app's `set_selection` writes per selection until released or
    /// expired. `None` in pass-through mode.
    gate: Option<CopyOutGate>,
    /// The event loop's release map (Phase 6.5.9): this relay keeps
    /// the entry for a selection it holds pointed at its release
    /// socketpair end (held on the gate), so the event loop can poke
    /// it on an `apse arm --out`.
    release_map: Option<ReleaseMap>,
}

/// One parsed message as the per-message helpers see it: the
/// message-scoped data (direction, sender, descriptor, parsed args,
/// raw bytes) gathered into a single value. References only, never
/// owns: nothing here borrows the [`Relay`], so [`RelayContext`]'s
/// disjoint-borrow property is unchanged.
struct ParsedMessage<'a> {
    /// Which way the message travels (app → proxy → compositor, or
    /// the reverse).
    dir: Dir,
    /// The interface the message was sent on (a `&'static` table
    /// entry — `sender_interface` resolves against the shared
    /// protocol tables).
    sender: &'static Interface,
    /// The request/event descriptor the opcode names (also
    /// `&'static` — `match_desc` reads the same shared tables).
    desc: &'static MessageDesc,
    /// The parsed arguments (borrowed from the parse in `forward`).
    msg: &'a Message<u32, OwnedFd>,
    /// The original wire bytes (borrowed from `forward`'s parameter;
    /// a held write stores a copy, a forwarded message sends these).
    raw: &'a [u8],
}

/// The per-message view of a relay's shared state, borrowed from the
/// owning [`Relay`].
///
/// Each field borrows a *different* field of the [`Relay`] (disjoint
/// mutability), so a method on the context may borrow any single
/// field's referent at a time.
struct RelayContext<'a> {
    /// The per-connection object bookkeeping: the parse target for
    /// each message, the `sender_interface`/`apply` state, and the
    /// display id used to address injected `wl_display.error` events.
    tables: &'a mut ObjectTables,
    /// The global-allowlist interceptor (Phase 2): the shown/hidden
    /// global state `wl_registry` traffic mutates.
    globals: &'a mut GlobalInterceptor,
    /// The clipboard receive-gate (Phase 3/5): origin state inferred
    /// from the data_device/offer traffic; decides the `receive`
    /// requests and the held/cancelled write state.
    clipboard: &'a mut ClipboardGate,
    /// The optional prompt broker (Phase 4): consulted before a
    /// dropped foreign read is consumed; an approved answer unlocks
    /// the gate for its intent window.
    broker: Option<&'a BrokerConfig>,
    /// The audit identity and sink (Phase 9): every selection event
    /// the relay observes becomes one record under the `audit` target
    /// (the host journal in deployment).
    audit: &'a AuditConfig,
    /// Pending payload-size probes (Phase 9): retained duplicates of
    /// fds that will carry selection payload, measured as they settle.
    probes: &'a mut Vec<SizeProbe>,
    /// The copy-out gate (Phase 6.5.9, `--copy-out-gate`): holds the
    /// app's `set_selection` writes per selection until released or
    /// expired. `None` in pass-through mode.
    gate: Option<&'a mut CopyOutGate>,
    /// The event loop's release map (Phase 6.5.9): this relay keeps
    /// the entry for a selection it holds pointed at its release
    /// socketpair end (held on the gate), so the event loop can poke
    /// it on an `apse arm --out`.
    release_map: Option<&'a ReleaseMap>,
}

/// The proxy process's shared configuration: everything
/// [`event_loop`] and the relays it spawns are built from.
///
/// The event loop borrows it; each accepted connection gets a
/// clone for its relay thread (`spawn_relay`), which hands it
/// (moved) to `Relay::new`. The per-connection clone is cheap.
#[derive(Clone)]
pub struct RelayConfig {
    /// The tagged listener's path: each relay's upstream
    /// (compositor-stamped) connection connects here.
    pub tagged_path: PathBuf,
    /// The global allowlist (Phase 2): an `Arc` so the loop and
    /// every relay thread share one clone by refcount.
    pub policy: Arc<Policy>,
    /// The clipboard receive-gate policy (Phase 3/5).
    pub clipboard: ClipboardPolicy,
    /// The audit identity and sink (Phase 9): every selection event
    /// the relay observes becomes one record under the `audit` target
    /// (the host journal in deployment).
    pub audit: AuditConfig,
    /// The optional prompt broker (Phase 4): consulted before a
    /// dropped foreign read is consumed; an approved answer unlocks
    /// the gate for its intent window.
    pub broker: Option<BrokerConfig>,
    /// The copy-out gate (Phase 6.5.9, `--copy-out-gate`): when on,
    /// every relay gets a gate and a per-relay release socketpair
    /// (`false` in pass-through mode).
    pub copy_out_gate: bool,
    /// The release map (Phase 6.5.9): maps a held selection to the
    /// poke end of the relay that currently holds it, so an
    /// `apse arm --out` can release the matching hold. The caller
    /// creates it, one per proxy process.
    pub release_map: Option<ReleaseMap>,
}

/// The shared state the copy-out gate's hold lifecycle mutates
/// (Phase 9.4b): the gate itself, the clipboard gate (attribution
/// re-arm), the audit, the optional broker, the event loop's release
/// map, and this relay's release-socketpair end. [`Relay::run`] and
/// the unit tests build one from the same fields, so the hold trio's
/// two big methods (`expire_held`, `release_held`) can drive them
/// without a full `Relay`.
struct HeldCtx<'a> {
    /// The copy-out gate (Phase 6.5.9): holds the app's
    /// `set_selection` writes per selection until released or
    /// expired.
    gate: &'a mut CopyOutGate,
    /// The clipboard receive-gate (Phase 3/5): the attribution
    /// state a release re-arms.
    clipboard: &'a mut ClipboardGate,
    /// The audit identity and sink (Phase 9).
    audit: &'a AuditConfig,
    /// The optional prompt broker (Phase 4): the expiry's re-notify.
    broker: Option<&'a BrokerConfig>,
    /// The event loop's release map (Phase 6.5.9).
    release_map: Option<&'a ReleaseMap>,
    /// This relay's release-socketpair end (Phase 6.5.9): the
    /// identity the release-map entries are guarded on.
    release_write: &'a Arc<OwnedFd>,
    /// The connection's object tables (quality-sweep-B #11): the
    /// release re-check validates the held write's device object
    /// against them before forwarding.
    tables: &'a ObjectTables,
}

impl Relay {
    /// One connection's relay over its two sockets, configured by the
    /// shared [`RelayConfig`] (moved in; the spawned thread owns it)
    /// plus the per-connection copy-out gate (`None` in pass-through
    /// mode).
    fn new(down: UnixStream, up: UnixStream, cfg: RelayConfig, gate: Option<CopyOutGate>) -> Self {
        let RelayConfig {
            policy,
            clipboard,
            audit,
            broker,
            release_map,
            ..
        } = cfg;
        Self {
            down: ProxySocket::new(down),
            up: ProxySocket::new(up),
            down_buf: Vec::with_capacity(READ_SIZE),
            up_buf: Vec::with_capacity(READ_SIZE),
            down_fds: VecDeque::new(),
            up_fds: VecDeque::new(),
            tables: ObjectTables::new(),
            g: GlobalInterceptor {
                policy,
                shown: HashSet::new(),
                hidden: HashSet::new(),
                removed_but_shown: HashSet::new(),
            },
            clipboard: ClipboardGate::new(clipboard),
            audit,
            probes: Vec::new(),
            broker,
            gate,
            release_map,
        }
    }

    /// Run until the relay ends; the caller drops both sockets.
    fn run(&mut self) -> RelayEnd {
        let end = loop {
            let mut polls: Vec<PollFd> = Vec::with_capacity(3);
            polls.push(PollFd::new(&self.down.fd, PollFlags::IN));
            polls.push(PollFd::new(&self.up.fd, PollFlags::IN));
            let mut gate_sig = None;
            let mut tick_due = false;
            if let Some(g) = &self.gate {
                polls.push(PollFd::new(&g.signal, PollFlags::IN));
                gate_sig = Some(polls.len() - 1);
                // While a write is held the TTL clock must run even
                // on an otherwise quiet connection; an idle relay
                // with nothing held pays no tick cost.
                tick_due = g.has_pending();
            }
            // A tick also while a size probe is pending (Phase 9):
            // the writer fills the fd out of band, *after* the event,
            // so a fully blocked relay would never wake to measure
            // it.
            let timeout = if self.probes.is_empty() && !tick_due {
                None
            } else {
                Some(&PROBE_TICK)
            };
            match poll(&mut polls, timeout) {
                // `Ok(0)` is a tick (no fd ready): it falls straight
                // to the re-measure / expiry / release handling
                // below, which is all that happened.
                Ok(_) => {}
                // EINTR cannot happen here: this thread has the
                // signalfd-bound mask blocked (see [`spawn_relay`]).
                Err(Errno::INTR) => continue,
                // Any other poll error is terminal: break to the
                // teardown (which flushes any pending size probes).
                Err(e) => break RelayEnd::Io(e.into()),
            }
            let client_ready = polls[0]
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
            let server_ready = polls[1]
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
            let gate_ready = gate_sig
                .filter(|i| {
                    polls[*i]
                        .revents()
                        .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                })
                .is_some();
            // `polls` (which borrows the polled fds) is dead here, so
            // the mutable `pump`/gate borrows below no longer
            // conflict. (Not collapsible: `pump` has side effects and
            // must not run when the corresponding side is not ready.)
            #[allow(clippy::collapsible_if)]
            if client_ready {
                if let Err(end) = self.pump(Dir::ClientToServer) {
                    break end;
                }
            }
            #[allow(clippy::collapsible_if)]
            if server_ready {
                if let Err(end) = self.pump(Dir::ServerToClient) {
                    break end;
                }
            }
            // Re-measure the probes on every wake: a size change
            // usually arrives with traffic, and the tick catches the
            // quiet ones.
            self.poll_probes();
            // The copy-out gate's clocks: TTL expiry on every wake
            // (audit + re-notify), and — when a release was signaled
            // over the release socketpair — the held write is
            // forwarded now and a reply byte written back to the
            // event loop.
            if let Some(gate) = &mut self.gate {
                let release_write = gate.release_write.clone();
                let mut ctx = HeldCtx {
                    gate,
                    clipboard: &mut self.clipboard,
                    audit: &self.audit,
                    broker: self.broker.as_ref(),
                    release_map: self.release_map.as_ref(),
                    release_write: &release_write,
                    tables: &self.tables,
                };
                Self::expire_held(&mut ctx);
                if gate_ready && let Err(end) = Self::release_held(&mut ctx, &self.up) {
                    break end;
                }
            }
        };
        // Teardown: emit whatever probe is still pending, with the
        // size measured so far (the record exists either way).
        self.flush_probes();
        end
    }

    /// Expire the held writes whose TTL just ran out (the tick
    /// fired): audit `gate=expired` and re-notify (the user must see
    /// that the pending copy was dropped, not released). Never
    /// auto-releases.
    fn expire_held(ctx: &mut HeldCtx) {
        if !ctx.gate.has_pending() {
            return;
        }
        let now = Instant::now();
        for which in ["clipboard", "primary"] {
            let slot = ctx.gate.slot_mut(which).unwrap();
            let due = slot.as_ref().is_some_and(|h| now >= h.expires_at);
            if due && slot.take().is_some() {
                debug!(
                    "{which} gate: the held write expired (its {} s TTL elapsed); the app \
                     must re-copy and re-arm",
                    ctx.gate.ttl.as_secs()
                );
                ctx.audit.audit(&AuditRecord {
                    selection: which,
                    action: "set",
                    origin: Some("own"),
                    mime: None,
                    gate: Some("expired"),
                    fd_kind: None,
                    payload_bytes: None,
                });
                // The held write was never forwarded, so the
                // clipboard gate's attribution was already cancelled
                // at the hold (see `forward`); an expiry keeps it
                // cancelled. Drop this relay's release-map entry.
                Self::clear_release_map_entry(ctx.release_map, ctx.release_write, which);
                fire_copy_out_notification(ctx.clipboard, ctx.broker, which);
            }
        }
    }

    /// Drain the release socketpair and, for each poke byte (the
    /// selection `'c'`/`'p'`, or any other byte meaning "any
    /// pending"), release the matching held write and write the reply frame
    /// (`b'1'` + the selection's letter, or `b'0'` when nothing was
    /// pending), updating the release map and the clipboard gate's
    /// attribution.
    fn release_held(ctx: &mut HeldCtx, up: &ProxySocket) -> Result<(), RelayEnd> {
        let mut buf = [0u8; 64];
        loop {
            let n = match rustix::net::recv(&ctx.gate.signal, &mut buf, RecvFlags::DONTWAIT) {
                Ok((_, n)) => n,
                // EWOULDBLOCK: nothing more queued — the drain is
                // complete (the poll told us at least one byte was
                // ready before we got here).
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => break,
                Err(e) => {
                    warn!("release socketpair: the poke drain stopped early: {e}");
                    break;
                }
            };
            for &b in &buf[..n] {
                let selection = match b {
                    POKE_CLIPBOARD => "clipboard",
                    POKE_PRIMARY => "primary",
                    _ => "any",
                };
                // Quality-sweep-B #11: before replaying, the hold's
                // device object must still exist and be live in the
                // connection's tables — replaying a `set_selection`
                // on a destroyed device gets the compositor to kill
                // the app (use-after-free on its side). Drop the hold
                // instead (the same outcome as an expiry: the app
                // re-copies and re-arms).
                let held_device = ctx
                    .gate
                    .slot_mut(selection)
                    .and_then(|slot| slot.as_ref())
                    .map(|h| h.device_id);
                if let Some(device_id) = held_device
                    && ctx.tables.object_state(device_id) != Some(ObjectState::Live)
                {
                    if let Some(h) = ctx.gate.slot_mut(selection).unwrap().take() {
                        debug!(
                            "{selection} gate: the device object {} of the held write is gone; \
                             the hold is expired instead of released",
                            h.device_id
                        );
                        ctx.audit.audit(&AuditRecord {
                            selection,
                            action: "set",
                            origin: Some("own"),
                            mime: None,
                            gate: Some("expired"),
                            fd_kind: None,
                            payload_bytes: None,
                        });
                    }
                    Self::clear_release_map_entry(ctx.release_map, ctx.release_write, selection);
                }
                let released = ctx.gate.release(selection, up, ctx.audit)?;
                let reply = match released {
                    Some((which, source)) => {
                        // The hold is gone: re-arm the clipboard gate's
                        // attribution — with the held write's source (S7:
                        // the pending's destroy leg needs it) — so the
                        // compositor's echo of the just-forwarded write is
                        // attributed own (the app's own read-back must keep
                        // working under deny), and drop this relay's
                        // release-map entry.
                        ctx.clipboard.rearm_pending(which, Some(source));
                        Self::clear_release_map_entry(ctx.release_map, ctx.release_write, which);
                        // The reply names the released selection, so the
                        // event loop can build the ack even for an `'a'`
                        // poke (it only sent "any", not the name).
                        match which {
                            "primary" => vec![REPLY_RELEASED, POKE_PRIMARY],
                            _ => vec![REPLY_RELEASED, POKE_CLIPBOARD],
                        }
                    }
                    None => vec![REPLY_NONE],
                };
                if let Err(e) = rustix::net::send(&ctx.gate.signal, &reply, SendFlags::DONTWAIT) {
                    warn!("release socketpair: the reply to the {selection} poke was lost: {e}");
                }
            }
        }
        Ok(())
    }

    /// Drop this relay's release-map entry for `selection` if it
    /// still points at *this* relay's release socketpair end
    /// (Phase 6.5.9): the hold was cleared (released, or expired on a
    /// TTL tick or the app's destroy — both paths call this).
    /// Guarded on identity — a replace already re-pointed the entry
    /// at a newer relay, and this relay must not remove that newer
    /// entry.
    fn clear_release_map_entry(
        release_map: Option<&ReleaseMap>,
        release_write: &Arc<OwnedFd>,
        selection: &str,
    ) {
        if let Some(map) = release_map {
            let mut m = lock_release_map(map);
            if m.get(selection)
                .is_some_and(|w| Arc::ptr_eq(w, release_write))
            {
                m.remove(selection);
            }
        }
    }

    /// Re-measure the pending size probes (Phase 9). A memfd that
    /// reported the same non-zero size [`PROBE_STABLE`] times in a
    /// row has settled — its record is emitted. A stream (pipe/
    /// socket) is emitted at once, without a size (a stream reports
    /// none). A probe past its deadline is emitted with whatever it
    /// measured (0 if the writer wrote nothing).
    fn poll_probes(&mut self) {
        if self.probes.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut i = 0;
        while i < self.probes.len() {
            let resolved = {
                let p = &mut self.probes[i];
                if !p.measurable {
                    p.record.payload_bytes = None;
                    true
                } else if now >= p.deadline {
                    p.record.payload_bytes = Some(p.last_size);
                    true
                } else {
                    let size = rustix::fs::fstat(&p.fd)
                        .map(|st| st.st_size as u64)
                        .unwrap_or(p.last_size);
                    if size != 0 && size == p.last_size {
                        p.stable += 1;
                        p.last_size = size;
                        p.record.payload_bytes = Some(size);
                        p.stable >= PROBE_STABLE
                    } else {
                        p.stable = 1;
                        p.last_size = size;
                        p.record.payload_bytes = Some(size);
                        false
                    }
                }
            };
            if resolved {
                self.audit.audit(&self.probes[i].record);
                self.probes.remove(i);
            } else {
                i += 1;
            }
        }
    }

    /// Emit every still-pending probe (the relay is ending; the
    /// sizes are whatever was measured — an under-estimate at worst,
    /// the record itself is exact about what happened).
    fn flush_probes(&mut self) {
        for p in &mut self.probes {
            p.record.payload_bytes = if p.measurable {
                Some(p.last_size)
            } else {
                None
            };
            self.audit.audit(&p.record);
        }
        self.probes.clear();
    }

    fn pump(&mut self, dir: Dir) -> Result<(), RelayEnd> {
        let (sock, reassembled, fds) = match dir {
            Dir::ClientToServer => (&self.down, &mut self.down_buf, &mut self.down_fds),
            Dir::ServerToClient => (&self.up, &mut self.up_buf, &mut self.up_fds),
        };
        // Quality-sweep-B #12: the cap is checked BEFORE the recv —
        // a peer that never consumes its fds would otherwise grow
        // the queue (and the process's fd table) without bound.
        if fds.len() > MAX_QUEUED_FDS {
            return Err(RelayEnd::Protocol(format!(
                "{} fds received but never consumed (cap {MAX_QUEUED_FDS})",
                fds.len()
            )));
        }
        let mut chunk = [0u8; READ_SIZE];
        let n = sock.recv(&mut chunk, fds).map_err(RelayEnd::Io)?;
        if n == 0 {
            return Err(RelayEnd::Eof);
        }
        reassembled.extend_from_slice(&chunk[..n]);
        loop {
            let len = match classify_message_len(reassembled) {
                MessageState::Complete(len) => len,
                MessageState::Incomplete => return Ok(()),
                MessageState::Malformed => {
                    return Err(RelayEnd::Protocol(
                        "declared message length shorter than a header".into(),
                    ));
                }
            };
            let raw = &reassembled[..len];
            let mut ctx = RelayContext {
                tables: &mut self.tables,
                globals: &mut self.g,
                clipboard: &mut self.clipboard,
                broker: self.broker.as_ref(),
                audit: &self.audit,
                probes: &mut self.probes,
                gate: self.gate.as_mut(),
                release_map: self.release_map.as_ref(),
            };
            ctx.forward(dir, raw, fds, &self.down, &self.up)?;
            reassembled.drain(..len);
        }
    }

    /// Serialize a synthetic `wl_display.error` event addressed to this
    /// connection's display object.
    ///
    /// The shape follows what a real compositor posts for a
    /// display-level failure: `error(object_id, code, message)`, with
    /// the `object_id` also naming the display.
    fn display_error(tables: &ObjectTables, code: u32, message: &str) -> Result<Vec<u8>, RelayEnd> {
        let (opcode, _) = WL_DISPLAY_INTERFACE
            .events
            .iter()
            .enumerate()
            .find(|(_, d)| d.name == "error")
            .ok_or_else(|| {
                RelayEnd::Protocol("no wl_display.error event in the protocol".into())
            })?;
        let display_id = tables.display().unwrap_or(1);
        let msg = Message {
            sender_id: display_id,
            opcode: opcode as u16,
            args: vec![
                Argument::Object(display_id),
                Argument::Uint(code),
                Argument::Str(Some(Box::new(CString::new(message).map_err(|e| {
                    RelayEnd::Protocol(format!("bad error message: {e}"))
                })?))),
            ]
            .into(),
        };
        let mut buf = vec![0u8; 512];
        let mut fds = Vec::new();
        let n = wire::write_message(&msg, &mut buf, &mut fds)
            .map_err(|e| RelayEnd::Protocol(e.to_string()))?;
        Ok(buf[..n].to_vec())
    }
}

impl<'a> RelayContext<'a> {
    /// Parse, validate, bookkeep and — where the policy says to —
    /// intercept one complete message, then relay its original bytes
    /// (with its fds) to the other side.
    ///
    /// `down` is the app's socket and `up` the tagged upstream; the
    /// ordinary destination is whichever end the message is headed for,
    /// but the `wl_registry` interceptor may instead drop the message or
    /// inject a synthetic `wl_display.error` back to the app. With the
    /// copy-out gate active (Phase 6.5.9), a `set_selection` of the
    /// clipboard or the primary selection is *held* — audited
    /// `gate=held` and stored, never forwarded — until released or
    /// expired; a `destroy` of a held source expires the hold.
    fn forward(
        &mut self,
        dir: Dir,
        raw: &[u8],
        src_fds: &mut VecDeque<OwnedFd>,
        down: &ProxySocket,
        up: &ProxySocket,
    ) -> Result<(), RelayEnd> {
        let dst = match dir {
            Dir::ClientToServer => up,
            Dir::ServerToClient => down,
        };
        if raw.len() < wire::HEADER_SIZE {
            return Err(RelayEnd::Protocol("message shorter than a header".into()));
        }
        let sender_id = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let word2 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let opcode = (word2 & 0xFFFF) as u16;

        let sender = self
            .tables
            .sender_interface(sender_id)
            .map_err(|e: BookkeepingError| RelayEnd::Protocol(e.to_string()))?;
        let desc = match_desc(dir, sender, opcode)?;

        // The parse validates the message against the signature and
        // consumes the fds that belong to it. A datagram can carry
        // several complete messages, each with its own fds: this
        // message takes the next `take` fds from the *front* of the
        // queue — the ones it sent first.
        let n_fds = desc
            .signature
            .iter()
            .filter(|t| matches!(t, ArgumentType::Fd))
            .count();
        let take = src_fds.len().min(n_fds);
        let mut scratch: VecDeque<OwnedFd> = src_fds.drain(0..take).collect();
        let (msg, rest) = wire::parse_message(raw, desc.signature, &mut scratch).map_err(|e| {
            // The failure names the message: a `MissingFd` here
            // means the sender put an `fd` argument in the
            // message but no matching SCM_RIGHTS arrived with it
            // (or the pair got split across the relay's
            // reassembly boundary and the fd was consumed by an
            // earlier message). Without the sender/opcode, a
            // dropped connection is undiagnosable.
            let what = match &e {
                wire::Error::MissingFd => format!(
                    "'{}' on {} ({:?}) references a file descriptor \
                         that never arrived ({} of {} fd(s) were queued)",
                    desc.name, sender.name, dir, take, n_fds
                ),
                other => other.to_string(),
            };
            RelayEnd::Protocol(what)
        })?;
        debug!(
            "{:?}: {} '{}' on {} ({} fd(s) consumed, {} queued)",
            dir,
            if dir == Dir::ClientToServer {
                "c2s"
            } else {
                "s2c"
            },
            desc.name,
            sender.name,
            take,
            src_fds.len()
        );
        if !rest.is_empty() {
            // The message carries more data than its signature
            // declares: the sender is lying about its protocol.
            return Err(RelayEnd::Protocol(format!(
                "request/event '{}' on {} is longer than its signature",
                desc.name, sender.name
            )));
        }
        self.tables
            .apply(dir, &msg, desc, sender)
            .map_err(|e| RelayEnd::Protocol(e.to_string()))?;

        // The clipboard gate observes every relayed message so its
        // origin state tracks the data_device/offer traffic as a whole
        // (it only reacts to that; everything else is a no-op). It
        // never hides events — the single decision point is the
        // `receive` request below.
        self.clipboard.observe(dir, sender, desc, &msg);

        // ---- Phase 6 + 9: a selection write or clear (the app's
        let parsed = ParsedMessage {
            dir,
            sender,
            desc,
            msg: &msg,
            raw,
        };
        if RelayContext::observe_selection_write(self, &parsed) {
            return Ok(());
        }

        // ---- Phase 2 + 3 (+ 5): the interceptors. ----
        let action = self.intercept(down, &parsed)?;

        if matches!(action, ForwardAction::Drop) {
            // `scratch` (any fds belonging to this message) is dropped
            // with it here; nothing is forwarded to the peer.
            return Ok(());
        }

        let mut out_fds = Vec::with_capacity(msg.args.len());
        for a in &msg.args {
            if let Argument::Fd(f) = a {
                out_fds.push(f.try_clone().map_err(RelayEnd::Io)?);
            }
        }
        let n = dst.send(raw, &out_fds).map_err(RelayEnd::Io)?;
        if n != raw.len() {
            return Err(RelayEnd::Protocol(format!(
                "partial send of '{}' ({} of {} bytes)",
                desc.name,
                n,
                raw.len()
            )));
        }
        Ok(())
    }

    // ---- Phase 6 + 9: a selection write or clear (the app's
    // `set_selection`). ----
    fn observe_selection_write(ctx: &mut RelayContext<'_>, parsed: &ParsedMessage) -> bool {
        if let Some((selection, write)) =
            ClipboardGate::set_selection(parsed.dir, parsed.sender, parsed.desc, parsed.msg)
        {
            match write {
                SelectionWrite::Set => {
                    // The app's source the selection is set to (the
                    // first argument; the bookkeeping guarantees the
                    // object is one this client created).
                    let source_id = match parsed.msg.args.first() {
                        Some(Argument::Object(id)) => *id,
                        _ => 0,
                    };
                    // Phase 6.5.9: with the gate active, the `set` is
                    // *held* — audited `gate=held`, never forwarded
                    // until a release. A new copy replaces the pending
                    // one. A `drag` `set` stays pass-through.
                    let mut held = false;
                    if !matches!(selection, "drag")
                        && let Some(g) = ctx.gate.as_mut()
                    {
                        let now = Instant::now();
                        *g.slot_mut(selection).unwrap() = Some(HeldWrite {
                            raw: parsed.raw.to_vec(),
                            source_id,
                            // The device the request was sent on: the
                            // release re-check (and the destroy path)
                            // validate it against the object tables.
                            device_id: parsed.msg.sender_id,
                            expires_at: now + g.ttl,
                        });
                        ctx.audit.audit(&AuditRecord {
                            selection,
                            action: "set",
                            origin: Some("own"),
                            mime: None,
                            gate: Some("held"),
                            fd_kind: None,
                            payload_bytes: None,
                        });
                        held = true;
                    }
                    if !held {
                        ctx.audit.audit(&AuditRecord {
                            selection,
                            action: "set",
                            origin: Some("own"),
                            mime: None,
                            gate: None,
                            fd_kind: None,
                            payload_bytes: None,
                        });
                    }
                    fire_copy_out_notification(ctx.clipboard, ctx.broker, selection);
                    // S16b: the app's own write ends any open
                    // intent window — the approved paste is done, so
                    // a later read is not covered by an approval
                    // given before this write.
                    ctx.clipboard.close_window();
                    if held {
                        // The held write is not forwarded, so undo
                        // the pending attribution `observe` set:
                        // leaving it set would mis-attribute the next
                        // (foreign) `data_offer` own — a read-gate
                        // bypass. And point the release map's entry
                        // at this relay's release end.
                        ctx.clipboard.cancel_pending(selection);
                        if let (Some(map), Some(g)) = (ctx.release_map, ctx.gate.as_ref()) {
                            lock_release_map(map).insert(selection, g.release_write.clone());
                        }
                        return true;
                    }
                }
                SelectionWrite::Clear => {
                    // A clear *replaces* the selection with nothing:
                    // a held write for it must not survive to be
                    // released later (quality-sweep-B #10 — "a new
                    // copy replaces the pending one" applies to a
                    // clear too). Drop the hold and its release-map
                    // entry (guarded on identity, so a newer relay's
                    // replace survives) and audit it as expired.
                    let mut cleared_hold = false;
                    if let Some(g) = ctx.gate.as_mut()
                        && let Some(slot) = g.slot_mut(selection)
                        && slot.take().is_some()
                    {
                        cleared_hold = true;
                    }
                    if cleared_hold {
                        if let (Some(map), Some(g)) = (ctx.release_map, ctx.gate.as_ref()) {
                            Relay::clear_release_map_entry(Some(map), &g.release_write, selection);
                        }
                        ctx.audit.audit(&AuditRecord {
                            selection,
                            action: "set",
                            origin: Some("own"),
                            mime: None,
                            gate: Some("expired"),
                            fd_kind: None,
                            payload_bytes: None,
                        });
                    }
                    // The origin removed is whatever the gate last
                    // attributed to this selection. `observe` (run
                    // before this) leaves that state untouched by the
                    // clear request itself — it is updated later, by
                    // the compositor's confirming `selection` echo —
                    // so this is the origin of the selection that is
                    // about to be cleared.
                    let origin = if selection == "primary" {
                        ctx.clipboard.primary_selection_origin()
                    } else {
                        ctx.clipboard.selection_origin()
                    };
                    ctx.audit.audit(&AuditRecord {
                        selection,
                        action: "clear",
                        origin: origin.map(|o| o.as_str()),
                        mime: None,
                        gate: None,
                        fd_kind: None,
                        payload_bytes: None,
                    });
                }
            }
        }

        // The app destroys a held write's device object: expire the
        // hold (same reasoning as `expire_source` below — and the same
        // id-reuse caveat: the worst case is a dropped pending copy,
        // never a released one). Quality-sweep-B #11.
        if parsed.dir == Dir::ClientToServer
            && parsed.desc.is_destructor
            && matches!(
                parsed.sender.name,
                "wl_data_device" | "zwp_primary_selection_device_v1"
            )
            && let Some(g) = ctx.gate.as_mut()
            && let Some(selection) = g.expire_device(parsed.msg.sender_id)
        {
            debug!(
                "{selection} gate: the app destroyed the device object of the held write; \
                 the hold is expired"
            );
            ctx.audit.audit(&AuditRecord {
                selection,
                action: "set",
                origin: Some("own"),
                mime: None,
                gate: Some("expired"),
                fd_kind: None,
                payload_bytes: None,
            });
            Relay::clear_release_map_entry(ctx.release_map, &g.release_write, selection);
        }

        if parsed.dir == Dir::ClientToServer
            && parsed.desc.name == "destroy"
            && matches!(
                parsed.sender.name,
                "wl_data_source" | "zwp_primary_selection_source_v1"
            )
            && let Some(g) = ctx.gate.as_mut()
            && let Some(selection) = g.expire_source(parsed.msg.sender_id)
        {
            debug!(
                "{selection} gate: the app destroyed the source of the held write; \
                 the hold is expired"
            );
            ctx.audit.audit(&AuditRecord {
                selection,
                action: "set",
                origin: Some("own"),
                mime: None,
                gate: Some("expired"),
                fd_kind: None,
                payload_bytes: None,
            });
            // The held write never reached the compositor, so the
            // clipboard gate's pending attribution was already
            // cancelled at the hold (see above); an expiry keeps it
            // cancelled. Drop the release-map entry (guarded on
            // identity, so a newer relay's replace survives).
            Relay::clear_release_map_entry(ctx.release_map, &g.release_write, selection);
        }
        false
    }

    /// The interceptors (Phase 2+3+5+6+9): the selection read gate,
    /// the serve audit (the copy-out), and the global allowlist.
    /// Everything not matched is forwarded. (`down` is the socket
    /// the injected `wl_display.error` of a rejected `bind` goes
    /// back on.)
    fn intercept(
        &mut self,
        down: &ProxySocket,
        parsed: &ParsedMessage,
    ) -> Result<ForwardAction, RelayEnd> {
        if parsed.dir == Dir::ClientToServer
            && parsed.desc.name == "receive"
            && matches!(
                parsed.sender.name,
                "wl_data_offer" | "zwp_primary_selection_offer_v1"
            )
        {
            self.intercept_selection_read(parsed.sender, parsed.msg)
        } else if parsed.dir == Dir::ServerToClient
            && parsed.desc.name == "send"
            && matches!(
                parsed.sender.name,
                "wl_data_source" | "zwp_primary_selection_source_v1"
            )
        {
            self.intercept_selection_serve(parsed.sender, parsed.msg)
        } else if parsed.sender.name == "wl_registry" {
            self.intercept_registry(down, parsed)
        } else {
            Ok(ForwardAction::Forward)
        }
    }

    /// A selection *read* (`data_offer.receive` on the stable clipboard
    /// or the primary protocol): the gate's decision, the broker
    /// consent prompt (when the gate dropped a foreign read), the audit
    /// record, and the size probe.
    fn intercept_selection_read(
        &mut self,
        sender: &Interface,
        msg: &Message<u32, OwnedFd>,
    ) -> Result<ForwardAction, RelayEnd> {
        // Which selection the read is about (for the broker
        // prompt and the audit; both protocols read identically
        // from here).
        let primary = sender.name == "zwp_primary_selection_offer_v1";
        let selection = if primary { "primary" } else { "clipboard" };
        // The request is `receive(mime, fd)`: the mime names the
        // data, the fd is the app's in-memory channel the
        // selection owner will fill. A missing string arg is
        // protocol-illegal; keep it as `None` rather than "" so
        // the audit omits `mime` and the prompt shows an
        // explicit placeholder (an empty mime reads as a real
        // empty string to the user).
        let mime = first_str_arg(msg);
        // The prompt shows the mime verbatim; a missing arg (an
        // absent string where the wire requires one) gets an
        // explicit placeholder rather than a confusing blank.
        let ask_mime = mime.as_deref().unwrap_or("(unknown)");
        let recv_fd = first_fd_arg(msg);

        let decision = self
            .clipboard
            .on_receive(msg, primary)
            .map_err(RelayEnd::Protocol)?;

        // The gate's decision as the audit spells it. A forward
        // is either the policy's own allow (`forward`) or a
        // broker approval (`approved`); a drop is a policy deny,
        // a broker deny, a timeout, or an unreachable broker
        // (`dropped` — fail closed).
        let (final_action, gate) = match (decision.action, self.broker) {
            (ForwardAction::Forward, _) => (ForwardAction::Forward, "forward"),
            // The gate dropped a read of a foreign selection (the
            // `deny` policy with no active consent window). If a
            // prompt broker is configured, ask the user before
            // consuming the fd: an allow opens the gate's intent
            // window (this read, and the burst that comes with
            // it, go through) and the read is forwarded; a deny,
            // a timeout, or an unreachable broker keeps the drop
            // (fail closed).
            (ForwardAction::Drop, Some(broker)) => match broker.ask(selection, ask_mime) {
                Ok(AskOutcome::Allow { via }) => {
                    // S16b: the intent window is scoped to the
                    // approved read — the selection, the mime the
                    // broker approved, and the offer object it was
                    // approved for (the sender of this very
                    // `receive`). The window covers this read and
                    // its re-reads only; a different mime or a new
                    // copy elsewhere on the desktop is a new prompt.
                    self.clipboard.unlock(
                        Instant::now() + broker.window,
                        selection,
                        ask_mime,
                        msg.sender_id,
                    );
                    // Phase 6.5.8: an allow from a consumed arm
                    // is audited `armed`, not `approved` (the
                    // user's gesture was the arm, not a
                    // per-prompt answer); the intent window and
                    // the forward are the same either way.
                    let (gate, how) = match via {
                        Some(v) => ("armed", format!("a consumed arm ({v}) authorized the read")),
                        None => ("approved", "the user approved the read".to_string()),
                    };
                    info!(
                        "{selection} gate: {how}; the intent window ({} ms) opens foreign reads",
                        broker.window.as_millis()
                    );
                    (ForwardAction::Forward, gate)
                }
                Ok(AskOutcome::Deny) => (ForwardAction::Drop, "dropped"),
                Err(e) => {
                    warn!("{selection} gate: the broker is unreachable ({e}); dropping the read");
                    (ForwardAction::Drop, "dropped")
                }
            },
            (ForwardAction::Drop, None) => (ForwardAction::Drop, "dropped"),
        };

        // Phase 9: audit the read, and arrange to measure the
        // payload. The size is only known after the (possibly
        // never) write: a dropped read's fd stays empty (0
        // bytes, emitted now); a forwarded/approved read's fd is
        // filled out-of-band by the selection owner — a memfd is
        // probed for its size, a stream (pipe/socket) reports
        // none (the field is then omitted).
        let mut record = AuditRecord {
            selection,
            action: "read",
            origin: Some(decision.origin.as_str()),
            mime: mime.clone(),
            gate: Some(gate),
            fd_kind: Some(decision.fd_kind.as_str()),
            payload_bytes: None,
        };
        if final_action == ForwardAction::Drop {
            // The fd was never handed to the compositor: it
            // stayed empty, which is the truth the record keeps.
            record.payload_bytes = Some(0);
            self.audit.audit(&record);
        } else {
            let measurable = decision.fd_kind == FdKind::Memfd;
            if let (true, Some(fd)) = (measurable, recv_fd) {
                match SizeProbe::new(fd, record.clone()) {
                    Ok(p) => self.probes.push(p),
                    Err(e) => {
                        // A dup failure does not break the relay
                        // (the read still goes through); the
                        // record is emitted without a size.
                        warn!(
                            "read audit: dup of the receive fd failed ({e}); emitting without a size"
                        );
                        self.audit.audit(&record);
                    }
                }
            } else {
                self.audit.audit(&record);
            }
        }

        Ok(final_action)
    }

    /// A selection *serve* (`data_source.send`): the compositor telling
    /// the app to write its own data for a requester's read. The data
    /// is the app's (a copy-out), so there is no gate — only the audit
    /// record and the size probe.
    fn intercept_selection_serve(
        &mut self,
        sender: &Interface,
        msg: &Message<u32, OwnedFd>,
    ) -> Result<ForwardAction, RelayEnd> {
        // A `send(mime, fd)` on the app's source object is the
        // compositor telling the app to write its own data for a
        // requester's read — a copy-out, origin `own`, no gate.
        // The event is always forwarded.
        let selection = if sender.name == "zwp_primary_selection_source_v1" {
            "primary"
        } else {
            // A `wl_data_source` is shared by the clipboard and
            // the drag, and the wire does not say which: this
            // one is the client's active drag source (a
            // `start_drag` that has not yet finished or been
            // destroyed — the 6.5.5 refinement), so its serves
            // are labeled `drag`; every other source's stays
            // `clipboard`.
            if self.clipboard.active_drag_source() == Some(msg.sender_id) {
                "drag"
            } else {
                "clipboard"
            }
        };
        // A missing string arg is protocol-illegal; keep it
        // `None` so the record omits `mime` instead of logging an
        // empty one (same judgment as the read site above).
        let mime = first_str_arg(msg);
        let send_fd = first_fd_arg(msg);
        let fd_kind: Option<FdKind> = send_fd.and_then(fd_class);
        let record = AuditRecord {
            selection,
            action: "serve",
            origin: Some("own"),
            mime,
            gate: None,
            fd_kind: fd_kind.map(|k| k.as_str()),
            payload_bytes: None,
        };
        let measurable = matches!(fd_kind, Some(FdKind::Memfd));
        if let (true, Some(fd)) = (measurable, send_fd) {
            match SizeProbe::new(fd, record.clone()) {
                Ok(p) => self.probes.push(p),
                Err(e) => {
                    warn!("serve audit: dup of the send fd failed ({e}); emitting without a size");
                    self.audit.audit(&record);
                }
            }
        } else {
            self.audit.audit(&record);
        }
        Ok(ForwardAction::Forward)
    }

    /// The global allowlist on `wl_registry`: hidden globals are
    /// dropped (and their removals with them); a bind of a hidden
    /// global is answered with a fatal `wl_display.error`.
    fn intercept_registry(
        &mut self,
        down: &ProxySocket,
        parsed: &ParsedMessage,
    ) -> Result<ForwardAction, RelayEnd> {
        let action = match (parsed.dir, parsed.desc.name) {
            (Dir::ServerToClient, "global") => {
                let (name, iface) = match (&parsed.msg.args[0], &parsed.msg.args[1]) {
                    (Argument::Uint(n), Argument::Str(Some(s))) => {
                        (*n, s.to_string_lossy().into_owned())
                    }
                    _ => {
                        return Err(RelayEnd::Protocol(
                            "malformed wl_registry.global event".into(),
                        ));
                    }
                };
                if self.globals.policy.allows(&iface) {
                    self.globals.shown.insert(name);
                    ForwardAction::Forward
                } else {
                    self.globals.hidden.insert(name);
                    debug!("hiding global {name} ({iface}) per the allowlist");
                    ForwardAction::Drop
                }
            }
            (Dir::ServerToClient, "global_remove") => {
                let name = match &parsed.msg.args[0] {
                    Argument::Uint(n) => *n,
                    _ => {
                        return Err(RelayEnd::Protocol(
                            "malformed wl_registry.global_remove event".into(),
                        ));
                    }
                };
                if self.globals.hidden.remove(&name) {
                    // We hid it, so the client never saw the
                    // announcement: the removal is unneeded.
                    debug!("dropping global_remove {name} (the global was hidden)");
                    ForwardAction::Drop
                } else {
                    // Shown (the client must be told to drop its
                    // binding) or a stray removal the client will
                    // ignore. The id moves to `removed_but_shown`: a
                    // `bind` racing this removal (quality-sweep-B
                    // #13) must not get a fatal injected error —
                    // libwayland makes it fail harmlessly.
                    if self.globals.shown.remove(&name) {
                        self.globals.removed_but_shown.insert(name);
                    }
                    ForwardAction::Forward
                }
            }
            (Dir::ClientToServer, "bind") => {
                let name = match &parsed.msg.args[0] {
                    Argument::Uint(n) => *n,
                    _ => {
                        return Err(RelayEnd::Protocol(
                            "malformed wl_registry.bind request".into(),
                        ));
                    }
                };
                if self.globals.shown.contains(&name)
                    // A bind racing a global_remove: the client may
                    // not have processed the removal yet (quality-
                    // sweep-B #13). Forward it — the compositor
                    // rejects the bind harmlessly.
                    || self.globals.removed_but_shown.contains(&name)
                {
                    ForwardAction::Forward
                } else {
                    let what =
                        format!("apse: bind of global {name} is blocked by the global allowlist");
                    let err =
                        Relay::display_error(self.tables, 0 /* invalid_object */, &what)?;
                    let n = down.send(&err, &[]).map_err(RelayEnd::Io)?;
                    if n != err.len() {
                        return Err(RelayEnd::Protocol(
                            "partial send of the injected wl_display.error".into(),
                        ));
                    }
                    warn!("{what}");
                    // The error is fatal: the app exits on it and the
                    // relay tears down both ends.
                    return Err(RelayEnd::Protocol(format!(
                        "rejected the app's bind of non-allowlisted global {name}"
                    )));
                }
            }
            _ => ForwardAction::Forward,
        };
        Ok(action)
    }
}

/// The first string argument of a parsed request, if any (lossy):
/// the mime of `data_offer.receive`/`send`, which the audit record
/// and the broker prompt name. Found by type rather than position
/// (the version table already validated the argument list).
pub(crate) fn first_str_arg(msg: &Message<u32, OwnedFd>) -> Option<String> {
    msg.args.iter().find_map(|a| {
        if let Argument::Str(Some(s)) = a {
            Some(s.to_string_lossy().into_owned())
        } else {
            None
        }
    })
}

/// The first fd argument of a parsed request, if any: the in-memory
/// channel `data_offer.receive`/`send` hands over (classified later
/// by `fd_class` — memfd, pipe/socket, or a path that is a protocol
/// error).
pub(crate) fn first_fd_arg(msg: &Message<u32, OwnedFd>) -> Option<&OwnedFd> {
    msg.args.iter().find_map(|a| {
        if let Argument::Fd(f) = a {
            Some(f)
        } else {
            None
        }
    })
}

/// Resolve the request/event descriptor an opcode names on `sender`,
/// given the direction of travel. Requests and events live in separate
/// opcode spaces per direction: the on-wire opcode is the raw index
/// into the interface's `requests` array (client → server) or `events`
/// array (server → client) — the convention both C libwayland and Rust
/// wayland-backend use (verified against the scanner codegen and the
/// backend's `send_delete_id`, which writes event index 1 for
/// `wl_display.delete_id`).
fn match_desc(dir: Dir, sender: &Interface, opcode: u16) -> Result<&'static MessageDesc, RelayEnd> {
    let desc = match dir {
        Dir::ClientToServer => sender.requests.get(opcode as usize),
        Dir::ServerToClient => sender.events.get(opcode as usize),
    };
    let what = if dir == Dir::ClientToServer {
        "request"
    } else {
        "event"
    };
    desc.ok_or_else(|| {
        RelayEnd::Protocol(format!(
            "unknown {what} opcode {opcode} for interface {}",
            sender.name
        ))
    })
}

// ------------------------------------------------------------------------
// Accept loop
// ------------------------------------------------------------------------

/// The per-instance arm socket's file name, inside the *parent* of
/// the instance runtime dir (Phase 6.5.9, the copy-out gate):
/// `arm-<app>-<instance>.sock`. Deliberately **not** inside the
/// instance dir — that dir is the app's in-sandbox `XDG_RUNTIME_DIR`
/// (home of the public Wayland socket), so an arm socket there would
/// be reachable from inside the sandbox and the app could self-arm,
/// bypassing the gate. At the parent level the path does not resolve
/// inside the sandbox at all (the rootfs carry binds the instance dir
/// *itself* into the fresh `/run/user/<uid>/apse/`).
pub fn arm_socket_name(app: &str, instance: &str) -> String {
    format!("arm-{app}-{instance}.sock")
}

/// Answer one `apse arm --out` request on the per-instance arm
/// socket (Phase 6.5.9): read the N-D-JSON release request, poke the
/// release socketpair of whichever relay currently holds the named
/// selection (or the first pending one), wait for that relay's reply
/// frame, and write the N-D-JSON ack back to the caller.
///
/// The reply frame is two bytes when a hold was released (`b'1'` +
/// the selection's letter) and one byte (`b'0'`) when nothing was
/// pending. A missing entry in the release map (the relay holding
/// the selection died, or none holds it) answers `released: false`
/// without poking anyone: the caller re-copies and re-arms.
/// Bounded by [`ARM_READ_TIMEOUT`] on the request read and
/// [`ARM_REPLY_TIMEOUT`] on the reply (a stale entry — its relay died
/// — can never answer; the wait ends in a `released: false` ack).
///
/// An invalid request (a bad line, an unknown selection name) drops
/// the connection with the reason in the error — fail closed, never
/// releasing a hold the caller didn't actually name.
const ARM_READ_TIMEOUT: Duration = Duration::from_secs(5);
const ARM_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

fn handle_arm_request(mut stream: UnixStream, release_map: Option<&ReleaseMap>) -> io::Result<()> {
    // Fail closed: the bound keeps a stuck client from holding the
    // event loop, so a failed set drops the connection rather than
    // serving an unbounded read.
    if let Err(e) = stream
        .set_read_timeout(Some(ARM_READ_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(ARM_READ_TIMEOUT)))
    {
        return Err(io::Error::other(format!(
            "setting the arm request read/write bound failed: {e}"
        )));
    }
    use std::io::Write;
    // One `\n`-terminated line, read in chunks: a single `read()`
    // would fail to decode a request split across reads (the same
    // manual reader `BrokerConfig::ask` uses).
    let mut line = String::new();
    crate::protocol::read_line(&mut stream, &mut line)?;
    let request = crate::protocol::decode_arm_release(line.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad arm request: {e}")))?;
    // Which held selection to poke: the named one, or — unnamed — the
    // first pending one, clipboard preferred (the release map's keys
    // name the held selections, so the choice needs no peek into any
    // relay). Fail closed on an unknown name: a typo (or a future
    // selection the relay has never heard of) must not silently
    // release a *different* selection's hold.
    let key: &'static str = match request.selection.as_deref() {
        Some("clipboard") => "clipboard",
        Some("primary") => "primary",
        Some(other) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unknown selection {other:?} (the arm socket releases only \
                     `clipboard` or `primary`)"
                ),
            ));
        }
        None => {
            let m = lock_release_map(release_map.as_ref().expect("the gate is on"));
            if m.get("clipboard").is_some() {
                "clipboard"
            } else if m.get("primary").is_some() {
                "primary"
            } else {
                "none"
            }
        }
    };
    let (released, selection) = if key == "none" {
        (false, None)
    } else {
        let entry = release_map
            .as_ref()
            .and_then(|m| lock_release_map(m).get(key).cloned());
        match entry {
            Some(write) => {
                let poke = if key == "primary" {
                    POKE_PRIMARY
                } else {
                    POKE_CLIPBOARD
                };
                // Drain any reply a *previous* request's relay left
                // behind before poking: while a relay sits in
                // `broker.ask` (up to 30 s) an arm poke times out
                // (released: false), but the relay still releases
                // later — its late reply would otherwise be read as
                // THIS request's answer (quality-sweep-B #9). The
                // drain is best-effort and nonblocking: whatever is
                // queued now is stale by definition (this request
                // has not poked yet).
                let mut stale = [0u8; 8];
                while let Ok((n, _)) = rustix::net::recv(&write, &mut stale, RecvFlags::DONTWAIT) {
                    if n == 0 {
                        break;
                    }
                }
                let n = rustix::net::send(&write, &[poke], SendFlags::DONTWAIT)
                    .map_err(io::Error::other)?;
                if n != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "the holding relay's release end rejected the poke",
                    ));
                }
                // The relay answers within one of its poll cycles:
                // `b'0'` alone (nothing pending) or `b'1'` plus the
                // released selection's letter (a two-byte frame). Stop
                // as soon as the first byte is decisive: `b'0'` needs
                // no second byte, `b'1'` does.
                let mut frame = [0u8; 2];
                let deadline = Instant::now() + ARM_REPLY_TIMEOUT;
                let mut got = 0usize;
                while got < 2 && !(got >= 1 && frame[0] != b'1') {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let mut wait = [PollFd::new(&write, PollFlags::IN)];
                    match poll(
                        &mut wait,
                        Some(&Timespec {
                            tv_sec: remaining.as_secs() as i64,
                            tv_nsec: remaining.as_nanos() as i64 % 1_000_000_000,
                        }),
                    ) {
                        Ok(_) => {}
                        Err(Errno::INTR) => continue,
                        Err(e) => return Err(e.into()),
                    }
                    // Read into the *unfilled* tail (`frame[got..]`):
                    // `frame[..2 - got]` would overwrite the bytes
                    // already read on a split read (quality-sweep-B
                    // #9; latent today — the relay sends both bytes
                    // in one `send` — but wrong, and the arm socket's
                    // reply is the one place a split read matters).
                    match rustix::net::recv(&write, &mut frame[got..], RecvFlags::DONTWAIT) {
                        // EOF (the holding relay died): the answer
                        // never comes; poll would stay ready on a
                        // closed stream and spin, so give up now.
                        Ok((_, 0)) => break,
                        Ok((_, n)) => got += n,
                        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock) => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
                if got >= 1 && frame[0] == REPLY_RELEASED {
                    (
                        true,
                        Some(if got >= 2 {
                            match frame[1] {
                                POKE_PRIMARY => "primary".to_owned(),
                                _ => "clipboard".to_owned(),
                            }
                        } else {
                            key.to_owned()
                        }),
                    )
                } else {
                    (false, None)
                }
            }
            None => (false, None),
        }
    };
    let ack = crate::protocol::encode(&crate::protocol::ArmReleaseAck {
        v: crate::protocol::PROTOCOL_VERSION,
        kind: crate::protocol::ARM_RELEASE_ACK_KIND.to_owned(),
        released,
        selection,
    })?;
    stream.write_all(ack.as_bytes())?;
    Ok(())
}

/// Bind a listening Wayland socket at `path` (the shared skeleton in
/// [`crate::sockets`]: liveness probe, stale-socket removal,
/// owner-only file). The listener is nonblocking: the relay's event
/// loop polls it.
pub fn bind_listener(path: &Path) -> io::Result<UnixListener> {
    let listener = crate::sockets::bind_listener(path)?;
    let _ = listener.set_nonblocking(true);
    Ok(listener)
}

/// Connect a fresh Wayland client to `tagged_path` and spawn the relay
/// thread for one app connection.
///
/// The tagged connection is the one the compositor stamps with the
/// security context; the app's own connection (on the public socket)
/// carries none.
fn spawn_relay(app: UnixStream, cfg: &RelayConfig) -> io::Result<()> {
    // The per-connection clone (the loop keeps its own).
    let cfg = cfg.clone();
    let tagged_path = &cfg.tagged_path;
    let copy_out_gate = cfg.copy_out_gate;
    // The copy-out gate's release channel: one socketpair per relay.
    // The relay keeps `signal` (it receives the poke and sends the
    // reply); the event loop's release map holds `release_write` (it
    // is poked when an `apse arm --out` arrives for a selection this
    // relay holds).
    let gate = if copy_out_gate {
        let (signal, release_write) = gate_socketpair()?;
        Some(CopyOutGate::new(signal, Arc::new(release_write)))
    } else {
        None
    };
    let up = UnixStream::connect(tagged_path).map_err(|e| {
        io::Error::other(format!(
            "connecting to the tagged socket {tagged_path:?} failed: {e}"
        ))
    })?;
    std::thread::Builder::new()
        .name("apse-relay".into())
        .spawn(move || {
            // Block the signalfd-bound mask so SIGTERM/SIGINT/SIGHUP
            // reach the main thread's signalfd, not this thread.
            let _ = crate::fds::signal_mask().thread_block();
            let mut relay = Relay::new(app, up, cfg, gate);
            let end = relay.run();
            // Teardown: if this relay is still holding a write, clear
            // its release-map entries so the event loop does not poke
            // a dead relay's (now-closed) release end on a later arm.
            if let (Some(map), Some(gate)) = (&relay.release_map, &relay.gate) {
                for selection in ["clipboard", "primary"] {
                    Relay::clear_release_map_entry(Some(map), &gate.release_write, selection);
                }
            }
            match &end {
                RelayEnd::Eof => debug!("relay closed: peer disconnected"),
                RelayEnd::Io(e) => warn!("relay dropped: I/O error: {e}"),
                RelayEnd::Protocol(p) => warn!("relay dropped: {p}"),
            }
            // Both ends are closed here (the OwnedFds drop).
        })
        .map_err(|e| io::Error::other(format!("spawning the relay thread failed: {e}")))?;
    Ok(())
}

/// Whether an `accept` failure is transient — the proxy must keep
/// running instead of dying on it (quality-sweep-B #12): the kernel
/// was out of fds (`EMFILE`/`ENFILE`), the connection was aborted in
/// flight (`ECONNABORTED`), a signal interrupted the call (`EINTR`),
/// or the listener was momentarily not ready (`EAGAIN`/`EWOULDBLOCK`).
fn accept_is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
    ) || e
        .raw_os_error()
        .is_some_and(|c| matches!(c, libc::EAGAIN | libc::EMFILE | libc::ENFILE))
}

/// The proxy event loop: accept app connections on `public`, spawn a
/// relay per connection (each upstream-connects to `tagged_path`).
///
/// If `stop` is `None` the loop is the process's signal handler: the
/// signalfd-bound mask is blocked on this thread; SIGTERM/SIGINT make
/// it return [`LoopEnd::Stopped`] and SIGHUP makes it return
/// [`LoopEnd::ReExec`] (the caller rebuilds; in-flight relays are
/// severed by the re-exec or the exit that follows). If `stop` is `Some`, no signals are handled:
/// the loop polls with a 200 ms timeout and returns
/// [`LoopEnd::Stopped`] as soon as the flag is set (the test hook).
///
/// With `copy_out_gate` on, every relay gets a copy-out gate and a
/// per-relay release socketpair; the shared `release_map` (the caller
/// creates it, one per proxy process) maps a held selection to the
/// poke end of the relay that currently holds it, so an `arm --out`
/// can release the matching hold.
pub fn event_loop(
    public: &UnixListener,
    cfg: &RelayConfig,
    arm_listener: Option<&UnixListener>,
    stop: Option<Arc<AtomicBool>>,
) -> io::Result<LoopEnd> {
    let sigfd = match stop {
        None => Some(crate::fds::setup_signalfd()?),
        Some(_) => None,
    };
    // The stop flag is polled on a 200 ms timeout tick; in
    // production (infinite) the signalfd/listener give the wakeups.
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 200_000_000,
    };
    let timeout: Option<&Timespec> = stop.as_ref().map(|_| &tick);
    loop {
        let mut polls: Vec<PollFd> = Vec::with_capacity(3);
        if let Some(sf) = &sigfd {
            polls.push(PollFd::new(sf, PollFlags::IN));
        }
        polls.push(PollFd::new(public, PollFlags::IN));
        if let Some(al) = &arm_listener {
            polls.push(PollFd::new(al, PollFlags::IN));
        }
        match poll(&mut polls, timeout) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
        for (idx, pf) in polls.iter().enumerate() {
            if !pf.revents().intersects(PollFlags::IN) {
                continue;
            }
            // Index 0 is the signalfd when present; the last entry is
            // the arm listener when present; the public listener is
            // second when there is a signalfd, first when there is
            // not, and last-but-one when the arm listener is.
            if let Some(sf) = sigfd.as_ref().filter(|_| idx == 0) {
                // `poll` said readable, but the record can be gone by
                // read time (poll/read race, LESSONS #127): `None` is
                // "nothing to act on", not a closed fd — fall through
                // and re-poll.
                match handle_signal(sf)? {
                    Some(SignalAction::Exit) => return Ok(LoopEnd::Stopped),
                    Some(SignalAction::ReExec) => return Ok(LoopEnd::ReExec),
                    Some(SignalAction::Continue) | None => {}
                }
            } else if let Some(al) = arm_listener.as_ref().filter(|_| idx + 1 == polls.len()) {
                match al.accept() {
                    Ok((stream, _)) => {
                        if let Err(e) = handle_arm_request(stream, cfg.release_map.as_ref()) {
                            warn!("arm socket: {e}");
                        }
                    }
                    Err(e) if accept_is_transient(&e) => {
                        // Quality-sweep-B #12: a transient accept
                        // failure (EMFILE/ENFILE/ECONNABORTED/EINTR/
                        // EAGAIN/EWOULDBLOCK) must not end the whole
                        // proxy — log and keep the loop running.
                        warn!("arm socket: transient accept failure: {e}");
                    }
                    Err(e) => return Err(e),
                }
            } else {
                match public.accept() {
                    Ok((stream, _)) => {
                        if let Err(e) = spawn_relay(stream, cfg) {
                            warn!("dropping app connection: {e}");
                        }
                    }
                    Err(e) if accept_is_transient(&e) => {
                        // Quality-sweep-B #12: as above — the proxy
                        // outlives a transient accept failure (the
                        // client simply reconnects).
                        warn!("app connection: transient accept failure: {e}");
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let stopped = stop.as_ref().is_some_and(|s| s.load(Ordering::SeqCst));
        if stopped {
            return Ok(LoopEnd::Stopped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::copy_out_gate::testutil::{
        drain_socket, far_future, fresh_gate, held, recording_audit,
    };
    use super::*;
    use wayland_client::protocol::__interfaces::WL_DATA_DEVICE_INTERFACE;

    /// The `set_selection` request's opcode and descriptor on
    /// `wl_data_device` (the clipboard protocol).
    fn set_selection_req() -> (u16, &'static MessageDesc) {
        let d = WL_DATA_DEVICE_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == "set_selection")
            .unwrap();
        (
            u16::try_from(
                WL_DATA_DEVICE_INTERFACE
                    .requests
                    .iter()
                    .position(|d| d.name == "set_selection")
                    .unwrap(),
            )
            .expect("opcode fits a u16"),
            d,
        )
    }

    fn client_msg(
        sender: u32,
        opcode: u16,
        args: Vec<Argument<u32, OwnedFd>>,
    ) -> Message<u32, OwnedFd> {
        Message {
            sender_id: sender,
            opcode,
            args: args.into(),
        }
    }

    // ----------------------------------------------------------------
    // The copy-out gate: a clear cancels a held write (#10)
    // ----------------------------------------------------------------

    /// Build a [`Relay`] wired to a real socketpair on each side (the
    /// sockets stay open, so a dropped `Relay` never sends FIN on
    /// anything the test still uses) plus a capture audit. Returns the
    /// relay and the recorded audit lines.
    fn relay_for_gate_test(
        gate: Option<CopyOutGate>,
        release_map: ReleaseMap,
    ) -> (Relay, Arc<Mutex<Vec<String>>>) {
        let (down_a, down_b) = UnixStream::pair().unwrap();
        let (up_a, up_b) = UnixStream::pair().unwrap();
        let (audit, lines) = recording_audit();
        let relay = Relay::new(
            down_a,
            up_a,
            RelayConfig {
                tagged_path: PathBuf::from("/tmp/unused"),
                policy: Arc::new(Policy::default()),
                clipboard: ClipboardPolicy::Deny,
                audit,
                broker: None,
                copy_out_gate: gate.is_some(),
                release_map: Some(release_map),
            },
            gate,
        );
        // Keep the peer ends alive for the lifetime of the test.
        std::mem::forget((down_b, up_b));
        (relay, lines)
    }

    /// Drive the real selection-write/clear path (`observe_selection_write`,
    /// the same function `RelayContext::forward` calls) with a parsed
    /// `set_selection` message, returning whether it was handled.
    fn observe(relay: &mut Relay, parsed: &ParsedMessage) -> bool {
        let mut ctx = RelayContext {
            tables: &mut relay.tables,
            globals: &mut relay.g,
            clipboard: &mut relay.clipboard,
            broker: relay.broker.as_ref(),
            audit: &relay.audit,
            probes: &mut relay.probes,
            gate: relay.gate.as_mut(),
            release_map: relay.release_map.as_ref(),
        };
        RelayContext::observe_selection_write(&mut ctx, parsed)
    }

    /// Quality-sweep-B #13: a `bind` racing a `global_remove` must be
    /// forwarded, not answered with a fatal injected error. The client
    /// may not have processed the removal yet; libwayland makes the
    /// bind fail harmlessly on the compositor side. Driven through the
    /// real `RelayContext::intercept` (the same call `forward` makes).
    #[test]
    fn bind_racing_a_global_remove_is_forwarded() {
        let reg = crate::proxy::interfaces::lookup("wl_registry").unwrap();
        // A relay whose policy allowlists `wl_compositor` (the global
        // the bind targets must be allowlisted for it to be shown).
        let (down_a, down_b) = UnixStream::pair().unwrap();
        let (up_a, up_b) = UnixStream::pair().unwrap();
        let (audit, _lines) = recording_audit();
        let mut relay = Relay::new(
            down_a,
            up_a,
            RelayConfig {
                tagged_path: PathBuf::from("/tmp/unused"),
                policy: Arc::new(Policy::from_csv("wl_compositor")),
                clipboard: ClipboardPolicy::Deny,
                audit,
                broker: None,
                copy_out_gate: false,
                release_map: None,
            },
            None,
        );
        // Keep the peer ends alive for the test's lifetime.
        std::mem::forget((down_b, up_b));

        // The global is announced (shown) ...
        relay.g.shown.insert(7);

        // ... then removed before the client binds.
        let rm_desc = reg
            .events
            .iter()
            .find(|d| d.name == "global_remove")
            .unwrap();
        let rm_op = u16::try_from(
            reg.events
                .iter()
                .position(|d| d.name == "global_remove")
                .unwrap(),
        )
        .unwrap();
        let rm_msg = Message {
            sender_id: 1,
            opcode: rm_op,
            args: vec![Argument::Uint(7)].into(),
        };
        let parsed = ParsedMessage {
            dir: Dir::ServerToClient,
            sender: reg,
            desc: rm_desc,
            msg: &rm_msg,
            raw: b"global_remove",
        };
        let mut ctx = RelayContext {
            tables: &mut relay.tables,
            globals: &mut relay.g,
            clipboard: &mut relay.clipboard,
            broker: relay.broker.as_ref(),
            audit: &relay.audit,
            probes: &mut relay.probes,
            gate: relay.gate.as_mut(),
            release_map: relay.release_map.as_ref(),
        };
        let action = ctx.intercept(&relay.down, &parsed).unwrap();
        assert_eq!(action, ForwardAction::Forward);
        assert!(relay.g.removed_but_shown.contains(&7));

        // The app's bind arrives: forwarded, NOT a fatal error.
        let bind_desc = reg.requests.iter().find(|d| d.name == "bind").unwrap();
        let bind_op =
            u16::try_from(reg.requests.iter().position(|d| d.name == "bind").unwrap()).unwrap();
        let bind_msg = Message {
            sender_id: 2,
            opcode: bind_op,
            args: vec![Argument::Uint(7), Argument::Uint(1), Argument::NewId(3)].into(),
        };
        let parsed = ParsedMessage {
            dir: Dir::ClientToServer,
            sender: reg,
            desc: bind_desc,
            msg: &bind_msg,
            raw: b"bind",
        };
        let mut ctx = RelayContext {
            tables: &mut relay.tables,
            globals: &mut relay.g,
            clipboard: &mut relay.clipboard,
            broker: relay.broker.as_ref(),
            audit: &relay.audit,
            probes: &mut relay.probes,
            gate: relay.gate.as_mut(),
            release_map: relay.release_map.as_ref(),
        };
        let action = ctx.intercept(&relay.down, &parsed).unwrap();
        assert_eq!(action, ForwardAction::Forward);
    }

    /// Quality-sweep-B #10: a `set_selection` with a NULL source (a
    /// clear) must cancel a held write for that selection — the same
    /// "a new copy replaces the pending one" rule the `Set` arm
    /// applies. Before the fix the hold survived the clear and a later
    /// `apse arm --out` would release data the app had withdrawn.
    ///
    /// Exercises the real message path (`observe_selection_write`,
    /// the same function `forward` calls): the `set` is held (and its
    /// release-map entry written), the clear runs, and the hold is
    /// gone — the slot emptied, the release map cleared, and the audit
    /// carrying both the `gate=expired` record and the normal `clear`
    /// record.
    #[test]
    fn relay_clear_cancels_a_held_write() {
        let (gate, _release_write) = fresh_gate();
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        let (mut relay, lines) = relay_for_gate_test(Some(gate), map.clone());

        // ---- The `set`: held, audited, release map written. ----
        let (op, desc) = set_selection_req();
        let set_msg = client_msg(2, op, vec![Argument::Object(30)]);
        let parsed = ParsedMessage {
            dir: Dir::ClientToServer,
            sender: &WL_DATA_DEVICE_INTERFACE,
            desc,
            msg: &set_msg,
            raw: b"held set_selection bytes",
        };
        assert!(observe(&mut relay, &parsed));
        assert!(relay.gate.as_ref().unwrap().held_clipboard.is_some());
        assert!(map.lock().unwrap().contains_key("clipboard"));
        assert_eq!(
            *lines.lock().unwrap(),
            vec!["app=testapp instance=inst selection=clipboard action=set origin=own gate=held"]
        );

        // ---- The `clear` (NULL source): the hold is cancelled. ----
        let (op, desc) = set_selection_req();
        let clear_msg = client_msg(2, op, vec![Argument::Object(0)]);
        let parsed = ParsedMessage {
            dir: Dir::ClientToServer,
            sender: &WL_DATA_DEVICE_INTERFACE,
            desc,
            msg: &clear_msg,
            raw: b"clear set_selection bytes",
        };
        assert!(!observe(&mut relay, &parsed));
        // The hold is gone: nothing for a later arm to release.
        assert!(relay.gate.as_ref().unwrap().held_clipboard.is_none());
        // The release map no longer points at this relay for it.
        assert!(!map.lock().unwrap().contains_key("clipboard"));
        // Both records: the cancelled hold (audited as expired, like
        // every other non-release exit) and the clear itself.
        assert_eq!(
            *lines.lock().unwrap(),
            vec![
                "app=testapp instance=inst selection=clipboard action=set origin=own gate=held",
                "app=testapp instance=inst selection=clipboard action=set origin=own gate=expired",
                "app=testapp instance=inst selection=clipboard action=clear",
            ]
        );
    }

    /// The clear only touches *its* selection: a held primary write
    /// survives a clipboard clear (and vice versa — the other slot is
    /// left exactly as the `Set` arm left it).
    #[test]
    fn relay_clear_leaves_the_other_selections_hold_alone() {
        let (mut gate, _release_write) = fresh_gate();
        gate.held_clipboard = Some(held(b"c".into(), 30, far_future()));
        gate.held_primary = Some(held(b"p".into(), 50, far_future()));
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        let (mut relay, lines) = relay_for_gate_test(Some(gate), map);

        // A clipboard clear.
        let (op, desc) = set_selection_req();
        let clear_msg = client_msg(2, op, vec![Argument::Object(0)]);
        let parsed = ParsedMessage {
            dir: Dir::ClientToServer,
            sender: &WL_DATA_DEVICE_INTERFACE,
            desc,
            msg: &clear_msg,
            raw: b"clear",
        };
        assert!(!observe(&mut relay, &parsed));
        // The clipboard hold is gone; the primary hold survives.
        let gate = relay.gate.as_ref().unwrap();
        assert!(gate.held_clipboard.is_none());
        assert!(gate.held_primary.is_some());
        assert_eq!(
            *lines.lock().unwrap(),
            vec![
                "app=testapp instance=inst selection=clipboard action=set origin=own gate=expired",
                "app=testapp instance=inst selection=clipboard action=clear",
            ]
        );
    }

    // ----------------------------------------------------------------
    // The copy-out gate: the release re-check of the device object (#11)
    // ----------------------------------------------------------------

    /// A request descriptor of an interface by name (`wl_data_device`'s
    /// destructor is `release`, not `destroy`).
    fn device_destroy_req(iface: &'static Interface, name: &str) -> (u16, &'static MessageDesc) {
        let d = iface.requests.iter().find(|d| d.name == name).unwrap();
        (
            u16::try_from(iface.requests.iter().position(|d| d.name == name).unwrap())
                .expect("opcode fits a u16"),
            d,
        )
    }

    /// Quality-sweep-B #11, release side: a release whose held
    /// write's device object is gone from the connection's tables
    /// must not replay the `set_selection` — the compositor would
    /// treat it as a use-after-free and kill the app. The hold is
    /// expired instead (audited, release-map entry dropped).
    #[test]
    fn release_held_rechecks_the_device_object() {
        let (gate, _release_write) = fresh_gate();
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        let (mut relay, lines) = relay_for_gate_test(Some(gate), map.clone());

        // A hold addressed on device object 5 — which the tables
        // below do NOT track (the device is gone), so the release
        // must expire it instead of forwarding.
        relay.gate.as_mut().unwrap().held_clipboard = Some(HeldWrite {
            raw: b"held bytes".to_vec(),
            source_id: 30,
            device_id: 5,
            expires_at: far_future(),
        });
        map.lock().unwrap().insert(
            "clipboard",
            relay.gate.as_ref().unwrap().release_write.clone(),
        );

        // Poke the release channel as the event loop would: one byte
        // on the gate's release-map end.
        let release_write = relay.gate.as_ref().unwrap().release_write.clone();
        assert_eq!(
            rustix::net::send(release_write.as_ref(), b"c", SendFlags::DONTWAIT).unwrap(),
            1
        );
        let mut ctx = HeldCtx {
            gate: relay.gate.as_mut().unwrap(),
            clipboard: &mut relay.clipboard,
            audit: &relay.audit,
            broker: None,
            release_map: relay.release_map.as_ref(),
            release_write: &release_write,
            tables: &relay.tables,
        };
        Relay::release_held(&mut ctx, &relay.up).unwrap();

        // The hold is gone, nothing was forwarded to the compositor,
        // and the audit records the expiry — not a release.
        assert!(relay.gate.as_ref().unwrap().held_clipboard.is_none());
        assert!(!map.lock().unwrap().contains_key("clipboard"));
        let lines = lines.lock().unwrap();
        assert!(
            lines.iter().any(|l| l.contains("gate=expired")),
            "expected a gate=expired record, got {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("gate=released")));
    }

    /// Quality-sweep-B #11, destroy side: a client `destroy` of a
    /// held write's device object expires the hold (the same
    /// treatment a destroyed source gets), dropping its release-map
    /// entry.
    #[test]
    fn destroy_of_the_device_object_expires_the_hold() {
        let (gate, _release_write) = fresh_gate();
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        let (mut relay, lines) = relay_for_gate_test(Some(gate), map.clone());
        relay.gate.as_mut().unwrap().held_clipboard = Some(HeldWrite {
            raw: b"held bytes".to_vec(),
            source_id: 30,
            device_id: 2,
            expires_at: far_future(),
        });
        map.lock().unwrap().insert(
            "clipboard",
            relay.gate.as_ref().unwrap().release_write.clone(),
        );

        // The app destroys `wl_data_device` object 2 (the device the
        // hold was sent on), through the real observe path. Pin the
        // C convention first (the registry at client id 1) so the
        // tables accept the destroy of the client object 2.
        let reg = crate::proxy::interfaces::lookup("wl_registry").unwrap();
        let bind_desc = reg.requests.iter().find(|d| d.name == "bind").unwrap();
        let bind_op =
            u16::try_from(reg.requests.iter().position(|d| d.name == "bind").unwrap()).unwrap();
        let bind_msg = Message {
            sender_id: 1,
            opcode: bind_op,
            args: vec![
                Argument::Uint(1),
                Argument::Str(Some(Box::new(
                    std::ffi::CString::new("wl_data_device").unwrap(),
                ))),
                Argument::Uint(1),
                Argument::NewId(2),
            ]
            .into(),
        };
        relay
            .tables
            .apply(Dir::ClientToServer, &bind_msg, bind_desc, reg)
            .unwrap();
        // wl_data_device's destructor request is `release` (since 2).
        let (op, desc) = device_destroy_req(&WL_DATA_DEVICE_INTERFACE, "release");
        let destroy_msg = client_msg(2, op, vec![]);
        // The bookkeeping first (as `forward` does), then the gate's
        // destroy path through the real observe.
        relay
            .tables
            .apply(
                Dir::ClientToServer,
                &destroy_msg,
                desc,
                &WL_DATA_DEVICE_INTERFACE,
            )
            .unwrap();
        let parsed = ParsedMessage {
            dir: Dir::ClientToServer,
            sender: &WL_DATA_DEVICE_INTERFACE,
            desc,
            msg: &destroy_msg,
            raw: b"release",
        };
        assert!(!observe(&mut relay, &parsed));
        assert!(!map.lock().unwrap().contains_key("clipboard"));
        let lines = lines.lock().unwrap();
        assert!(
            lines.iter().any(|l| l.contains("gate=expired")),
            "expected a gate=expired record, got {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("gate=released")));
    }

    // ----------------------------------------------------------------
    // The accept loop: transient failures (quality-sweep-B #12)
    // ----------------------------------------------------------------

    /// A transient `accept` failure must not end the event loop: the
    /// loop logs it and keeps accepting (the client reconnects). The
    /// classification itself is a pure function; the loop's handling
    /// is the `accept_is_transient` arm in `event_loop`.
    #[test]
    fn accept_transient_classification() {
        let emfile = io::Error::from_raw_os_error(libc::EMFILE);
        let enfile = io::Error::from_raw_os_error(libc::ENFILE);
        let aborted = io::Error::from_raw_os_error(libc::ECONNABORTED);
        let intr = io::Error::from_raw_os_error(libc::EINTR);
        let again = io::Error::from_raw_os_error(libc::EAGAIN);
        assert!(accept_is_transient(&emfile));
        assert!(accept_is_transient(&enfile));
        assert!(accept_is_transient(&aborted));
        assert!(accept_is_transient(&intr));
        assert!(accept_is_transient(&again));
        // A genuine failure (e.g. the listener fd was closed under
        // us) still ends the loop.
        let bad = io::Error::from_raw_os_error(libc::EBADF);
        assert!(!accept_is_transient(&bad));
    }

    /// The fd-queue cap (quality-sweep-B #12): a peer that sends fds
    /// but never consumes them must not be able to grow the relay's
    /// queue without bound. The cap fails the relay closed once the
    /// queue exceeds `MAX_QUEUED_FDS`.
    #[test]
    fn pump_caps_the_queued_fds() {
        let (down_a, down_b) = UnixStream::pair().unwrap();
        let (up_a, up_b) = UnixStream::pair().unwrap();
        let (audit, _lines) = recording_audit();
        let mut relay = Relay::new(
            down_a,
            up_a,
            RelayConfig {
                tagged_path: PathBuf::from("/tmp/unused"),
                policy: Arc::new(Policy::default()),
                clipboard: ClipboardPolicy::Deny,
                audit,
                broker: None,
                copy_out_gate: false,
                release_map: None,
            },
            None,
        );
        // Seed the queue past the cap (the check fires before any
        // message can drain it).
        for _ in 0..=MAX_QUEUED_FDS {
            let fd = rustix::fs::memfd_create("f", rustix::fs::MemfdFlags::empty()).unwrap();
            relay.down_fds.push_back(fd);
        }
        // Keep the peer ends alive (a dropped Relay would close the
        // sockets the test still reads).
        std::mem::forget((down_b, up_b));
        let end = relay.pump(Dir::ClientToServer).unwrap_err();
        match end {
            RelayEnd::Protocol(p) => assert!(
                p.contains("never consumed"),
                "unexpected protocol error: {p}"
            ),
            other => panic!("expected a Protocol error, got {other:?}"),
        }
    }

    // ----------------------------------------------------------------
    // Reassembly: malformed declared length fails closed
    // ----------------------------------------------------------------

    /// A header declaring fewer than `HEADER_SIZE` bytes can never
    /// assemble — it must be classified malformed (and end up a
    /// protocol error), not buffered as "incomplete" forever.
    #[test]
    fn classify_malformed_declared_length_is_not_incomplete() {
        // word2's bits 16..30 are the total message length; declare 4.
        // (word2 is little-endian at bytes 4..8, so its bits 16..23
        // are byte 6.)
        let mut buf = vec![0u8; wire::HEADER_SIZE];
        buf[6] = 4u8;
        assert_eq!(classify_message_len(&buf), MessageState::Malformed);
        // Extra buffered bytes behind the bogus header change nothing.
        buf.extend_from_slice(&[0u8; 16]);
        assert_eq!(classify_message_len(&buf), MessageState::Malformed);
    }

    /// A header that is only partially arrived stays "incomplete".
    #[test]
    fn classify_partial_header_is_incomplete() {
        assert_eq!(classify_message_len(&[]), MessageState::Incomplete);
        assert_eq!(
            classify_message_len(&[0u8; wire::HEADER_SIZE - 1]),
            MessageState::Incomplete
        );
    }

    /// A well-formed header (length exactly `HEADER_SIZE`, the minimum)
    /// classifies as complete with that length.
    #[test]
    fn classify_complete_header() {
        let mut buf = [0u8; wire::HEADER_SIZE];
        buf[6] = 8; // word2 = 8 << 16 == 8 == HEADER_SIZE
        assert_eq!(
            classify_message_len(&buf),
            MessageState::Complete(wire::HEADER_SIZE)
        );
    }

    // ----------------------------------------------------------------
    // The copy-out gate (Phase 6.5.9)
    // ----------------------------------------------------------------

    /// Poke the gate's release channel (as the event loop would) and
    /// run the relay's drain loop: the held write is forwarded to the
    /// upstream and a two-byte reply frame (`b'1'` + the selection
    /// letter) is written back to the poked end.
    #[test]
    fn relay_release_held_drains_the_poke_and_replies() {
        let (mut gate, release_write) = fresh_gate();
        let raw = b"held set".to_vec();
        gate.held_clipboard = Some(held(raw.clone(), 1, far_future()));
        let mut clipboard = ClipboardGate::new(ClipboardPolicy::Deny);
        let (audit, lines) = recording_audit();

        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);

        // The event loop's poke: one byte on the release end.
        rustix::net::send(release_write.as_ref(), b"c", SendFlags::DONTWAIT).unwrap();

        // The #11 re-check passes only while the hold's device
        // object is live in the tables: bind it as a client object
        // (id 2, the testutil `held()` device id) over a real
        // `wl_registry.bind`.
        let mut tables = ObjectTables::new();
        // Pin the C convention (display 0) with the registry request.
        let reg = crate::proxy::interfaces::lookup("wl_registry").unwrap();
        let bind_desc = reg.requests.iter().find(|d| d.name == "bind").unwrap();
        let bind_op =
            u16::try_from(reg.requests.iter().position(|d| d.name == "bind").unwrap()).unwrap();
        let bind_msg = Message {
            sender_id: 1,
            opcode: bind_op,
            args: vec![
                Argument::Uint(1),
                Argument::Str(Some(Box::new(
                    std::ffi::CString::new("wl_data_device").unwrap(),
                ))),
                Argument::Uint(1),
                Argument::NewId(2),
            ]
            .into(),
        };
        tables
            .apply(Dir::ClientToServer, &bind_msg, bind_desc, reg)
            .unwrap();
        let mut ctx = HeldCtx {
            gate: &mut gate,
            clipboard: &mut clipboard,
            audit: &audit,
            broker: None,
            release_map: None,
            release_write: &release_write,
            tables: &tables,
        };
        Relay::release_held(&mut ctx, &up).unwrap();

        // The held write reached the upstream.
        assert_eq!(drain_socket(&b), raw);
        // The slot is cleared and the audit says released.
        assert!(gate.held_clipboard.is_none());
        assert_eq!(
            *lines.lock().unwrap(),
            vec![
                "app=testapp instance=inst selection=clipboard action=set origin=own gate=released"
            ]
        );
        // The reply frame went back over the poked end.
        let mut reply = [0u8; 2];
        let (n, _) =
            rustix::net::recv(release_write.as_ref(), &mut reply, RecvFlags::DONTWAIT).unwrap();
        assert_eq!((n, &reply), (2, b"1c"));
    }

    /// The reply to a poke with nothing pending is a single `b'0'`.
    #[test]
    fn relay_release_held_nothing_pending_replies_zero() {
        let (mut gate, release_write) = fresh_gate();
        let mut clipboard = ClipboardGate::new(ClipboardPolicy::Deny);
        let (audit, _lines) = recording_audit();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);

        rustix::net::send(release_write.as_ref(), b"c", SendFlags::DONTWAIT).unwrap();
        let tables = ObjectTables::new();
        let mut ctx = HeldCtx {
            gate: &mut gate,
            clipboard: &mut clipboard,
            audit: &audit,
            broker: None,
            release_map: None,
            release_write: &release_write,
            tables: &tables,
        };
        Relay::release_held(&mut ctx, &up).unwrap();
        let mut reply = [0u8; 1];
        let (n, _) =
            rustix::net::recv(release_write.as_ref(), &mut reply, RecvFlags::DONTWAIT).unwrap();
        assert_eq!(n, 1);
        assert_eq!(reply[0], b'0');
    }

    /// A held write whose TTL has run out is expired by the relay's
    /// tick: audited `gate=expired`, the slot cleared, and the release
    /// map entry (when it still points at this relay) removed.
    #[test]
    fn relay_expire_held_audits_and_clears_on_ttl() {
        let (mut gate, release_write) = fresh_gate();
        // Already past its expiry.
        gate.held_clipboard = Some(held(b"raw".into(), 1, Instant::now()));
        gate.held_primary = Some(held(b"p".into(), 2, far_future()));
        let mut clipboard = ClipboardGate::new(ClipboardPolicy::Deny);
        let (audit, lines) = recording_audit();
        // A release map whose entry points at this relay.
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        map.lock()
            .unwrap()
            .insert("clipboard", release_write.clone());

        let tables = ObjectTables::new();
        let mut ctx = HeldCtx {
            gate: &mut gate,
            clipboard: &mut clipboard,
            audit: &audit,
            broker: None,
            release_map: Some(&map),
            release_write: &release_write,
            tables: &tables,
        };
        Relay::expire_held(&mut ctx);

        assert!(gate.held_clipboard.is_none());
        // The not-yet-due primary slot is left alone.
        assert!(gate.held_primary.is_some());
        assert_eq!(
            *lines.lock().unwrap(),
            vec![
                "app=testapp instance=inst selection=clipboard action=set origin=own gate=expired"
            ]
        );
        // The release-map entry for the expired selection is gone.
        assert!(!map.lock().unwrap().contains_key("clipboard"));
    }

    /// The identity guard: expiring one relay must not remove a
    /// release-map entry that has already been re-pointed at a newer
    /// relay's release end.
    #[test]
    fn relay_clear_release_map_entry_is_identity_guarded() {
        let (_gate, my_end) = fresh_gate();
        let other_end = Arc::new(gate_socketpair().unwrap().0);
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        // The entry points at *another* relay's end.
        map.lock().unwrap().insert("clipboard", other_end.clone());
        Relay::clear_release_map_entry(Some(&map), &my_end, "clipboard");
        // It survives: this relay's identity does not match.
        assert!(map.lock().unwrap().contains_key("clipboard"));
        // ...and a matching identity removes it.
        Relay::clear_release_map_entry(Some(&map), &other_end, "clipboard");
        assert!(!map.lock().unwrap().contains_key("clipboard"));
    }

    /// Decision #55: a poisoned release-map lock must not take the
    /// event loop down — the recovery path serves from the table as it
    /// stands, and a stale entry only costs a failed poke (the caller
    /// re-copies).
    #[test]
    fn relay_release_map_survives_a_poisoned_lock() {
        let (_gate, my_end) = fresh_gate();
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        // Poison it: a thread that panics while holding the lock.
        let poison_map = Arc::clone(&map);
        let _ = std::thread::spawn(move || {
            let _guard = poison_map.lock().unwrap();
            panic!("simulated relay-thread panic");
        })
        .join();
        // The entry is in the table (written through the recovery path).
        lock_release_map(&map).insert("clipboard", my_end.clone());
        // The clear path recovers from the poison and works.
        Relay::clear_release_map_entry(Some(&map), &my_end, "clipboard");
        assert!(!lock_release_map(&map).contains_key("clipboard"));
    }
}

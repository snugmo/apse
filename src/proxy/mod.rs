//! The transparent Wayland proxy (`--proxy`).
//!
//! ## Topology
//!
//! The proxy runs two listening sockets:
//!
//! * **public** (`--listen`): the socket the sandboxed app actually
//!   connects to (`WAYLAND_DISPLAY`). It carries *no* security context;
//!   only the proxy accepts on it.
//! * **tagged** (`--tagged-socket`): bound by the proxy and passed to
//!   the compositor via `wp_security_context_manager_v1.create_listener()`
//!   (the tagging lives in `wayland::context`). The proxy never accepts
//!   on it.
//!   For every app connection it opens a fresh connection to that path,
//!   and the compositor — which holds the listener — accepts the other
//!   end and stamps it with the security context
//!   (sandbox_engine/app_id/instance_id).
//!
//! The relay between the two ends of each app connection is a raw,
//! bidirectional pass-through of the Wayland protocol: object IDs pass
//! through unchanged (the proxy never allocates any) and fd arguments
//! are forwarded out-of-band (SCM_RIGHTS) in signature order. Each relay
//! keeps per-connection object bookkeeping ([`objects::ObjectTables`])
//! so it can parse every message — the foundation for the interception
//! phases (global allowlist, clipboard gating, …).
//!
//! The relay is convention-agnostic: it does not assume which object-ID
//! convention the peers use (C libwayland: display at ID 0; Rust
//! wayland-backend: ID 1). Each connection's first message is always
//! addressed to the display, which pins the convention for that
//! connection; two ends that disagree fail closed (see [`objects`]).
//!
//! ## Global allowlist (Phase 2)
//!
//! With an active [`policy::Policy`], the proxy filters the
//! `wl_registry` traffic of each connection: `global` events for
//! interfaces outside the allowlist are dropped (and so is the matching
//! `global_remove`), and any `bind` of a name the client was never
//! shown is answered with a synthetic `wl_display.error`
//! (`invalid_object`) and the connection is torn down. This matters
//! because a client can `bind` a global by name even if it never saw
//! the announcement, so hiding the registry alone would not hide the
//! object. With the default (inactive) policy the proxy is a pure
//! pass-through.
//!
//! ## Selection gate (Phase 3, extended in Phase 5)
//!
//! With an active [`clipboard::ClipboardGate`] (the `deny` policy),
//! the proxy gates the one request shape that moves selection data
//! into a sandboxed app — on *either* of the two protocols that
//! carry selections: `wl_data_offer.receive` (the stable
//! clipboard) and `zwp_primary_selection_offer_v1.receive` (the
//! X-style primary selection, the `wp_primary_selection_unstable_v1`
//! protocol wlroots/sway implements; Phase 5 closed it as a second
//! instance of the same gate, because the stable protocol alone
//! left middle-click paste wide open). Each hands the app's own fd
//! to the compositor, which makes the current selection owner write
//! into it — and the owner may be the host desktop. The gate relays
//! a `receive` only when the data it reads is provably the app's own
//! (a read-back of the selection the app itself set *on that
//! protocol*; the two echo sequences are tracked separately); every
//! other read is dropped silently (the app sees an empty selection
//! instead of crashing). In both policies a `receive` whose fd is
//! not an in-memory channel (memfd/pipe/socket) is a fatal protocol
//! error: compositors do not inspect the fd they are handed, so
//! without the check a sandboxed app could direct selection data
//! into a path in its mount space (the shared `downloads` volume)
//! instead of keeping it in memory.
//!
//! ## The prompt broker (Phase 4)
//!
//! The `deny` policy is a safe default, not a wall: the user may
//! legitimately want to paste host data into the sandbox once in a
//! while. When the relay is configured with a [`broker::BrokerConfig`]
//! (the `--broker-socket` flag), a read the gate would drop is first
//! *asked*: the relay opens a fresh connection to the host broker
//! (which announces the request to the desktop and waits for the
//! user's decision — see [`crate::broker`]) and, if the user allows
//! it, calls [`clipboard::ClipboardGate::unlock`] with the intent
//! window from the answer (1500 ms by default) and forwards the read.
//! The window covers the burst an approved paste usually comes in
//! (one `receive` per mime type, retries); after it, the gate is
//! closed again. A missing broker, a timeout, or a malformed answer
//! keeps the drop — the broker is optional and fails closed.
//!
//! ## The selection audit log (Phase 9)
//!
//! Every selection event the relay observes becomes one record under
//! the `audit` log target (see [`audit`]): a **write** (`set_selection`
//! with a non-NULL source, or a `start_drag`), a **clear** (a NULL
//! source), a **read** (`receive`, with the gate's decision), and a
//! **serve** (a `send` event on one of the app's source objects —
//! the per-mime byte flow behind a write). A serve on the client's
//! active drag source is labeled `selection=drag` (the 6.5.5
//! refinement — a `wl_data_source` is shared by the clipboard and
//! the drag, and the wire does not say which); every other serve is
//! `clipboard` (or `primary` for the zwp protocol). The record
//! carries app, instance, selection, action, origin, mime, the
//! gate's decision, the fd's class, and the payload *size* — never
//! the contents. The default sink writes one line per record, which
//! in deployment reaches the host journal via the unit's
//! `StandardError=journal`: the persistent record, as opposed to the
//! Phase 6 notification (visible in the moment only). The audit is
//! always on while the relay runs (one line per event;
//! `RUST_LOG=warn` suppresses the stream).
//!
//! A payload size is only measurable where a size is reported: a
//! memfd grows as its writer writes, so the relay keeps a duplicate
//! of the relevant fd and re-measures it (an `fstat`, never a read)
//! at a short poll tick until the size settles; a pipe or socket
//! reports no size (the record omits the field). A dropped read
//! records 0 bytes — the app's fd stayed empty, which is the truth.
//!
//! ## Fail-closed
//!
//! Every error path drops both ends of the affected connection (the
//! `OwnedFd`s are dropped, the peers see a clean EOF): a parse error, a
//! protocol violation the bookkeeping detects (message on an unknown
//! object, ID-range violation, reuse of a live ID, bind of an interface
//! the proxy cannot parse), a partial send, or any I/O error. A clean
//! EOF (the app quit, or the compositor closed the tagged connection)
//! ends the relay the same way — that is the normal teardown.
//!
//! One OS thread per app connection; the main thread runs the accept
//! loop on a signalfd (production) or a stop flag (tests).

pub mod audit;
pub mod broker;
pub mod clipboard;
pub mod interfaces;
pub mod objects;
pub mod policy;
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
use std::sync::atomic::{AtomicBool, Ordering};

use log::{debug, info, warn};
use nix::sys::signal::{Signal, Signal::*};
use nix::sys::signalfd::SignalFd;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, send, sendmsg,
};
use std::ffi::{CString, OsString};
use std::time::{Duration, Instant};

use wayland_backend::protocol::{Argument, ArgumentType, Interface, Message, MessageDesc};
use wayland_client::protocol::__interfaces::WL_DISPLAY_INTERFACE;

pub use self::audit::{AuditConfig, AuditRecord, AuditSink, JournalAuditSink, format_audit};
use self::broker::AskOutcome;
pub use self::broker::BrokerConfig;
pub use self::clipboard::{ClipboardGate, ClipboardPolicy};
use self::clipboard::{FdKind, SelectionWrite, fd_class};
use self::objects::{BookkeepingError, Dir, ObjectTables};
pub use self::policy::Policy;

/// Max number of fds accepted in a single `recvmsg` (a Wayland message
/// carries a handful; 28 matches wayland-backend's socket).
const MAX_FDS: usize = 28;
/// Receive chunk size. Wayland messages may in principle be arbitrarily
/// large (str/array arguments); the per-direction reassembly buffer
/// handles whatever exceeds a chunk.
const READ_SIZE: usize = 4096;

// ------------------------------------------------------------------------
// Socket I/O
// ------------------------------------------------------------------------

/// A connected Wayland socket with fd-passing I/O.
///
/// The proxy belongs to neither protocol side, so it cannot use
/// wayland-backend's client or server `Socket`; this mirrors the calls
/// wayland-backend's `rs/socket.rs` makes (`rustix` there, `nix` here)
/// on top of the standalone codec in [`crate::proxy::wire`].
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
    /// `n < bytes.len()` as fatal (a partial send cannot be retried: if
    /// the message carried fds, those were already handed to the
    /// kernel's send buffer, and re-sending them would deliver them
    /// twice). In practice a partial send cannot occur: one message is
    /// at most 4 KiB, far below the (200 KiB-class) socket buffers of a
    /// Unix stream pair whose peer is our own poll-driven loop.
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
        // A truncated ancillary message means the kernel dropped a
        // file descriptor that the message stream expects: on a unix
        // stream socket that is either the control buffer being too
        // small (it is not — it is sized for 28) or a failed dup of
        // a received fd, which is how a SELinux file-receive denial
        // (the receiver must hold `file:read`/`file:write` on the
        // object's type, checked in `security_file_receive`) presents
        // itself. Both are silent data loss: the message bytes arrive
        // intact and the missing fd surfaces one parse later as
        // "references a fd that has not arrived". Fail at the point
        // of loss, with the actual cause.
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
/// The copy-out gate's TTL (Phase 6.5.9): a held `set_selection` that
/// is not released within this long expires (audit + re-notify, never
/// auto-released — the app must re-copy and re-arm).
const GATE_TTL: Duration = Duration::from_secs(30);
/// The copy-out release frame (Phase 6.5.9). The event loop writes
/// one poke byte into the holding relay's release socketpair:
/// `POKE_CLIPBOARD` or `POKE_PRIMARY` (any other byte the relay
/// decodes as "any" — the first pending hold, clipboard preferred).
/// The relay answers with `REPLY_RELEASED` plus the letter of the
/// selection it released, or `REPLY_NONE` alone when nothing was
/// pending (a replace, an expiry, or the app's destroy cleared it).
const POKE_CLIPBOARD: u8 = b'c';
const POKE_PRIMARY: u8 = b'p';
const REPLY_RELEASED: u8 = b'1';
const REPLY_NONE: u8 = b'0';

/// A held `set_selection` (Phase 6.5.9, the copy-out gate): the
/// original wire bytes plus the bookkeeping the relay needs to expire
/// the hold. `set_selection` carries no fd arguments (its signature
/// is `[object (allow-null), uint]`), so the raw bytes alone are
/// enough to replay the request later, unchanged, on release.
struct HeldWrite {
    /// The original wire bytes of the `set_selection` request.
    raw: Vec<u8>,
    /// The app's source object the selection is set to: a `destroy`
    /// of it (or its primary-selection counterpart) expires the hold.
    source_id: u32,
    /// The moment the hold expires without a release (held + the
    /// gate's TTL).
    expires_at: Instant,
}

/// The copy-out gate (Phase 6.5.9): instead of forwarding a sandboxed
/// app's `set_selection` (the *publication* of a selection — the data
/// moves later, on a requester's `receive`, through the unchanged
/// serve path), the relay **holds** the request: the compositor never
/// sees it, the host selection stays what it was, and the data never
/// leaves the sandbox. One pending write is kept per selection (a new
/// copy replaces the pending one); the hold is released by an
/// `apse arm --out` on the relay's per-instance arm socket (the event
/// loop pokes [`Self::release_write`] and reads [`Self::signal`] back),
/// and expires — never auto-released — when the app destroys its
/// source or the TTL elapses (audit `gate=expired` + a
/// re-notification). A `start_drag` is out of scope: it stays
/// pass-through.
struct CopyOutGate {
    held_clipboard: Option<HeldWrite>,
    held_primary: Option<HeldWrite>,
    ttl: Duration,
    /// One end of the release socketpair (polled in [`Relay::run`]
    /// for the poke; the reply is written back on the same end).
    signal: OwnedFd,
    /// The other end of the release socketpair (held by the event
    /// loop's release map and poked when an `apse arm --out`
    /// arrives). It lives on the gate — not the relay — so
    /// [`Self::release`] and the relay's `forward` can both reach it
    /// (the gate's two ends are the whole release channel).
    release_write: Arc<OwnedFd>,
}

impl CopyOutGate {
    fn new(signal: OwnedFd, release_write: Arc<OwnedFd>) -> Self {
        Self {
            held_clipboard: None,
            held_primary: None,
            ttl: GATE_TTL,
            signal,
            release_write,
        }
    }

    /// Whether any selection is currently held (the relay's poll
    /// ticks while this is true, to run the TTL clock).
    fn has_pending(&self) -> bool {
        self.held_clipboard.is_some() || self.held_primary.is_some()
    }

    /// The slot for `selection` (`"clipboard"` or `"primary"`); a
    /// `drag` is never held.
    fn slot_mut(&mut self, selection: &str) -> Option<&mut Option<HeldWrite>> {
        match selection {
            "clipboard" => Some(&mut self.held_clipboard),
            "primary" => Some(&mut self.held_primary),
            _ => None,
        }
    }

    /// Expire the hold whose source object the app just destroyed.
    /// Returns the selection whose slot was cleared (the caller
    /// audits `gate=expired` and re-notifies). A destroyed-and-
    /// re-created source with a reused id can expire a new hold: the
    /// error only drops a pending copy (the app re-copies and
    /// re-arms), never releases one.
    fn expire_source(&mut self, source_id: u32) -> Option<&'static str> {
        if self
            .held_clipboard
            .as_ref()
            .is_some_and(|h| h.source_id == source_id)
        {
            self.held_clipboard.take();
            return Some("clipboard");
        }
        if self
            .held_primary
            .as_ref()
            .is_some_and(|h| h.source_id == source_id)
        {
            self.held_primary.take();
            return Some("primary");
        }
        None
    }

    /// Fire the rate-limited copy-out notification for `selection`
    /// (every `set` path: the ungated forward, the hold, and the
    /// expiries): fail-open, like Phase 6 — a missing or unreachable
    /// broker only loses the notice, never the write.
    fn note(clipboard: &mut ClipboardGate, broker: Option<&BrokerConfig>, selection: &str) {
        if let Some(broker) = broker.filter(|b| b.notify_copy_out) {
            if clipboard.note_copy_out(selection) {
                if let Err(e) = broker.notify_write(selection) {
                    warn!(
                        "{selection} copy-out note: broker unreachable ({e}); the notification is lost"
                    );
                }
            } else {
                debug!(
                    "{selection} copy-out note suppressed (a notification for \
                     this selection is still fresh)"
                );
            }
        }
    }

    /// Release the hold for `selection` (a poke arrived over the
    /// release socketpair): forward the held `set_selection` bytes to
    /// the compositor (they carry no fds) and audit `gate=released`.
    /// `selection` is `"clipboard"`, `"primary"`, or `"any"` (the
    /// first pending, clipboard preferred). Returns, when a hold was
    /// released, the selection that was (the caller updates the
    /// release map and re-arms the clipboard gate's attribution);
    /// `None` when nothing was pending (a replace, an expiry, or the
    /// app's destroy already cleared it).
    fn release(
        &mut self,
        selection: &str,
        up: &ProxySocket,
        audit: &AuditConfig,
    ) -> Result<Option<&'static str>, RelayEnd> {
        let which: &'static str = match selection {
            "clipboard" => "clipboard",
            "primary" => "primary",
            "any" => {
                if self.held_clipboard.is_some() {
                    "clipboard"
                } else if self.held_primary.is_some() {
                    "primary"
                } else {
                    return Ok(None);
                }
            }
            // An unknown selection name: treat it as a no-op poke
            // (the caller got a bad name, not a pending hold).
            _ => return Ok(None),
        };
        let Some(h) = self.slot_mut(which).unwrap().take() else {
            // Nothing pending in the named slot: the poke raced a
            // replace, an expiry, or the app's destroy.
            debug!("copy-out release: no pending {which} hold to release");
            return Ok(None);
        };
        let n = up.send(&h.raw, &[]).map_err(RelayEnd::Io)?;
        if n != h.raw.len() {
            return Err(RelayEnd::Protocol(format!(
                "partial send of the held {which} set_selection on release ({n} of {} bytes)",
                h.raw.len()
            )));
        }
        audit.audit(&AuditRecord {
            selection: which,
            action: "set",
            origin: Some("own"),
            mime: None,
            gate: Some("released"),
            fd_kind: None,
            payload_bytes: None,
        });
        info!("{which} copy-out released: the held set_selection is forwarded to the compositor");
        Ok(Some(which))
    }
}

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

/// The copy-out gate's release channel (Phase 6.5.9): a
/// `SOCK_STREAM` unix socketpair, one end polled in the relay's `run`
/// loop (it receives the poke and sends the reply), the other stored
/// in the release map and poked by the event loop (the raw call is
/// shared with the satellites and the supervisor in `crate::fds`).
fn gate_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    crate::fds::create_socketpair()
}

/// A pending payload-size measurement (Phase 9): a retained duplicate
/// of an fd that will carry selection payload across this
/// connection.
///
/// The size is not known at the moment the fd crosses the boundary —
/// the writer (the selection owner, for a forwarded `read`; the app
/// itself, for a `send` on one of its sources) fills it *after* the
/// message, out of band — so the relay keeps a duplicate and
/// re-measures it (`fstat`, never a read: the data is the app's or
/// the owner's, and the audit must not touch it) at each tick until
/// it settles. A memfd reports a size; a pipe/socket does not (such
/// a probe is resolved at once, without a size), and a writer that
/// never writes leaves 0 (the record says so).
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

/// The per-message view of a relay's shared state: the disjoint
/// borrows [`Relay::pump`] hands to [`RelayContext::forward`] and its
/// two helpers (the selection-write observer and the interceptor).
///
/// Each field borrows a *different* field of the owning [`Relay`]
/// (one reference per field, disjoint mutability), so a method on the
/// context may borrow any single field's referent at a time. The
/// parsed sender/desc values are `&'static`, so no message ever
/// holds a borrow into the relay across the helpers' calls.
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
/// (moved) to `Relay::new`. The per-connection clone is cheap —
/// the path is a string copy, the policy is an `Arc`, the
/// clipboard policy and the copy-out flag are `Copy`, and the
/// audit/broker/release-map fields are the same values the loop
/// used to clone argument-by-argument.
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
                Self::expire_held(
                    gate,
                    &mut self.clipboard,
                    &mut self.audit,
                    self.broker.as_ref(),
                    self.release_map.as_ref(),
                    &release_write,
                );
                if gate_ready
                    && let Err(end) = Self::release_held(
                        gate,
                        &self.up,
                        &mut self.clipboard,
                        &mut self.audit,
                        self.release_map.as_ref(),
                        &release_write,
                    )
                {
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
    fn expire_held(
        gate: &mut CopyOutGate,
        clipboard: &mut ClipboardGate,
        audit: &mut AuditConfig,
        broker: Option<&BrokerConfig>,
        release_map: Option<&ReleaseMap>,
        release_write: &Arc<OwnedFd>,
    ) {
        if !gate.has_pending() {
            return;
        }
        let now = Instant::now();
        for which in ["clipboard", "primary"] {
            let slot = gate.slot_mut(which).unwrap();
            let due = slot.as_ref().is_some_and(|h| now >= h.expires_at);
            if due && slot.take().is_some() {
                debug!(
                    "{which} gate: the held write expired (its {} s TTL elapsed); the app \
                     must re-copy and re-arm",
                    gate.ttl.as_secs()
                );
                audit.audit(&AuditRecord {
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
                Self::clear_release_map_entry(release_map, release_write, which);
                CopyOutGate::note(clipboard, broker, which);
            }
        }
    }

    /// Drain the release socketpair (the event loop wrote one poke
    /// byte per pending arm request, possibly coalesced) and, for
    /// each, release the matching held write, write the reply back
    /// (a two-byte frame: `b'1'` + the selection's letter `'c'`/`'p'`
    /// when a hold was released, `b'0'` alone when nothing was
    /// pending), and update the shared state the release affects:
    /// the release map (the entry now points at no hold) and the
    /// clipboard gate's attribution (the forwarded write's echo must
    /// be re-attributed own). The poke byte names the selection
    /// (`'c'`/`'p'`) or is `'a'` for "the first pending, whichever
    /// that is".
    fn release_held(
        gate: &mut CopyOutGate,
        up: &ProxySocket,
        clipboard: &mut ClipboardGate,
        audit: &mut AuditConfig,
        release_map: Option<&ReleaseMap>,
        release_write: &Arc<OwnedFd>,
    ) -> Result<(), RelayEnd> {
        let mut buf = [0u8; 64];
        loop {
            let n = match rustix::net::recv(&gate.signal, &mut buf, RecvFlags::DONTWAIT) {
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
                let released = gate.release(selection, up, audit)?;
                let reply = match released {
                    Some(which) => {
                        // The hold is gone: re-arm the clipboard gate's
                        // attribution so the compositor's echo of the
                        // just-forwarded write is attributed own (the app's
                        // own read-back must keep working under deny), and
                        // drop this relay's release-map entry.
                        clipboard.rearm_pending(which);
                        Self::clear_release_map_entry(release_map, release_write, which);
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
                if let Err(e) = rustix::net::send(&gate.signal, &reply, SendFlags::DONTWAIT) {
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
            let mut m = map.lock().unwrap();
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
        let mut chunk = [0u8; READ_SIZE];
        let n = sock.recv(&mut chunk, fds).map_err(RelayEnd::Io)?;
        if n == 0 {
            return Err(RelayEnd::Eof);
        }
        reassembled.extend_from_slice(&chunk[..n]);
        loop {
            let len = match wire::message_len(reassembled) {
                Some(len) => len,
                None => return Ok(()),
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
    /// The shape follows what a real compositor posts for a display-level
    /// failure — both `libwayland` (`wl_resource_post_error(
    /// display_resource, WL_DISPLAY_ERROR_*, …)`) and wayland-backend
    /// (`Client::post_display_error`) emit it from the display object,
    /// with the `object_id` argument also naming the display:
    /// `error(object_id, code, message)`.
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
        // several complete messages, each with its own fds (a
        // client's or compositor's flush batches all buffered
        // messages and all buffered fds into one `sendmsg`; `recv`
        // collected them in arrival order, ahead of this loop):
        // this message takes the next `take` fds from the *front*
        // of the queue — the ones it sent first — and the remainder
        // is left for the messages after it.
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
        if self.observe_selection_write(dir, sender, desc, &msg, raw) {
            return Ok(());
        }

        // ---- Phase 2 + 3 (+ 5): the interceptors. ----
        let action = self.intercept(down, dir, desc, sender, &msg)?;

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
    // A client `set_selection` with a non-NULL source is the app
    // placing data on that selection — the one direction that
    // moves data *out* of the sandbox (the read-gate below covers
    // the reverse); a NULL source clears it. No interceptor
    // touches `set_selection`: the request is always forwarded.
    // But two things happen here:
    //
    // * Phase 9: one audit record per event (`set` or `clear`).
    //   The `set` records the *declaration* — the data itself is
    //   served later, per mime, as the `serve` records (a `send`
    //   event on the app's source objects), which is where the
    //   payload size is measured. A `set` is always `own` (the
    //   source is one this client created).
    // * Phase 6: a copy-out *notification* (fire-and-forget) for a
    //   `set` only — a `clear` places nothing, so there is nothing
    //   to warn about. Fail-open: a missing/unreachable broker
    //   only loses the notice; the write is forwarded regardless.
    //   Rate-limited (Phase 6 follow-up): the gate fires at most
    //   one per selection per window (one second by default) — a
    //   rapid copier's burst of writes collapses to that; the
    //   audit record above still lands for every write.
    // Phase 6.5.9: the app destroying the source of a held write
    // (a `wl_data_source.destroy` or a
    // `zwp_primary_selection_source_v1.destroy`) expires it —
    // the data the hold names is gone, so there is nothing left
    // to release. A `set` that was *held* is the only write the
    // relay never forwarded, so the source object is still alive
    // (the compositor never learned of it) and can be destroyed.
    fn observe_selection_write(
        &mut self,
        dir: Dir,
        sender: &Interface,
        desc: &MessageDesc,
        msg: &Message<u32, OwnedFd>,
        raw: &[u8],
    ) -> bool {
        if let Some((selection, write)) = ClipboardGate::set_selection(dir, sender, desc, msg) {
            match write {
                SelectionWrite::Set => {
                    // The app's source the selection is set to (the
                    // first argument; the bookkeeping guarantees the
                    // object is one this client created).
                    let source_id = match msg.args.first() {
                        Some(Argument::Object(id)) => *id,
                        _ => 0,
                    };
                    // Phase 6.5.9: with the copy-out gate active, a
                    // `set` of the clipboard or the primary selection
                    // is *held* — stored here, audited `gate=held`,
                    // and never forwarded (the compositor never sees
                    // it, so the host selection stays what it was and
                    // the data never leaves the sandbox until a
                    // release). A new copy replaces the pending one.
                    // The tripwire still fires on the hold. A `drag`
                    // `set` (a `start_drag`) is out of scope and
                    // stays pass-through.
                    let held = if let (true, Some(g)) =
                        (!matches!(selection, "drag"), self.gate.as_mut())
                    {
                        let now = Instant::now();
                        *g.slot_mut(selection).unwrap() = Some(HeldWrite {
                            raw: raw.to_vec(),
                            source_id,
                            expires_at: now + g.ttl,
                        });
                        self.audit.audit(&AuditRecord {
                            selection,
                            action: "set",
                            origin: Some("own"),
                            mime: None,
                            gate: Some("held"),
                            fd_kind: None,
                            payload_bytes: None,
                        });
                        CopyOutGate::note(self.clipboard, self.broker, selection);
                        true
                    } else {
                        self.audit.audit(&AuditRecord {
                            selection,
                            action: "set",
                            origin: Some("own"),
                            mime: None,
                            gate: None,
                            fd_kind: None,
                            payload_bytes: None,
                        });
                        CopyOutGate::note(self.clipboard, self.broker, selection);
                        false
                    };
                    if held {
                        // The held write is not forwarded (the
                        // compositor never sees it), so undo the
                        // pending attribution `observe` set just
                        // before: leaving it set would make the next
                        // `data_offer` — a *foreign* one — mis-
                        // attribute own (a read-gate bypass). And
                        // point the release map's entry for this
                        // selection at this relay's release end (a
                        // new copy replaces the previous entry).
                        self.clipboard.cancel_pending(selection);
                        if let (Some(map), Some(g)) = (self.release_map, self.gate.as_ref()) {
                            map.lock()
                                .unwrap()
                                .insert(selection, g.release_write.clone());
                        }
                        return true;
                    }
                }
                SelectionWrite::Clear => {
                    // The origin removed is whatever the gate last
                    // attributed to this selection. `observe` (run
                    // before this) leaves that state untouched by the
                    // clear request itself — it is updated later, by
                    // the compositor's confirming `selection` echo —
                    // so this is the origin of the selection that is
                    // about to be cleared.
                    let origin = if selection == "primary" {
                        self.clipboard.primary_selection_origin()
                    } else {
                        self.clipboard.selection_origin()
                    };
                    self.audit.audit(&AuditRecord {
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

        if dir == Dir::ClientToServer
            && desc.name == "destroy"
            && matches!(
                sender.name,
                "wl_data_source" | "zwp_primary_selection_source_v1"
            )
            && let Some(g) = self.gate.as_mut()
            && let Some(selection) = g.expire_source(msg.sender_id)
        {
            debug!(
                "{selection} gate: the app destroyed the source of the held write; \
                 the hold is expired"
            );
            self.audit.audit(&AuditRecord {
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
            Relay::clear_release_map_entry(self.release_map, &g.release_write, selection);
        }
        false
    }

    // ---- Phase 2 + 3 (+ 5): the interceptors. ----
    // Only `wl_registry` and the `receive` requests of the two
    // selection protocols (`wl_data_offer`, and
    // `zwp_primary_selection_offer_v1` since Phase 5) are
    // decided on; everything else is a straight pass-through.
    //
    // Phase 2, the global allowlist: a hidden global is never
    // announced to the client, so the only way it could be
    // reached is a `bind` of a name the client was never shown —
    // the proxy rejects that with a fatal `invalid_object` error
    // instead of letting the compositor create the object by name.
    //
    // Phase 3, the clipboard receive-gate: a `receive` (client →
    // server) is the only request that hands a client-created fd
    // to the selection owner for the owner to write into. Under
    // `deny` the request is forwarded only when the data it reads
    // is provably the app's own (a read-back of the selection or
    // drag the app itself set); otherwise it is consumed silently
    // — the compositor never serves it, the app's fd (an
    // in-memory channel, see the fd sanity check) stays empty,
    // and the app sees an empty clipboard read instead of
    // crashing. An error here (a `receive` fd that is not an
    // in-memory channel, in either policy) fails the connection
    // closed.
    /// The interceptors (Phase 2+3+5+6+9): the selection read gate,
    /// the serve audit (the copy-out), and the global allowlist.
    /// Everything not matched is forwarded.
    fn intercept(
        &mut self,
        down: &ProxySocket,
        dir: Dir,
        desc: &MessageDesc,
        sender: &Interface,
        msg: &Message<u32, OwnedFd>,
    ) -> Result<ForwardAction, RelayEnd> {
        if dir == Dir::ClientToServer
            && desc.name == "receive"
            && matches!(
                sender.name,
                "wl_data_offer" | "zwp_primary_selection_offer_v1"
            )
        {
            self.intercept_selection_read(sender, msg)
        } else if dir == Dir::ServerToClient
            && desc.name == "send"
            && matches!(
                sender.name,
                "wl_data_source" | "zwp_primary_selection_source_v1"
            )
        {
            self.intercept_selection_serve(sender, msg)
        } else if sender.name == "wl_registry" {
            self.intercept_registry(down, dir, desc, msg)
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
        // selection owner will fill.
        let mime = first_str_arg(msg).unwrap_or_default();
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
            (ForwardAction::Drop, Some(broker)) => match broker.ask(selection, &mime) {
                Ok(AskOutcome::Allow { via }) => {
                    self.clipboard.unlock(Instant::now() + broker.window);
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
            mime: Some(mime),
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
        // Phase 9: audit the serve. A `send(mime, fd)` on the
        // app's source object is the compositor telling the app
        // to write its own data for a requester's read — the
        // per-mime byte flow behind a `set`/`start_drag`. The
        // data is the app's (a copy-out), so the origin is `own`
        // and there is no gate; we record the mime, the fd's
        // class, and (when measurable) the size the app writes.
        // The event is always forwarded (the app is entitled to
        // it; no interceptor drops a `send`).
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
        let mime = first_str_arg(msg).unwrap_or_default();
        let send_fd = first_fd_arg(msg);
        let fd_kind: Option<FdKind> = send_fd.and_then(fd_class);
        let record = AuditRecord {
            selection,
            action: "serve",
            origin: Some("own"),
            mime: Some(mime),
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
        dir: Dir,
        desc: &MessageDesc,
        msg: &Message<u32, OwnedFd>,
    ) -> Result<ForwardAction, RelayEnd> {
        let action = match (dir, desc.name) {
            (Dir::ServerToClient, "global") => {
                let (name, iface) = match (&msg.args[0], &msg.args[1]) {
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
                let name = match &msg.args[0] {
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
                    // Shown (the client must be told to drop its binding)
                    // or a stray removal the client will ignore.
                    self.globals.shown.remove(&name);
                    ForwardAction::Forward
                }
            }
            (Dir::ClientToServer, "bind") => {
                let name = match &msg.args[0] {
                    Argument::Uint(n) => *n,
                    _ => {
                        return Err(RelayEnd::Protocol(
                            "malformed wl_registry.bind request".into(),
                        ));
                    }
                };
                if self.globals.shown.contains(&name) {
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
    let mut raw = [0u8; 1024];
    use std::io::{Read, Write};
    let n = stream.read(&mut raw)?;
    let line = String::from_utf8(raw[..n].to_vec()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the arm request is not UTF-8: {e}"),
        )
    })?;
    let request = crate::broker::decode_arm_release(line.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad arm request: {e}")))?;
    // Which held selection to poke: the named one, or — unnamed — the
    // first pending one, clipboard preferred (the release map's keys
    // name the held selections, so the choice needs no peek into any
    // relay).
    let key: &'static str = match request.selection.as_deref() {
        Some("primary") => "primary",
        Some(_) => "clipboard",
        None => {
            let m = release_map
                .as_ref()
                .map(|m| m.lock().unwrap())
                .expect("checked by the caller");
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
            .and_then(|m| m.lock().unwrap().get(key).cloned());
        match entry {
            Some(write) => {
                let poke = if key == "primary" {
                    POKE_PRIMARY
                } else {
                    POKE_CLIPBOARD
                };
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
                    match rustix::net::recv(&write, &mut frame[..2 - got], RecvFlags::DONTWAIT) {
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
    let ack = crate::broker::encode_arm_release_ack(&crate::broker::ArmReleaseAck {
        v: crate::broker::PROTOCOL_VERSION,
        kind: crate::broker::ARM_RELEASE_ACK_KIND.to_owned(),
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
    // The per-connection clone (the loop keeps its own): cheap — the
    // policy is an `Arc`, and the rest is the same payload the loop
    // used to pass argument-by-argument.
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
                match handle_signal(sf)? {
                    SignalAction::Exit => return Ok(LoopEnd::Stopped),
                    SignalAction::ReExec => return Ok(LoopEnd::ReExec),
                    SignalAction::Continue => {}
                }
            } else if let Some(al) = arm_listener.as_ref().filter(|_| idx + 1 == polls.len()) {
                match al.accept() {
                    Ok((stream, _)) => {
                        if let Err(e) = handle_arm_request(stream, cfg.release_map.as_ref()) {
                            warn!("arm socket: {e}");
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            } else {
                match public.accept() {
                    Ok((stream, _)) => {
                        if let Err(e) = spawn_relay(stream, cfg) {
                            warn!("dropping app connection: {e}");
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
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

// ------------------------------------------------------------------------
// Signals
// ------------------------------------------------------------------------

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

fn handle_signal(sigfd: &SignalFd) -> io::Result<SignalAction> {
    let siginfo = sigfd
        .read_signal()
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "signalfd closed"))?;
    let signal = Signal::try_from(siginfo.ssi_signo as i32).map_err(|e| {
        io::Error::other(format!("unknown signal number {}: {e}", siginfo.ssi_signo))
    })?;
    Ok(interpret_signal(signal))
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
    loop {
        match handle_signal(&sigfd)? {
            SignalAction::Continue => {}
            SignalAction::Exit => return Ok(LoopEnd::Stopped),
            SignalAction::ReExec => return Ok(LoopEnd::ReExec),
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

    // ----------------------------------------------------------------
    // The copy-out gate (Phase 6.5.9)
    // ----------------------------------------------------------------

    /// A capturing audit sink for the gate unit tests: records the
    /// rendered lines in emission order.
    struct RecordSink {
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl AuditSink for RecordSink {
        fn audit(&self, app: &str, instance: &str, record: &AuditRecord) {
            self.lines
                .lock()
                .unwrap()
                .push(format_audit(app, instance, record));
        }
    }

    fn recording_audit() -> (AuditConfig, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let audit = AuditConfig::with_sink(
            "testapp".into(),
            "inst".into(),
            Arc::new(RecordSink {
                lines: lines.clone(),
            }),
        );
        (audit, lines)
    }

    /// A gate over a fresh release socketpair, both ends live.
    fn fresh_gate() -> (CopyOutGate, Arc<OwnedFd>) {
        let (signal, release_write) = gate_socketpair().unwrap();
        let release_write = Arc::new(release_write);
        let gate = CopyOutGate::new(signal, release_write.clone());
        (gate, release_write)
    }

    /// A held clipboard write whose raw bytes are a known pattern and
    /// whose source id and expiry are set by the caller.
    fn held(raw: Vec<u8>, source_id: u32, expires_at: Instant) -> HeldWrite {
        HeldWrite {
            raw,
            source_id,
            expires_at,
        }
    }

    /// Drain every byte currently queued on a unix stream socket
    /// without blocking. A stream socket never delivers EOF unless
    /// its peer shuts it down or drops it, so a blocking
    /// `read_to_end` on a live protocol socket hangs forever (the
    /// release forwards over the socket and never shuts it down) —
    /// the drain ends on EAGAIN, exactly how the relay's own read
    /// loop works (LESSONS #95).
    fn drain_socket(stream: &UnixStream) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = match rustix::net::recv(stream.as_fd(), &mut buf, RecvFlags::DONTWAIT) {
                Ok((_, n)) => n,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => break,
                Err(e) => panic!("drain: {e:?}"),
            };
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    }

    #[test]
    fn gate_socketpair_creates_a_working_pair() {
        let (a, b) = gate_socketpair().unwrap();
        rustix::net::send(a.as_fd(), b"x", SendFlags::DONTWAIT).unwrap();
        let mut buf = [0u8; 1];
        let (n, _) = rustix::net::recv(b.as_fd(), &mut buf, RecvFlags::DONTWAIT).unwrap();
        assert_eq!(n, 1);
        assert_eq!(buf, [b'x']);
    }

    #[test]
    fn gate_slot_mut_maps_the_two_selections_and_refuses_drag() {
        let (mut g, _) = fresh_gate();
        // Each selection lands in its own slot.
        assert!(g.slot_mut("clipboard").is_some());
        assert!(g.slot_mut("primary").is_some());
        g.held_clipboard = Some(held(b"c".into(), 1, far_future()));
        g.held_primary = Some(held(b"p".into(), 2, far_future()));
        assert!(g.held_clipboard.is_some());
        assert!(g.held_primary.is_some());
        // A drag is never held.
        assert!(g.slot_mut("drag").is_none());
        // An unknown selection is a no-op too (defensive).
        assert!(g.slot_mut("nope").is_none());
    }

    #[test]
    fn gate_has_pending_tracks_the_slots() {
        let (mut g, _) = fresh_gate();
        assert!(!g.has_pending());
        g.held_clipboard = Some(held(b"c".into(), 1, far_future()));
        assert!(g.has_pending());
        g.held_clipboard = None;
        assert!(!g.has_pending());
        g.held_primary = Some(held(b"p".into(), 2, far_future()));
        assert!(g.has_pending());
    }

    #[test]
    fn gate_expire_source_cleared_slot() {
        let (mut g, _) = fresh_gate();
        g.held_clipboard = Some(held(b"raw".into(), 7, far_future()));
        assert_eq!(g.expire_source(7), Some("clipboard"));
        assert!(g.held_clipboard.is_none());
        // The primary slot is untouched.
        g.held_primary = Some(held(b"p".into(), 8, far_future()));
        assert_eq!(g.expire_source(8), Some("primary"));
        assert!(g.held_primary.is_none());
    }

    #[test]
    fn gate_expire_source_wrong_id_is_a_noop() {
        let (mut g, _) = fresh_gate();
        g.held_clipboard = Some(held(b"raw".into(), 7, far_future()));
        g.held_primary = Some(held(b"p".into(), 8, far_future()));
        assert_eq!(g.expire_source(99), None);
        // Neither slot was cleared.
        assert!(g.held_clipboard.is_some());
        assert!(g.held_primary.is_some());
    }

    #[test]
    fn gate_release_forwards_bytes_and_clears() {
        let (mut g, _) = fresh_gate();
        let raw = b"set_selection bytes".to_vec();
        g.held_clipboard = Some(held(raw.clone(), 1, far_future()));
        let (audit, lines) = recording_audit();

        // The "up" end the release writes to; a real socketpair.
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);
        assert_eq!(
            g.release("clipboard", &up, &audit).unwrap(),
            Some("clipboard")
        );
        assert!(g.held_clipboard.is_none());
        // The held bytes reached the peer, byte for byte.
        assert_eq!(drain_socket(&b), raw);
        // The audit says released, not held.
        assert_eq!(
            *lines.lock().unwrap(),
            vec![
                "app=testapp instance=inst selection=clipboard action=set origin=own gate=released"
            ]
        );
    }

    #[test]
    fn gate_release_nothing_pending_returns_none() {
        let (mut g, _) = fresh_gate();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);
        let (audit, lines) = recording_audit();
        assert_eq!(g.release("clipboard", &up, &audit).unwrap(), None);
        // And an unknown selection is a no-op poke too.
        assert_eq!(g.release("nope", &up, &audit).unwrap(), None);
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn gate_release_any_prefers_clipboard() {
        let (mut g, _) = fresh_gate();
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);
        let (audit, _lines) = recording_audit();
        g.held_clipboard = Some(held(b"c".into(), 1, far_future()));
        g.held_primary = Some(held(b"p".into(), 2, far_future()));
        // "any" releases the clipboard first.
        assert_eq!(g.release("any", &up, &audit).unwrap(), Some("clipboard"));
        // ...and the next "any" releases the primary.
        assert_eq!(g.release("any", &up, &audit).unwrap(), Some("primary"));
        // The two single-byte writes were sent back-to-back; one
        // `recv` may return either or both, the drain takes them all.
        let got = drain_socket(&b);
        assert_eq!(got.len(), b"c".len() + b"p".len());
    }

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
        let (mut audit, lines) = recording_audit();

        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);

        // The event loop's poke: one byte on the release end.
        rustix::net::send(release_write.as_ref(), b"c", SendFlags::DONTWAIT).unwrap();

        Relay::release_held(
            &mut gate,
            &up,
            &mut clipboard,
            &mut audit,
            None,
            &release_write,
        )
        .unwrap();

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
        let (mut audit, _lines) = recording_audit();
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let up = ProxySocket::new(a);

        rustix::net::send(release_write.as_ref(), b"c", SendFlags::DONTWAIT).unwrap();
        Relay::release_held(
            &mut gate,
            &up,
            &mut clipboard,
            &mut audit,
            None,
            &release_write,
        )
        .unwrap();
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
        let (mut audit, lines) = recording_audit();
        // A release map whose entry points at this relay.
        let map: ReleaseMap = Arc::new(Mutex::new(HashMap::new()));
        map.lock()
            .unwrap()
            .insert("clipboard", release_write.clone());

        Relay::expire_held(
            &mut gate,
            &mut clipboard,
            &mut audit,
            None,
            Some(&map),
            &release_write,
        );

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

    fn far_future() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }
}

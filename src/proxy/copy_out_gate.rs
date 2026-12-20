//! The copy-out gate (Phase 6.5.9): instead of forwarding a sandboxed
//! app's `set_selection` (the *publication* of a selection — the data
//! moves later, on a requester's `receive`, through the unchanged
//! serve path), the relay **holds** the request: the compositor never
//! sees it, the host selection stays what it was, and the data never
//! leaves the sandbox. One pending write is kept per selection (a new
//! copy replaces the pending one); the hold is released by an
//! `apse arm --out` on the relay's per-instance arm socket (the event
//! loop pokes `release_write` and reads the reply back on `signal`), and expires —
//! never auto-released — when the app destroys its source or the TTL
//! elapses (audit `gate=expired` + a re-notification). A `start_drag`
//! is out of scope: it stays pass-through.
//!
//! The relay ([`super`]) drives the gate — `forward` holds the writes,
//! `expire_held`/`release_held` run its clocks and the release — while
//! this module owns the hold state ([`CopyOutGate`], [`HeldWrite`]),
//! the release frame ([`POKE_CLIPBOARD`]/[`POKE_PRIMARY`] and the
//! [`REPLY_RELEASED`]/[`REPLY_NONE`] answers, documented on those
//! constants) and the release socketpair ([`gate_socketpair`]).

use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use log::{debug, info, warn};

use super::{AuditConfig, AuditRecord, BrokerConfig, ClipboardGate, ProxySocket, RelayEnd};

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
pub(super) const POKE_CLIPBOARD: u8 = b'c';
pub(super) const POKE_PRIMARY: u8 = b'p';
pub(super) const REPLY_RELEASED: u8 = b'1';
pub(super) const REPLY_NONE: u8 = b'0';

/// A held `set_selection` (Phase 6.5.9, the copy-out gate): the
/// original wire bytes plus the bookkeeping the relay needs to expire
/// the hold. `set_selection` carries no fd arguments (its signature
/// is `[object (allow-null), uint]`), so the raw bytes alone are
/// enough to replay the request later, unchanged, on release.
pub(super) struct HeldWrite {
    /// The original wire bytes of the `set_selection` request.
    pub(super) raw: Vec<u8>,
    /// The app's source object the selection is set to: a `destroy`
    /// of it (or its primary-selection counterpart) expires the hold.
    pub(super) source_id: u32,
    /// The `wl_data_device` / `zwp_primary_selection_device_v1`
    /// object the request was sent on: a `destroy` of it expires the
    /// hold, and a release re-checks it against the object tables
    /// before forwarding (quality-sweep-B #11 — replaying on a
    /// destroyed device gets the compositor to kill the app).
    pub(super) device_id: u32,
    /// The moment the hold expires without a release (held + the
    /// gate's TTL).
    pub(super) expires_at: Instant,
}

/// The gate itself — one pending [`HeldWrite`] per selection plus the
/// two ends of the release socketpair; the hold/replace/expiry
/// semantics are in the [module docs](self).
pub(super) struct CopyOutGate {
    pub(super) held_clipboard: Option<HeldWrite>,
    pub(super) held_primary: Option<HeldWrite>,
    pub(super) ttl: Duration,
    /// One end of the release socketpair (polled in the relay's `run`
    /// loop for the poke; the reply is written back on the same end).
    pub(super) signal: OwnedFd,
    /// The other end of the release socketpair (held by the event
    /// loop's release map and poked when an `apse arm --out`
    /// arrives). It lives on the gate — not the relay — so
    /// [`CopyOutGate::release`] and the relay's `forward` can both reach it
    /// (the gate's two ends are the whole release channel).
    pub(super) release_write: Arc<OwnedFd>,
}

impl CopyOutGate {
    pub(super) fn new(signal: OwnedFd, release_write: Arc<OwnedFd>) -> Self {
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
    pub(super) fn has_pending(&self) -> bool {
        self.held_clipboard.is_some() || self.held_primary.is_some()
    }

    /// The slot for `selection` (`"clipboard"` or `"primary"`); a
    /// `drag` is never held.
    pub(super) fn slot_mut(&mut self, selection: &str) -> Option<&mut Option<HeldWrite>> {
        match selection {
            "clipboard" => Some(&mut self.held_clipboard),
            "primary" => Some(&mut self.held_primary),
            _ => None,
        }
    }

    /// Expire the hold whose *device* object the app just
    /// destroyed. Same reasoning as [`Self::expire_source`] (and the
    /// same id-reuse caveat): the error only drops a pending copy,
    /// never releases one. Returns the selection whose slot was
    /// cleared (the caller audits `gate=expired`).
    pub(super) fn expire_device(&mut self, device_id: u32) -> Option<&'static str> {
        if self
            .held_clipboard
            .as_ref()
            .is_some_and(|h| h.device_id == device_id)
        {
            self.held_clipboard.take();
            return Some("clipboard");
        }
        if self
            .held_primary
            .as_ref()
            .is_some_and(|h| h.device_id == device_id)
        {
            self.held_primary.take();
            return Some("primary");
        }
        None
    }

    /// Expire the hold whose source object the app just destroyed.
    /// Returns the selection whose slot was cleared (the caller
    /// audits `gate=expired` and re-notifies). A destroyed-and-
    /// re-created source with a reused id can expire a new hold: the
    /// error only drops a pending copy (the app re-copies and
    /// re-arms), never releases one.
    pub(super) fn expire_source(&mut self, source_id: u32) -> Option<&'static str> {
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

    /// Release the hold for `selection` (a poke arrived over the
    /// release socketpair): forward the held `set_selection` bytes to
    /// the compositor (they carry no fds) and audit `gate=released`.
    /// `selection` is `"clipboard"`, `"primary"`, or `"any"` (the
    /// first pending, clipboard preferred). Returns, when a hold was
    /// released, the selection that was (the caller updates the
    /// release map and re-arms the clipboard gate's attribution);
    /// `None` when nothing was pending (a replace, an expiry, or the
    /// app's destroy already cleared it).
    pub(super) fn release(
        &mut self,
        selection: &str,
        up: &ProxySocket,
        audit: &AuditConfig,
    ) -> Result<Option<(&'static str, u32)>, RelayEnd> {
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
        // S7: the released write's source id rides back to the caller
        // — the clipboard gate re-arms its pending attribution *with*
        // the source, so the S7 destroy leg still covers the released
        // write if the compositor rejects it too.
        Ok(Some((which, h.source_id)))
    }
}

/// Fire the rate-limited copy-out notification for `selection`
/// (every `set` path: the ungated forward, the hold, and the
/// expiries): fail-open, like Phase 6 — a missing or unreachable
/// broker only loses the notice, never the write.
pub(super) fn fire_copy_out_notification(
    clipboard: &mut ClipboardGate,
    broker: Option<&BrokerConfig>,
    selection: &str,
) {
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

/// The copy-out gate's release channel (Phase 6.5.9): a
/// `SOCK_STREAM` unix socketpair, one end polled in the relay's `run`
/// loop (it receives the poke and sends the reply), the other stored
/// in the release map and poked by the event loop (the raw call is
/// shared with the satellites and the supervisor in `crate::fds`).
pub(super) fn gate_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    crate::fds::create_socketpair()
}

#[cfg(test)]
pub(in crate::proxy) mod testutil {
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use rustix::net::RecvFlags;

    use super::{CopyOutGate, HeldWrite, gate_socketpair};
    use crate::proxy::{AuditConfig, AuditRecord, AuditSink, format_audit};

    /// A capturing audit sink for the gate unit tests: records the
    /// rendered lines in emission order.
    pub(in crate::proxy) struct RecordSink {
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

    pub(in crate::proxy) fn recording_audit() -> (AuditConfig, Arc<Mutex<Vec<String>>>) {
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
    pub(in crate::proxy) fn fresh_gate() -> (CopyOutGate, Arc<OwnedFd>) {
        let (signal, release_write) = gate_socketpair().unwrap();
        let release_write = Arc::new(release_write);
        let gate = CopyOutGate::new(signal, release_write.clone());
        (gate, release_write)
    }

    /// A held clipboard write whose raw bytes are a known pattern and
    /// whose source id and expiry are set by the caller.
    pub(in crate::proxy) fn held(raw: Vec<u8>, source_id: u32, expires_at: Instant) -> HeldWrite {
        HeldWrite {
            raw,
            source_id,
            device_id: 2,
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
    pub(in crate::proxy) fn drain_socket(stream: &UnixStream) -> Vec<u8> {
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

    pub(in crate::proxy) fn far_future() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use rustix::net::{RecvFlags, SendFlags};

    use super::testutil::{drain_socket, far_future, fresh_gate, held, recording_audit};
    use super::*;
    use crate::proxy::ProxySocket;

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
    fn gate_expire_device_cleared_slot() {
        let (mut g, _) = fresh_gate();
        g.held_clipboard = Some(held(b"raw".into(), 30, far_future()));
        // The test helper's held writes sit on device id 2.
        assert_eq!(g.expire_device(2), Some("clipboard"));
        assert!(g.held_clipboard.is_none());
        g.held_primary = Some(held(b"p".into(), 50, far_future()));
        assert_eq!(g.expire_device(2), Some("primary"));
        assert!(g.held_primary.is_none());
    }

    #[test]
    fn gate_expire_device_wrong_id_is_a_noop() {
        let (mut g, _) = fresh_gate();
        g.held_clipboard = Some(held(b"raw".into(), 30, far_future()));
        assert_eq!(g.expire_device(99), None);
        assert!(g.held_clipboard.is_some());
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
            Some(("clipboard", 1))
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
        assert_eq!(
            g.release("any", &up, &audit).unwrap(),
            Some(("clipboard", 1))
        );
        // ...and the next "any" releases the primary.
        assert_eq!(g.release("any", &up, &audit).unwrap(), Some(("primary", 2)));
        // The two single-byte writes were sent back-to-back; one
        // `recv` may return either or both, the drain takes them all.
        let got = drain_socket(&b);
        assert_eq!(got.len(), b"c".len() + b"p".len());
    }
}

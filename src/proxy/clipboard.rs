//! The selection receive-gate (Phase 3; extended in Phase 5).
//!
//! A `receive` request (`wl_data_offer.receive`, or its
//! primary-selection twin `zwp_primary_selection_offer_v1.receive`)
//! hands an fd created by the *app* to the compositor, and the
//! compositor makes the **current selection owner** write the
//! selection data into it — possibly host secrets. Under
//! [`ClipboardPolicy::Deny`] the request is relayed only if the data
//! is provably the app's own; every other read is dropped silently
//! (the app's fd stays empty — an empty read, not a crash).
//!
//! ## Proving the origin
//!
//! Neither protocol has a "who owns this selection" field; the proof
//! is temporal: a source this client created can only serve its own
//! data, and the *next* offer that protocol announces after the
//! client's own `set_selection`/`start_drag` is marked **own**; every
//! other offer (including drag offers) is **foreign**. The gate also
//! tracks the active drag so the audit can label its serve records
//! `selection=drag` (a `wl_data_source` is shared by the clipboard
//! and the drag, and the wire does not say which).
//!
//! ## The fd sanity check (always on, both policies)
//!
//! The fd of a `receive` must be an **ephemeral in-memory channel**
//! (memfd / anonymous pipe / socket, via `/proc/self/fd/<n>`);
//! anything else is a fatal protocol error — compositors do not
//! inspect the fd they are handed, so without the check an app
//! could steer selection data into a path in its own mount space.
//!
//! ## The consent window (Phase 4, scoped by S16b)
//!
//! [`ClipboardGate::unlock`] opens the gate for foreign reads until
//! an instant: the broker's 1500 ms "intent window" covers the
//! approved paste. Since S16b the window is *scoped* — one
//! selection, one mime, one offer object — so an approval covers
//! that read and nothing else: a different mime or a new copy
//! elsewhere on the desktop is a new prompt.
//!
//! The *why* — why the temporal proof is sound under the threat
//! model, and the copy-out exposure the drops close — lives in
//! `README.md` (The transparent relay, Threat model) and the
//! decision log in `PLAN.md`.

use std::collections::HashSet;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use log::info;
use wayland_backend::protocol::{Argument, Interface, Message, MessageDesc};

use super::objects::Dir;
use super::{ForwardAction, first_fd_arg};

/// The clipboard policy for sandboxed clients.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClipboardPolicy {
    /// Pass-through: `wl_data_offer.receive` requests are relayed
    /// unchanged (subject to the fd sanity check). The explicit
    /// `--clipboard-policy allow` opt-out; S6 made `deny` the default.
    Allow,
    /// A `receive` is relayed only if the data it reads is provably
    /// the app's own (a read-back of a selection or drag the app
    /// itself set); every other read is dropped. The default since
    /// S6 (the proxy's `--clipboard-policy` default).
    Deny,
}

impl ClipboardPolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(format!(
                "unknown clipboard policy {other:?} (expected `allow` or `deny`)"
            )),
        }
    }

    /// Whether the policy actually filters (for startup logging).
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Deny)
    }
}

/// Who the data behind an offer belongs to, as the proxy sees it on
/// this connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Origin {
    /// The source object was created by this (sandboxed) client:
    /// reading the offer can only return the client's own data.
    Own,
    /// The source belongs to another client (or is unknown): the
    /// data is host/foreign and must not reach the sandbox.
    Foreign,
}

impl Origin {
    /// The audit spelling (Phase 9).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Foreign => "foreign",
        }
    }
}

/// The gate's attribution of the data a `read` pulls in, with the
/// audit's third state: `Unknown` (no attribution yet — the read
/// arrived before the protocol told us who owns the selection).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum OriginInfo {
    /// The offer is one the gate attributed to this client (or the
    /// current selection's owner is this client).
    Own,
    /// The data belongs to another client (the host desktop, or
    /// another sandboxed app).
    Foreign,
    /// The gate has no attribution yet (a read before any
    /// `selection` event, or of an offer it never saw announced).
    Unknown,
}

impl OriginInfo {
    /// The audit spelling (Phase 9).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Foreign => "foreign",
            Self::Unknown => "unknown",
        }
    }
}

/// The class of an in-memory channel an fd refers to, per the
/// kernel's `/proc/self/fd/<n>` symlink: `memfd` (an anonymous file
/// — the only class that *reports a size*), `pipe` (an anonymous
/// pipe), or `socket` (a unix socket).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FdKind {
    Memfd,
    Pipe,
    Socket,
}

impl FdKind {
    /// The audit spelling (Phase 9).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Memfd => "memfd",
            Self::Pipe => "pipe",
            Self::Socket => "socket",
        }
    }
}

/// What a client request the gate is waiting to be echoed: the next
/// `data_offer` event is attributed to the request of this kind,
/// consumed by the matching confirming event (`selection` for a
/// `set_selection`, `enter` for a `start_drag`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PendingKind {
    Selection,
    Drag,
}

/// The per-connection clipboard gate: the shared policy plus the
/// origin state the proxy infers from the protocol traffic it is on
/// the path of.
pub struct ClipboardGate {
    policy: ClipboardPolicy,
    /// Sources this client created (`wl_data_device_manager.
    /// create_data_source`); a `set_selection`/`start_drag` with one
    /// of these is attributable to this client and nothing else.
    own_sources: HashSet<u32>,
    /// The client's last own `set_selection`/`start_drag`, awaiting
    /// the compositor's echo.
    pending: Option<PendingKind>,
    /// The source object of [`Self::pending`]: the echo is only
    /// attributed while this source is still alive. S7: a rejected
    /// `set_selection` (the compositor silently dropped it — bad or
    /// stale serial, unfocused client) never echoes, and the source's
    /// `destroy` is the event that proves it is gone; without this
    /// the next foreign `data_offer` would be mis-attributed own (a
    /// read-gate bypass). `None` when no pending is live or the
    /// request's source was not attributable.
    pending_source: Option<u32>,
    /// The origin of the current clipboard selection (the last
    /// `selection` event). Informational; the Phase 4 broker prompt
    /// reports it to the user.
    selection: Option<Origin>,
    /// Primary-selection sources this client created
    /// (`zwp_primary_selection_device_manager_v1.create_source`).
    /// Phase 5: the `wp_primary_selection_unstable_v1` twin of
    /// `own_sources` (its pendings never cross, see the module docs).
    own_psel_sources: HashSet<u32>,
    /// The client's last own `zwp_primary_selection_device_v1.
    /// set_selection`, awaiting the compositor's echo.
    pending_psel: bool,
    /// The primary-selection source of [`Self::pending_psel`]: the
    /// S7 twin of `pending_source` — a rejected set_selection never
    /// echoes, and the source's `destroy` clears the pending so the
    /// next foreign offer is not mis-attributed own.
    pending_psel_source: Option<u32>,
    /// The origin of the current primary selection (the last zwp
    /// `selection` event). Informational, like `selection`.
    primary_selection: Option<Origin>,
    /// The offers the gate has attributed to this client — of
    /// *either* protocol (recorded when a `data_offer` event
    /// follows one of the client's own selection-setting requests,
    /// removed when the client destroys the offer; object IDs are
    /// unique per connection, so one set serves both protocols).
    own_offers: HashSet<u32>,
    /// Phase 4 hook: while set and in the future, even foreign reads
    /// are allowed (the user's approved intent window, S16b: scoped
    /// to one selection, one mime, and the exact offer it was
    /// approved for).
    unlocked_until: Option<Instant>,
    /// The scope of the open intent window (S16b): the selection,
    /// the approved mime, and the offer the approval was for. All
    /// three must match for a foreign read to go through without
    /// another prompt — the approval covers *that paste*, not the
    /// desktop's clipboard in general. `None` when no window is
    /// open.
    unlock_scope: Option<(String, String, u32)>,
    /// The rate-limit window for the Phase 6 copy-out notification
    /// ([`Self::note_copy_out`]): at most one notification per
    /// selection in this window.
    copy_out_interval: Duration,
    /// The last *fired* copy-out notification for the clipboard
    /// selection (Phase 6 follow-up): the window is anchored here,
    /// not on the suppressed writes (see [`Self::note_copy_out`]).
    copy_out_clipboard: Option<Instant>,
    /// The same, for the primary selection (independent window).
    copy_out_primary: Option<Instant>,
    /// The same, for a drag-and-drop (independent window; Phase
    /// 6.5.5 — a `start_drag` is a copy-out like a `set`).
    copy_out_drag: Option<Instant>,
    /// The source of this client's active drag: the source argument
    /// of the last `wl_data_device.start_drag`, until that source's
    /// `cancelled`/`dnd_finished` event or its `destroy` (a new
    /// `start_drag` replaces it — the protocol allows one drag at a
    /// time). Lets the audit label this source's serve records
    /// `selection=drag` (the wire does not say clipboard vs drag).
    drag_source: Option<u32>,
}

/// The gate's decision on one `receive`, with the facts the
/// audit record (Phase 9) needs alongside the action: the
/// receive fd's class, and the attribution of the data the read
/// pulls in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ReceiveDecision {
    /// Relay the request as-is, or consume it (the app's fd
    /// stays empty and the read comes back empty).
    pub action: ForwardAction,
    pub fd_kind: FdKind,
    pub origin: OriginInfo,
}

/// What a client `set_selection` does to the selection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SelectionWrite {
    /// A non-NULL source: the app is placing data on the
    /// selection — data now reachable by every client on the
    /// desktop, i.e. a copy-*out* (the read-gate and the
    /// broker's consent flow cover the copy-*in* direction).
    Set,
    /// A NULL source: the app is clearing the selection.
    Clear,
}

impl ClipboardGate {
    /// The default rate-limit window for the Phase 6 copy-out
    /// notification: at most one notification per selection per
    /// second (per app connection). A rapid copier's burst of
    /// writes collapses to one per window; every write still lands
    /// in the audit log (Phase 9), so nothing is lost on the record.
    pub(crate) const COPY_OUT_NOTIFY_INTERVAL: Duration = Duration::from_secs(1);

    pub fn new(policy: ClipboardPolicy) -> Self {
        Self {
            policy,
            own_sources: HashSet::new(),
            pending: None,
            pending_source: None,
            selection: None,
            own_psel_sources: HashSet::new(),
            pending_psel: false,
            pending_psel_source: None,
            primary_selection: None,
            own_offers: HashSet::new(),
            unlocked_until: None,
            unlock_scope: None,
            copy_out_interval: Self::COPY_OUT_NOTIFY_INTERVAL,
            copy_out_clipboard: None,
            copy_out_primary: None,
            copy_out_drag: None,
            drag_source: None,
        }
    }

    /// A gate with a custom copy-out rate-limit window (the unit
    /// tests use a short one so they don't sleep a second).
    #[cfg(test)]
    pub(crate) fn new_with_copy_out_interval(policy: ClipboardPolicy, interval: Duration) -> Self {
        Self {
            copy_out_interval: interval,
            ..Self::new(policy)
        }
    }

    /// The origin of the current clipboard selection, if any.
    ///
    /// Phase 4 hook: the prompt broker reports it to the user when
    /// asking for consent to a foreign read. Phase 9: the `clear`
    /// audit record carries it (the origin of the selection that was
    /// removed).
    pub(crate) fn selection_origin(&self) -> Option<Origin> {
        self.selection
    }

    pub(crate) fn primary_selection_origin(&self) -> Option<Origin> {
        self.primary_selection
    }

    pub(crate) fn active_drag_source(&self) -> Option<u32> {
        self.drag_source
    }

    /// The Phase 4 hook (scoped by S16b): allow foreign reads until
    /// `until`, but only for the one read the user approved — the
    /// selection it was for (`"clipboard"`/`"primary"`), the approved
    /// mime, and the offer object it was approved for. The window
    /// covers the approved read itself and nothing else: a follow-on
    /// read of the same offer (the paste's re-read) still matches
    /// because the offer object id is stable for the life of the
    /// offer, but a different selection, a different mime, or a
    /// different offer (a new copy elsewhere on the desktop) does
    /// not — each is its own prompt.
    pub fn unlock(&mut self, until: Instant, selection: &str, mime: &str, offer_id: u32) {
        self.unlocked_until = Some(until);
        self.unlock_scope = Some((selection.to_string(), mime.to_string(), offer_id));
    }

    /// Whether a receive of `offer_id` requesting `mime` from the
    /// given selection may go through on the open intent window
    /// alone (S16b). An expired or scopeless window never matches.
    fn window_covers(&self, offer_id: u32, mime: &str, primary: bool) -> bool {
        let Some(until) = self.unlocked_until else {
            return false;
        };
        if Instant::now() >= until {
            return false;
        }
        match &self.unlock_scope {
            Some((sel, m, oid)) => {
                let want = if primary { "primary" } else { "clipboard" };
                sel == want && m == mime && *oid == offer_id
            }
            None => false,
        }
    }

    /// Close an open intent window (S16b): the app wrote to the
    /// selection the window covered, so the approved paste is done —
    /// a later read of the same offer is not covered by an approval
    /// given before the write. No-op when no window is open.
    pub(crate) fn close_window(&mut self) {
        self.unlocked_until = None;
        self.unlock_scope = None;
    }

    /// Cancel the pending `set_selection` attribution (Phase 6.5.9):
    /// the copy-out gate *held* the app's write, so the compositor
    /// never echoes it. If the pending were left set, the next
    /// `data_offer` — a *foreign* one — would be mis-attributed own
    /// (a read-gate bypass). `observe` set the pending just before
    /// the hold, so this undoes it.
    pub(super) fn cancel_pending(&mut self, selection: &str) {
        match selection {
            "primary" => self.pending_psel = false,
            _ => self.clear_pending(),
        }
    }

    /// Clear the clipboard pending attribution together with the
    /// source it waits for (S7: the two are one unit — a pending
    /// without its source can never be echoed, and a source without
    /// its pending has nothing to cancel).
    fn clear_pending(&mut self) {
        self.pending = None;
        self.pending_source = None;
    }

    /// Re-arm the pending `set_selection` attribution (Phase 6.5.9):
    /// the copy-out gate *released* the held write, so the compositor
    /// will echo it — and the matching `data_offer` must be attributed
    /// own (the app's own read-back must keep working under `deny`).
    /// The release is forwarded directly (not through `observe`), so
    /// the pending is restored here, before the echo arrives.
    pub(super) fn rearm_pending(&mut self, selection: &str, source: Option<u32>) {
        match selection {
            // The held write carries its source (the relay passes the
            // `HeldWrite`'s): restore the pending *and* the source id,
            // so the S7 destroy leg still works if the compositor
            // rejects the released write too.
            "primary" => {
                self.pending_psel = true;
                self.pending_psel_source = source;
            }
            _ => {
                self.pending = Some(PendingKind::Selection);
                self.pending_source = source;
            }
        }
    }

    /// Clear the primary-selection pending attribution together with
    /// its source (the S7 twin of [`Self::clear_pending`]).
    fn clear_psel_pending(&mut self) {
        self.pending_psel = false;
        self.pending_psel_source = None;
    }

    /// Observe a relayed message (everything, including the
    /// `wl_data_offer.receive` request the gate itself decides on,
    /// which is a no-op for the state): update the origin state. The
    /// observed message is always forwarded by the caller — the gate
    /// only inspects, it never hides events.
    pub(super) fn observe(
        &mut self,
        dir: Dir,
        sender: &Interface,
        desc: &MessageDesc,
        msg: &Message<u32, OwnedFd>,
    ) {
        // The sender's protocol family selects which echo sequence is
        // observed; the two arms share the attribution state (own_offers,
        // pending, …) but are tracked on separate fields.
        if sender.name.starts_with("zwp_primary_selection") {
            self.observe_primary(dir, sender, desc, msg);
        } else {
            self.observe_clipboard(dir, sender, desc, msg);
        }
    }

    /// Observe the stable clipboard protocol (the `wl_data_*`
    /// family): the origin proof on its own echo sequence.
    fn observe_clipboard(
        &mut self,
        dir: Dir,
        sender: &Interface,
        desc: &MessageDesc,
        msg: &Message<u32, OwnedFd>,
    ) {
        match (dir, sender.name, desc.name) {
            (Dir::ClientToServer, "wl_data_device_manager", "create_data_source") => {
                if let Some(Argument::NewId(id)) = msg.args.first()
                    && *id != 0
                {
                    self.own_sources.insert(*id);
                }
            }
            (Dir::ClientToServer, "wl_data_source", "destroy") => {
                self.own_sources.remove(&msg.sender_id);
                if self.drag_source == Some(msg.sender_id) {
                    self.drag_source = None;
                }
                // S7: the source the pending attribution waits for
                // is gone — the compositor will never echo a
                // selection for it, so a pending left behind would
                // mis-attribute the *next* foreign `data_offer` own
                // (a read-gate bypass). A pending for a *different*
                // source is untouched.
                if self.pending_source == Some(msg.sender_id) {
                    self.clear_pending();
                }
            }
            (Dir::ClientToServer, "wl_data_device", "set_selection")
            | (Dir::ClientToServer, "wl_data_device", "start_drag") => {
                let kind = if desc.name == "set_selection" {
                    PendingKind::Selection
                } else {
                    PendingKind::Drag
                };
                // The source is the first argument of both requests
                // (`allow-null`): a NULL source (a clear) or one the
                // client does not own cannot be attributed to it.
                // The source id rides along (`pending_source`): S7
                // clears the pending when that source is destroyed
                // without an echo (a rejected set_selection).
                match msg.args.first() {
                    Some(Argument::Object(id)) if self.own_sources.contains(id) => {
                        self.pending = Some(kind);
                        self.pending_source = Some(*id);
                    }
                    _ => self.clear_pending(),
                };
                // A `start_drag` is also what makes a source *the
                // drag's* source (the 6.5.5 refinement): track it,
                // so the `send` (serve) records on it are labeled
                // `drag` rather than the shared `clipboard`. A new
                // `start_drag` replaces the previous one; the
                // bookkeeping guarantees the client created the
                // source.
                if desc.name == "start_drag"
                    && let Some(Argument::Object(id)) = msg.args.first()
                    && *id != 0
                    && self.own_sources.contains(id)
                {
                    self.drag_source = Some(*id);
                }
            }
            (Dir::ServerToClient, "wl_data_device", "data_offer") => {
                // The new offer is the first argument; attribute it
                // to the pending request if one is live (the
                // compositor echoes changes in the order they
                // happened, so this data_offer is that request's
                // announcement).
                if let Some(Argument::NewId(id)) = msg.args.first()
                    && *id != 0
                    && self.pending.is_some()
                {
                    self.own_offers.insert(*id);
                }
            }
            (Dir::ServerToClient, "wl_data_device", "selection") => {
                // A new selection: the pending attribution — whatever
                // it was — is consumed by this echo.
                let offer = match msg.args.first() {
                    // NULL: the selection was cleared.
                    None | Some(Argument::Object(0)) => {
                        self.selection = None;
                        self.clear_pending();
                        return;
                    }
                    Some(Argument::Object(id)) => *id,
                    // Malformed; the parse would have failed — fail
                    // safe either way.
                    _ => {
                        self.selection = None;
                        self.clear_pending();
                        return;
                    }
                };
                self.selection = Some(if self.own_offers.contains(&offer) {
                    Origin::Own
                } else {
                    Origin::Foreign
                });
                self.clear_pending();
            }
            (Dir::ServerToClient, "wl_data_device", "enter") => {
                // A drag-and-drop session (re)starts: the pending
                // `start_drag` (if any) is consumed by this echo.
                self.clear_pending();
            }
            (Dir::ServerToClient, "wl_data_source", "cancelled")
            | (Dir::ServerToClient, "wl_data_source", "dnd_finished") => {
                // The drag this source owned has ended. (A
                // `dnd_drop_performed` does *not* end it: a "move"
                // drop transfers its data on the drop, so the
                // serve(s) behind it are still the drag's.)
                if self.drag_source == Some(msg.sender_id) {
                    self.drag_source = None;
                }
            }
            (Dir::ClientToServer, "wl_data_offer", "destroy") => {
                self.own_offers.remove(&msg.sender_id);
            }
            _ => {}
        }
    }

    // ---- Phase 5: the primary-selection protocol
    // (wp_primary_selection_unstable_v1, the zwp_* family).
    // Structurally the same origin proof, on its own
    // echo sequence.
    fn observe_primary(
        &mut self,
        dir: Dir,
        sender: &Interface,
        desc: &MessageDesc,
        msg: &Message<u32, OwnedFd>,
    ) {
        match (dir, sender.name, desc.name) {
            (Dir::ClientToServer, "zwp_primary_selection_device_manager_v1", "create_source") => {
                if let Some(Argument::NewId(id)) = msg.args.first()
                    && *id != 0
                {
                    self.own_psel_sources.insert(*id);
                }
            }
            (Dir::ClientToServer, "zwp_primary_selection_source_v1", "destroy") => {
                self.own_psel_sources.remove(&msg.sender_id);
                // S7 (the primary twin): the source the pending waits
                // for is gone without an echo (a rejected
                // set_selection) — clear the pending so the next
                // foreign offer is not mis-attributed own.
                if self.pending_psel_source == Some(msg.sender_id) {
                    self.pending_psel = false;
                    self.pending_psel_source = None;
                }
            }
            (Dir::ClientToServer, "zwp_primary_selection_device_v1", "set_selection") => {
                // The source is the first argument (`allow-null`): a
                // NULL source (a clear) or one the client does not
                // own cannot be attributed to it. The source id rides
                // along (`pending_psel_source`) for the S7 destroy leg.
                match msg.args.first() {
                    Some(Argument::Object(id)) if self.own_psel_sources.contains(id) => {
                        self.pending_psel = true;
                        self.pending_psel_source = Some(*id);
                    }
                    _ => {
                        self.pending_psel = false;
                        self.pending_psel_source = None;
                    }
                };
            }
            (Dir::ServerToClient, "zwp_primary_selection_device_v1", "data_offer") => {
                if let Some(Argument::NewId(id)) = msg.args.first()
                    && *id != 0
                    && self.pending_psel
                {
                    self.own_offers.insert(*id);
                }
            }
            (Dir::ServerToClient, "zwp_primary_selection_device_v1", "selection") => {
                // A new primary selection (or a NULL: cleared, or
                // the app lost keyboard focus — the protocol sends
                // the confirming event only to the focused client):
                // the pending attribution is consumed by this echo.
                let offer = match msg.args.first() {
                    None | Some(Argument::Object(0)) => {
                        self.primary_selection = None;
                        self.clear_psel_pending();
                        return;
                    }
                    Some(Argument::Object(id)) => *id,
                    _ => {
                        self.primary_selection = None;
                        self.clear_psel_pending();
                        return;
                    }
                };
                self.primary_selection = Some(if self.own_offers.contains(&offer) {
                    Origin::Own
                } else {
                    Origin::Foreign
                });
                self.clear_psel_pending();
            }
            (Dir::ClientToServer, "zwp_primary_selection_offer_v1", "destroy") => {
                self.own_offers.remove(&msg.sender_id);
            }
            _ => {}
        }
    }

    /// Gate one `receive` request — `wl_data_offer.receive`
    /// (clipboard) or `zwp_primary_selection_offer_v1.receive`
    /// (primary selection): one implementation serves both (`primary`
    /// only selects which protocol's selection state the audit
    /// attribution reads).
    ///
    /// An error is a protocol violation (the fd is not an in-memory
    /// channel, or the message is malformed): the caller must fail
    /// the connection closed.
    pub(crate) fn on_receive(
        &mut self,
        msg: &Message<u32, OwnedFd>,
        primary: bool,
    ) -> Result<ReceiveDecision, String> {
        // 1. The fd sanity check (always, both policies). The fd is
        // the last argument of the request in every version of the
        // interface; find it rather than assume a position.
        let Some(fd) = first_fd_arg(msg) else {
            return Err("a selection receive without an fd argument".into());
        };
        let fd_kind = fd_kind(fd)?;
        let origin = Self::read_origin(self, msg.sender_id, primary);

        match self.policy {
            ClipboardPolicy::Allow => Ok(ReceiveDecision {
                action: ForwardAction::Forward,
                fd_kind,
                origin,
            }),
            ClipboardPolicy::Deny => {
                // S16b: the intent window covers only the approved
                // read — its selection, its mime, its offer.
                let consented = self.window_covers(
                    msg.sender_id,
                    super::first_str_arg(msg).as_deref().unwrap_or(""),
                    primary,
                );
                if consented || self.own_offers.contains(&msg.sender_id) {
                    Ok(ReceiveDecision {
                        action: ForwardAction::Forward,
                        fd_kind,
                        origin,
                    })
                } else {
                    info!(
                        "selection gate (deny): dropping a read of a {} selection \
                         (the app will see an empty read)",
                        if primary { "primary" } else { "clipboard" }
                    );
                    Ok(ReceiveDecision {
                        action: ForwardAction::Drop,
                        fd_kind,
                        origin,
                    })
                }
            }
        }
    }

    /// The audit attribution of the data a `read` on `offer_id`
    /// pulls in (Phase 9): `own` when the gate attributed the offer
    /// to this client (the precise per-offer proof), else the
    /// current selection's origin for that protocol (the offer was
    /// announced but never attributed own), else `unknown` (no
    /// attribution yet).
    fn read_origin(&self, offer_id: u32, primary: bool) -> OriginInfo {
        if self.own_offers.contains(&offer_id) {
            return OriginInfo::Own;
        }
        let selection = if primary {
            self.primary_selection
        } else {
            self.selection
        };
        match selection {
            Some(Origin::Own) => OriginInfo::Own,
            Some(Origin::Foreign) => OriginInfo::Foreign,
            None => OriginInfo::Unknown,
        }
    }

    /// The selection a client *write* acts on, and how (Phase 6: the
    /// copy-out detector; Phase 9: the audit's write/clear
    /// distinction).
    ///
    /// A non-NULL-source `set_selection` (either protocol) and a
    /// `start_drag` are `Set` (the app placing data); a NULL-source
    /// `set_selection` is `Clear`. Every other message — including
    /// the server's `selection` *event*, which only ever echoes a
    /// prior write — returns `None`.
    ///
    /// The source of a `Set` is guaranteed to be one *this* client
    /// created (the relay's bookkeeping, run before this, rejects
    /// any reference to an object the client does not own), so a
    /// `Set` is unambiguously the app writing.
    ///
    /// Returns `"clipboard"`, `"primary"`, or `"drag"` and the kind;
    /// `None` otherwise.
    pub(crate) fn set_selection(
        dir: Dir,
        sender: &Interface,
        desc: &MessageDesc,
        msg: &Message<u32, OwnedFd>,
    ) -> Option<(&'static str, SelectionWrite)> {
        if dir != Dir::ClientToServer {
            return None;
        }
        // A `start_drag` (wl_data_device) is unconditionally a write
        // to the drag selection: the source is the first argument
        // and is never NULL in a valid drag (the parser enforces
        // that), and the bookkeeping guarantees the client owns it.
        // A malformed one (no source) is not a write.
        if desc.name == "start_drag" {
            return match (sender.name, msg.args.first()) {
                ("wl_data_device", Some(Argument::Object(id))) if *id != 0 => {
                    Some(("drag", SelectionWrite::Set))
                }
                _ => None,
            };
        }
        if desc.name != "set_selection" {
            return None;
        }
        // The source is the first argument (`allow-null`). A NULL
        // source is a clear; any non-NULL object is a write (the
        // bookkeeping guarantees the object is one this client
        // created); a malformed arg is not possible (the parse
        // would have caught it).
        let write = match msg.args.first() {
            Some(Argument::Object(0)) => SelectionWrite::Clear,
            Some(Argument::Object(_)) => SelectionWrite::Set,
            _ => return None,
        };
        let selection = match sender.name {
            "wl_data_device" => "clipboard",
            "zwp_primary_selection_device_v1" => "primary",
            _ => return None,
        };
        Some((selection, write))
    }

    /// Phase 6 follow-up: rate-limit the copy-out notification.
    ///
    /// Record a write to `selection` (`"clipboard"`, `"primary"`, or
    /// `"drag"`) and return whether a notification should fire now:
    /// the first write for that selection, or one at least
    /// [`Self::copy_out_interval`] after the last *fired* one.
    /// Suppressed writes do **not** extend the window — it is
    /// anchored on the fired notification — so a continuous burst
    /// (a rapid copier) notifies once per window and never
    /// starves. The state is per-connection (each relay is one app
    /// connection), which makes this the per-app, per-selection
    /// limit; the three selections keep independent windows.
    pub(crate) fn note_copy_out(&mut self, selection: &str) -> bool {
        let interval = self.copy_out_interval;
        let slot = match selection {
            "clipboard" => &mut self.copy_out_clipboard,
            "primary" => &mut self.copy_out_primary,
            "drag" => &mut self.copy_out_drag,
            // Unknown selections never notify (defensive: the parser
            // returns only the three above).
            _ => return false,
        };
        let now = Instant::now();
        if slot.is_some_and(|t| now.duration_since(t) < interval) {
            return false;
        }
        *slot = Some(now);
        true
    }
}

/// The kernel's own name for an fd: the `/proc/self/fd/<n>` symlink
/// target (`memfd:…` — or, on newer kernels, `/memfd:… (deleted)` —
/// for a memfd, `pipe:[inode]` for an anonymous pipe,
/// `socket:[inode]` for a socket, a path for anything else —
/// including `path (deleted)` for an unlinked regular file).
fn proc_target(fd: &OwnedFd) -> Result<String, String> {
    let path = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    std::fs::read_link(&path)
        .map_err(|e| format!("inspecting the fd ({path}) failed: {e}"))?
        .into_os_string()
        .into_string()
        .map_err(|t| format!("non-UTF8 /proc entry for the fd: {t:?}"))
}

/// The `/proc/self/fd/<n>` target that names an anonymous in-memory
/// channel by its *type* rather than a path: `memfd:…` (older
/// kernels) or `/memfd:…` (newer kernels, often with a
/// ` (deleted)` suffix). A path-shaped target never matches.
fn target_names_channel(target: &str) -> Option<FdKind> {
    if target.starts_with("memfd:") || target.starts_with("/memfd:") {
        Some(FdKind::Memfd)
    } else if target.starts_with("pipe:[") {
        Some(FdKind::Pipe)
    } else if target.starts_with("socket:[") {
        Some(FdKind::Socket)
    } else {
        None
    }
}

/// Whether `fd`'s `/proc/self/fd` target names an anonymous
/// in-memory channel — and, when the name says `memfd:`, whether
/// `fstat` backs that up (quality-sweep-B #6).
///
/// The prefix check alone is spoofable: a *regular file* named
/// `memfd:…` (or `/memfd:…`) at the root of a mount the proxy
/// cannot resolve reads back through `/proc/self/fd/<n>` with
/// exactly that name, and the old code classified it as a memfd —
/// letting a sandboxed app direct clipboard data to a file the
/// audit would then report as in-memory. The fix is the `st_dev`
/// probe: every memfd lives on the kernel's anonymous
/// `tmpfs` (its `st_dev` is the probe memfd's — all memfds share
/// one device number), while a regular file on a real filesystem
/// carries that filesystem's own device number. The probe memfd
/// is created once, lazily, and kept for the process's lifetime.
/// Pipes and sockets are unaffected: their targets are
/// `pipe:[…]`/`socket:[…]` and carry no file semantics to spoof.
fn is_memfd(fd: &OwnedFd, target: &str) -> bool {
    let probe = memfd_probe_dev();
    match (probe, rustix::fs::fstat(fd)) {
        (Some(probe_dev), Ok(st)) => st.st_dev == probe_dev,
        // No probe (memfd_create unavailable): fall back to the
        // name alone, as before. An fstat failure on a named
        // memfd is treated as "not a memfd" — fail closed.
        (None, _) => target.starts_with("memfd:") || target.starts_with("/memfd:"),
        (Some(_), Err(_)) => false,
    }
}

/// The `st_dev` of a throwaway memfd, created once and kept for the
/// process's lifetime (the relay's threads share it). `None` when
/// `memfd_create` is unavailable (the name-only fallback applies).
fn memfd_probe_dev() -> Option<rustix::fs::Dev> {
    use std::sync::OnceLock;
    static PROBE: OnceLock<Option<rustix::fs::Dev>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let fd =
                rustix::fs::memfd_create("apse-fd-probe", rustix::fs::MemfdFlags::empty()).ok()?;
            rustix::fs::fstat(&fd).map(|st| st.st_dev).ok()
        })
        .as_ref()
        .copied()
}

/// The class of an in-memory channel `fd` refers to — an error
/// (the message the relay fails the connection with) for anything
/// else.
fn fd_kind(fd: &OwnedFd) -> Result<FdKind, String> {
    fd_kind_named(fd, &proc_target(fd)?)
}

/// [`fd_kind`] with the `/proc` target supplied by the caller (the
/// spoof test drives this with a synthetic `memfd:`-named target;
/// the production path always reads it from `/proc/self/fd`).
fn fd_kind_named(fd: &OwnedFd, target: &str) -> Result<FdKind, String> {
    if let Some(kind) = target_names_channel(target) {
        if kind == FdKind::Memfd && !is_memfd(fd, target) {
            // The name says memfd but fstat says otherwise: a
            // spoofed `memfd:…` path (quality-sweep-B #6). Treat
            // it as the file it is and fail closed.
            return Err(format!(
                "the receive fd ({target:?}) claims to be a memfd but fstat says it is \
                 not an anonymous file: a sandboxed app must not direct clipboard data \
                 to a file"
            ));
        }
        return Ok(kind);
    }
    Err(format!(
        "the receive fd ({target:?}) is not an in-memory channel (memfd/pipe/socket): \
         a sandboxed app must not direct clipboard data to a file"
    ))
}

/// Best-effort class of *any* fd (no error): `Some` of the class
/// when it is an in-memory channel, `None` otherwise. Used for fds
/// the relay *measures* but does not police — the requester's fd in
/// a `send` event, which the (trusted) compositor handed over, not
/// the app (Phase 9).
pub(crate) fn fd_class(fd: &OwnedFd) -> Option<FdKind> {
    fd_class_named(fd, &proc_target(fd).ok()?)
}

/// [`fd_class`] with the `/proc` target supplied by the caller (see
/// [`fd_kind_named`]).
fn fd_class_named(fd: &OwnedFd, target: &str) -> Option<FdKind> {
    let kind = target_names_channel(target)?;
    if kind == FdKind::Memfd && !is_memfd(fd, target) {
        // A spoofed `memfd:…` path is not a memfd (sweep-B #6):
        // it is not measurable either (the probe would report a
        // regular file's size), so classify it as nothing.
        return None;
    }
    Some(kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayland_client::protocol::__interfaces::{
        WL_DATA_DEVICE_INTERFACE, WL_DATA_DEVICE_MANAGER_INTERFACE, WL_DATA_OFFER_INTERFACE,
        WL_DATA_SOURCE_INTERFACE,
    };
    use wayland_protocols::wp::primary_selection::zv1::client::__interfaces::{
        ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE,
        ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE, ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE,
        ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE,
    };

    fn opcode(table: &Interface, kind: &str, name: &str) -> u16 {
        let arr = if kind == "req" {
            table.requests
        } else {
            table.events
        };
        u16::try_from(arr.iter().position(|d| d.name == name).unwrap()).expect("opcode fits a u16")
    }

    fn msg(sender: u32, opcode: u16, args: Vec<Argument<u32, OwnedFd>>) -> Message<u32, OwnedFd> {
        Message {
            sender_id: sender,
            opcode,
            args: args.into(),
        }
    }

    fn memfd() -> OwnedFd {
        rustix::fs::memfd_create("test", rustix::fs::MemfdFlags::empty()).expect("memfd_create")
    }

    /// Rust (wayland-backend) convention: the display is object ID 1;
    /// the manager and data device are the first server allocations,
    /// the app's source a client-range id.
    const MGR: u32 = 0xFF00_0001;
    const DEVICE: u32 = 0xFF00_0002;
    const SRC: u32 = 30;
    /// A second client-owned source (the 6.5.5 test: replacing the
    /// active drag).
    const SRC2: u32 = 31;
    const SURFACE: u32 = 40;
    const OFFER_FOREIGN: u32 = 0xFF00_0100;
    const OFFER_OWN: u32 = 0xFF00_0101;
    const OFFER_DRAG: u32 = 0xFF00_0102;

    // Phase 5: the primary-selection protocol objects.
    const PS_MGR: u32 = 0xFF00_0200;
    const PS_DEVICE: u32 = 0xFF00_0201;
    const PS_SRC: u32 = 50;
    const PS_OFFER_FOREIGN: u32 = 0xFF00_0300;
    const PS_OFFER_OWN: u32 = 0xFF00_0301;

    fn ps_event(name: &str) -> (u16, &'static MessageDesc) {
        let d = &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE
            .events
            .iter()
            .find(|d| d.name == name)
            .unwrap();
        (
            opcode(&ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE, "ev", name),
            d,
        )
    }

    fn ps_device_request(name: &str) -> (u16, &'static MessageDesc) {
        let d = &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == name)
            .unwrap();
        (
            opcode(&ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE, "req", name),
            d,
        )
    }

    fn ps_mgr_request(name: &str) -> (u16, &'static MessageDesc) {
        let d = &ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == name)
            .unwrap();
        (
            opcode(
                &ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE,
                "req",
                name,
            ),
            d,
        )
    }

    fn app_creates_psel_source(g: &mut ClipboardGate) {
        let (op, d) = ps_mgr_request("create_source");
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_INTERFACE,
            d,
            &msg(PS_MGR, op, vec![Argument::NewId(PS_SRC)]),
        );
    }

    /// The app sets its own primary selection; the compositor
    /// echoes it (a new offer, then the selection event).
    fn app_sets_own_psel(g: &mut ClipboardGate) {
        let (op, d) = ps_device_request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(
                PS_DEVICE,
                op,
                vec![Argument::Object(PS_SRC), Argument::Uint(0)],
            ),
        );
        let (op, d) = ps_event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::NewId(PS_OFFER_OWN)]),
        );
        let (op, d) = ps_event("selection");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::Object(PS_OFFER_OWN)]),
        );
    }

    fn foreign_psel(g: &mut ClipboardGate, offer: u32) {
        let (op, d) = ps_event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::NewId(offer)]),
        );
        let (op, d) = ps_event("selection");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::Object(offer)]),
        );
    }

    /// One `zwp_primary_selection_offer_v1.receive` on `offer`
    /// (the primary protocol — the gate's audit attribution reads
    /// the primary selection state).
    fn ps_receive(g: &mut ClipboardGate, offer: u32) -> Result<ForwardAction, String> {
        let (op, d) = (
            opcode(&ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE, "req", "receive"),
            &ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "receive")
                .unwrap(),
        );
        let mk = || {
            msg(
                offer,
                op,
                vec![
                    Argument::Str(Some(Box::new(
                        std::ffi::CString::new("text/plain").unwrap(),
                    ))),
                    Argument::Fd(memfd()),
                ],
            )
        };
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE,
            d,
            &mk(),
        );
        g.on_receive(&mk(), true).map(|d| d.action)
    }

    fn event(name: &str) -> (u16, &'static MessageDesc) {
        let d = &WL_DATA_DEVICE_INTERFACE
            .events
            .iter()
            .find(|d| d.name == name)
            .unwrap();
        (opcode(&WL_DATA_DEVICE_INTERFACE, "ev", name), d)
    }

    fn request(name: &str) -> (u16, &'static MessageDesc) {
        let d = &WL_DATA_DEVICE_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == name)
            .unwrap();
        (opcode(&WL_DATA_DEVICE_INTERFACE, "req", name), d)
    }

    fn own_source_then_foreign_selection(g: &mut ClipboardGate) {
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );
        // No pending request is live.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(OFFER_FOREIGN)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(OFFER_FOREIGN)]),
        );
    }

    /// The app sets its own selection; the compositor echoes it (a
    /// new offer, attributed own, then the selection event).
    fn app_sets_own_selection(g: &mut ClipboardGate) {
        let (op, d) = request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(SRC), Argument::Uint(0)]),
        );
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(OFFER_OWN)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(OFFER_OWN)]),
        );
    }

    /// The copy-out/clear detector: a client `set_selection` with a
    /// non-NULL source (either protocol) is a `Set`; with a NULL
    /// source a `Clear`; a `start_drag` with a source is a `Set` on
    /// the drag selection; a compositor `selection` echo, and any
    /// other (or malformed) request, is neither.
    #[test]
    fn set_selection_detects_writes_and_clears() {
        use SelectionWrite::{Clear, Set};
        // A stable `set_selection` with a non-NULL source is a
        // write (copy-out).
        let (op, d) = request("set_selection");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ClientToServer,
                &WL_DATA_DEVICE_INTERFACE,
                d,
                &msg(DEVICE, op, vec![Argument::Object(SRC)]),
            ),
            Some(("clipboard", Set))
        );
        // The primary-selection twin.
        let (op, d) = ps_device_request("set_selection");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ClientToServer,
                &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
                d,
                &msg(PS_DEVICE, op, vec![Argument::Object(PS_SRC)]),
            ),
            Some(("primary", Set))
        );
        // A NULL source is a clear, not a write (both protocols).
        let (op, d) = request("set_selection");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ClientToServer,
                &WL_DATA_DEVICE_INTERFACE,
                d,
                &msg(DEVICE, op, vec![Argument::Object(0)]),
            ),
            Some(("clipboard", Clear))
        );
        let (op, d) = ps_device_request("set_selection");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ClientToServer,
                &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
                d,
                &msg(PS_DEVICE, op, vec![Argument::Object(0)]),
            ),
            Some(("primary", Clear))
        );
        // The compositor's `selection` *event* is an echo of a prior
        // write, not a write (server -> client).
        let (op, d) = event("selection");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ServerToClient,
                &WL_DATA_DEVICE_INTERFACE,
                d,
                &msg(DEVICE, op, vec![Argument::Object(OFFER_OWN)]),
            ),
            None
        );
        // A `start_drag` with a source is a write to the drag
        // selection (Phase 6.5.5) — the drag's data is a copy-out.
        let (op, d) = request("start_drag");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ClientToServer,
                &WL_DATA_DEVICE_INTERFACE,
                d,
                &msg(DEVICE, op, vec![Argument::Object(SRC)]),
            ),
            Some(("drag", Set))
        );
        // A malformed `start_drag` (no source) is not a write.
        let (op, d) = request("start_drag");
        assert_eq!(
            ClipboardGate::set_selection(
                Dir::ClientToServer,
                &WL_DATA_DEVICE_INTERFACE,
                d,
                &msg(DEVICE, op, vec![]),
            ),
            None
        );
    }

    /// The Phase 6 follow-up rate limit: the first write for a
    /// selection notifies; a burst within the window is suppressed;
    /// the two selections keep independent windows; an unknown
    /// selection never notifies. A long (test-only) window makes the
    /// suppression assertions independent of machine timing.
    #[test]
    fn note_copy_out_suppresses_bursts_within_the_window() {
        let mut g = ClipboardGate::new_with_copy_out_interval(
            ClipboardPolicy::Allow,
            Duration::from_secs(3600),
        );
        assert!(g.note_copy_out("clipboard"), "the first write notifies");
        assert!(
            !g.note_copy_out("clipboard"),
            "a write within the window is suppressed"
        );
        assert!(!g.note_copy_out("clipboard"), "…and so is the next");
        // The primary selection keeps its own window: its first
        // write notifies, independent of the clipboard's.
        assert!(
            g.note_copy_out("primary"),
            "the primary window is independent"
        );
        assert!(!g.note_copy_out("primary"));
        assert!(
            !g.note_copy_out("clipboard"),
            "the clipboard's window is untouched by the primary note"
        );
        // The drag selection keeps its own window (Phase 6.5.5 — a
        // `start_drag` is a copy-out like a `set`): its first write
        // notifies, independent of the other two, then suppresses.
        assert!(g.note_copy_out("drag"), "the drag window is independent");
        assert!(!g.note_copy_out("drag"), "…and then suppresses");
        assert!(
            !g.note_copy_out("clipboard"),
            "the clipboard's window is untouched by the drag note"
        );
        // An unknown selection never notifies.
        assert!(!g.note_copy_out("bogus"));
    }

    /// The window re-arms: a write after the interval notifies again
    /// (the anchor is the last *fired* notification), and then
    /// suppresses again.
    #[test]
    fn note_copy_out_notifies_again_after_the_interval() {
        let mut g = ClipboardGate::new_with_copy_out_interval(
            ClipboardPolicy::Allow,
            Duration::from_millis(50),
        );
        assert!(g.note_copy_out("clipboard"));
        assert!(!g.note_copy_out("clipboard"));
        // Wait out the (short, test-only) window.
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            g.note_copy_out("clipboard"),
            "the window re-arms after the interval"
        );
        assert!(!g.note_copy_out("clipboard"), "…and then suppresses again");
    }

    /// The fd classification (Phase 9): each in-memory channel class
    /// is recognized, and anything else is rejected with the message
    /// the relay fails the connection with.
    #[test]
    fn fd_kind_classifies_each_channel() {
        assert_eq!(fd_kind(&memfd()).unwrap(), FdKind::Memfd);

        let (pipe_read, _pipe_write) = std::io::pipe().unwrap();
        let pipe_fd = OwnedFd::from(pipe_read);
        assert_eq!(fd_kind(&pipe_fd).unwrap(), FdKind::Pipe);
        drop(pipe_fd);

        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let socket_fd = OwnedFd::from(a);
        assert_eq!(fd_kind(&socket_fd).unwrap(), FdKind::Socket);
        drop(socket_fd);

        // A regular file must not pass (this is the whole point).
        // `OwnedFd::from` moves the File, so the OwnedFd is the sole
        // owner of the fd — a second owner would double-close on
        // drop and abort the test process with an IO safety
        // violation.
        let path = std::env::temp_dir().join(format!("apse-fdtest-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let file_fd = OwnedFd::from(file);
        let err = fd_kind(&file_fd).unwrap_err();
        assert!(err.contains("not an in-memory channel"), "{err}");
        drop(file_fd);
        let _ = std::fs::remove_file(&path);
    }

    /// Quality-sweep-B #6: a regular file *named* `memfd:…` must
    /// not classify as a memfd. The `/proc/self/fd/<n>` symlink of
    /// such a file reads back with exactly the `memfd:` prefix when
    /// the file sits at the root of a mount the proxy cannot
    /// resolve (the kernel prints the file's own name), so the old
    /// prefix-only check was spoofable — a sandboxed app could
    /// direct clipboard data to a file the audit would then report
    /// as in-memory. The `st_dev` probe (every memfd shares the
    /// kernel's anonymous tmpfs device; a regular file carries its
    /// filesystem's own) catches it.
    ///
    /// The test drives the classification core (`fd_kind_named` /
    /// `fd_class_named`) with the synthetic `memfd:`-shaped target
    /// the spoof produces, on a real regular file — the same
    /// decision the production path makes, minus the `/proc` read
    /// (whose shape depends on mount-namespace privileges the test
    /// process may not have). The honest negative (a path-shaped
    /// target) is covered by `fd_kind_classifies_each_channel`.
    #[test]
    fn fd_kind_rejects_a_file_named_memfd() {
        let dir = std::env::temp_dir().join(format!("apse-fdtest-spoof-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("memfd:spoofed");
        let file = std::fs::File::create(&path).unwrap();
        let file_fd = OwnedFd::from(file);

        // The spoof's target shape: a bare `memfd:` prefix (the
        // kernel prints the file's own name for a file at a
        // mount's root).
        let spoof = format!(
            "/memfd:{} (deleted)",
            path.file_name().unwrap().to_string_lossy()
        );
        assert!(spoof.starts_with("/memfd:"));
        // ...but fstat says it is a regular file on a real fs.
        assert!(!is_memfd(&file_fd, &spoof));
        // `fd_kind` fails closed with the memfd-specific message.
        let err = fd_kind_named(&file_fd, &spoof).unwrap_err();
        assert!(err.contains("claims to be a memfd but fstat says"), "{err}");
        // `fd_class` (the measure-only path) reports nothing.
        assert_eq!(fd_class_named(&file_fd, &spoof), None);
        // A genuine memfd is still a memfd (the probe passes it).
        let real = memfd();
        assert!(is_memfd(&real, "memfd:test (deleted)"));
        assert_eq!(
            fd_kind_named(&real, "memfd:test (deleted)").unwrap(),
            FdKind::Memfd
        );
        drop(file_fd);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    /// One `wl_data_offer.receive` on `offer`, exactly as the relay
    /// calls the gate (observe is a no-op for it, but the path is
    /// exercised).
    fn receive(g: &mut ClipboardGate, offer: u32) -> Result<ForwardAction, String> {
        let (op, d) = (
            opcode(&WL_DATA_OFFER_INTERFACE, "req", "receive"),
            &WL_DATA_OFFER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "receive")
                .unwrap(),
        );
        let mk = || {
            msg(
                offer,
                op,
                vec![
                    Argument::Str(Some(Box::new(
                        std::ffi::CString::new("text/plain").unwrap(),
                    ))),
                    Argument::Fd(memfd()),
                ],
            )
        };
        g.observe(Dir::ClientToServer, &WL_DATA_OFFER_INTERFACE, d, &mk());
        g.on_receive(&mk(), false).map(|d| d.action)
    }

    #[test]
    fn policy_parse() {
        assert_eq!(
            ClipboardPolicy::parse("allow").unwrap(),
            ClipboardPolicy::Allow
        );
        assert_eq!(
            ClipboardPolicy::parse("deny").unwrap(),
            ClipboardPolicy::Deny
        );
        let err = ClipboardPolicy::parse("sometimes").unwrap_err();
        assert!(err.contains("sometimes"), "{err}");
    }

    #[test]
    /// The best-effort classifier (Phase 9): in-memory channels map to
    /// their class; anything else (a path in the app's mount space) is
    /// `None`, so a `send` fd that is not a memfd simply records no
    /// size rather than failing the connection.
    fn fd_classification() {
        assert_eq!(fd_class(&memfd()), Some(FdKind::Memfd));

        let (pipe_read, _pipe_write) = std::io::pipe().unwrap();
        let pipe_fd = OwnedFd::from(pipe_read);
        assert_eq!(fd_class(&pipe_fd), Some(FdKind::Pipe));
        drop(pipe_fd);

        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let socket_fd = OwnedFd::from(a);
        assert_eq!(fd_class(&socket_fd), Some(FdKind::Socket));
        drop(socket_fd);

        // A regular file is not an in-memory channel: `None`.
        // `OwnedFd::from` moves the File, so the OwnedFd is the sole
        // owner of the fd — a second owner would double-close on
        // drop and abort the test process with an IO safety
        // violation.
        let path = std::env::temp_dir().join(format!("apse-fdtest-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let file_fd = OwnedFd::from(file);
        assert_eq!(fd_class(&file_fd), None, "a path must not be classified");
        drop(file_fd);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn deny_blocks_foreign_and_allows_own_readback() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        own_source_then_foreign_selection(&mut g);

        // Reading the host selection: dropped silently.
        assert_eq!(receive(&mut g, OFFER_FOREIGN).unwrap(), ForwardAction::Drop);

        // The app copies (sets its own selection); the read-back of
        // its own offer is forwarded.
        app_sets_own_selection(&mut g);
        assert_eq!(receive(&mut g, OFFER_OWN).unwrap(), ForwardAction::Forward);

        // A new foreign selection replaces it; the stale own offer
        // still only serves the app's own data (the source behind it
        // is the app's), so it stays readable — and the new foreign
        // offer is not.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(0xFF00_0103)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(0xFF00_0103)]),
        );
        assert_eq!(receive(&mut g, OFFER_OWN).unwrap(), ForwardAction::Forward);
        assert_eq!(receive(&mut g, 0xFF00_0103).unwrap(), ForwardAction::Drop);
    }

    #[test]
    fn allow_passes_everything() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Allow);
        own_source_then_foreign_selection(&mut g);
        assert_eq!(
            receive(&mut g, OFFER_FOREIGN).unwrap(),
            ForwardAction::Forward
        );
    }

    #[test]
    fn unlock_opens_foreign_reads_until_the_deadline() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        own_source_then_foreign_selection(&mut g);

        // In the past: no effect.
        g.unlock(
            Instant::now() - std::time::Duration::from_secs(1),
            "clipboard",
            "text/plain",
            OFFER_FOREIGN,
        );
        assert_eq!(receive(&mut g, OFFER_FOREIGN).unwrap(), ForwardAction::Drop);

        // In the future, scoped to the approved read: the foreign
        // read on that offer is allowed.
        g.unlock(
            Instant::now() + std::time::Duration::from_secs(5),
            "clipboard",
            "text/plain",
            OFFER_FOREIGN,
        );
        assert_eq!(
            receive(&mut g, OFFER_FOREIGN).unwrap(),
            ForwardAction::Forward
        );
    }

    #[test]
    fn the_intent_window_is_scoped_to_the_approved_read() {
        // S16b: the window covers one selection, one mime, one
        // offer — a read outside the scope is dropped even while
        // the window is open.
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        own_source_then_foreign_selection(&mut g);
        foreign_psel(&mut g, PS_OFFER_FOREIGN);

        g.unlock(
            Instant::now() + std::time::Duration::from_secs(5),
            "clipboard",
            "text/plain",
            OFFER_FOREIGN,
        );

        // The approved offer, mime and selection: forward.
        assert_eq!(
            receive(&mut g, OFFER_FOREIGN).unwrap(),
            ForwardAction::Forward
        );
        // A different offer (a new copy elsewhere on the desktop):
        // drop, even though the window is open.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(OFFER_OWN)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(OFFER_OWN)]),
        );
        assert_eq!(receive(&mut g, OFFER_OWN).unwrap(), ForwardAction::Drop);
        // The other protocol's selection: drop (the window is
        // clipboard-scoped).
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_FOREIGN).unwrap(),
            ForwardAction::Drop
        );
    }

    #[test]
    fn a_write_closes_the_intent_window() {
        // S16b: the app's own write ends the approved paste — a
        // later foreign read is dropped even while the deadline is
        // still in the future.
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        own_source_then_foreign_selection(&mut g);
        g.unlock(
            Instant::now() + std::time::Duration::from_secs(5),
            "clipboard",
            "text/plain",
            OFFER_FOREIGN,
        );
        assert_eq!(
            receive(&mut g, OFFER_FOREIGN).unwrap(),
            ForwardAction::Forward
        );

        g.close_window();
        assert_eq!(receive(&mut g, OFFER_FOREIGN).unwrap(), ForwardAction::Drop);
    }

    #[test]
    fn drags_are_attributed_like_selections() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        // The app's own source exists.
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );

        // A foreign drag: data_offer + enter, no pending request.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(0xFF00_0104)]),
        );
        let (op, d) = event("enter");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Uint(1),
                    Argument::Object(SURFACE),
                    Argument::Fixed(0),
                    Argument::Fixed(0),
                    Argument::Object(0xFF00_0104),
                ],
            ),
        );
        assert_eq!(receive(&mut g, 0xFF00_0104).unwrap(), ForwardAction::Drop);

        // The app's own drag (intra-app drag-and-drop): its
        // start_drag is echoed as an own offer.
        let (op, d) = request("start_drag");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Object(SRC),
                    Argument::Object(SURFACE),
                    Argument::Object(0),
                    Argument::Uint(1),
                ],
            ),
        );
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(OFFER_DRAG)]),
        );
        let (op, d) = event("enter");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Uint(2),
                    Argument::Object(SURFACE),
                    Argument::Fixed(0),
                    Argument::Fixed(0),
                    Argument::Object(OFFER_DRAG),
                ],
            ),
        );
        assert_eq!(receive(&mut g, OFFER_DRAG).unwrap(), ForwardAction::Forward);
    }

    /// An event of `name` on the `wl_data_source` interface (the
    /// 6.5.5 refinement: the `cancelled`/`dnd_finished` that end a
    /// drag).
    fn source_event(name: &str) -> (u16, &'static MessageDesc) {
        let d = &WL_DATA_SOURCE_INTERFACE
            .events
            .iter()
            .find(|d| d.name == name)
            .unwrap();
        (opcode(&WL_DATA_SOURCE_INTERFACE, "ev", name), d)
    }

    /// A `wl_data_source.destroy` request on `id` (the 6.5.5
    /// refinement: the other way a drag's source leaves).
    fn source_destroy(_id: u32) -> (u16, &'static MessageDesc) {
        let d = &WL_DATA_SOURCE_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == "destroy")
            .unwrap();
        (opcode(&WL_DATA_SOURCE_INTERFACE, "req", "destroy"), d)
    }

    /// The 6.5.5 refinement: the gate tracks the client's active
    /// drag source so the relay can label its `send` (serve)
    /// records `drag`. A `start_drag` sets it; the source's
    /// `cancelled`/`dnd_finished` event or its `destroy` clears it;
    /// a new `start_drag` replaces it; a `cancelled` on a
    /// *different* source does not.
    #[test]
    fn the_active_drag_source_lifecycle() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Allow);
        // The app's two own sources.
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC2)]),
        );
        assert_eq!(g.active_drag_source(), None);

        // A `set_selection` with the own source does not make it
        // the drag's.
        let (op, d) = request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(SRC), Argument::Uint(0)]),
        );
        assert_eq!(g.active_drag_source(), None);

        // A `start_drag` makes it the active drag source.
        let (op, d) = request("start_drag");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Object(SRC),
                    Argument::Object(SURFACE),
                    Argument::Object(0),
                    Argument::Uint(1),
                ],
            ),
        );
        assert_eq!(g.active_drag_source(), Some(SRC));

        // A new `start_drag` (a different source) replaces it.
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Object(SRC2),
                    Argument::Object(SURFACE),
                    Argument::Object(0),
                    Argument::Uint(2),
                ],
            ),
        );
        assert_eq!(g.active_drag_source(), Some(SRC2));

        // A `cancelled` on a *different* source does not clear it.
        let (op, d) = source_event("cancelled");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_SOURCE_INTERFACE,
            d,
            &msg(SRC, op, vec![]),
        );
        assert_eq!(
            g.active_drag_source(),
            Some(SRC2),
            "a different source's cancelled does not clear it"
        );

        // The active drag source's `cancelled` ends it.
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_SOURCE_INTERFACE,
            d,
            &msg(SRC2, op, vec![]),
        );
        assert_eq!(g.active_drag_source(), None);

        // …and so does its `dnd_finished`.
        let (op, d) = request("start_drag");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Object(SRC),
                    Argument::Object(SURFACE),
                    Argument::Object(0),
                    Argument::Uint(2),
                ],
            ),
        );
        assert_eq!(g.active_drag_source(), Some(SRC));
        let (op, d) = source_event("dnd_finished");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_SOURCE_INTERFACE,
            d,
            &msg(SRC, op, vec![]),
        );
        assert_eq!(g.active_drag_source(), None);

        // …and so does a `destroy` (the drag ends without a
        // `cancelled`/`dnd_finished`, or the source is destroyed
        // mid-drag).
        let (op, d) = request("start_drag");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(
                DEVICE,
                op,
                vec![
                    Argument::Object(SRC),
                    Argument::Object(SURFACE),
                    Argument::Object(0),
                    Argument::Uint(3),
                ],
            ),
        );
        assert_eq!(g.active_drag_source(), Some(SRC));
        let (op, d) = source_destroy(SRC);
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_SOURCE_INTERFACE,
            d,
            &msg(SRC, op, vec![]),
        );
        assert_eq!(g.active_drag_source(), None);
    }

    #[test]
    fn clearing_the_selection_does_not_leak_the_pending() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        // The app's own source exists.
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );
        // A set_selection with an own source is pending…
        let (op, d) = request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(SRC), Argument::Uint(0)]),
        );
        // …but the echo that arrives clears the selection (another
        // client won the race, or the app cleared it): the pending
        // must not stick to the *next* foreign change.
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(0)]),
        );
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(0xFF00_0105)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(0xFF00_0105)]),
        );
        assert_eq!(receive(&mut g, 0xFF00_0105).unwrap(), ForwardAction::Drop);
    }

    #[test]
    fn receive_without_an_fd_fails() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Allow);
        let op = opcode(&WL_DATA_OFFER_INTERFACE, "req", "receive");
        let err = g
            .on_receive(
                &msg(
                    OFFER_FOREIGN,
                    op,
                    vec![Argument::Str(Some(Box::new(
                        std::ffi::CString::new("text/plain").unwrap(),
                    )))],
                ),
                false,
            )
            .unwrap_err();
        assert!(err.contains("without an fd"), "{err}");
    }

    /// S7: a rejected `set_selection` (the compositor silently dropped
    /// it — bad or stale serial, unfocused client) never echoes, and
    /// the app's source is destroyed without one. The pending
    /// attribution must die with the source: otherwise the *next*
    /// foreign `data_offer` is mis-attributed own, and under `deny`
    /// its read is forwarded — a read-gate bypass. (The pre-S7 code
    /// cleared the pending only on `selection`/`enter`/the copy-out
    /// hold; a `destroy` left it behind.)
    #[test]
    fn a_destroyed_source_clears_the_pending_attribution() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        // The app's own source exists, and a set_selection on it is
        // pending…
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );
        let (op, d) = request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(SRC), Argument::Uint(0)]),
        );
        // …but the compositor rejected the request and the app
        // destroys the source: no echo ever comes.
        let (op, d) = source_destroy(SRC);
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_SOURCE_INTERFACE,
            d,
            &msg(SRC, op, vec![]),
        );
        // A foreign change arrives: its offer must NOT be attributed
        // own, and its read dropped.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(0xFF00_0106)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(0xFF00_0106)]),
        );
        assert_eq!(receive(&mut g, 0xFF00_0106).unwrap(), ForwardAction::Drop);
    }

    /// S7 (the other half): a pending for a *different* source is
    /// untouched by another source's destroy — the app may have two
    /// sources and only one pending request.
    #[test]
    fn a_destroy_of_another_source_keeps_the_pending() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC2)]),
        );
        // The pending is on SRC…
        let (op, d) = request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(SRC), Argument::Uint(0)]),
        );
        // …SRC2 is destroyed: the pending survives.
        let (op, d) = source_destroy(SRC2);
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_SOURCE_INTERFACE,
            d,
            &msg(SRC2, op, vec![]),
        );
        // The echo of the SRC request is still attributed own.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(OFFER_OWN)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(OFFER_OWN)]),
        );
        assert_eq!(receive(&mut g, OFFER_OWN).unwrap(), ForwardAction::Forward);
    }

    // ---- Phase 5: the primary-selection protocol. ----

    #[test]
    fn primary_deny_blocks_foreign_and_allows_own_readback() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);

        // A host app owns the primary selection: dropped silently.
        foreign_psel(&mut g, PS_OFFER_FOREIGN);
        assert_eq!(g.primary_selection_origin(), Some(Origin::Foreign));
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_FOREIGN).unwrap(),
            ForwardAction::Drop
        );

        // The app selects text (sets its own primary source); the
        // read-back of its own offer is forwarded.
        app_creates_psel_source(&mut g);
        app_sets_own_psel(&mut g);
        assert_eq!(g.primary_selection_origin(), Some(Origin::Own));
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_OWN).unwrap(),
            ForwardAction::Forward
        );
    }

    #[test]
    fn primary_allow_passes_everything() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Allow);
        foreign_psel(&mut g, PS_OFFER_FOREIGN);
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_FOREIGN).unwrap(),
            ForwardAction::Forward
        );
    }

    #[test]
    fn the_window_is_per_selection_not_per_desktop() {
        // S16b: the window is scoped to one selection — an allow on
        // the clipboard does NOT cover the primary selection (and
        // vice versa); each protocol's read needs its own approval.
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        own_source_then_foreign_selection(&mut g);
        foreign_psel(&mut g, PS_OFFER_FOREIGN);

        g.unlock(
            Instant::now() + std::time::Duration::from_secs(5),
            "primary",
            "text/plain",
            PS_OFFER_FOREIGN,
        );
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_FOREIGN).unwrap(),
            ForwardAction::Forward
        );
        // The stable clipboard is outside the scope: dropped.
        assert_eq!(receive(&mut g, OFFER_FOREIGN).unwrap(), ForwardAction::Drop);
    }

    #[test]
    fn stable_and_primary_pendings_never_cross() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);

        // The app's stable set_selection is pending (the source is
        // one the app created, so the request is attributable).
        let (op, d) = (
            opcode(
                &WL_DATA_DEVICE_MANAGER_INTERFACE,
                "req",
                "create_data_source",
            ),
            &WL_DATA_DEVICE_MANAGER_INTERFACE
                .requests
                .iter()
                .find(|d| d.name == "create_data_source")
                .unwrap(),
        );
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_MANAGER_INTERFACE,
            d,
            &msg(MGR, op, vec![Argument::NewId(SRC)]),
        );
        let (op, d) = request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(SRC), Argument::Uint(0)]),
        );
        // …but the *next* zwp data_offer must not be attributed to
        // it: different protocol, different echo sequence.
        let (op, d) = ps_event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::NewId(PS_OFFER_OWN)]),
        );
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_OWN).unwrap(),
            ForwardAction::Drop,
            "a stable pending must not attribute a primary offer"
        );

        // The stable echo arrives and is consumed by the stable
        // selection event.
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(OFFER_OWN)]),
        );
        let (op, d) = event("selection");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::Object(OFFER_OWN)]),
        );
        assert_eq!(
            receive(&mut g, OFFER_OWN).unwrap(),
            ForwardAction::Forward,
            "the stable echo still attributes the stable offer"
        );

        // And the reverse direction: the app's primary
        // set_selection pending must not attribute a stable
        // data_offer.
        app_creates_psel_source(&mut g);
        let (op, d) = ps_device_request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(
                PS_DEVICE,
                op,
                vec![Argument::Object(PS_SRC), Argument::Uint(0)],
            ),
        );
        let (op, d) = event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &WL_DATA_DEVICE_INTERFACE,
            d,
            &msg(DEVICE, op, vec![Argument::NewId(0xFF00_0104)]),
        );
        assert_eq!(
            receive(&mut g, 0xFF00_0104).unwrap(),
            ForwardAction::Drop,
            "a primary pending must not attribute a stable offer"
        );
        // The primary echo attributes the primary offer instead.
        let (op, d) = ps_event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::NewId(PS_OFFER_OWN)]),
        );
        let (op, d) = ps_event("selection");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::Object(PS_OFFER_OWN)]),
        );
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_OWN).unwrap(),
            ForwardAction::Forward
        );
    }

    #[test]
    fn primary_null_selection_clears_origin_and_pending() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        app_creates_psel_source(&mut g);
        app_sets_own_psel(&mut g);
        assert_eq!(g.primary_selection_origin(), Some(Origin::Own));

        // A NULL selection (cleared, or the app lost keyboard focus
        // — the protocol sends the confirming event only to the
        // focused client) clears the origin and any live pending.
        let (op, d) = ps_event("selection");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, Vec::new()),
        );
        assert_eq!(g.primary_selection_origin(), None);

        // The (not yet destroyed) own offer stays attributable: the
        // data behind it is still the app's.
        assert_eq!(
            ps_receive(&mut g, PS_OFFER_OWN).unwrap(),
            ForwardAction::Forward
        );
    }

    #[test]
    fn primary_source_destroy_stops_attribution() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        app_creates_psel_source(&mut g);
        app_sets_own_psel(&mut g);

        // The client destroys the source (the protocol says to,
        // once it is no longer the selection owner); the gate must
        // stop attributing future echoes to it.
        let op = opcode(&ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE, "req", "destroy");
        let d = &ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == "destroy")
            .unwrap();
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE,
            d,
            &msg(PS_SRC, op, Vec::new()),
        );
        let (op, d) = ps_device_request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(
                PS_DEVICE,
                op,
                vec![Argument::Object(PS_SRC), Argument::Uint(0)],
            ),
        );
        let (op, d) = ps_event("data_offer");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::NewId(0xFF00_0302)]),
        );
        let (op, d) = ps_event("selection");
        g.observe(
            Dir::ServerToClient,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(PS_DEVICE, op, vec![Argument::Object(0xFF00_0302)]),
        );
        assert_eq!(
            ps_receive(&mut g, 0xFF00_0302).unwrap(),
            ForwardAction::Drop,
            "a destroyed source cannot be attributed to the app"
        );
    }

    #[test]
    fn primary_receive_with_a_path_fd_fails() {
        // The fd sanity check applies to the primary protocol
        // exactly like the stable one: a regular file (here, this
        // source file) is not an in-memory channel.
        let mut g = ClipboardGate::new(ClipboardPolicy::Allow);
        let op = opcode(&ZWP_PRIMARY_SELECTION_OFFER_V1_INTERFACE, "req", "receive");
        let file = std::fs::File::open("Cargo.toml").expect("open Cargo.toml");
        let fd = std::os::fd::OwnedFd::from(file);
        let err = g
            .on_receive(
                &msg(
                    PS_OFFER_FOREIGN,
                    op,
                    vec![
                        Argument::Str(Some(Box::new(
                            std::ffi::CString::new("text/plain").unwrap(),
                        ))),
                        Argument::Fd(fd),
                    ],
                ),
                true,
            )
            .unwrap_err();
        assert!(err.contains("not an in-memory channel"), "{err}");
    }

    /// S7 (the primary twin): a rejected zwp `set_selection` never
    /// echoes, and the source's `destroy` must clear the pending —
    /// otherwise the next foreign primary offer is mis-attributed own
    /// and its read is forwarded under `deny`.
    #[test]
    fn a_destroyed_primary_source_clears_the_pending_attribution() {
        let mut g = ClipboardGate::new(ClipboardPolicy::Deny);
        // The app's primary source exists, and a set_selection on it
        // is pending…
        app_creates_psel_source(&mut g);
        let (op, d) = ps_device_request("set_selection");
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_DEVICE_V1_INTERFACE,
            d,
            &msg(
                PS_DEVICE,
                op,
                vec![Argument::Object(PS_SRC), Argument::Uint(0)],
            ),
        );
        // …but the compositor rejected the request and the app
        // destroys the source: no echo ever comes.
        let op = opcode(&ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE, "req", "destroy");
        let d = &ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE
            .requests
            .iter()
            .find(|d| d.name == "destroy")
            .unwrap();
        g.observe(
            Dir::ClientToServer,
            &ZWP_PRIMARY_SELECTION_SOURCE_V1_INTERFACE,
            d,
            &msg(PS_SRC, op, Vec::new()),
        );
        // A foreign primary change arrives: its offer must NOT be
        // attributed own, and its read dropped.
        foreign_psel(&mut g, 0xFF00_0303);
        assert_eq!(
            ps_receive(&mut g, 0xFF00_0303).unwrap(),
            ForwardAction::Drop
        );
    }
}

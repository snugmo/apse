//! The prompt broker (Phase 4).
//!
//! ## Why the broker
//!
//! Under `--clipboard-policy=deny` the proxy drops every read of a
//! selection the sandboxed app did not create itself (see
//! [`crate::proxy::clipboard`]): the app sees an empty clipboard. That
//! is the safe default, but the user may legitimately want to paste
//! host data into the sandbox — for one read, at the moment it
//! happens, decided by the *user* and not by the app. The broker is
//! where that decision lives: it runs on the **host** (a user service
//! in the desktop session, outside every sandbox), because only the
//! host can see the user and answer for them.
//!
//! ## The protocol
//!
//! Newline-delimited JSON over two Unix stream sockets.
//!
//! **The broker socket** (the proxy → the broker; one line each way
//! per connection):
//!
//! * A *consent request*: the proxy (which hit a foreign read its
//!   gate dropped) connects and sends
//!   `{"v":1,"kind":"clipboard-read","app":"…","instance":"…","mime":"…"}`.
//!   The broker announces the prompt to the desktop (`notify-send`)
//!   and registers it in its queue of pending prompts, then answers
//!   — after the user's decision or the timeout — with one line:
//!   `{"decision":"allow","window_ms":1500}` or
//!   `{"decision":"deny","reason":"…"}`.
//! * A *copy-out notification* (Phase 6, one-way): when a sandboxed
//!   app *writes* to the clipboard or the primary selection (a
//!   `set_selection`), the proxy connects and sends
//!   `{"v":1,"kind":"clipboard-write","app":"…","instance":"…","selection":"…"}`.
//!   The broker fires a desktop notification (`notify-send`) and
//!   closes the connection **without a reply**. The notification is
//!   fire-and-forget and **fails open**: a missing or busy broker
//!   simply loses the notice; the write itself is never altered or
//!   delayed. This is the copy-*out* signal — the data the app just
//!   placed is now reachable by every client on the desktop (the
//!   consent flow above covers the copy-*in* direction). See Phase 6
//!   in the README threat model.
//! * An *arm request* (Phase 6.5.8, request/response): the host
//!   pre-authorizes **one** read of a selection **for one instance**,
//!   so the next paste into that instance is delivered without the
//!   prompt round-trip:
//!   `{"v":1,"kind":"clipboard-arm","app":"…","instance":"…",
//!   "selection":"…"?,"mime":"…"?,"ttl_ms":N?}`. The broker records
//!   a one-shot, TTL-bounded token keyed by (app, instance) (one arm
//!   per instance; a re-arm replaces it) and answers with
//!   `{"v":1,"kind":"clipboard-arm-ack",…,"one_shot":true,
//!   "ttl_ms":N,"expires_at_ms":…}`. A later `clipboard-read` from
//!   the same (app, instance) that matches the token's
//!   selection/mime consumes it atomically and is answered with an
//!   `allow` whose `via` field is `"armed"` (the relay audits the
//!   read as `armed`, not `approved`); any other read falls through
//!   to the interactive prompt. Sent by `apse arm`, never by the
//!   relay. A `--auto-decide` broker refuses the request (an arm
//!   would be inert there; the reply is an `error` line).
//!
//! **The decision socket** (`apse decide` → the broker): bound
//! **once, for the life of the session** (in interactive mode), at
//! the runtime directory's [`DECISION_SOCKET`] — no more per-prompt
//! bind, no more `latest` pointer:
//!
//! * `{"v":1,"kind":"list"}` receives
//!   `{"v":1,"kind":"pending","prompts":[{…},…]}` — the pending
//!   prompts in arrival order (oldest first), each with an id,
//!   app/instance, selection, mime, and the time left on its
//!   deadline.
//! * `{"v":1,"kind":"decide","decision":"allow"|"deny","prompt":<id>?}`
//!   receives either `{"v":1,"kind":"resolved","prompt":<id>,
//!   "decision":"…"}` or
//!   `{"v":1,"kind":"error","reason":"no-pending-prompt" |
//!   "unknown-prompt" | …}`. Omitting `prompt` targets the **oldest**
//!   pending prompt.
//!
//! The run loop is event-driven: the main thread services both
//! sockets via `poll(2)` while each proxy connection gets its own
//! thread (a prompt waiting on the user parks that thread on a
//! condvar). Several prompts can therefore be pending at once, and
//! the decider can list them or target any of them by id.
//!
//! On an allow, the proxy opens the gate's *intent window*
//! ([`crate::proxy::clipboard::ClipboardGate::unlock`] with the
//! `window_ms` from the response, 1500 ms by default): this read, and
//! any further reads until the window closes, go through without
//! another prompt — an approved paste usually comes in a short burst
//! (one `receive` per mime type, or the app retrying). After the
//! window, the gate is closed again. Every failure path — the broker
//! missing, a timeout, a malformed answer — fails closed on both
//! sides and the read is dropped as if there were no broker.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use log::{info, warn};
use rustix::event::{PollFd, PollFlags, poll};
use serde::{Deserialize, Serialize};

/// The intent window the broker offers on an allow (milliseconds):
/// what the proxy passes to [`crate::proxy::clipboard::ClipboardGate::unlock`].
pub const INTENT_WINDOW_MS: u64 = 1500;
/// The consent request kind: the proxy asks about a dropped foreign
/// read (request/response; the broker prompts the user and answers).
pub const REQUEST_KIND: &str = "clipboard-read";
/// The copy-out notification kind (Phase 6): the app wrote to a
/// selection (one-way; the broker notifies and never answers).
pub const NOTIFY_KIND: &str = "clipboard-write";
/// The arm request kind (Phase 6.5.8): the host pre-authorizes one
/// read for one instance (request/response; the broker records a
/// one-shot, TTL-bounded token and answers with an ack).
pub const ARM_KIND: &str = "clipboard-arm";
/// The response kind to an accepted [`ARM_KIND`] request.
pub const ARM_ACK_KIND: &str = "clipboard-arm-ack";
/// The release request kind (Phase 6.5.9, the copy-out gate): the
/// host releases the copy-out a relay is holding — sent by `apse arm
/// --out` directly to the target relay's per-instance arm socket
/// (never to the broker; the pending write exists only on the relay).
pub const ARM_RELEASE_KIND: &str = "clipboard-arm-release";
/// The response kind to an [`ARM_RELEASE_KIND`] request.
pub const ARM_RELEASE_ACK_KIND: &str = "clipboard-arm-release-ack";
/// The default arm TTL (milliseconds): shorter than the 30 s prompt
/// timeout — a standing pre-authorization, and a stale arm must not
/// silently permit a later paste.
pub const DEFAULT_ARM_TTL_MS: u64 = 10_000;
/// The `via` value on an allow that came from a consumed arm (the
/// relay audits the read as `armed`, not `approved`).
pub const VIA_ARMED: &str = "armed";
/// The reason an arm request was refused: the broker runs in
/// `--auto-decide` mode, where an arm would be inert.
pub const REASON_ARM_AUTO_DECIDE: &str = "auto-decide";
/// The protocol version in every line (both directions).
pub const PROTOCOL_VERSION: u8 = 1;

/// The decision socket's file name, inside the runtime directory
/// (`$XDG_RUNTIME_DIR/apse`). Bound once for the life of a session
/// (interactive mode only) and answered by `apse decide`.
pub const DECISION_SOCKET: &str = "decision.sock";
/// How long the main loop's read of a decider connection is given:
/// the decider is a trusted local CLI whose line arrives on connect,
/// so a short bound keeps the loop responsive (a stuck decider can
/// never hold a prompt's queue or the next accept).
pub const DECIDER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// The decider request kind: list the pending prompts.
pub const LIST_KIND: &str = "list";
/// The decider request kind: decide one pending prompt.
pub const DECIDE_KIND: &str = "decide";
/// The response kind to a list: the pending prompts, oldest first.
pub const PENDING_KIND: &str = "pending";
/// The response kind to a decide that found its target.
pub const RESOLVED_KIND: &str = "resolved";
/// The response kind for a failed decide (or a malformed line).
pub const ERROR_KIND: &str = "error";
/// No prompt is pending (the queue is empty).
pub const REASON_NO_PENDING: &str = "no-pending-prompt";
/// The targeted prompt id is unknown: already resolved or expired
/// (a decided prompt leaves the queue atomically with its decision),
/// or never existed in this session.
pub const REASON_UNKNOWN_PROMPT: &str = "unknown-prompt";
/// The line was not a valid decider request.
pub const REASON_PROTOCOL: &str = "protocol";

/// A request from the proxy: the app behind it is trying to read a
/// selection it did not create, and the proxy's gate dropped the read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardRead {
    /// The protocol version (currently 1).
    pub v: u8,
    /// The request kind (currently only [`REQUEST_KIND`]).
    pub kind: String,
    /// The app ID from the sandbox's security context.
    pub app: String,
    /// The instance ID from the sandbox's security context.
    pub instance: String,
    pub mime: String,
    /// Which selection the app was reading: `"clipboard"` (the
    /// stable selection) or `"primary"` (the X-style primary
    /// selection, the `wp_primary_selection_unstable_v1` protocol,
    /// Phase 5). Optional on the wire: a peer without the field
    /// (an older build) reads as `"clipboard"`.
    #[serde(default = "default_selection")]
    pub selection: String,
}

fn default_selection() -> String {
    "clipboard".into()
}

/// A one-way notification from the proxy (Phase 6): the app behind it
/// just wrote to a selection, so its data is now reachable by every
/// client on the desktop (a copy-*out*). The broker announces this to
/// the desktop and closes the connection without replying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardWrite {
    /// The protocol version (currently 1).
    pub v: u8,
    pub kind: String,
    /// The app ID from the sandbox's security context.
    pub app: String,
    /// The instance ID from the sandbox's security context.
    pub instance: String,
    /// Which selection the app wrote: `"clipboard"` (the stable
    /// selection) or `"primary"` (the X-style primary selection).
    /// Optional on the wire; reads as `"clipboard"` when absent.
    #[serde(default = "default_selection")]
    pub selection: String,
}

/// An arm request (Phase 6.5.8): the host pre-authorizes **one**
/// read of a selection **for one instance**, so the next paste into
/// that instance is delivered without the prompt round-trip. Sent by
/// `apse arm` on the broker socket (the relay itself never arms).
/// The token is keyed by (app, instance); the first matching
/// `clipboard-read` from that instance consumes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardArm {
    /// The protocol version (currently 1).
    pub v: u8,
    /// The request kind ([`ARM_KIND`]).
    pub kind: String,
    /// The app ID the read is pre-authorized for.
    pub app: String,
    /// The instance ID the read is pre-authorized for.
    pub instance: String,
    /// The selection the read is pre-authorized for: `"clipboard"` or
    /// `"primary"`. Absent covers both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
    /// The mime type the read is pre-authorized for. Absent covers
    /// all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// The token's TTL in milliseconds. Absent: [`DEFAULT_ARM_TTL_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
}

/// The broker's ack for an accepted arm request: the effective
/// token (what was armed and when it expires), so the CLI can print
/// the user the visible feedback a keybinding should give.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmAck {
    /// The protocol version (currently 1).
    pub v: u8,
    /// The response kind ([`ARM_ACK_KIND`]).
    pub kind: String,
    pub app: String,
    pub instance: String,
    /// The armed selection, if one was armed (absent: any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
    /// The armed mime type, if one was armed (absent: any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Arms are always one-shot: the first matching read consumes
    /// the token.
    pub one_shot: bool,
    /// The effective TTL that was armed (milliseconds; the request's
    /// or [`DEFAULT_ARM_TTL_MS`]).
    pub ttl_ms: u64,
    /// When the token expires (epoch milliseconds).
    pub expires_at_ms: u64,
}

/// A release request (Phase 6.5.9, the copy-out gate): the host
/// releases the copy-out the target relay is holding — the relay
/// forwards the held `set_selection` to the compositor so the copy
/// reaches the host clipboard. Sent by `apse arm --out` on the
/// relay's per-instance arm socket (the relay answers directly;
/// there is no broker on this channel — the pending write exists
/// only on the relay).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmRelease {
    /// The protocol version (currently 1).
    pub v: u8,
    /// The request kind ([`ARM_RELEASE_KIND`]).
    pub kind: String,
    /// The app ID from the security context (echoed in the ack so a
    /// keybinding can show what was released).
    pub app: String,
    /// The instance ID from the security context (echoed in the ack).
    pub instance: String,
    /// Which selection to release: `"clipboard"` or `"primary"`.
    /// Absent: the first pending one (clipboard preferred).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
}

/// The relay's ack for an accepted release request: what (if
/// anything) was released, so the CLI can print the user the
/// visible feedback a keybinding should give. The CLI already knows
/// the app/instance it named (the request's), so the ack carries
/// only the outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmReleaseAck {
    /// The protocol version (currently 1).
    pub v: u8,
    /// The response kind ([`ARM_RELEASE_ACK_KIND`]).
    pub kind: String,
    /// `true` when a held write was released (the `set_selection` was
    /// forwarded to the compositor), `false` when nothing was held
    /// (a replace, an expiry, or the app's destroy cleared it first —
    /// the user should re-copy).
    pub released: bool,
    /// The selection that was released (absent when nothing was).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
}

/// The broker's answer to the proxy: allow the read (opening an
/// intent window of `window_ms`) or drop it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// Serve the read; the proxy unlocks foreign reads for `window_ms`.
    Allow {
        window_ms: u64,
        /// How the allow came about: [`VIA_ARMED`] when a consumed
        /// arm (Phase 6.5.8) answered the read instead of an
        /// interactive prompt; absent for a user's or the
        /// auto-decider's decision. Optional on the wire: a peer
        /// without the field (an older build) reads as `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<String>,
    },
    /// Drop the read; the app sees an empty clipboard.
    Deny { reason: String },
}

/// The user's answer on the decision socket (no window: the broker
/// supplies the intent window from its own configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum UserDecision {
    Allow,
    Deny,
}

/// The decider's (`apse decide`) request on the session decision
/// socket: `kind` is [`LIST_KIND`] (no other fields) or
/// [`DECIDE_KIND`] (with a `decision`; an optional `prompt` id to
/// target a specific pending prompt, the oldest when absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DecideRequest {
    /// The protocol version (currently 1).
    pub v: u8,
    /// The request kind ([`LIST_KIND`] or [`DECIDE_KIND`]).
    pub kind: String,
    /// The decision (`"allow"` or `"deny"`): required for a
    /// [`DECIDE_KIND`] request, absent for a [`LIST_KIND`] one.
    #[serde(default)]
    pub decision: Option<String>,
    /// The id of the pending prompt to decide: absent means the
    /// oldest pending prompt.
    #[serde(default)]
    pub prompt: Option<u32>,
}

/// One pending prompt as listed back to the decider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPromptView {
    /// The prompt's id (monotonic per broker session; what
    /// `--prompt` names).
    pub id: u32,
    /// The app ID from the sandbox's security context.
    pub app: String,
    /// The instance ID from the sandbox's security context.
    pub instance: String,
    pub selection: String,
    pub mime: String,
    /// How much of the prompt's deadline is left (milliseconds).
    pub expires_in_ms: u64,
}

/// The broker's answer to a [`LIST_KIND`] request: the pending
/// prompts in arrival order (oldest first; empty when none).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingList {
    /// The protocol version (currently 1).
    pub v: u8,
    pub kind: String,
    pub prompts: Vec<PendingPromptView>,
}

/// The broker's confirmation that a pending prompt was resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    /// The protocol version (currently 1).
    pub v: u8,
    pub kind: String,
    pub prompt: u32,
    /// The decision that was applied (`"allow"` / `"deny"`).
    pub decision: String,
}

/// The broker's error reply on the decision socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReply {
    /// The protocol version (currently 1).
    pub v: u8,
    pub kind: String,
    /// The prompt id the failed decide targeted (absent for
    /// [`REASON_NO_PENDING`] and [`REASON_PROTOCOL`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<u32>,
    /// The reason: [`REASON_NO_PENDING`], [`REASON_UNKNOWN_PROMPT`],
    /// or [`REASON_PROTOCOL`].
    pub reason: String,
}

/// Encode a wire line (message + trailing newline).
fn encode<T: Serialize>(msg: &T) -> io::Result<String> {
    Ok(format!(
        "{}\n",
        serde_json::to_string(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    ))
}

/// Decode one wire line (a newline is optional in input; the
/// `Decision`/`UserDecision` tags must be the given value).
fn decode<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, String> {
    serde_json::from_str(line.trim()).map_err(|e| format!("malformed line {line:?}: {e}"))
}

pub fn encode_request(req: &ClipboardRead) -> io::Result<String> {
    encode(req)
}

/// Decode a request line; the version and kind must match.
pub fn decode_request(line: &str) -> Result<ClipboardRead, String> {
    let req = decode::<ClipboardRead>(line)?;
    if req.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            req.v
        ));
    }
    if req.kind != REQUEST_KIND {
        return Err(format!("unknown request kind {:?}", req.kind));
    }
    Ok(req)
}

/// Encode a copy-out notification line (the proxy → broker direction,
/// Phase 6). Like a request, but the broker never answers it.
pub fn encode_notification(note: &ClipboardWrite) -> io::Result<String> {
    encode(note)
}

/// Decode a copy-out notification line; the version and kind must
/// match.
pub fn decode_notification(line: &str) -> Result<ClipboardWrite, String> {
    let note = decode::<ClipboardWrite>(line)?;
    if note.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            note.v
        ));
    }
    if note.kind != NOTIFY_KIND {
        return Err(format!("unknown notification kind {:?}", note.kind));
    }
    Ok(note)
}

pub fn encode_arm_request(req: &ClipboardArm) -> io::Result<String> {
    encode(req)
}

/// Decode an arm request line; the version and kind must match.
pub fn decode_arm_request(line: &str) -> Result<ClipboardArm, String> {
    let req = decode::<ClipboardArm>(line)?;
    if req.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            req.v
        ));
    }
    if req.kind != ARM_KIND {
        return Err(format!("unknown request kind {:?}", req.kind));
    }
    Ok(req)
}

pub fn encode_arm_ack(ack: &ArmAck) -> io::Result<String> {
    encode(ack)
}

/// Decode an arm ack line; the version and kind must match.
pub fn decode_arm_ack(line: &str) -> Result<ArmAck, String> {
    let ack = decode::<ArmAck>(line)?;
    if ack.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            ack.v
        ));
    }
    if ack.kind != ARM_ACK_KIND {
        return Err(format!("unknown response kind {:?}", ack.kind));
    }
    Ok(ack)
}

/// Encode a release request line (the `apse arm --out` → relay
/// direction, Phase 6.5.9).
pub fn encode_arm_release(req: &ArmRelease) -> io::Result<String> {
    encode(req)
}

/// Decode a release request line; the version and kind must match.
pub fn decode_arm_release(line: &str) -> Result<ArmRelease, String> {
    let req = decode::<ArmRelease>(line)?;
    if req.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the relay speaks {PROTOCOL_VERSION})",
            req.v
        ));
    }
    if req.kind != ARM_RELEASE_KIND {
        return Err(format!("unknown request kind {:?}", req.kind));
    }
    Ok(req)
}

/// Encode a release ack line (the relay → `apse arm --out` reply,
/// Phase 6.5.9).
pub fn encode_arm_release_ack(ack: &ArmReleaseAck) -> io::Result<String> {
    encode(ack)
}

/// Decode a release ack line; the version and kind must match.
pub fn decode_arm_release_ack(line: &str) -> Result<ArmReleaseAck, String> {
    let ack = decode::<ArmReleaseAck>(line)?;
    if ack.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the relay speaks {PROTOCOL_VERSION})",
            ack.v
        ));
    }
    if ack.kind != ARM_RELEASE_ACK_KIND {
        return Err(format!("unknown response kind {:?}", ack.kind));
    }
    Ok(ack)
}

/// The minimal envelope the daemon sniffs to decide the handling path
/// before committing to a full decode (the `kind` is the only field it
/// needs; version and the rest are re-validated by the per-kind
/// decoders).
#[derive(Debug, Deserialize)]
struct Envelope {
    kind: String,
}

fn decode_envelope(line: &str) -> Result<Envelope, String> {
    decode::<Envelope>(line)
}

pub fn encode_decision(d: &Decision) -> io::Result<String> {
    encode(d)
}

pub fn decode_decision(line: &str) -> Result<Decision, String> {
    decode(line)
}

pub fn encode_list_request() -> io::Result<String> {
    encode(&DecideRequest {
        v: PROTOCOL_VERSION,
        kind: LIST_KIND.to_string(),
        decision: None,
        prompt: None,
    })
}

/// `prompt` targets a specific pending prompt (the oldest when `None`).
pub fn encode_decide_request(d: &UserDecision, prompt: Option<u32>) -> io::Result<String> {
    encode(&DecideRequest {
        v: PROTOCOL_VERSION,
        kind: DECIDE_KIND.to_string(),
        decision: Some(decision_name(d).to_string()),
        prompt,
    })
}

/// Decode a decider request line; the version, the kind, and (for a
/// `decide`) the decision must all be valid.
pub(crate) fn decode_decider_request(line: &str) -> Result<DecideRequest, String> {
    let req = decode::<DecideRequest>(line)?;
    if req.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            req.v
        ));
    }
    match req.kind.as_str() {
        LIST_KIND | DECIDE_KIND => {}
        other => return Err(format!("unknown request kind {other:?}")),
    }
    if req.kind == DECIDE_KIND {
        let d = req
            .decision
            .as_deref()
            .ok_or_else(|| "a decide request needs a decision (allow or deny)".to_string())?;
        parse_decision(d)?;
    }
    Ok(req)
}

/// The on-the-wire (and CLI) name of a decision.
pub(crate) fn decision_name(d: &UserDecision) -> &'static str {
    match d {
        UserDecision::Allow => "allow",
        UserDecision::Deny => "deny",
    }
}

pub(crate) fn encode_pending_list(list: &PendingList) -> io::Result<String> {
    encode(list)
}

/// Decode a `pending` response line; the version and kind must match.
pub fn decode_pending_list(line: &str) -> Result<PendingList, String> {
    let list = decode::<PendingList>(line)?;
    if list.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            list.v
        ));
    }
    if list.kind != PENDING_KIND {
        return Err(format!("unknown response kind {:?}", list.kind));
    }
    Ok(list)
}

pub(crate) fn encode_resolution(r: &Resolution) -> io::Result<String> {
    encode(r)
}

/// Decode a `resolved` response line; the version and kind must match.
pub fn decode_resolution(line: &str) -> Result<Resolution, String> {
    let r = decode::<Resolution>(line)?;
    if r.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            r.v
        ));
    }
    if r.kind != RESOLVED_KIND {
        return Err(format!("unknown response kind {:?}", r.kind));
    }
    Ok(r)
}

pub(crate) fn encode_error_reply(e: &ErrorReply) -> io::Result<String> {
    encode(e)
}

/// Decode an `error` response line; the version and kind must match.
pub fn decode_error_reply(line: &str) -> Result<ErrorReply, String> {
    let e = decode::<ErrorReply>(line)?;
    if e.v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {} (the broker speaks {PROTOCOL_VERSION})",
            e.v
        ));
    }
    if e.kind != ERROR_KIND {
        return Err(format!("unknown response kind {:?}", e.kind));
    }
    Ok(e)
}

/// Read one `\n`-terminated line from `r` into `out` (the newline is
/// kept; the line is UTF-8 lossy). Rust 1.99's `BufRead` no longer
/// provides `read_line`/`read_until`, so the reader is manual:
/// chunked `read`s until a newline or EOF. A timeout on a socket with
/// `SO_RCVTIMEO` set surfaces through the underlying `read` as the
/// caller's usual I/O error.
pub fn read_line(r: &mut impl io::Read, out: &mut String) -> io::Result<usize> {
    let mut line = Vec::with_capacity(128);
    let mut chunk = [0u8; 256];
    loop {
        let n = r.read(&mut chunk)?;
        if n == 0 {
            break; // EOF: return whatever was buffered
        }
        match chunk[..n].iter().position(|b| *b == b'\n') {
            Some(rel) => {
                line.extend_from_slice(&chunk[..rel + 1]);
                out.clear();
                out.push_str(&String::from_utf8_lossy(&line));
                return Ok(line.len());
            }
            None => line.extend_from_slice(&chunk[..n]),
        }
    }
    out.clear();
    out.push_str(&String::from_utf8_lossy(&line));
    Ok(out.len())
}

pub fn parse_decision(s: &str) -> Result<UserDecision, String> {
    match s {
        "allow" => Ok(UserDecision::Allow),
        "deny" => Ok(UserDecision::Deny),
        other => Err(format!(
            "unknown decision {other:?} (expected `allow` or `deny`)"
        )),
    }
}

/// How the broker decides when no user is in the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDecide {
    Allow,
    Deny,
}

/// The broker's configuration (what `main` assembles from the CLI).
/// Cloned per spawned connection thread.
#[derive(Clone)]
pub struct BrokerArgs {
    /// Where the session decision socket lives:
    /// `$XDG_RUNTIME_DIR/apse`.
    pub runtime_dir: PathBuf,
    /// Skip prompting entirely (a test hook): decide every request
    /// the given way (no decision socket is bound in this mode).
    pub auto_decide: Option<AutoDecide>,
    /// How long to wait for the user's decision (the deadline of
    /// each pending prompt).
    pub timeout: Duration,
}

/// One prompt waiting for the user's decision: the facts the
/// decider's listing shows, the deadline, and the decision itself
/// (recorded by the main loop when the user answers). The record is
/// `Arc`'d: the main loop and the connection thread owning the
/// waiting proxy both reach it through the queue.
struct PendingPrompt {
    /// The prompt's id (monotonic per session; what `--prompt` names).
    id: u32,
    /// The connection's arrival sequence, stamped in the broker's
    /// accept loop (the only sequential point — LESSONS #17). The
    /// queue orders by `(seq, id)`, never by the order the
    /// connection threads happened to register.
    seq: u32,
    app: String,
    instance: String,
    selection: String,
    mime: String,
    deadline: Instant,
    /// The user's decision once the main loop records it.
    decision: Mutex<Option<UserDecision>>,
    /// Wakes the waiting connection thread when a decision lands.
    waker: Condvar,
}

/// One armed, one-shot read token (Phase 6.5.8), keyed by
/// (app, instance): the facts the CLI armed, and the TTL deadline.
#[derive(Clone)]
struct ArmToken {
    /// The selection the read is pre-authorized for (absent: any).
    selection: Option<String>,
    /// The mime type the read is pre-authorized for (absent: any).
    mime: Option<String>,
    /// When the token stops covering reads (a stale arm must not
    /// silently permit a later paste).
    expires_at: Instant,
}

/// The broker's session state: the queue of pending prompts (in
/// arrival order, oldest first), the arm tokens (Phase 6.5.8), and
/// whether the decision socket is usable. A decided prompt leaves the
/// queue **atomically with its decision** ([`BrokerCore::decide`]),
/// so a second decide for the same id is a clean `unknown-prompt`,
/// never a double resolution; an expired prompt is removed by its own
/// waiting thread.
pub struct BrokerCore {
    queue: Mutex<Queue>,
    /// The session decision socket could not be bound: interactive
    /// prompts are denied at once (`no-decision-socket`) instead of
    /// waited on, and there is no socket for the decider to reach.
    degraded: bool,
}

struct Queue {
    /// The next id to hand out (1-based, monotonic per session).
    next_id: u32,
    /// The pending prompts, oldest first.
    prompts: VecDeque<Arc<PendingPrompt>>,
    /// The armed one-shot read tokens, keyed by (app, instance)
    /// (Phase 6.5.8): one arm per instance, consumed atomically by
    /// the first matching read.
    arms: HashMap<(String, String), ArmToken>,
}

impl Default for BrokerCore {
    fn default() -> Self {
        Self::new()
    }
}

impl BrokerCore {
    /// An interactive core (the decision socket is usable).
    pub fn new() -> Self {
        Self {
            queue: Mutex::new(Queue {
                next_id: 0,
                prompts: VecDeque::new(),
                arms: HashMap::new(),
            }),
            degraded: false,
        }
    }

    /// A core whose decision socket is unusable (the broker degrades:
    /// interactive prompts are denied at once).
    fn new_degraded() -> Self {
        let mut core = Self::new();
        core.degraded = true;
        core
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    /// Register an interactive prompt (the connection thread calls
    /// this before announcing and waiting). `seq` is the
    /// connection's arrival sequence, stamped by the accept loop.
    /// Returns the record.
    fn add_prompt(&self, req: &ClipboardRead, timeout: Duration, seq: u32) -> Arc<PendingPrompt> {
        let mut q = self.queue.lock().unwrap();
        q.next_id += 1;
        let prompt = Arc::new(PendingPrompt {
            id: q.next_id,
            seq,
            app: req.app.clone(),
            instance: req.instance.clone(),
            selection: req.selection.clone(),
            mime: req.mime.clone(),
            deadline: Instant::now() + timeout,
            decision: Mutex::new(None),
            waker: Condvar::new(),
        });
        q.prompts.push_back(prompt.clone());
        prompt
    }

    /// Record the user's decision on one prompt: the targeted id if
    /// given, otherwise the oldest pending. Returns the resolved id.
    /// The prompt is removed from the queue at the same time.
    pub fn decide(&self, target: Option<u32>, d: UserDecision) -> Result<u32, &'static str> {
        let mut q = self.queue.lock().unwrap();
        let pos = match target {
            Some(id) => q
                .prompts
                .iter()
                .position(|p| p.id == id)
                .ok_or(REASON_UNKNOWN_PROMPT)?,
            None => {
                if q.prompts.is_empty() {
                    return Err(REASON_NO_PENDING);
                }
                // The oldest by *arrival* (the accept-time sequence,
                // LESSONS #17), not by queue position — the threads
                // register in any order.
                q.prompts
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| (p.seq, p.id))
                    .map(|(i, _)| i)
                    .expect("the queue is non-empty")
            }
        };
        let prompt = q
            .prompts
            .remove(pos)
            .expect("position came from the same queue");
        *prompt.decision.lock().unwrap() = Some(d);
        prompt.waker.notify_one();
        Ok(prompt.id)
    }

    /// Snapshot of the pending prompts for a `list` reply, oldest
    /// first.
    pub fn pending_view(&self) -> Vec<PendingPromptView> {
        let q = self.queue.lock().unwrap();
        let mut views: Vec<(u32, u32, PendingPromptView)> = q
            .prompts
            .iter()
            .map(|p| {
                (
                    p.seq,
                    p.id,
                    PendingPromptView {
                        id: p.id,
                        app: p.app.clone(),
                        instance: p.instance.clone(),
                        selection: p.selection.clone(),
                        mime: p.mime.clone(),
                        expires_in_ms: p
                            .deadline
                            .saturating_duration_since(Instant::now())
                            .as_millis() as u64,
                    },
                )
            })
            .collect();
        // Arrival order, oldest first: the accept-time sequence,
        // never the order the threads registered (LESSONS #17).
        views.sort_by_key(|(seq, id, _)| (*seq, *id));
        views.into_iter().map(|(_, _, v)| v).collect()
    }

    /// Remove a resolved or expired prompt (the waiting thread calls
    /// this when it finishes; a prompt `decide` already removed is a
    /// no-op).
    pub fn remove(&self, id: u32) {
        let mut q = self.queue.lock().unwrap();
        if let Some(pos) = q.prompts.iter().position(|p| p.id == id) {
            q.prompts.remove(pos);
        }
    }

    /// Record (or replace) the arm for one instance (Phase 6.5.8):
    /// one arm per instance, one-shot, TTL-bounded. Expired entries
    /// are swept while the lock is held, so the map stays bounded by
    /// the number of live instances. Returns the ack describing the
    /// effective token (the CLI prints it: a keybinding should give
    /// visible feedback).
    pub fn arm(&self, req: &ClipboardArm) -> ArmAck {
        let ttl = req.ttl_ms.unwrap_or(DEFAULT_ARM_TTL_MS);
        let sys_now = SystemTime::now();
        let now = Instant::now();
        let mut q = self.queue.lock().unwrap();
        q.arms.retain(|_, t| t.expires_at > now);
        let expires_at = now + Duration::from_millis(ttl);
        q.arms.insert(
            (req.app.clone(), req.instance.clone()),
            ArmToken {
                selection: req.selection.clone(),
                mime: req.mime.clone(),
                expires_at,
            },
        );
        ArmAck {
            v: PROTOCOL_VERSION,
            kind: ARM_ACK_KIND.to_string(),
            app: req.app.clone(),
            instance: req.instance.clone(),
            selection: req.selection.clone(),
            mime: req.mime.clone(),
            one_shot: true,
            ttl_ms: ttl,
            expires_at_ms: sys_now
                .checked_add(Duration::from_millis(ttl))
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        }
    }

    /// Insert a token with an explicit deadline (a test hook: the
    /// public [`Self::arm`] takes its TTL from the request, which
    /// cannot express a token that is already expired).
    #[cfg(test)]
    fn insert_arm(
        &self,
        app: &str,
        instance: &str,
        selection: Option<&str>,
        mime: Option<&str>,
        expires_at: Instant,
    ) {
        let mut q = self.queue.lock().unwrap();
        q.arms.insert(
            (app.to_string(), instance.to_string()),
            ArmToken {
                selection: selection.map(str::to_string),
                mime: mime.map(str::to_string),
                expires_at,
            },
        );
    }

    /// Consume the arm matching this read, if any (Phase 6.5.8):
    /// called *before* the interactive prompt. A matching token —
    /// same (app, instance); `selection` and `mime` must match when
    /// armed for a specific one — is removed **atomically**: one-shot,
    /// gone after the first matching read. A mismatch (a different
    /// selection or mime) leaves the token in place, as does an
    /// expired one (which is dropped, not covered).
    pub fn consume_arm(&self, req: &ClipboardRead) -> bool {
        let key = (req.app.clone(), req.instance.clone());
        let now = Instant::now();
        let mut q = self.queue.lock().unwrap();
        let token = match q.arms.get(&key) {
            Some(t) => t.clone(),
            None => return false,
        };
        if token.expires_at <= now {
            q.arms.remove(&key);
            return false;
        }
        if let Some(s) = &token.selection
            && s != &req.selection
        {
            return false;
        }
        if let Some(m) = &token.mime
            && m != &req.mime
        {
            return false;
        }
        q.arms.remove(&key);
        true
    }
}

/// Bind the broker's listening socket (the `--listen` path when not
/// socket-activated). Like the proxy's bind, a stale socket file is
/// removed first and the new one is chmod'ed 0600; unlike it, the
/// listener stays *blocking* (the broker blocks on `accept`).
pub fn bind_listener(path: &Path) -> io::Result<UnixListener> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            let _ = std::fs::remove_file(path);
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("{path:?} already exists and is not a socket"),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(listener)
}

pub fn take_activated_socket() -> Option<UnixListener> {
    sd_notify::listen_fds()
        .ok()
        .and_then(|mut it| it.next())
        .and_then(|fd| {
            // The fd must still be open: it crosses the MCS
            // narrowing re-exec, and although the systemd manager
            // passes activation fds with CLOEXEC cleared (so the
            // execve keeps them), a CLOEXEC fd would have been
            // closed by the exec and is worthless here.
            // SAFETY: `borrow_raw` only borrows; the fd is a valid,
            // open one from `listen_fds` (or not — that is what the
            // `F_GETFD` probes).
            let live = nix::fcntl::fcntl(
                unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
                nix::fcntl::FcntlArg::F_GETFD,
            )
            .is_ok();
            if !live {
                return None;
            }
            // SAFETY: listen_fds() consumed the LISTEN_* environment
            // variables, so this process is the sole user of the fd.
            Some(unsafe { UnixListener::from_raw_fd(fd) })
        })
}

/// Run the broker until killed: service both sockets on a
/// `poll(2)` loop. Each proxy connection gets its own thread (a
/// prompt waiting on the user parks that thread on a condvar), so
/// the main thread stays free to accept the next request and to
/// service the session decision socket — which is what lets several
/// prompts be pending at once.
pub fn run(args: &BrokerArgs, listener: UnixListener) -> io::Result<()> {
    // The decision socket is only meaningful in interactive mode: an
    // auto-deciding broker never prompts, so it never binds one.
    let (decision, core) = if args.auto_decide.is_some() {
        (None, Arc::new(BrokerCore::new()))
    } else {
        let _ = std::fs::create_dir_all(&args.runtime_dir);
        // The runtime dir is user-private: the decision socket
        // inside must stay that way even if the directory pre-existed
        // with a looser mode.
        let _ = std::fs::set_permissions(&args.runtime_dir, std::fs::Permissions::from_mode(0o700));
        let path = args.runtime_dir.join(DECISION_SOCKET);
        match bind_decision_socket(&path) {
            Ok(l) => (Some(l), Arc::new(BrokerCore::new())),
            Err(e) => {
                warn!(
                    "broker: binding the decision socket {path:?} failed: {e}; \
                     interactive prompts will be denied at once (no-decision-socket) instead of waited on"
                );
                (None, Arc::new(BrokerCore::new_degraded()))
            }
        }
    };
    if decision.is_some() {
        let path = args.runtime_dir.join(DECISION_SOCKET);
        info!(
            "prompt broker: deciding by the user on the decision socket {path:?} \
             (waiting up to {} per prompt)",
            args.timeout.as_millis()
        );
    } else {
        info!(
            "prompt broker: deciding {} (waiting up to {} for the user)",
            match args.auto_decide {
                Some(AutoDecide::Allow) => "allow (auto)",
                Some(AutoDecide::Deny) => "deny (auto)",
                // Interactive, but the decision socket could not be
                // bound: prompts deny at once instead of hanging.
                None => "by the user (degraded: no decision socket)",
            },
            args.timeout.as_millis()
        );
    }
    // The arrival sequence: stamped in this sequential loop, one per
    // accepted broker connection (LESSONS #17). Decision-socket
    // accepts do not consume a number — they are not prompts.
    let mut seq: u32 = 0;
    loop {
        let mut polls = Vec::with_capacity(2);
        polls.push(PollFd::new(&listener, PollFlags::IN));
        let has_decision = decision.is_some();
        if has_decision {
            // `decision` lives for the whole loop, so the borrow
            // into `polls` (and the later `accept`) always holds.
            polls.push(PollFd::new(
                decision.as_ref().expect("checked by has_decision"),
                PollFlags::IN,
            ));
        }
        match poll(&mut polls, None) {
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => {
                return Err(io::Error::other(format!(
                    "polling the broker sockets failed: {e}"
                )));
            }
            Ok(_) => {
                // Index 0 is always the broker (proxy) listener:
                // each connection runs on its own thread.
                if polls[0].revents().intersects(PollFlags::IN) {
                    match listener.accept() {
                        Ok((stream, addr)) => {
                            info!("broker request from {addr:?}");
                            // Copied into the thread (u32 is Copy);
                            // the local keeps counting for the next
                            // accept.
                            seq = seq.wrapping_add(1);
                            let args = args.clone();
                            let core = core.clone();
                            thread::spawn(move || handle_connection(stream, &args, &core, seq));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => {
                            return Err(io::Error::other(format!(
                                "accepting on the broker socket failed: {e}"
                            )));
                        }
                    }
                }
                // Index 1 (when present) is the decision listener:
                // the decider is a trusted local CLI, serviced right
                // here on the main thread.
                if has_decision
                    && let Some(d) = decision.as_ref()
                    && polls[1].revents().intersects(PollFlags::IN)
                    && let Ok((stream, _)) = d.accept()
                {
                    handle_decider(stream, &core);
                }
            }
        }
    }
}

/// Service one decider (`apse decide`) connection on the session
/// decision socket: read one request line, dispatch (`list` or
/// `decide`), write one reply line, and close. Runs on the main
/// thread: the decider is a trusted local CLI that sends its line
/// on connect, and [`DECIDER_READ_TIMEOUT`] bounds how long a stuck
/// one can hold the loop.
fn handle_decider(mut stream: UnixStream, core: &BrokerCore) {
    // Fail closed: the bound keeps a stuck decider from holding the
    // single-threaded loop, so a failed set drops the connection.
    if let Err(e) = stream.set_read_timeout(Some(DECIDER_READ_TIMEOUT)) {
        warn!("broker: the decision socket lost its read bound: {e}; dropping the connection");
        return;
    }
    let mut line = String::new();
    if read_line(&mut stream, &mut line).is_err() || line.is_empty() {
        warn!("broker: the decision connection timed out or closed before a line; ignoring");
        return;
    }
    let reply = match decode_decider_request(&line) {
        Ok(req) => match req.kind.as_str() {
            LIST_KIND => encode_pending_list(&PendingList {
                v: PROTOCOL_VERSION,
                kind: PENDING_KIND.to_string(),
                prompts: core.pending_view(),
            }),
            // A decide request: resolve the targeted prompt (or the
            // oldest) and confirm — or refuse with a reason.
            _ => match parse_decision(req.decision.as_deref().unwrap_or("")) {
                Ok(d) => {
                    let name = decision_name(&d).to_string();
                    match core.decide(req.prompt, d) {
                        Ok(id) => encode_resolution(&Resolution {
                            v: PROTOCOL_VERSION,
                            kind: RESOLVED_KIND.to_string(),
                            prompt: id,
                            decision: name,
                        }),
                        Err(reason) => {
                            info!("decide refused: {reason}");
                            encode_error_reply(&ErrorReply {
                                v: PROTOCOL_VERSION,
                                kind: ERROR_KIND.to_string(),
                                prompt: req.prompt,
                                reason: reason.to_string(),
                            })
                        }
                    }
                }
                Err(e) => {
                    warn!("broker: rejecting the decide request: {e}");
                    encode_error_reply(&ErrorReply {
                        v: PROTOCOL_VERSION,
                        kind: ERROR_KIND.to_string(),
                        prompt: None,
                        reason: REASON_PROTOCOL.to_string(),
                    })
                }
            },
        },
        Err(e) => {
            warn!("broker: rejecting the decider's line: {e}");
            encode_error_reply(&ErrorReply {
                v: PROTOCOL_VERSION,
                kind: ERROR_KIND.to_string(),
                prompt: None,
                reason: REASON_PROTOCOL.to_string(),
            })
        }
    };
    if let Ok(reply) = reply {
        let _ = stream.write_all(reply.as_bytes());
    }
}

/// Handle one request connection to completion. Never fails the
/// broker: a bad request gets a `deny` answer, a dead proxy a
/// dropped reply, and the loop continues. Runs on the connection's
/// own thread (spawned by [`run`]); public so that tests can drive
/// the daemon's per-connection path without its accept loop.
///
/// The line's `kind` decides the handling path: a *consent request*
/// (`clipboard-read`) is answered (the connection stays open until
/// the decision — on the user, via the session decision socket, or on
/// the deadline) and a *copy-out notification* (`clipboard-write`)
/// fires a desktop notification and closes with no reply. An *arm
/// request* (`clipboard-arm`, Phase 6.5.8) is answered at once with
/// an ack (or an `error` line when the broker auto-decides or the
/// line is malformed).
///
/// `seq` is the connection's arrival sequence, stamped by the
/// caller's accept loop (the broker's main loop in production;
/// a constant in tests): it orders the prompt in the queue, so
/// arrival order holds regardless of thread scheduling (LESSONS
/// #17).
pub fn handle_connection(mut stream: UnixStream, args: &BrokerArgs, core: &BrokerCore, seq: u32) {
    // Fail closed: a failed set would leave the read unbounded and
    // hang the single-threaded loop.
    if let Err(e) = stream.set_read_timeout(Some(args.timeout)) {
        warn!("broker: the request socket lost its read bound: {e}; dropping the connection");
        return;
    }
    let mut line = String::new();
    if read_line(&mut stream, &mut line).is_err() || line.is_empty() {
        warn!("broker: the request connection closed before a line; ignoring");
        return;
    }
    let kind = match decode_envelope(&line) {
        Ok(env) => env.kind,
        Err(e) => {
            warn!("broker: rejecting the request: {e}");
            deny_reply(&mut stream, "protocol");
            return;
        }
    };
    match kind.as_str() {
        REQUEST_KIND => {
            let req = match decode_request(&line) {
                Ok(req) => req,
                Err(e) => {
                    warn!("broker: rejecting the request: {e}");
                    deny_reply(&mut stream, "protocol");
                    return;
                }
            };
            handle_read(&mut stream, &req, args, core, seq);
        }
        // One-way: fire the notification, close, no reply.
        NOTIFY_KIND => {
            let note = match decode_notification(&line) {
                Ok(note) => note,
                Err(e) => {
                    warn!("broker: dropping the notification: {e}");
                    return;
                }
            };
            handle_write(&note);
        }
        // Phase 6.5.8: the host pre-authorizes one read for one
        // instance. Answered at once with an ack (or an error line).
        ARM_KIND => {
            if args.auto_decide.is_some() {
                // In auto-decide the broker answers prompts itself,
                // so an arm would be inert: refuse it (the read path
                // needs no special-casing — the map stays empty).
                warn!(
                    "broker: refusing the arm request (the broker auto-decides; an arm would be inert)"
                );
                let reply = encode_error_reply(&ErrorReply {
                    v: PROTOCOL_VERSION,
                    kind: ERROR_KIND.to_string(),
                    prompt: None,
                    reason: REASON_ARM_AUTO_DECIDE.to_string(),
                });
                if let Ok(reply) = reply {
                    let _ = stream.write_all(reply.as_bytes());
                }
                return;
            }
            let req = match decode_arm_request(&line) {
                Ok(req) => req,
                Err(e) => {
                    warn!("broker: rejecting the arm request: {e}");
                    let reply = encode_error_reply(&ErrorReply {
                        v: PROTOCOL_VERSION,
                        kind: ERROR_KIND.to_string(),
                        prompt: None,
                        reason: REASON_PROTOCOL.to_string(),
                    });
                    if let Ok(reply) = reply {
                        let _ = stream.write_all(reply.as_bytes());
                    }
                    return;
                }
            };
            let ack = core.arm(&req);
            info!(
                "arm: app {}/{} pre-authorized for one {} read ({}; ttl {} ms)",
                ack.app,
                ack.instance,
                ack.selection.as_deref().unwrap_or("any selection"),
                ack.mime.as_deref().unwrap_or("any mime"),
                ack.ttl_ms
            );
            if let Ok(reply) = encode_arm_ack(&ack) {
                let _ = stream.write_all(reply.as_bytes());
            }
        }
        _ => {
            warn!("broker: unknown request kind {kind:?}");
            deny_reply(&mut stream, "unknown-kind");
        }
    }
}

fn handle_read(
    stream: &mut UnixStream,
    req: &ClipboardRead,
    args: &BrokerArgs,
    core: &BrokerCore,
    seq: u32,
) {
    info!(
        "consent request: app {}/{} wants to read the {} (`{}`; its own reads were never asked about)",
        req.app,
        req.instance,
        selection_name(&req.selection),
        req.mime
    );

    let decision = if let Some(auto) = args.auto_decide {
        match auto {
            AutoDecide::Allow => Decision::Allow {
                window_ms: INTENT_WINDOW_MS,
                via: None,
            },
            AutoDecide::Deny => Decision::Deny {
                reason: "auto".into(),
            },
        }
    } else if core.consume_arm(req) {
        // Phase 6.5.8: a consumed arm answers the read with a normal
        // intent window, so the relay's existing ask → unlock →
        // forward flow runs unchanged; the `via` field is what the
        // audit distinguishes `armed` from `approved`. Consulted
        // before the degraded check on purpose: the arm is a
        // deliberate user gesture, and a degraded core has no prompt
        // to fall back to in the first place.
        info!(
            "arm consumed for app {}/{} ({} `{}`): the read is allowed without a prompt",
            req.app,
            req.instance,
            selection_name(&req.selection),
            req.mime
        );
        Decision::Allow {
            window_ms: INTENT_WINDOW_MS,
            via: Some(VIA_ARMED.to_string()),
        }
    } else if core.is_degraded() {
        // Interactive, but the session decision socket could not be
        // bound: deny at once rather than hanging on a prompt nobody
        // can answer (the old per-prompt bind failure behaved the
        // same way, per prompt).
        Decision::Deny {
            reason: "no-decision-socket".into(),
        }
    } else {
        decide_interactive(req, args, core, seq)
    };

    let answered = match encode_decision(&decision) {
        Ok(answer) => stream.write_all(answer.as_bytes()).is_ok(),
        Err(_) => false,
    };
    if !answered {
        // The proxy gave up on us (its own deadline expired): the
        // decision is moot, the read was dropped over there.
        warn!(
            "broker: the request connection is gone; the {} decision is moot",
            decision_reason(&decision)
        );
    } else {
        info!(
            "clipboard consent: {} ({})",
            decision_reason(&decision),
            decision_detail(&decision)
        );
    }
}

/// The copy-out path (a `clipboard-write` notification, Phase 6):
/// announce the write to the desktop. One-way — no decision, no
/// intent window, no reply. Fire-and-forget: a missing `notify-send`
/// or an unreachable session bus just loses the notice.
fn handle_write(note: &ClipboardWrite) {
    info!(
        "copy-out notification: app {}/{} wrote to the {}",
        note.app,
        note.instance,
        selection_name(&note.selection)
    );
    announce_write(note);
}

/// A `deny` reply to a request-shaped line (the only reply such a
/// line can receive; a notification gets none).
fn deny_reply(stream: &mut UnixStream, reason: &str) {
    if let Ok(answer) = encode_decision(&Decision::Deny {
        reason: reason.to_string(),
    }) {
        let _ = stream.write_all(answer.as_bytes());
    }
}

fn decision_reason(d: &Decision) -> &'static str {
    match d {
        Decision::Allow { .. } => "allow",
        Decision::Deny { .. } => "deny",
    }
}

fn decision_detail(d: &Decision) -> String {
    match d {
        Decision::Allow { window_ms, via } => match via {
            Some(v) => format!("intent window {window_ms} ms (via {v})"),
            None => format!("intent window {window_ms} ms"),
        },
        Decision::Deny { reason } => format!("reason: {reason}"),
    }
}

/// The real prompt: register the request in the session queue (a
/// prompt the decider can list or target by id), announce it to the
/// desktop, and wait for the user's decision — recorded by the main
/// loop on the session decision socket — or the deadline (a timeout
/// is a deny).
fn decide_interactive(
    req: &ClipboardRead,
    args: &BrokerArgs,
    core: &BrokerCore,
    seq: u32,
) -> Decision {
    let prompt = core.add_prompt(req, args.timeout, seq);
    announce(req, prompt.id, &args.runtime_dir.join(DECISION_SOCKET));

    // Wait for the user's decision (the main loop records it on the
    // prompt and wakes it) or the deadline.
    let mut guard = prompt.decision.lock().unwrap();
    let answer = loop {
        if let Some(d) = *guard {
            break Some(d);
        }
        let remaining = prompt.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break None;
        }
        // A wake before the deadline (spurious or otherwise) just
        // re-checks; the deadline is absolute, so this loop always
        // ends by it.
        guard = prompt.waker.wait_timeout(guard, remaining).unwrap().0;
    };
    drop(guard);
    // The prompt is out of the queue now: `decide` has already
    // removed a decided one, and this covers the timeout path.
    core.remove(prompt.id);
    match answer {
        Some(UserDecision::Allow) => Decision::Allow {
            window_ms: INTENT_WINDOW_MS,
            via: None,
        },
        Some(UserDecision::Deny) => Decision::Deny {
            reason: "user".into(),
        },
        None => Decision::Deny {
            reason: "timeout".into(),
        },
    }
}

/// Bind the session decision socket, removing a stale file first.
/// Bound once per session (in [`run`]); a stale file left by a
/// crashed broker session is replaced.
fn bind_decision_socket(path: &Path) -> io::Result<UnixListener> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            let _ = std::fs::remove_file(path);
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("{path:?} exists and is not a socket"),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(listener)
}

/// The human-facing name of the selection a request is about
/// (`"primary"` is the X-style primary selection; anything else —
/// including an unknown value from a future protocol — reads as the
/// plain clipboard).
fn selection_name(s: &str) -> &'static str {
    if s == "primary" {
        "primary selection (middle-click paste)"
    } else {
        "clipboard"
    }
}

/// The pending prompt's user-visible text: what the app wants, and the
/// ready-made reply command (the *current* `decide` subcommand grammar —
/// this string is a second CLI surface: a user copy-pastes it, so it
/// must be kept in lockstep with `cli.rs`, see the unit test below).
fn prompt_body(req: &ClipboardRead, prompt_id: u32) -> String {
    format!(
        "The sandboxed app {}/{} wants to read your {} (`{}`).\n\
         Prompt #{prompt_id} — reply: apse decide --prompt {prompt_id} --decision allow (or --decision deny)",
        req.app,
        req.instance,
        selection_name(&req.selection),
        req.mime
    )
}

/// Tell the desktop about the pending prompt (carrying its id, so a
/// busy session can be answered without a prior listing).
/// Fire-and-forget: if `notify-send` is missing or the session bus is
/// unreachable the user can still answer — the prompt is listed by
/// `apse decide` on the session decision socket (whose path is
/// logged).
fn announce(req: &ClipboardRead, prompt_id: u32, decision_path: &Path) {
    let summary = "apse: clipboard consent";
    let body = prompt_body(req, prompt_id);
    info!(
        "waiting for the user's decision (prompt #{prompt_id}; the decider answers on {decision_path:?})"
    );
    match process::Command::new("notify-send")
        .args(["--app-name", "apse", summary, &body])
        .spawn()
    {
        Ok(_) => {}
        Err(e) => warn!("notify-send failed ({e}); the prompt is on the decision socket only"),
    }
}

/// Tell the desktop that a sandboxed app just wrote to a selection
/// (Phase 6, copy-*out*). Fire-and-forget: a missing `notify-send` or
/// an unreachable session bus simply loses the notice; the write
/// itself is unaffected (it never waited on this).
fn announce_write(note: &ClipboardWrite) {
    let summary = "apse: clipboard write (copy-out)";
    let body = format!(
        "The sandboxed app {}/{} just placed data on your {}.\n\
         (copy-out only — it was not asked to read anything from the host)",
        note.app,
        note.instance,
        selection_name(&note.selection)
    );
    match process::Command::new("notify-send")
        .args(["--app-name", "apse", summary, &body])
        .spawn()
    {
        Ok(_) => {}
        Err(e) => {
            warn!("notify-send failed ({e}); the copy-out notice is lost (the write is unaffected)")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> ClipboardRead {
        ClipboardRead {
            v: PROTOCOL_VERSION,
            kind: REQUEST_KIND.to_string(),
            app: "jetbrains".into(),
            instance: "rustrover".into(),
            mime: "text/plain".into(),
            selection: "primary".into(),
        }
    }

    #[test]
    fn request_roundtrip() {
        let r = sample_request();
        let line = encode_request(&r).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_request(&line).unwrap(), r);
    }

    #[test]
    fn request_without_selection_field_defaults_to_clipboard() {
        // An older peer (pre-Phase-5) does not send the field: the
        // decode must still succeed and read as the plain clipboard.
        let line =
            r#"{"v":1,"kind":"clipboard-read","app":"a","instance":"i","mime":"text/plain"}"#;
        let r = decode_request(line).unwrap();
        assert_eq!(r.selection, "clipboard");
    }

    #[test]
    fn request_rejects_other_versions_and_kinds() {
        let mut r = sample_request();
        r.v = 2;
        assert!(decode_request(&encode_request(&r).unwrap()).is_err());
        let mut r = sample_request();
        r.kind = "something-else".into();
        assert!(decode_request(&encode_request(&r).unwrap()).is_err());
    }

    fn sample_notification() -> ClipboardWrite {
        ClipboardWrite {
            v: PROTOCOL_VERSION,
            kind: NOTIFY_KIND.to_string(),
            app: "jetbrains".into(),
            instance: "rustrover".into(),
            selection: "primary".into(),
        }
    }

    #[test]
    fn notification_roundtrip() {
        let n = sample_notification();
        let line = encode_notification(&n).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_notification(&line).unwrap(), n);
    }

    #[test]
    fn notification_without_selection_defaults_to_clipboard() {
        let line = r#"{"v":1,"kind":"clipboard-write","app":"a","instance":"i"}"#;
        let n = decode_notification(line).unwrap();
        assert_eq!(n.selection, "clipboard");
    }

    #[test]
    fn notification_rejects_other_kinds_and_versions() {
        let mut n = sample_notification();
        n.v = 2;
        assert!(decode_notification(&encode_notification(&n).unwrap()).is_err());
        let mut n = sample_notification();
        n.kind = "clipboard-read".into();
        assert!(decode_notification(&encode_notification(&n).unwrap()).is_err());
    }

    #[test]
    fn envelope_sniffs_the_kind() {
        // The daemon sniffs the kind before a full decode; both kinds
        // carry a `kind` field, so the envelope is enough to dispatch.
        assert_eq!(
            decode_envelope(&encode_request(&sample_request()).unwrap())
                .unwrap()
                .kind,
            REQUEST_KIND
        );
        assert_eq!(
            decode_envelope(&encode_notification(&sample_notification()).unwrap())
                .unwrap()
                .kind,
            NOTIFY_KIND
        );
        // A line with no `kind` field cannot be dispatched.
        assert!(decode_envelope(r#"{"v":1}"#).is_err());
    }

    #[test]
    fn decision_roundtrip() {
        let a = Decision::Allow {
            window_ms: INTENT_WINDOW_MS,
            via: None,
        };
        let d = Decision::Deny {
            reason: "timeout".into(),
        };
        assert_eq!(decode_decision(&encode_decision(&a).unwrap()).unwrap(), a);
        assert_eq!(decode_decision(&encode_decision(&d).unwrap()).unwrap(), d);
        // The on-the-wire shape: tagged enum, snake_case; the `via`
        // field is omitted for an ordinary allow, so an older peer's
        // lines are byte-identical to this build's.
        assert_eq!(
            encode_decision(&a).unwrap().trim(),
            r#"{"decision":"allow","window_ms":1500}"#
        );
    }

    #[test]
    fn decision_armed_roundtrip_and_backward_compatible() {
        // An armed allow (Phase 6.5.8): the `via` field is present.
        let armed = Decision::Allow {
            window_ms: INTENT_WINDOW_MS,
            via: Some(VIA_ARMED.to_string()),
        };
        assert_eq!(
            encode_decision(&armed).unwrap().trim(),
            r#"{"decision":"allow","window_ms":1500,"via":"armed"}"#
        );
        assert_eq!(
            decode_decision(&encode_decision(&armed).unwrap()).unwrap(),
            armed
        );
        // A line from an older broker (no `via` field) still decodes,
        // reading as an ordinary allow.
        let old = r#"{"decision":"allow","window_ms":1500}"#;
        assert_eq!(
            decode_decision(old).unwrap(),
            Decision::Allow {
                window_ms: INTENT_WINDOW_MS,
                via: None
            }
        );
    }

    fn sample_arm() -> ClipboardArm {
        ClipboardArm {
            v: PROTOCOL_VERSION,
            kind: ARM_KIND.to_string(),
            app: "jetbrains".into(),
            instance: "rustrover".into(),
            selection: Some("primary".into()),
            mime: None,
            ttl_ms: Some(2500),
        }
    }

    #[test]
    fn arm_request_roundtrip() {
        let r = sample_arm();
        let line = encode_arm_request(&r).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_arm_request(&line).unwrap(), r);
    }

    #[test]
    fn arm_request_optional_fields_default_to_absent() {
        // A peer that omits the optional fields arms any selection,
        // any mime, at the default TTL.
        let line = r#"{"v":1,"kind":"clipboard-arm","app":"a","instance":"i"}"#;
        let r = decode_arm_request(line).unwrap();
        assert!(r.selection.is_none());
        assert!(r.mime.is_none());
        assert!(r.ttl_ms.is_none());
    }

    #[test]
    fn arm_request_rejects_other_versions_and_kinds() {
        let mut r = sample_arm();
        r.v = 2;
        assert!(decode_arm_request(&encode_arm_request(&r).unwrap()).is_err());
        let mut r = sample_arm();
        r.kind = "clipboard-read".into();
        assert!(decode_arm_request(&encode_arm_request(&r).unwrap()).is_err());
    }

    #[test]
    fn arm_ack_roundtrip() {
        let ack = ArmAck {
            v: PROTOCOL_VERSION,
            kind: ARM_ACK_KIND.to_string(),
            app: "jetbrains".into(),
            instance: "rustrover".into(),
            selection: Some("primary".into()),
            mime: None,
            one_shot: true,
            ttl_ms: 2500,
            expires_at_ms: 1_700_000_000_000,
        };
        let line = encode_arm_ack(&ack).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_arm_ack(&line).unwrap(), ack);
        assert!(
            !line.contains("\"mime\""),
            "a None mime must not be serialized: {line}"
        );
        // A different response kind is not an arm ack.
        assert!(
            decode_arm_ack(
                &encode_resolution(&Resolution {
                    v: PROTOCOL_VERSION,
                    kind: RESOLVED_KIND.to_string(),
                    prompt: 1,
                    decision: "allow".into(),
                })
                .unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn envelope_sniffs_the_arm_kind() {
        assert_eq!(
            decode_envelope(&encode_arm_request(&sample_arm()).unwrap())
                .unwrap()
                .kind,
            ARM_KIND
        );
    }

    fn arm_request_for(app: &str, instance: &str, selection: Option<&str>) -> ClipboardArm {
        ClipboardArm {
            v: PROTOCOL_VERSION,
            kind: ARM_KIND.to_string(),
            app: app.into(),
            instance: instance.into(),
            selection: selection.map(str::to_string),
            mime: None,
            ttl_ms: None,
        }
    }

    #[test]
    fn core_arm_replaces_and_reports_the_effective_token() {
        let core = BrokerCore::new();
        let first = core.arm(&arm_request_for("app-a", "inst-1", Some("clipboard")));
        assert!(first.one_shot);
        assert_eq!(first.ttl_ms, DEFAULT_ARM_TTL_MS);
        assert!(
            first.expires_at_ms >= 1_700_000_000_000 && first.expires_at_ms < 2_000_000_000_000,
            "expires_at_ms is epoch milliseconds: {}",
            first.expires_at_ms
        );
        // Re-arming the same instance *replaces* the token (one arm
        // per instance): the selection and the TTL change.
        let replaced = core.arm(&ClipboardArm {
            ttl_ms: Some(5000),
            selection: Some("primary".into()),
            mime: Some("text/uri-list".into()),
            ..arm_request_for("app-a", "inst-1", None)
        });
        assert_eq!(replaced.selection.as_deref(), Some("primary"));
        assert_eq!(replaced.ttl_ms, 5000);
        // The replaced token now covers only primary, not clipboard.
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/plain")));
        assert!(core.consume_arm(&arm_read("app-a", "inst-1", "primary", "text/uri-list")));
        // A second primary read finds no token (one-shot).
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "primary", "text/uri-list")));
        // Another instance is unaffected.
        core.arm(&arm_request_for("app-a", "inst-2", Some("clipboard")));
        assert!(core.consume_arm(&arm_read("app-a", "inst-2", "clipboard", "text/plain")));
    }

    #[test]
    fn core_consume_arm_selection_and_mime_mismatch_neither_consumes_nor_covers() {
        let core = BrokerCore::new();
        core.arm(&ClipboardArm {
            selection: Some("clipboard".into()),
            mime: Some("text/plain".into()),
            ttl_ms: Some(60_000),
            ..arm_request_for("app-a", "inst-1", None)
        });
        // A different selection: not covered, token stays.
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "primary", "text/plain")));
        // A different mime: not covered, token stays.
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/uri-list")));
        // A different instance: not covered, token stays (the cross-
        // instance leak is closed by construction).
        assert!(!core.consume_arm(&arm_read("app-a", "inst-2", "clipboard", "text/plain")));
        // The original match still works (the token survived).
        assert!(core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/plain")));
        // …and is now gone.
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/plain")));
    }

    #[test]
    fn core_consume_arm_expired_token_is_gone_not_covered() {
        let core = BrokerCore::new();
        core.insert_arm(
            "app-a",
            "inst-1",
            Some("clipboard"),
            None,
            Instant::now() - Duration::from_secs(5),
        );
        // An expired arm is dropped, never covered — a stale arm
        // must not silently permit a later paste.
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/plain")));
        // And it is removed: a fresh arm works again.
        core.arm(&arm_request_for("app-a", "inst-1", Some("clipboard")));
        assert!(core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/plain")));
    }

    /// An arm request through the daemon's real per-connection path
    /// (`handle_connection`): the interactive broker answers with an
    /// ack on the spot (no prompt, no decision socket involved).
    #[test]
    fn handle_connection_serves_an_arm_with_an_ack() {
        use std::io::{Read as _, Write as _};

        let (mut client, broker_end) = UnixStream::pair().unwrap();
        let line =
            encode_arm_request(&arm_request_for("app-a", "inst-1", Some("clipboard"))).unwrap();
        client.write_all(line.as_bytes()).unwrap();
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-arm-test"),
            auto_decide: None,
            timeout: Duration::from_secs(1),
        };
        handle_connection(broker_end, &args, &BrokerCore::new(), 1);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        let ack = decode_arm_ack(&reply).unwrap();
        assert_eq!(ack.app, "app-a");
        assert_eq!(ack.instance, "inst-1");
        assert_eq!(ack.selection.as_deref(), Some("clipboard"));
        assert!(ack.one_shot);
        assert_eq!(ack.ttl_ms, DEFAULT_ARM_TTL_MS);
    }

    #[test]
    fn auto_decide_broker_refuses_an_arm() {
        use std::io::{Read as _, Write as _};

        let (mut client, broker_end) = UnixStream::pair().unwrap();
        let line =
            encode_arm_request(&arm_request_for("app-a", "inst-1", Some("clipboard"))).unwrap();
        client.write_all(line.as_bytes()).unwrap();
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-arm-test"),
            auto_decide: Some(AutoDecide::Allow),
            timeout: Duration::from_secs(1),
        };
        handle_connection(broker_end, &args, &BrokerCore::new(), 1);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        let err = decode_error_reply(&reply).unwrap();
        assert_eq!(err.reason, REASON_ARM_AUTO_DECIDE);
    }

    /// An armed read through the daemon's real per-connection path:
    /// the allow comes with `via: "armed"` and **no prompt ever
    /// reaches the queue** (no decision socket involved).
    fn run_armed_read(core: &Arc<BrokerCore>, arm: &ClipboardArm, req: &ClipboardRead) -> Decision {
        use std::io::{Read as _, Write as _};

        // Arm through the same path the CLI uses.
        let (mut arm_client, arm_end) = UnixStream::pair().unwrap();
        arm_client
            .write_all(encode_arm_request(arm).unwrap().as_bytes())
            .unwrap();
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-arm-test"),
            auto_decide: None,
            timeout: Duration::from_secs(1),
        };
        handle_connection(arm_end, &args, core, 1);
        let mut ack_line = String::new();
        arm_client.read_to_string(&mut ack_line).unwrap();
        assert!(decode_arm_ack(&ack_line).is_ok());

        // The armed read: answered at once, no prompt in the queue.
        let (mut client, broker_end) = UnixStream::pair().unwrap();
        client
            .write_all(encode_request(req).unwrap().as_bytes())
            .unwrap();
        handle_connection(broker_end, &args, core, 2);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        let decision = decode_decision(&reply).unwrap();
        assert!(
            core.pending_view().is_empty(),
            "an armed read must not queue a prompt: {:?}",
            core.pending_view()
        );
        decision
    }

    #[test]
    fn armed_read_is_allowed_without_a_prompt_and_consumes_the_token() {
        let core = Arc::new(BrokerCore::new());
        let decision = run_armed_read(
            &core,
            &arm_request_for("app-a", "inst-1", Some("clipboard")),
            &arm_read("app-a", "inst-1", "clipboard", "text/plain"),
        );
        assert_eq!(
            decision,
            Decision::Allow {
                window_ms: INTENT_WINDOW_MS,
                via: Some(VIA_ARMED.to_string())
            }
        );
        // The second read finds no token: it would fall through to
        // the interactive prompt (not exercised here — the unit test
        // only needs the token gone).
        assert!(!core.consume_arm(&arm_read("app-a", "inst-1", "clipboard", "text/plain")));
    }

    #[test]
    fn armed_read_is_honored_on_a_degraded_core() {
        // A degraded core (the decision socket could not be bound)
        // still honors a consumed arm: the arm is a deliberate user
        // gesture, and the degraded mode has no prompt to fall back
        // to anyway.
        use std::io::{Read as _, Write as _};

        let (mut arm_client, arm_end) = UnixStream::pair().unwrap();
        arm_client
            .write_all(
                encode_arm_request(&arm_request_for("app-a", "inst-1", Some("clipboard")))
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-arm-test"),
            auto_decide: None,
            timeout: Duration::from_secs(1),
        };
        let core = BrokerCore::new_degraded();
        handle_connection(arm_end, &args, &core, 1);
        let mut ack_line = String::new();
        arm_client.read_to_string(&mut ack_line).unwrap();
        assert!(decode_arm_ack(&ack_line).is_ok());

        let (mut client, broker_end) = UnixStream::pair().unwrap();
        client
            .write_all(
                encode_request(&arm_read("app-a", "inst-1", "clipboard", "text/plain"))
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        handle_connection(broker_end, &args, &core, 2);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert_eq!(
            decode_decision(&reply).unwrap(),
            Decision::Allow {
                window_ms: INTENT_WINDOW_MS,
                via: Some(VIA_ARMED.to_string())
            }
        );
        // An un-armed read on the same degraded core still denies at
        // once.
        let (mut client2, broker_end2) = UnixStream::pair().unwrap();
        client2
            .write_all(
                encode_request(&arm_read("app-a", "inst-9", "clipboard", "text/uri-list"))
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        handle_connection(broker_end2, &args, &core, 3);
        let mut reply2 = String::new();
        client2.read_to_string(&mut reply2).unwrap();
        assert_eq!(
            decode_decision(&reply2).unwrap(),
            Decision::Deny {
                reason: "no-decision-socket".into()
            }
        );
    }

    /// A `clipboard-write` line through the daemon's real per-connection
    /// path (`handle_connection`): it must be handled without error and
    /// produce **no reply** (the notification is one-way; the stream
    /// closes with no decision line).
    #[test]
    fn handle_connection_serves_a_notification_without_a_reply() {
        use std::io::Read as _;

        let (mut client, broker_end) = UnixStream::pair().unwrap();
        client
            .write_all(
                encode_notification(&sample_notification())
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        // A notification never touches the runtime dir (no decision
        // socket); the args and the core here are inert for this
        // path.
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-nt-test"),
            auto_decide: None,
            timeout: Duration::from_secs(1),
        };
        handle_connection(broker_end, &args, &BrokerCore::new(), 1);

        // The client must see a clean EOF, not a decision line.
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(
            reply.trim().is_empty(),
            "a notification must not produce a reply, got: {reply:?}"
        );
    }

    #[test]
    fn parse_decision_cli() {
        assert_eq!(parse_decision("allow").unwrap(), UserDecision::Allow);
        assert_eq!(parse_decision("deny").unwrap(), UserDecision::Deny);
        assert!(parse_decision("maybe").is_err());
    }

    #[test]
    fn decider_request_roundtrip() {
        let list = encode_list_request().unwrap();
        let r = decode_decider_request(&list).unwrap();
        assert_eq!(r.kind, LIST_KIND);
        assert!(r.decision.is_none());
        assert!(r.prompt.is_none());
        let no_target = encode_decide_request(&UserDecision::Allow, None).unwrap();
        let r = decode_decider_request(&no_target).unwrap();
        assert_eq!(r.kind, DECIDE_KIND);
        assert_eq!(r.decision.as_deref(), Some("allow"));
        assert!(r.prompt.is_none());
        let targeted = encode_decide_request(&UserDecision::Deny, Some(7)).unwrap();
        let r = decode_decider_request(&targeted).unwrap();
        assert_eq!(r.decision.as_deref(), Some("deny"));
        assert_eq!(r.prompt, Some(7));
    }

    #[test]
    fn decider_request_rejects_bad_lines() {
        assert!(decode_decider_request(r#"{"v":2,"kind":"list"}"#).is_err());
        assert!(decode_decider_request(r#"{"v":1,"kind":"bogus"}"#).is_err());
        assert!(decode_decider_request(r#"{"v":1,"kind":"decide"}"#).is_err());
        assert!(decode_decider_request(r#"{"v":1,"kind":"decide","decision":"maybe"}"#).is_err());
    }

    #[test]
    fn pending_list_and_replies_roundtrip() {
        let list = PendingList {
            v: PROTOCOL_VERSION,
            kind: PENDING_KIND.to_string(),
            prompts: vec![PendingPromptView {
                id: 3,
                app: "jetbrains".into(),
                instance: "rustrover".into(),
                selection: "primary".into(),
                mime: "text/plain".into(),
                expires_in_ms: 2500,
            }],
        };
        let line = encode_pending_list(&list).unwrap();
        assert_eq!(decode_pending_list(&line).unwrap(), list);
        let other_kind = encode_resolution(&Resolution {
            v: PROTOCOL_VERSION,
            kind: RESOLVED_KIND.to_string(),
            prompt: 1,
            decision: "allow".into(),
        })
        .unwrap();
        assert!(decode_pending_list(&other_kind).is_err());

        let resolution = Resolution {
            v: PROTOCOL_VERSION,
            kind: RESOLVED_KIND.to_string(),
            prompt: 3,
            decision: "allow".into(),
        };
        assert_eq!(
            decode_resolution(&encode_resolution(&resolution).unwrap()).unwrap(),
            resolution
        );

        // The error reply: `prompt` is present for a targeted fail and
        // omitted otherwise (skip_serializing_if).
        let with_prompt = ErrorReply {
            v: PROTOCOL_VERSION,
            kind: ERROR_KIND.to_string(),
            prompt: Some(9),
            reason: REASON_UNKNOWN_PROMPT.to_string(),
        };
        let line = encode_error_reply(&with_prompt).unwrap();
        assert!(line.contains("\"prompt\":9"));
        assert_eq!(decode_error_reply(&line).unwrap(), with_prompt);
        let without = ErrorReply {
            prompt: None,
            ..with_prompt.clone()
        };
        let line = encode_error_reply(&without).unwrap();
        assert!(!line.contains("\"prompt\""));
        assert_eq!(decode_error_reply(&line).unwrap(), without);
    }

    fn read_request(app: &str, mime: &str) -> ClipboardRead {
        ClipboardRead {
            v: PROTOCOL_VERSION,
            kind: REQUEST_KIND.to_string(),
            app: app.into(),
            instance: "instance".into(),
            mime: mime.into(),
            selection: "clipboard".into(),
        }
    }

    /// Like [`read_request`] but with an explicit instance (the arm
    /// tests key on (app, instance), so the read must carry the
    /// armed instance, not the helper's constant).
    fn arm_read(app: &str, instance: &str, selection: &str, mime: &str) -> ClipboardRead {
        ClipboardRead {
            v: PROTOCOL_VERSION,
            kind: REQUEST_KIND.to_string(),
            app: app.into(),
            instance: instance.into(),
            mime: mime.into(),
            selection: selection.into(),
        }
    }

    #[test]
    fn core_decide_targets_oldest_by_default() {
        let core = BrokerCore::new();
        let a = core.add_prompt(
            &read_request("app-a", "text/plain"),
            Duration::from_secs(5),
            1,
        );
        let b = core.add_prompt(
            &read_request("app-b", "text/uri-list"),
            Duration::from_secs(5),
            2,
        );
        assert_eq!(a.id, 1);
        assert_eq!(b.id, 2);
        assert_eq!(core.decide(None, UserDecision::Allow).unwrap(), 1);
        assert_eq!(core.decide(None, UserDecision::Deny).unwrap(), 2);
        assert!(core.pending_view().is_empty());
        assert_eq!(
            core.decide(None, UserDecision::Allow),
            Err(REASON_NO_PENDING)
        );
    }

    #[test]
    fn core_decide_targets_explicit_id() {
        let core = BrokerCore::new();
        core.add_prompt(
            &read_request("app-a", "text/plain"),
            Duration::from_secs(5),
            1,
        );
        core.add_prompt(
            &read_request("app-b", "text/uri-list"),
            Duration::from_secs(5),
            2,
        );
        assert_eq!(core.decide(Some(2), UserDecision::Allow).unwrap(), 2);
        assert_eq!(core.decide(None, UserDecision::Deny).unwrap(), 1);
        // The decided id is gone from the queue: a second decide for
        // it is a clean unknown-prompt, never a double resolution.
        assert_eq!(
            core.decide(Some(2), UserDecision::Allow),
            Err(REASON_UNKNOWN_PROMPT)
        );
    }

    #[test]
    fn core_decide_unknown_id_on_an_empty_queue() {
        let core = BrokerCore::new();
        assert_eq!(
            core.decide(Some(1), UserDecision::Allow),
            Err(REASON_UNKNOWN_PROMPT)
        );
    }

    #[test]
    fn registration_out_of_arrival_order_is_reordered_by_seq() {
        // The race (LESSONS #17): two connections arrive in order,
        // but the *later* one's thread grabs the queue lock first —
        // so the ids follow lock order, not arrival order. The
        // accept-time sequence must win both in the listing and in
        // the untargeted decide.
        let core = BrokerCore::new();
        let later = core.add_prompt(
            &read_request("app-b", "text/uri-list"),
            Duration::from_secs(5),
            2,
        );
        let earlier = core.add_prompt(
            &read_request("app-a", "text/plain"),
            Duration::from_secs(5),
            1,
        );
        assert_eq!(later.id, 1); // ids follow lock order…
        assert_eq!(earlier.id, 2);
        // …but the listing shows arrival order: app-a (seq 1) first.
        let view = core.pending_view();
        assert_eq!(view.iter().map(|v| v.id).collect::<Vec<_>>(), vec![2, 1]);
        assert_eq!(
            view.iter().map(|v| v.app.as_str()).collect::<Vec<_>>(),
            vec!["app-a", "app-b"]
        );
        // Untargeted decide resolves the oldest by arrival, not by
        // queue position or id.
        assert_eq!(core.decide(None, UserDecision::Allow).unwrap(), 2);
        assert_eq!(core.decide(None, UserDecision::Deny).unwrap(), 1);
    }

    #[test]
    fn core_pending_view_and_remove() {
        let core = BrokerCore::new();
        let p = core.add_prompt(
            &read_request("app-a", "text/plain"),
            Duration::from_secs(5),
            1,
        );
        let view = core.pending_view();
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].id, 1);
        assert_eq!(view[0].app, "app-a");
        assert_eq!(view[0].mime, "text/plain");
        // The full window is (roughly) there.
        assert!(view[0].expires_in_ms >= 4_900 && view[0].expires_in_ms <= 5_000);
        // Removing a missing id is a no-op; removing the real one empties
        // the view.
        core.remove(99);
        assert_eq!(core.pending_view().len(), 1);
        core.remove(p.id);
        assert!(core.pending_view().is_empty());
    }

    /// The interactive consent path in-process: the connection thread
    /// registers the prompt in the core; when `decide`, the "user"
    /// (this test thread) records a decision on it; either way the
    /// proxy-side stream receives the answer.
    fn run_interactive_prompt(
        core: &Arc<BrokerCore>,
        req: &ClipboardRead,
        timeout: Duration,
        decide: bool,
    ) -> String {
        use std::io::{Read as _, Write as _};

        let (mut client, broker_end) = UnixStream::pair().unwrap();
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-it-test"),
            auto_decide: None,
            timeout,
        };
        let line = encode_request(req).unwrap();
        client.write_all(line.as_bytes()).unwrap();
        // The thread gets its own `Arc` clone; the caller's `Arc`
        // stays with the test thread (the reference must not outlive
        // this function).
        let core_for_thread = core.clone();
        let broker_thread =
            thread::spawn(move || handle_connection(broker_end, &args, &core_for_thread, 1));
        // The prompt must be in the queue before the "user" answers;
        // bound the wait so a stuck thread fails the test, not the
        // machine.
        let started = Instant::now();
        while core.pending_view().is_empty() && started.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !core.pending_view().is_empty(),
            "the prompt never reached the queue"
        );
        if decide {
            assert_eq!(core.decide(None, UserDecision::Allow).unwrap(), 1);
        }
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        broker_thread.join().unwrap();
        reply
    }

    #[test]
    fn interactive_prompt_is_answered_via_the_core() {
        let core = Arc::new(BrokerCore::new());
        let reply = run_interactive_prompt(
            &core,
            &read_request("app-a", "text/plain"),
            Duration::from_secs(5),
            true,
        );
        assert_eq!(
            decode_decision(&reply).unwrap(),
            Decision::Allow {
                window_ms: INTENT_WINDOW_MS,
                via: None
            }
        );
        assert!(core.pending_view().is_empty());
    }

    #[test]
    fn interactive_prompt_times_out_without_a_decision() {
        let core = Arc::new(BrokerCore::new());
        let reply = run_interactive_prompt(
            &core,
            &read_request("app-a", "text/plain"),
            Duration::from_millis(100),
            false,
        );
        assert_eq!(
            decode_decision(&reply).unwrap(),
            Decision::Deny {
                reason: "timeout".into()
            }
        );
        assert!(core.pending_view().is_empty());
    }

    /// A degraded core (the decision socket could not be bound): the
    /// prompt is denied at once, never waited on.
    #[test]
    fn degraded_core_denies_at_once() {
        use std::io::{Read as _, Write as _};

        let (mut client, broker_end) = UnixStream::pair().unwrap();
        let line = encode_request(&read_request("app-a", "text/plain")).unwrap();
        client.write_all(line.as_bytes()).unwrap();
        let args = BrokerArgs {
            runtime_dir: std::env::temp_dir().join("apse-broker-degraded-test"),
            auto_decide: None,
            timeout: Duration::from_secs(30),
        };
        let core = BrokerCore::new_degraded();
        handle_connection(broker_end, &args, &core, 1);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert_eq!(
            decode_decision(&reply).unwrap(),
            Decision::Deny {
                reason: "no-decision-socket".into()
            }
        );
    }

    /// The notification body is a second CLI surface: a user reads the
    /// prompt out of the desktop notification and copy-pastes the
    /// embedded reply command. It must stay in lockstep with the
    /// *current* `decide` subcommand grammar in `cli.rs` — the 7.1
    /// rename (the branch-era global `--decide` flag → `decide`
    /// subcommand) missed exactly this string, leaving a command that
    /// fails to parse in the only documented channel.
    #[test]
    fn prompt_body_carries_the_current_decide_grammar() {
        let body = prompt_body(&sample_request(), 3);
        assert!(
            body.contains(
                "Prompt #3 — reply: apse decide --prompt 3 --decision allow (or --decision deny)"
            ),
            "the reply command must match the current `decide` subcommand grammar: {body}"
        );
        // The old flat-CLI flag form is gone from the binary; the body
        // must not resurrect it.
        assert!(!body.contains("--decide"));
    }
}

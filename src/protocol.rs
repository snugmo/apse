//! The N-D-JSON consent protocol (Phase 4, extended by 6.5.8/6.5.9):
//! the wire grammar shared by everyone who speaks it — the relay's
//! broker client ([`crate::proxy::broker`]), the broker daemon
//! ([`crate::broker`]), the `decide`/`arm` CLI, and the relay's
//! per-instance arm socket (the arm handler in [`crate::proxy`], which
//! serves `ArmRelease`/`ArmReleaseAck` — the daemon never sees them).
//! Unambiguous next to `proxy::wire` (the *Wayland* wire codec — a
//! different protocol entirely).
//!
//! ## The grammar
//!
//! Newline-delimited JSON over Unix stream sockets, one line each way
//! per connection. Every line carries the `v` (protocol version) and
//! `kind` fields; every decoder runs the same envelope check — the
//! version must equal [`PROTOCOL_VERSION`] and the kind must be one
//! the channel knows — so a stale or misrouted line is refused, never
//! guessed at.
//!
//! **The broker socket** (proxy → broker; one line each way per
//! connection), keyed on the `kind` field:
//!
//! * **`clipboard-read`** (request/response, the consent prompt):
//!   `{"v":1,"kind":"clipboard-read","app":"…","instance":"…","mime":"…"}` →
//!   after the user's decision or the timeout, `{"decision":"allow",
//!   "window_ms":1500}` or `{"decision":"deny","reason":"…"}`. The
//!   broker announces the prompt to the desktop (`notify-send`) and
//!   queues it while it waits.
//! * **`clipboard-write`** (one-way, the copy-*out* notice):
//!   `{"v":1,"kind":"clipboard-write","app":"…","instance":"…",
//!   "selection":"…"}` → the broker fires a desktop notification and
//!   closes **without a reply**. Fire-and-forget and **fails open**: a
//!   missing or busy broker simply loses the notice; the write is
//!   never altered or delayed.
//! * **`clipboard-arm`** (request/response, 6.5.8; sent by `apse arm`,
//!   never by the relay): `{"v":1,"kind":"clipboard-arm","app":"…",
//!   "instance":"…","selection":"…"?,"mime":"…"?,"ttl_ms":N?}` → an
//!   ack carrying the one-shot, TTL-bounded token (`one_shot`,
//!   `ttl_ms`, `expires_at_ms`), keyed by (app, instance) — a re-arm
//!   replaces it. A later matching `clipboard-read` from the same pair
//!   consumes it atomically and is answered with an `allow` whose
//!   `via` is `"armed"`; any other read falls through to the
//!   interactive prompt. A `--auto-decide` broker refuses it.
//!
//! **The decision socket** (`apse decide` → broker), bound **once for
//! the session** in interactive mode:
//!
//! * `{"v":1,"kind":"list"}` → `{"v":1,"kind":"pending","prompts":[…]}`,
//!   the pending prompts oldest-first, each with an id, app/instance,
//!   selection, mime, and time left on its deadline.
//! * `{"v":1,"kind":"decide","decision":"allow"|"deny","prompt":<id>?}` →
//!   `{"v":1,"kind":"resolved","prompt":<id>,"decision":"…"}` or an
//!   `error` line; omitting `prompt` targets the **oldest** pending
//!   prompt.
//!
//! **The arm socket** (relay → `apse arm --out`, 6.5.9):
//! `{"v":1,"kind":"clipboard-arm-release","app":"…","instance":"…",
//! "selection":"…"?}` → `{"v":1,"kind":"clipboard-arm-release-ack",
//! "released":…,"selection":"…"?}`. Served by the relay's event loop
//! directly (the pending write exists only on the relay); the version
//! check there names the *relay* as the speaker.

use std::fmt::Write;
use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};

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
/// The reason an arm request was refused: the broker runs in
/// `--auto-decide` mode, where an arm would be inert.
pub const REASON_ARM_AUTO_DECIDE: &str = "auto-decide";
/// The protocol version in every line (both directions).
pub const PROTOCOL_VERSION: u8 = 1;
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
/// A pending prompt from the same (app, instance) was registered:
/// the older prompt is denied with this reason (S16b — one prompt
/// per instance, so the decider's listing never shows two prompts
/// from one instance and a stale answer can never approve the wrong
/// read).
pub const REASON_PROMPT_REPLACED: &str = "replaced";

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

/// Sanitize an app-controlled string for **user display**: every byte
/// outside printable ASCII (`!`..=`0x21..=0x7e`, which excludes space)
/// becomes `%XX` (quality-sweep-2026-12-b.md #5's second target: the
/// mime reaches the broker's prompt and the broker's log, where
/// control characters could forge lines or hide the real content).
/// The wire values themselves are untouched — JSON framing makes the
/// transport itself injection-proof; this is for what a human reads.
pub fn display_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if (0x21..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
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
    /// The token's TTL in milliseconds. Absent:
    /// [`crate::broker::DEFAULT_ARM_TTL_MS`].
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
    /// or [`crate::broker::DEFAULT_ARM_TTL_MS`]).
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
        /// How the allow came about: [`crate::broker::VIA_ARMED`] when
        /// a consumed arm (Phase 6.5.8) answered the read instead of
        /// an interactive prompt; absent for a user's or the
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
pub fn encode<T: Serialize>(msg: &T) -> io::Result<String> {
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

/// The version half of the envelope check every decoder runs: the
/// line's `v` must equal [`PROTOCOL_VERSION`]. `who` names the peer
/// that speaks the protocol in the error message — the broker for the
/// broker-side decoders, the relay for the two the CLI receives from
/// the relay (the arm-release request and its ack).
fn check_version(v: u8, who: &str) -> Result<(), String> {
    if v != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported protocol version {v} (the {who} speaks {PROTOCOL_VERSION})"
        ));
    }
    Ok(())
}

/// The kind half of the envelope check: the line's `kind` must be one
/// of `expected`. `noun` names what the kind identifies in the error
/// message (request / notification / response).
fn check_kind(kind: &str, noun: &str, expected: &[&str]) -> Result<(), String> {
    if !expected.contains(&kind) {
        return Err(format!("unknown {noun} kind {kind:?}"));
    }
    Ok(())
}

/// Decode a request line; the version and kind must match.
pub fn decode_request(line: &str) -> Result<ClipboardRead, String> {
    let req = decode::<ClipboardRead>(line)?;
    check_version(req.v, "broker")?;
    check_kind(&req.kind, "request", &[REQUEST_KIND])?;
    Ok(req)
}

/// Decode a copy-out notification line; the version and kind must
/// match.
pub fn decode_notification(line: &str) -> Result<ClipboardWrite, String> {
    let note = decode::<ClipboardWrite>(line)?;
    check_version(note.v, "broker")?;
    check_kind(&note.kind, "notification", &[NOTIFY_KIND])?;
    Ok(note)
}

/// Decode an arm request line; the version and kind must match.
pub fn decode_arm_request(line: &str) -> Result<ClipboardArm, String> {
    let req = decode::<ClipboardArm>(line)?;
    check_version(req.v, "broker")?;
    check_kind(&req.kind, "request", &[ARM_KIND])?;
    Ok(req)
}

/// Decode an arm ack line; the version and kind must match.
pub fn decode_arm_ack(line: &str) -> Result<ArmAck, String> {
    let ack = decode::<ArmAck>(line)?;
    check_version(ack.v, "broker")?;
    check_kind(&ack.kind, "response", &[ARM_ACK_KIND])?;
    Ok(ack)
}

/// Decode a release request line; the version and kind must match.
pub fn decode_arm_release(line: &str) -> Result<ArmRelease, String> {
    let req = decode::<ArmRelease>(line)?;
    check_version(req.v, "relay")?;
    check_kind(&req.kind, "request", &[ARM_RELEASE_KIND])?;
    Ok(req)
}

/// Decode a release ack line; the version and kind must match.
pub fn decode_arm_release_ack(line: &str) -> Result<ArmReleaseAck, String> {
    let ack = decode::<ArmReleaseAck>(line)?;
    check_version(ack.v, "relay")?;
    check_kind(&ack.kind, "response", &[ARM_RELEASE_ACK_KIND])?;
    Ok(ack)
}

/// The minimal envelope the daemon sniffs to decide the handling path
/// before committing to a full decode (the `kind` is the only field it
/// needs; version and the rest are re-validated by the per-kind
/// decoders).
#[derive(Debug, Deserialize)]
pub(crate) struct Envelope {
    pub(crate) kind: String,
}

pub(crate) fn decode_envelope(line: &str) -> Result<Envelope, String> {
    decode::<Envelope>(line)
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
    check_version(req.v, "broker")?;
    check_kind(&req.kind, "request", &[LIST_KIND, DECIDE_KIND])?;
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

/// Decode a `pending` response line; the version and kind must match.
pub fn decode_pending_list(line: &str) -> Result<PendingList, String> {
    let list = decode::<PendingList>(line)?;
    check_version(list.v, "broker")?;
    check_kind(&list.kind, "response", &[PENDING_KIND])?;
    Ok(list)
}

/// Decode a `resolved` response line; the version and kind must match.
pub fn decode_resolution(line: &str) -> Result<Resolution, String> {
    let r = decode::<Resolution>(line)?;
    check_version(r.v, "broker")?;
    check_kind(&r.kind, "response", &[RESOLVED_KIND])?;
    Ok(r)
}

/// Decode an `error` response line; the version and kind must match.
pub fn decode_error_reply(line: &str) -> Result<ErrorReply, String> {
    let e = decode::<ErrorReply>(line)?;
    check_version(e.v, "broker")?;
    check_kind(&e.kind, "response", &[ERROR_KIND])?;
    Ok(e)
}

/// The cap on one `read_line` line (newline included): the request
/// socket is reachable from inside the sandbox, so a peer that never
/// sends a newline must not drive unbounded allocation. A real line
/// is a few hundred bytes (app/instance/mime ids and the kind);
/// 64 KiB leaves generous room and fails a stuck peer with
/// `InvalidData` instead of eating memory.
pub const MAX_LINE: usize = 64 * 1024;

/// Read one `\n`-terminated line from `r` into `out` (the newline is
/// kept; the line is UTF-8 lossy). Rust 1.99's `BufRead` no longer
/// provides `read_line`/`read_until`, so the reader is manual:
/// chunked `read`s until a newline or EOF. A timeout on a socket with
/// `SO_RCVTIMEO` set surfaces through the underlying `read` as the
/// caller's usual I/O error. Lines longer than [`MAX_LINE`] are an
/// `InvalidData` error (the buffer is dropped, not returned).
pub fn read_line(r: &mut impl io::Read, out: &mut String) -> io::Result<usize> {
    let mut line = Vec::with_capacity(128);
    let mut chunk = [0u8; 256];
    loop {
        let n = r.read(&mut chunk)?;
        if n == 0 {
            break; // EOF: return whatever was buffered
        }
        if line.len() + n > MAX_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("protocol line exceeds {MAX_LINE} bytes"),
            ));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{INTENT_WINDOW_MS, VIA_ARMED};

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
        let line = encode(&r).unwrap();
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
        assert!(decode_request(&encode(&r).unwrap()).is_err());
        let mut r = sample_request();
        r.kind = "something-else".into();
        assert!(decode_request(&encode(&r).unwrap()).is_err());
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
        let line = encode(&n).unwrap();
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
        assert!(decode_notification(&encode(&n).unwrap()).is_err());
        let mut n = sample_notification();
        n.kind = "clipboard-read".into();
        assert!(decode_notification(&encode(&n).unwrap()).is_err());
    }

    #[test]
    fn envelope_sniffs_the_kind() {
        // The daemon sniffs the kind before a full decode; both kinds
        // carry a `kind` field, so the envelope is enough to dispatch.
        assert_eq!(
            decode_envelope(&encode(&sample_request()).unwrap())
                .unwrap()
                .kind,
            REQUEST_KIND
        );
        assert_eq!(
            decode_envelope(&encode(&sample_notification()).unwrap())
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
        assert_eq!(decode_decision(&encode(&a).unwrap()).unwrap(), a);
        assert_eq!(decode_decision(&encode(&d).unwrap()).unwrap(), d);
        // The on-the-wire shape: tagged enum, snake_case; the `via`
        // field is omitted for an ordinary allow, so an older peer's
        // lines are byte-identical to this build's.
        assert_eq!(
            encode(&a).unwrap().trim(),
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
            encode(&armed).unwrap().trim(),
            r#"{"decision":"allow","window_ms":1500,"via":"armed"}"#
        );
        assert_eq!(decode_decision(&encode(&armed).unwrap()).unwrap(), armed);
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
        let line = encode(&r).unwrap();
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
        assert!(decode_arm_request(&encode(&r).unwrap()).is_err());
        let mut r = sample_arm();
        r.kind = "clipboard-read".into();
        assert!(decode_arm_request(&encode(&r).unwrap()).is_err());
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
        let line = encode(&ack).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_arm_ack(&line).unwrap(), ack);
        assert!(
            !line.contains("\"mime\""),
            "a None mime must not be serialized: {line}"
        );
        // A different response kind is not an arm ack.
        assert!(
            decode_arm_ack(
                &encode(&Resolution {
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
            decode_envelope(&encode(&sample_arm()).unwrap())
                .unwrap()
                .kind,
            ARM_KIND
        );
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
        let line = encode(&list).unwrap();
        assert_eq!(decode_pending_list(&line).unwrap(), list);
        let other_kind = encode(&Resolution {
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
            decode_resolution(&encode(&resolution).unwrap()).unwrap(),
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
        let line = encode(&with_prompt).unwrap();
        assert!(line.contains("\"prompt\":9"));
        assert_eq!(decode_error_reply(&line).unwrap(), with_prompt);
        let without = ErrorReply {
            prompt: None,
            ..with_prompt.clone()
        };
        let line = encode(&without).unwrap();
        assert!(!line.contains("\"prompt\""));
        assert_eq!(decode_error_reply(&line).unwrap(), without);
    }

    #[test]
    fn read_line_caps_the_buffer() {
        use std::io::Cursor;
        // A normal line round-trips (newline kept).
        let mut src = Cursor::new(b"hello\nrest".to_vec());
        let mut out = String::new();
        assert_eq!(read_line(&mut src, &mut out).unwrap(), 6);
        assert_eq!(out, "hello\n");

        // A peer that never sends a newline must not drive unbounded
        // allocation: past MAX_LINE the read fails with InvalidData.
        let mut src = Cursor::new(vec![b'x'; MAX_LINE + 16]);
        let mut out = String::new();
        let err = read_line(&mut src, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(out.is_empty());

        // A line exactly at the cap is fine.
        let mut src = Cursor::new(vec![b'x'; MAX_LINE - 1]);
        let mut out = String::new();
        assert_eq!(read_line(&mut src, &mut out).unwrap(), MAX_LINE - 1);
        assert_eq!(out.len(), MAX_LINE - 1);
    }
}

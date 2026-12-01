//! The proxy side of the prompt broker (Phase 4): the client the relay
//! uses when its clipboard gate ([`super::clipboard::ClipboardGate`])
//! drops a foreign read under the `deny` policy.
//!
//! **The consent ask** ([`BrokerConfig::ask`]): a fresh Unix
//! connection to the host broker, one request line, one answer line
//! (the wire contract is documented on the daemon side,
//! [`crate::broker`]). An answer of `allow` makes the relay call
//! [`ClipboardGate::unlock`](super::clipboard::ClipboardGate::unlock)
//! with the answer's intent window and forward the read; anything else
//! — `deny`, a timeout, an unreachable broker, a malformed answer —
//! keeps the drop. The broker is always *optional* and always fails
//! **closed** (a host without it behaves as a broker-less relay). The
//! ask blocks only *this* connection's thread for up to
//! [`BrokerConfig::timeout`] (the user's think time); other
//! connections have their own threads, so a slow decision never stalls
//! the desktop.
//!
//! **The copy-out notification** ([`BrokerConfig::notify_write`]): when
//! `notify_copy_out` is set, the relay also notifies the broker (the
//! same socket) when the app writes to the clipboard or the primary
//! selection — rate-limited per selection by the relay (at most one
//! per second; every write still lands in the audit log). One line,
//! no reply: fire-and-forget, fails **open** (a missing or busy broker
//! simply loses the notice; the write is never gated or delayed).
//!
//! The *why* — consent for dropped reads vs. the copy-out tripwire,
//! the decider, why the broker runs on the host — lives in
//! `README.md` (The prompt broker and the decider, Threat model) and
//! the decision log in `PLAN.md`; keep this module doc a map.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use log::warn;

use crate::broker::{
    ClipboardRead, ClipboardWrite, Decision, NOTIFY_KIND, PROTOCOL_VERSION, REQUEST_KIND,
    VIA_ARMED, encode_notification, encode_request,
};

/// The broker's answer to a dropped read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskOutcome {
    /// The read is allowed: the caller opens the intent window and
    /// forwards. `via` says how the allow came about — `None`: the
    /// user's (or the auto-decider's) decision; [`VIA_ARMED`]: the
    /// broker consumed an arm the user had pre-authorized for this
    /// instance (Phase 6.5.8), which the audit records as `armed`,
    /// not `approved`.
    Allow { via: Option<&'static str> },
    /// The broker (or the user) denied the read (the reason is
    /// logged by the ask).
    Deny,
}

#[derive(Clone, Debug)]
pub struct BrokerConfig {
    /// The broker's listening socket (the relay connects to it per
    /// ask). In deployment it is a socket-activated systemd user
    /// service on the host.
    pub socket: PathBuf,
    /// The app ID from the sandbox's security context (what the
    /// prompt shows).
    pub app: String,
    /// The instance ID from the sandbox's security context.
    pub instance: String,
    /// How long to wait for the broker's answer before failing
    /// closed (the user's think time).
    pub timeout: Duration,
    /// The intent window the relay opens on an approved read: what
    /// it passes to
    /// [`ClipboardGate::unlock`](super::clipboard::ClipboardGate::unlock).
    pub window: Duration,
    /// Phase 6: when set, the relay also fires a one-way *copy-out*
    /// notification ([`Self::notify_write`]) to this broker when the
    /// app writes to the clipboard or primary selection — rate-limited
    /// per selection (at most one per second, decided by the relay's
    /// gate; every write is still audited). Independent of the
    /// consent flow above (which only fires on a *dropped* read): a
    /// write is always forwarded, the notice is fire-and-forget and
    /// fails open.
    pub notify_copy_out: bool,
}

impl BrokerConfig {
    /// The user's default think time: how long the relay waits for
    /// the broker (and through it, the user) to answer.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
    /// The default intent window on an approved read: 1500 ms, the
    /// "this one paste, now" window an approved read opens.
    pub const DEFAULT_WINDOW: Duration = Duration::from_millis(1500);
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::new(),
            app: String::new(),
            instance: String::new(),
            timeout: Self::DEFAULT_TIMEOUT,
            window: Self::DEFAULT_WINDOW,
            notify_copy_out: false,
        }
    }
}

impl BrokerConfig {
    /// Ask the broker whether the dropped read of `mime` from
    /// `selection` (`"clipboard"` or `"primary"`) should be allowed.
    /// `Ok(AskOutcome::Allow { .. })`: the broker allows it (the
    /// relay opens the intent window and forwards; the `via` field
    /// distinguishes a user approval from a consumed arm, Phase
    /// 6.5.8); `Ok(AskOutcome::Deny)`: the broker (or the user)
    /// denied it; `Err`: the ask failed (broker missing, timeout,
    /// malformed answer) — the caller must fail closed.
    pub fn ask(&self, selection: &str, mime: &str) -> Result<AskOutcome, String> {
        let mut stream = UnixStream::connect(&self.socket)
            .map_err(|e| format!("connecting to the broker socket {:?}: {e}", self.socket))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let req = ClipboardRead {
            v: PROTOCOL_VERSION,
            kind: REQUEST_KIND.to_string(),
            app: self.app.clone(),
            instance: self.instance.clone(),
            mime: mime.to_string(),
            selection: selection.to_string(),
        };
        stream
            .write_all(encode_request(&req).map_err(|e| e.to_string())?.as_bytes())
            .map_err(|e| format!("writing the request to the broker: {e}"))?;

        let mut line = String::new();
        crate::broker::read_line(&mut stream, &mut line).map_err(|e| match e.kind() {
            // SO_RCVTIMEO expiry on a blocking stream surfaces as
            // WouldBlock: the user (or the broker) did not answer in
            // time.
            io::ErrorKind::WouldBlock => format!(
                "the broker did not answer within {} (fail closed)",
                self.timeout.as_millis()
            ),
            other => format!("reading the broker's answer: {other}"),
        })?;
        let decision: Decision = crate::broker::decode_decision(&line)?;
        match decision {
            Decision::Allow { via, .. } => {
                // A `via` the relay does not recognize (a future
                // broker) reads as an ordinary approval: still an
                // allow, never a drop.
                Ok(AskOutcome::Allow {
                    via: if via.as_deref() == Some(VIA_ARMED) {
                        Some(VIA_ARMED)
                    } else {
                        None
                    },
                })
            }
            Decision::Deny { reason } => {
                warn!("broker denied the {selection} read ({reason})");
                Ok(AskOutcome::Deny)
            }
        }
    }

    /// The Phase 6 copy-out notification: the app just wrote to
    /// `selection` (`"clipboard"` or `"primary"`). Fire-and-forget —
    /// one connection, one line, no reply is read. The broker (on the
    /// host) turns it into a desktop notification; the write itself is
    /// never gated or delayed by this.
    ///
    /// A short deadline bounds the relay thread: a missing broker
    /// socket, a full socket buffer, or an unresponsive broker all
    /// surface as an error here, which the caller logs and then
    /// *ignores* (fail-open — the write was already forwarded before
    /// this was called).
    pub fn notify_write(&self, selection: &str) -> Result<(), String> {
        let mut stream = UnixStream::connect(&self.socket).map_err(|e| {
            format!(
                "connecting to the broker socket {:?} for the copy-out note: {e}",
                self.socket
            )
        })?;
        // Bounded by the shorter of a fixed 2 s (enough to enqueue a
        // small line even against a broker busy on a 30 s consent
        // prompt) and the configured consent timeout.
        let deadline = self.timeout.min(NOTIFY_DEADLINE);
        let _ = stream.set_write_timeout(Some(deadline));

        let note = ClipboardWrite {
            v: PROTOCOL_VERSION,
            kind: NOTIFY_KIND.to_string(),
            app: self.app.clone(),
            instance: self.instance.clone(),
            selection: selection.to_string(),
        };
        stream
            .write_all(
                encode_notification(&note)
                    .map_err(|e| e.to_string())?
                    .as_bytes(),
            )
            .map_err(|e| format!("writing the copy-out notification to the broker: {e}"))?;
        // The connection closes here (the OwnedFd/stream drops). No
        // reply is expected or read.
        Ok(())
    }
}

/// The connect+write deadline for the fire-and-forget copy-out
/// notification (kept short so a stuck broker can never hold the
/// relay thread; a dropped notice is acceptable, a blocked app is
/// not).
const NOTIFY_DEADLINE: Duration = Duration::from_millis(2000);

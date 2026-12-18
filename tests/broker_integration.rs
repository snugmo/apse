//! End-to-end tests of the broker's session decision socket: the
//! real `apse broker` (interactive mode) as a subprocess, the
//! daemon's side driven by raw decider sessions and the proxy's
//! side by held-open `clipboard-read` connections — multi-prompt
//! listing/deciding, the unanswered-prompt timeout, refused
//! decides, and the one-shot `clipboard-arm` (re-arm replaces;
//! mismatch/expiry neither consume nor cover; `--auto-decide`
//! refuses).
//!
//! The *why* (the daemon's protocol, the decision socket, the
//! one-shot arm) lives in README.md (The prompt broker and the
//! decider) and PLAN.md (6.5.8 / decision #53).

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

use apse::protocol::{
    ClipboardRead, Decision, UserDecision, decode_arm_ack, decode_decision, decode_error_reply,
    decode_pending_list, decode_resolution, encode, encode_decide_request, read_line,
};

/// A spawned broker the tests can't outlive (killed on drop, even on
/// a panic mid-test).
struct Broker {
    child: Option<Child>,
}

impl Drop for Broker {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Broker {
    /// Fail fast when the broker died (before binding, or after):
    /// report its exit status instead of letting a wait loop burn
    /// its full timeout on a dead child.
    fn check_alive(&mut self, what: &str) {
        if let Some(c) = self.child.as_mut()
            && let Ok(Some(status)) = c.try_wait()
        {
            panic!("the broker died {what}: {status}");
        }
    }
}

fn broker_socket(xdg: &Path) -> PathBuf {
    xdg.join("broker.sock")
}

fn decision_socket(xdg: &Path) -> PathBuf {
    xdg.join("apse").join(apse::broker::DECISION_SOCKET)
}

fn wait_for_file(path: &Path, broker: &mut Broker, what: &str) {
    let started = Instant::now();
    while !path.exists() {
        broker.check_alive(what);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timed out waiting for {path:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Spawn `apse broker --listen <xdg>/broker.sock` in a private
/// runtime dir; wait for both sockets (the broker's and the session
/// decision socket, which proves interactive mode bound it).
fn spawn_broker(xdg: &TempDir, timeout_ms: u64) -> Broker {
    let dir = xdg.path();
    std::fs::create_dir_all(dir).unwrap();
    // The broker validates its runtime dir through the XDG spec:
    // it must be 0700, and tempfile's default is 0755.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_apse"))
        .args([
            "broker",
            "--listen",
            broker_socket(dir).to_str().unwrap(),
            "--broker-timeout-millis",
            &timeout_ms.to_string(),
        ])
        .env("XDG_RUNTIME_DIR", dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning the apse broker failed");
    let mut broker = Broker { child: Some(child) };
    wait_for_file(&broker_socket(dir), &mut broker, "before binding");
    wait_for_file(&decision_socket(dir), &mut broker, "while binding");
    broker
}

/// One decider session on the decision socket (what
/// `apse decide` does): one request line, one reply line.
fn decider_request(xdg: &Path, request: &str) -> String {
    let mut stream =
        UnixStream::connect(decision_socket(xdg)).expect("connecting to the decision socket");
    stream
        .write_all(request.as_bytes())
        .expect("writing the decider request");
    let mut line = String::new();
    read_line(&mut stream, &mut line).expect("reading the decider reply");
    line
}

fn pending_prompts(xdg: &Path) -> Vec<apse::protocol::PendingPromptView> {
    let reply = decider_request(xdg, &apse::protocol::encode_list_request().unwrap());
    decode_pending_list(&reply)
        .expect("the list reply should decode")
        .prompts
}

/// One held-open proxy consent request (the line a relay would send
/// when its gate drops a foreign read).
fn proxy_read_request(stream: &mut UnixStream, app: &str, instance: &str, mime: &str) {
    proxy_read_request_with_selection(stream, app, instance, "clipboard", mime);
}

/// As `proxy_read_request`, but with an explicit selection.
fn proxy_read_request_with_selection(
    stream: &mut UnixStream,
    app: &str,
    instance: &str,
    selection: &str,
    mime: &str,
) {
    let req = ClipboardRead {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::REQUEST_KIND.to_string(),
        app: app.into(),
        instance: instance.into(),
        mime: mime.into(),
        selection: selection.into(),
    };
    stream.write_all(encode(&req).unwrap().as_bytes()).unwrap();
}

/// Read the broker's answer to a consent request (the connection
/// closes with it).
fn proxy_decision(stream: &mut UnixStream) -> Decision {
    let mut line = String::new();
    read_line(stream, &mut line).expect("reading the broker's answer");
    decode_decision(&line).expect("the answer should decode")
}

/// Wait until `cond`, with a liveness hook checked each iteration —
/// every call-site passes the broker's `check_alive`, so a broker that
/// dies mid-wait fails with its exit status, not a generic timeout.
fn wait_until_with(cond: impl Fn() -> bool, mut liveness: impl FnMut()) {
    let started = Instant::now();
    while !cond() {
        liveness();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timed out waiting for the condition"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One arm request over the broker's main socket (what `apse arm`
/// does): one line out, one line in.
fn broker_arm(
    xdg: &Path,
    app: &str,
    instance: &str,
    selection: Option<&str>,
    mime: Option<&str>,
    ttl_ms: Option<u64>,
) -> String {
    let req = apse::protocol::ClipboardArm {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_KIND.to_string(),
        app: app.into(),
        instance: instance.into(),
        selection: selection.map(str::to_string),
        mime: mime.map(str::to_string),
        ttl_ms,
    };
    let mut stream =
        UnixStream::connect(broker_socket(xdg)).expect("connecting to the broker socket");
    stream
        .write_all(encode(&req).unwrap().as_bytes())
        .expect("writing the arm request");
    let mut line = String::new();
    read_line(&mut stream, &mut line).expect("reading the arm reply");
    line
}

fn arm(xdg: &Path, app: &str, instance: &str, selection: Option<&str>) -> apse::protocol::ArmAck {
    decode_arm_ack(&broker_arm(xdg, app, instance, selection, None, None))
        .expect("an interactive broker must ack the arm")
}

/// Spawn an `--auto-decide` broker: it answers prompts itself and
/// never binds the session decision socket (so only the broker
/// socket is waited for).
fn spawn_auto_decide_broker(xdg: &TempDir, decision: &str) -> Broker {
    let dir = xdg.path();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_apse"))
        .args([
            "broker",
            "--listen",
            broker_socket(dir).to_str().unwrap(),
            "--auto-decide",
            decision,
        ])
        .env("XDG_RUNTIME_DIR", dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning the apse broker failed");
    let mut broker = Broker { child: Some(child) };
    wait_for_file(&broker_socket(dir), &mut broker, "before binding");
    broker
}

/// Deny every prompt currently pending (cleanup for the tests that
/// deliberately fall back to the interactive prompt).
fn deny_all_pending(xdg: &Path, broker: &mut Broker) {
    for p in pending_prompts(xdg) {
        let reply = decider_request(
            xdg,
            &encode_decide_request(&UserDecision::Deny, Some(p.id)).unwrap(),
        );
        let resolved = decode_resolution(&reply).expect("the resolve reply should decode");
        assert_eq!(resolved.decision.as_str(), "deny");
    }
    wait_until_with(
        || pending_prompts(xdg).is_empty(),
        || broker.check_alive("after deciding"),
    );
}

/// The heart of the change: two prompts pending at once, listed in
/// arrival order, resolved by id and untargeted, then the queue
/// empty and further decides refused.
#[test]
fn multi_prompt_session_is_listed_and_decided() {
    let xdg = TempDir::new().unwrap();
    let mut broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    // Two dropped reads from two different apps, held open.
    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-a", "text/plain");
    let mut b = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut b, "app-b", "inst-b", "text/uri-list");

    // The queue fills as the connections' threads register.
    wait_until_with(
        || pending_prompts(dir).len() == 2,
        || broker.check_alive("after the reads arrive"),
    );
    let list = pending_prompts(dir);
    // The prompt ids are handed out under the queue lock (lock
    // order); the *listing* must be in arrival order (LESSONS #17).
    // So assert order by app and use the listed ids for the decides.
    assert_eq!(
        list.iter().map(|p| p.app.as_str()).collect::<Vec<_>>(),
        vec!["app-a", "app-b"],
        "the listing is in arrival order (oldest first)"
    );
    assert_eq!(
        list.iter().map(|p| p.mime.as_str()).collect::<Vec<_>>(),
        vec!["text/plain", "text/uri-list"]
    );
    // Each prompt has (roughly) its full deadline left.
    assert!(list[0].expires_in_ms >= 2_500);
    assert!(list[1].expires_in_ms >= 2_500);

    // Resolve the first-arrived prompt by id (allow); its proxy gets
    // the answer.
    let first = list[0].id;
    let reply = decider_request(
        dir,
        &encode_decide_request(&UserDecision::Allow, Some(first)).unwrap(),
    );
    let resolved = decode_resolution(&reply).unwrap();
    assert_eq!(
        (resolved.prompt, resolved.decision.as_str()),
        (first, "allow")
    );
    assert_eq!(
        proxy_decision(&mut a),
        Decision::Allow {
            window_ms: apse::broker::INTENT_WINDOW_MS,
            via: None
        }
    );

    // The second prompt is still pending: a list now shows just it.
    let second = list[1].id;
    let list = pending_prompts(dir);
    assert_eq!(list.iter().map(|p| p.id).collect::<Vec<_>>(), vec![second]);

    // Untargeted decide resolves the oldest remaining (deny); its
    // proxy gets the answer too.
    let reply = decider_request(
        dir,
        &encode_decide_request(&UserDecision::Deny, None).unwrap(),
    );
    let resolved = decode_resolution(&reply).unwrap();
    assert_eq!(
        (resolved.prompt, resolved.decision.as_str()),
        (second, "deny")
    );
    assert_eq!(
        proxy_decision(&mut b),
        Decision::Deny {
            reason: "user".into()
        }
    );

    // The queue is empty; further decides are refused with reasons.
    wait_until_with(
        || pending_prompts(dir).is_empty(),
        || broker.check_alive("while waiting"),
    );
    let reply = decider_request(
        dir,
        &encode_decide_request(&UserDecision::Allow, None).unwrap(),
    );
    let err = decode_error_reply(&reply).unwrap();
    assert_eq!(err.reason, apse::protocol::REASON_NO_PENDING);
    let reply = decider_request(
        dir,
        &encode_decide_request(&UserDecision::Allow, Some(9)).unwrap(),
    );
    let err = decode_error_reply(&reply).unwrap();
    assert_eq!(err.reason, apse::protocol::REASON_UNKNOWN_PROMPT);
    assert_eq!(err.prompt, Some(9));
}

/// A prompt no one answers: the proxy gets `deny/timeout` and the
/// prompt leaves the queue (the queue is usable again afterwards).
#[test]
fn an_unanswered_prompt_times_out_and_leaves_the_queue() {
    let xdg = TempDir::new().unwrap();
    let mut broker = spawn_broker(&xdg, 300);
    let dir = xdg.path();

    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-a", "text/plain");
    wait_until_with(
        || pending_prompts(dir).len() == 1,
        || broker.check_alive("after the read arrives"),
    );

    a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(
        proxy_decision(&mut a),
        Decision::Deny {
            reason: "timeout".into()
        }
    );
    wait_until_with(
        || pending_prompts(dir).is_empty(),
        || broker.check_alive("while waiting"),
    );

    // The session socket is still serviceable afterwards.
    assert!(pending_prompts(dir).is_empty());
}

/// Before any prompt exists: the list is empty and decides are
/// refused (no-pending / unknown-prompt) — the socket is bound for
/// the life of the session, not per prompt.
#[test]
fn decides_before_any_prompt_are_refused() {
    let xdg = TempDir::new().unwrap();
    let _broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    assert!(pending_prompts(dir).is_empty());
    let reply = decider_request(
        dir,
        &encode_decide_request(&UserDecision::Allow, None).unwrap(),
    );
    let err = decode_error_reply(&reply).unwrap();
    assert_eq!(err.reason, apse::protocol::REASON_NO_PENDING);
    let reply = decider_request(
        dir,
        &encode_decide_request(&UserDecision::Allow, Some(3)).unwrap(),
    );
    let err = decode_error_reply(&reply).unwrap();
    assert_eq!(err.reason, apse::protocol::REASON_UNKNOWN_PROMPT);
    assert_eq!(err.prompt, Some(3));
}

/// The arm round trip: the ack carries the effective selection and
/// TTL (the requested one, or the 10 s default) and an expiry the
/// broker computed from now.
#[test]
fn arm_ack_carries_the_effective_ttl_and_expiry() {
    let xdg = TempDir::new().unwrap();
    let _broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let ack = arm(dir, "app-a", "inst-1", Some("clipboard"));
    assert_eq!(ack.app, "app-a");
    assert_eq!(ack.instance, "inst-1");
    assert_eq!(ack.selection.as_deref(), Some("clipboard"));
    assert!(ack.mime.is_none(), "an unrequested mime must stay open");
    assert!(ack.one_shot);
    assert_eq!(ack.ttl_ms, apse::broker::DEFAULT_ARM_TTL_MS);
    assert!(
        ack.expires_at_ms >= now_ms + 9_000 && ack.expires_at_ms < now_ms + 11_000,
        "the expiry is now + the default TTL (got {})",
        ack.expires_at_ms
    );

    // A requested TTL is honored and echoed.
    let line = broker_arm(
        dir,
        "app-a",
        "inst-2",
        Some("primary"),
        Some("text/plain"),
        Some(5000),
    );
    let ack = decode_arm_ack(&line).unwrap();
    assert_eq!(ack.ttl_ms, 5000);
    assert_eq!(ack.mime.as_deref(), Some("text/plain"));
}

/// Re-arming the same instance replaces the token (one arm per
/// instance): the old match no longer covers, the new one does.
#[test]
fn re_arming_replaces_the_token() {
    let xdg = TempDir::new().unwrap();
    let mut broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    arm(dir, "app-a", "inst-1", Some("clipboard"));
    arm(dir, "app-a", "inst-1", Some("primary")); // replaces

    // The first arm's selection is no longer covered: it falls back
    // to the interactive prompt.
    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-1", "text/plain");
    wait_until_with(
        || pending_prompts(dir).len() == 1,
        || broker.check_alive("after the read arrives"),
    );
    deny_all_pending(dir, &mut broker);

    // The re-armed selection is covered: answered at once.
    let mut b = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request_with_selection(&mut b, "app-a", "inst-1", "primary", "text/plain");
    assert_eq!(
        proxy_decision(&mut b),
        Decision::Allow {
            window_ms: apse::broker::INTENT_WINDOW_MS,
            via: Some(apse::broker::VIA_ARMED.to_string())
        }
    );
    assert!(pending_prompts(dir).is_empty());
}

/// A matching read on an armed instance is answered `allow` with
/// `via: "armed"` at once, and **no prompt ever reaches the queue**
/// (the decision socket is never involved).
#[test]
fn armed_read_is_allowed_without_ever_touching_the_decision_socket() {
    let xdg = TempDir::new().unwrap();
    let _broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    arm(dir, "app-a", "inst-1", Some("clipboard"));
    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-1", "text/plain");
    assert_eq!(
        proxy_decision(&mut a),
        Decision::Allow {
            window_ms: apse::broker::INTENT_WINDOW_MS,
            via: Some(apse::broker::VIA_ARMED.to_string())
        }
    );
    assert!(
        pending_prompts(dir).is_empty(),
        "an armed read must not queue a prompt"
    );
}

/// The arm is one-shot: the second matching read finds no token and
/// falls back to the interactive prompt.
#[test]
fn a_consumed_arm_covers_no_second_read() {
    let xdg = TempDir::new().unwrap();
    let mut broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    arm(dir, "app-a", "inst-1", Some("clipboard"));
    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-1", "text/plain");
    assert_eq!(
        proxy_decision(&mut a),
        Decision::Allow {
            window_ms: apse::broker::INTENT_WINDOW_MS,
            via: Some(apse::broker::VIA_ARMED.to_string())
        }
    );

    // The token is gone: an identical read now prompts.
    let mut b = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut b, "app-a", "inst-1", "text/plain");
    wait_until_with(
        || pending_prompts(dir).len() == 1,
        || broker.check_alive("after the read arrives"),
    );
    deny_all_pending(dir, &mut broker);
}

/// A read that mismatches the arm (another instance, another mime)
/// neither consumes the token nor is covered by it; the token
/// survives for the matching read.
#[test]
fn non_matching_reads_neither_consume_nor_cover() {
    let xdg = TempDir::new().unwrap();
    let mut broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    // Arm with an explicit mime, so a different-mime read mismatches
    // (an absent arm mime would match any type).
    let line = broker_arm(
        dir,
        "app-a",
        "inst-1",
        Some("clipboard"),
        Some("text/plain"),
        None,
    );
    decode_arm_ack(&line).unwrap();

    // Another instance of the same app: the cross-instance leak the
    // arm exists to close.
    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-2", "text/plain");
    // A different mime on the armed instance.
    let mut b = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut b, "app-a", "inst-1", "text/uri-list");
    wait_until_with(
        || pending_prompts(dir).len() == 2,
        || broker.check_alive("after the reads arrive"),
    );

    // Both mismatching reads are still prompting (not covered), and
    // the armed read still goes through (not consumed).
    let mut c = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut c, "app-a", "inst-1", "text/plain");
    assert_eq!(
        proxy_decision(&mut c),
        Decision::Allow {
            window_ms: apse::broker::INTENT_WINDOW_MS,
            via: Some(apse::broker::VIA_ARMED.to_string())
        }
    );
    deny_all_pending(dir, &mut broker);
}

/// An arm whose TTL elapses before any read is dropped, never
/// consumed: a stale arm must not silently permit a later paste.
#[test]
fn an_expired_arm_is_neither_consumed_nor_covered() {
    let xdg = TempDir::new().unwrap();
    let mut broker = spawn_broker(&xdg, 3000);
    let dir = xdg.path();

    let line = broker_arm(dir, "app-a", "inst-1", Some("clipboard"), None, Some(200));
    let ack = decode_arm_ack(&line).unwrap();
    assert_eq!(ack.ttl_ms, 200);
    std::thread::sleep(Duration::from_millis(500));

    // The matching read now prompts: the expired arm covers nothing.
    let mut a = UnixStream::connect(broker_socket(dir)).unwrap();
    proxy_read_request(&mut a, "app-a", "inst-1", "text/plain");
    wait_until_with(
        || pending_prompts(dir).len() == 1,
        || broker.check_alive("after the read arrives"),
    );
    deny_all_pending(dir, &mut broker);
}

/// `--auto-decide` brokers answer prompts themselves, so an arm
/// would be inert: they refuse it with a reason.
#[test]
fn an_auto_decide_broker_refuses_arms() {
    let xdg = TempDir::new().unwrap();
    let _broker = spawn_auto_decide_broker(&xdg, "deny");
    let dir = xdg.path();

    let reply = broker_arm(dir, "app-a", "inst-1", Some("clipboard"), None, None);
    let err = decode_error_reply(&reply).expect("the reply should be an error");
    assert_eq!(err.reason, apse::protocol::REASON_ARM_AUTO_DECIDE);
}

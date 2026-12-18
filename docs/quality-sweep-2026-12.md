# Quality sweep — December 2026

**Status: complete.** All findings below are fixed. The trivial items went
into the three sweep commits (`0e24aef`, `f4e4f65`, `8402038`, 2026-12-18);
the involved ones were fixed one-subagent-per-fix in the order suggested at
the bottom, in `7f0a65d`, `ca7b576`, `8c56503`, `f958a97`, `7a930cf`,
`8c0d364`, `d6f4bd5`, `0f15e93`. The only deviation from the plan: #11
(`gen_interface_table.py` reading `Cargo.toml` instead of `Cargo.lock`) was
judged not worth the churn — the script's CI job regenerates and diffs
against the generator output on every push, so a lockfile bump surfaces as
a CI failure, not a silent desync; left as-is deliberately.

Findings from a four-way parallel code-quality review (one pass per area:
`src/proxy/`, the rest of `src/`, `src/sandbox/`+`src/profile/`+`src/wayland/`+
`tests/`, and scripts/CI/packaging).

## Fixed in the sweep commits (details in the commit messages)

Highlights: `keyring --print-address` printed nothing under the default
`RUST_LOG=warn` (`info!`); signal-killed sidecar children reported as exit 0
(`code().unwrap_or(0)`); the proxy wire serialised with `to_ne_bytes()` while
the format is documented little-endian; `xwayland`'s raw two-arg variadic
`prctl(PR_SET_PDEATHSIG, …)`; `bus_argv`'s dead `socket` parameter;
`bind_listener` swallowing the real error cause; a pile of stale/contradicting
docs; dead code (`ObjectTables::len/is_empty`, `ps.rs`'s no-handshake
read-timeout, truncated comment stubs); trailing newlines; `check_doc_refs.py`
missing `examples/` in `TOP_DIRS`; `gen_interface_table.py`'s malformed
env-var name in an error path.

## Involved findings (all fixed — commits in the status note above)

### Correctness / security-relevant

1. **`src/sandbox/keyringd.rs` (~:653-665) — the micro-sandbox supervisor
   reaps the wrong child.** The `bus_pidfd`-fired branch calls `reap(keyring)`
   and the `keyring`-pidfd branch calls `reap(bus)`, so `waitpid` blocks on
   the *surviving* daemon and reports the wrong exit code while the exited
   daemon is left unreaped. Fix: swap the two `reap()` calls (or the pidfd
   assignments). Likely a genuine swap-bug — field-verified runs may simply
   never exercise it.
2. **`src/proxy/mod.rs` (~:830) — a malformed declared message length
   (`declared len < HEADER_SIZE`) is treated as "incomplete" and buffered
   forever**, growing `down_buf` unboundedly instead of failing closed. A
   misbehaving client can grow a relay's memory without limit; the relay's
   philosophy is fail-closed. Fix: when reassembled data is at least
   `HEADER_SIZE` but `message_len` is `None`, return `RelayEnd::Protocol`.
3. **`src/proxy/mod.rs` (~:1536, ~:1608) — the arm-socket handler busy-spins
   and reads splits wrong.** The reply-read loop treats `recv` → `Ok((_, 0))`
   as "no progress" and keeps polling; `poll(IN)` stays ready on a closed
   stream, spinning for the full 2 s `ARM_REPLY_TIMEOUT`. The request itself
   is read with a single `read()`, so a split read fails to decode. Fix: use
   `protocol::read_line` (as `BrokerConfig::ask` does) and treat `n == 0` as
   "no answer".
4. **`src/proxy/mod.rs` (~:1552) — an arm request naming an unknown selection
   silently maps to `"clipboard"`** (`Some(_) => "clipboard"`). A typo or
   drag would release the wrong hold instead of erroring — inconsistent with
   the fail-closed philosophy (the CLI validates today; the relay shouldn't
   rely on that). Fix: match `Some("clipboard")` explicitly, reject anything
   else.
5. **`src/sandbox/supervise.rs` (~:621-623) — `sendmsg`/`sendmmsg`'s
   sockaddr read failure degrades to "no destination"** (`unwrap_or(None)` /
   `unwrap_or_default()`), i.e. fail-open, while `connect`/`bind` fail closed
   on unreadable sockadrs. Fix: deny on read error (or at least log).
6. **`src/systemd.rs` (~:181, ~:305) — `ends_with(unit)` suffix-match on the
   cgroup path** can match a sibling unit whose name ends with the same bytes
   (`…/xab.scope` matches unit `b.scope`). Fix: compare the final
   `/`-separated component.
7. **`src/proxy/mod.rs` (~:1200, ~:1323) — `first_str_arg(msg).unwrap_or_default()`
   feeds `""` into audit records and the broker consent prompt** when a
   receive/send has no string arg (protocol-illegal but received). An empty
   mime in a consent prompt confuses the user. Judgment call on the audit
   format.
8. **`src/sandbox/mod.rs` (~:104 vs ~:1514) — the keyring env is inserted
   unconditionally** whenever `config.keyring`, but the doc says it is left
   alone when the socket is absent. Needs a behavior decision (check the
   socket, or fix the doc).

### Scripts / infra

9. **`scripts/verify_header.py` (~:115) — the winding check is a complete
   no-op.** `for i, j in enumerate(range(len(cs)))` always yields `j == i`,
   so every pair is skipped — zero pairs tested even on multi-contour
   glyphs (empirically verified). The main regression gate against the
   `all_cubic=False` failure can never fire. Fix: enumerate the pairs
   properly (e.g. `zip(cs, cs[1:] + [cs[0]])`).
10. **`scripts/diag_gpu_ioctl.sh` (~:44-48) — the amdgpu ioctl constant
    `0xC03064A0` is wrong** (real `AMDGPU_INFO`: `0x40206445`; the script's
    constant is `VIRTIO_GPU_GET_CAPSET`) — false-passes on virtio-gpu,
    ENOTTY-false-fails on real amdgpu, defeating the diagnostic. The other
    three constants (~:34-53) also have wrong size/direction fields — harmless
    today (the DRM dispatcher ignores them) but should be corrected.
11. **`scripts/gen_interface_table.py` (~:96-104, ~:33) — reads version
    requirements from `Cargo.toml` instead of resolved versions from
    `Cargo.lock`**, and hardcodes an ENABLED feature set; a lockfile bump or
    feature change breaks/desyncs the lookup silently. The cfg-backscan /
    exact-`}` module-pop parsing is also fragile.

### Dead / duplicated code

12. **`src/keyring.rs` (~:788) — the host-side `keyring::run` is never
    called.** The binary dispatches `run_keyring` → `sandbox::keyringd::run`;
    nothing invokes `keyring::run` (only a doc reference). ~85 lines of
    duplicated supervision loop kept alive as `pub` — it will drift from
    `keyringd`. Fix: delete it, or gate it behind a documented
    "host-side fallback" intent.
13. **`src/sandbox/mod.rs` (~:265) — the ICD scan runs twice.**
    `vulkan::precheck_vulkan()` already calls `collect_icds()` internally
    (`vulkan.rs:144`) and discards the result; `collect_icds()?` is then
    called again immediately. Fix: have `precheck_vulkan` return the list.
14. **`src/dbus_proxy.rs` (~:254) — misleading sync-failure message.** The
    read is exactly one byte, so the `n > 0` arm fires when the byte is
    *wrong*, but the message says "unexpected sync payload ({n} bytes)"
    (always "1 bytes"). Fix: report the offending byte.

### Test robustness

15. **`tests/sandbox_integration.rs` (~:1135) — `spawn_lifecycle`'s
    `out.read(&mut buf)` is a blocking read with no deadline.** A child that
    neither prints nor closes stdout hangs the test forever despite the 15 s
    loop deadline. Fix: timed/nonblocking read.
16. **`tests/broker_integration.rs` (~:49-84) — the wait loops never
    `try_wait`** the broker child, so a broker that dies before binding
    burns the full 5 s timeout and reports a generic message instead of the
    child's exit status. Fix: add a liveness check.
17. **`src/xwayland.rs` (~:641-660) — `read_to_eof` busy-spins** on `EAGAIN`
    while Xwayland is still starting, burning CPU. Fix: `poll(2)` on the fd
    (or a 1 ms sleep) between reads.
18. **`tests/sandbox_integration.rs` (~:266-267) — the ETC probe reads
    `/etc/machine-id.host`, which nothing ever creates**, and prints
    `MID_NE_HOST`, which is never asserted — dead probe lines. Fix: remove
    them (or create the host file and assert).

## Triage order (as executed)

1. #1 (wrong-child reaping) and #2 (unbounded buffer) — real bugs, one is
   a fail-closed hole. → `7f0a65d`, `ca7b576`
2. #3, #4 (proxy arm-socket robustness/fail-closed), then #5 (sendmsg
   fail-open policy decision — resolved as deny, matching connect/bind).
   → `8c56503`, `f958a97`
3. #17, #15, #16 (spin + test hangs — small, independent), #18. → `7a930cf`
4. #9, #10 (the script gates — the verify_header no-op is the important
   one; fixing it also surfaced and fixed a d-path parser bug that required
   attached coordinates). → `8c0d364`
5. #12, #13, #14 (dead/duplicated code), #6, #7, #8, #18. → `d6f4bd5`,
   `0f15e93`. #11 deliberately left as-is (see the status note).
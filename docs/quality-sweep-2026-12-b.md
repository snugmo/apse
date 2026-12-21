# Quality sweep B — December 2026

**Status: open — the security-relevant and correctness findings are
fixed; what remains is the cleanup/test-hygiene items.** Fixed so far
(2026-12-18/21): #1 (the shim-plant escape — `dccb22d`, decision #69:
the shim is a build-time artifact), #2, #3
(proposal C — the split `pivot_root` swap + the userns-deny seccomp
filter, `73afba7`), #4, #5, #6, #7, #8 (re-verified: it was NOT actually
fixed), #9 (both halves), #10, #11, #12, #13, #14,
#15 (both halves: the `kill(-1)` sentinel + waitpid-error→0, and the
pre-exec `/dev/null` detach clobbering the spec stdio fds), #16, #17, #18 (the thread-join half),
#21, #22, #23, #25 (the Vulkan skip and the example-profile parse),
#26, #28, #19 (the `OwnedFd` `RunState` conversion), #27 (the
`AMDGPU_INFO` probe), #24 (the fixed sleeps → condition waits), #20
(the duplication — all but the two fake-compositor state structs,
which are a false abstraction), #25's forked-helper halves, and the
whole Nits section including the keyringd teardown-sleep bullet
(this round). **Open:** the cleanup/test-hygiene items (#1, the
shim-plant escape, is fixed — `dccb22d`). A
second sweep, run the evening of 2026-12-18 after the morning sweep
(`docs/quality-sweep-2026-12.md`)
and the 6.5.9 work landed. Same shape: four parallel read-only review
passes (`src/proxy/`+`src/wayland/`; `src/sandbox/`+`src/profile/`;
the rest of `src/`; tests, scripts, CI, packaging and doc drift), each
told to skip the morning sweep's fixed items. Findings marked **✔**
were re-checked against the code by hand after the review; the rest
are the reviewers' traced findings, not yet independently confirmed —
verify before fixing.

## Gates at the time of the sweep

- `cargo fmt --check`, `cargo clippy --locked --all-targets`: clean.
- `cargo test --locked -- --test-threads=1` in a container (no Wayland
  compositor, no session bus, read-only cgroupfs, no `/dev/dri`): 292 pass,
  16 fail — all environmental. But 11 of the 16 are `SANDBOX_LOCK
  poisoned` cascades from the first failure (see #22).
- `scripts/check_doc_refs.py`: 26 violations — the morning sweep's commits
  were rebased and 13 cited hashes no longer existed. **Fixed** in
  `f586077` (also two cites in `ci.yml` and `src/testutil.rs`, which the
  checker does not scan — see #26).
- 73 of 212 `unsafe` blocks carry no nearby `// SAFETY:` note; most are
  the `RunState` raw-fd closes (see #19).

## Security-relevant

1. **✔ `src/pdeathsig.rs:83`, `src/xwayland.rs:323` — the app can plant
   the shim that host Xwayland `LD_PRELOAD`s (sandbox escape).** *(fixed
   in `dccb22d` — decision #69: the shim is a build-time artifact,
   embedded bytes written never-reused into `$XDG_RUNTIME_DIR/apse/`,
   the arm-socket location class; the app's copy is bound at a
   dedicated read-only `/run/apse-shim/...` path with a Landlock
   `Read`-only grant. See `docs/security-review-2026-12-file-access.md`
   S1 for the full write-up.)*
   `ensure_shim` reuses any existing `pdeathsig-restore-<sig>.so` in the
   per-instance runtime dir `$XDG_RUNTIME_DIR/apse/<app>-<inst>/` (and in
   confined mode relabels it to `apse_shim_t`). That same host dir is
   bind-carried into the sandbox (`mounts.rs` scratch carry → step 4
   bind) and Landlock grants it `ReadWrite` (`sandbox/policy.rs:179`).
   An app writes its own `.so` there; the next `xwayland` sidecar start
   loads it into the host X server. Even without reuse, the app can swap
   the `.c` between the write and `cc`. Fix: build the satellites' shim
   in a dir the sandbox cannot reach (`$XDG_RUNTIME_DIR/apse/`, as the arm
   socket already does) and never trust an existing file; add a test that
   a planted `.so` is not used.
2. **✔ `src/sidecar.rs:54` (`validate_id`) — accepts `.` and `..`.** *(fixed
   in `6bd9ca0`; `src/sandbox/namespaces.rs`'s copy fixed too.)* The
   charset check allows them, so `app_state_dir` (`mounts.rs` ~:110)
   resolves to the apse state root (`.`) or its parent (`..`) — every
   app's private home, read-write, under one app id. `resolve_app_dir`
   likewise joins `{tier}/..`. Its doc ("the dir name carries no
   traversal") is false. Fix: reject `.`, `..`, and a leading `.`.
3. **✔ FIXED `src/sandbox/mounts.rs` — the root swap was `chroot(".")`,
   not `pivot_root` + detach.** The host root stayed mounted in A/B's
   mount namespace. In unconfined mode a nested `unshare(CLONE_NEWUSER)`
   was not blocked (the stacked seccomp filter did not trap it; only
   `apse_t` gets `user_namespace create` in the policy), giving the app
   `CAP_SYS_CHROOT` and the classic chroot escape. Landlock still held
   (inode rules), but the "unreachability is the isolation" claim
   overstated it. **Revised** in
   `docs/security-review-2026-12-file-access.md` S17: the kernel
   refuses nested userns creation to a chrooted process, so the chain
   as stated should fail; the open question is post-exec `CapEff`.
   *(fixed, proposal C: (1) `policy.rs` stacks a deny filter over
   `ptrace` + the userns-creating syscalls (`unshare`/`clone`/`clone3`
   with `CLONE_NEWUSER`), tested; (2) the swap is now `pivot_root` +
   `umount2(MNT_DETACH)` — but **split**: A does `pivot_root` only, B
   mounts the fresh procfs, then B detaches the old root. The split is
   forced by the kernel's userns procfs visibility rule
   (`mount_too_revealing`/`mnt_already_visible`, fs/namespace.c): a
   fresh procfs in a non-init userns may only be mounted while a
   *fully-visible* procfs exists in the namespace, and the old root's
   copy is the only one that satisfies the check — detaching it before
   the fresh mount makes the mount EPERM. Mounting it after the pivot
   (old root still present) and detaching after keeps both invariants:
   the app's `/proc` is the **new pid ns** view (B, PID 1 of it, mounts
   it), and the old root is gone from the mount table by the time the
   app execs. `subset=pid` was probed as an escape but hides
   `/proc/mounts`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/sys` —
   apps and `dbus-daemon` need those, so it is not viable. Verified
   live: the app's mount table shows no old-root mount
   (`pivot-old: 0`), `/proc` fully functional, nested `unshare -U`
   denied, `chroot /` denied.)*
4. **✔ `src/focus.rs:403` — `--focus` trusts the focused process's own
   argv/environ.** The ancestor walk starts at the focused pid; an app can
   re-exec as `argv[0]="apse" --app-id B --instance-id 1` with a forged
   `XDG_RUNTIME_DIR` and make `apse arm --out --focus` release (or `--in`
   arm) instance B. Fix: trust only an ancestor outside the target's pid
   namespace whose `/proc/<p>/exe` is this binary.
   *(fixed: the chain now carries a trust verdict per link — the
   focused pid's own link is never trusted, and an ancestor counts
   only when its canonicalised `/proc/<p>/exe` is the running binary
   AND it lives outside every pid namespace of the target's tree
   (the target's own ns plus all its descendants'); `argv` alone no
   longer names a pair. Tests on both the resolver and the trust
   test.)*
5. **✔ `src/proxy/audit.rs:190` — the app-controlled mime string is written
   into audit lines unescaped** (and shown raw in the broker prompt);
   spaces/newlines can forge `key=value` fields or whole records. Fix:
   escape everything outside `[!-~]` and `=`.
   *(fixed: `format_audit` percent-escapes the mime — every byte
   outside printable ASCII and `=` becomes `%XX` — so the record stays
   one line with exactly one field per key; the broker prompt and the
   consent/arm log lines render the mime through a shared
   `protocol::display_safe`. Wire values are untouched — JSON framing
   is already injection-proof there; regression tests on both sides.)*
6. **✔ `src/proxy/clipboard.rs:726` (`fd_kind`) — the `/memfd:` prefix check
   can be satisfied by a regular file named `memfd:…`** at the root of a
   mount the proxy cannot resolve. Fix: classify via `fstat`
   (`S_ISFIFO`/`S_ISSOCK`; memfd by `st_dev` against a startup probe memfd).
   *(fixed: the prefix check is kept for pipes/sockets (their targets
   carry no file semantics to spoof) but a `memfd:`-named target is
   now backed by `fstat`: every memfd lives on the kernel's anonymous
   tmpfs, so its `st_dev` equals a once-created probe memfd's (kept in
   a `OnceLock`); a regular file carries its filesystem's own device
   and is rejected — `fd_kind` fails closed with a memfd-specific
   message, `fd_class` (the measure-only path) reports nothing. The
   classification core split into `fd_kind_named`/`fd_class_named` so
   the test drives it with the synthetic `memfd:`-shaped target on a
   real regular file. Test: `fd_kind_rejects_a_file_named_memfd`.)*
7. **✔ Minor, unranked (sandbox reviewer):** the supervisor never calls
   nono's `notif_id_valid` after reading target memory (TOCTOU on
   pathname `AF_UNIX` mediation, which Landlock does not back for
   `connect`); `recv_fd` lacks `MSG_CMSG_CLOEXEC`.
   *(fixed: `verdict_valid` (nono's `notif_id_valid`) runs before
   every verdict that was built from `/proc/<pid>/mem` reads — the
   open path, the connect/bind sockaddr, the send destinations; a
   dropped notification is skipped silently, a failed check fails
   closed with EPERM. The residual TOCTOU window is inherent to
   user-notify without fd injection — the Landlock floor holds
   regardless; documented at the helper. `recv_fd` now passes
   `MSG_CMSG_CLOEXEC`, so the listener fd cannot leak across an
   exec.)*

## Correctness

8. **✔ `src/sandbox/supervise.rs:411` — one failed `recv_notif` ends
   supervision for the rest of the run.** Any error breaks the loop and
   drops S's last listener copy, after which every trapped syscall gets
   `ENOSYS`. `SECCOMP_IOCTL_NOTIF_RECV` returns `ENOENT` when the trapped
   thread is interrupted between `poll` and `recv` — routine in
   signal-heavy apps. The comment ("never becomes readable again") is
   wrong. Fix: `continue` on `ENOENT`/`EINTR`; stop only on `POLLHUP`
   without `POLLIN` or other errors. *(verified NOT fixed — the code
   still `break`s on any `recv_notif` error with the wrong comment;
   fixed now: the error arm `continue`s on `ENOENT`/`EINTR`/
   "Interrupted" (matched on the `NonoError` string, which is all
   `recv_notif`'s `SandboxInit` carries — the errno is not otherwise
   exposed) and only a genuinely broken listener ends the loop; the
   comment now states the truth.)*
9. **✔ `src/proxy/mod.rs:1652-1690` — late arm replies desync the arm
   socket.** While a relay sits in `broker.ask` (up to 30 s), an `apse arm
   --out` poke times out after 2 s (`released:false`), but the relay still
   releases later — possibly a *newer* hold — and its late reply stays in
   `release_write`, read as the next request's answer. Fix: drain before
   each poke, or tag pokes with a sequence byte the relay echoes. Also
   (✔, latent): the second `recv` writes into `frame[..2 - got]` rather
   than `frame[got..]`, overwriting the first byte on a split read — today
   the relay sends both bytes in one `send`. *(fixed — both halves:
   `handle_arm_request` drains any reply a previous request's relay
   left behind (best-effort, nonblocking) before poking, so a late
   reply from a relay that timed out in `broker.ask` can never be
   read as the next request's answer; and the reply read now targets
   `frame[got..]`, the unfilled tail, so a split read cannot
   overwrite the first byte.)*
10. **✔ `src/proxy/mod.rs:1127` — a selection clear does not cancel a held
    write**: `set(A)` held → `set(NULL)` → arm releases A anyway,
    contradicting "a new copy replaces the pending one".
    *(fixed: the `Clear` arm of `observe_selection_write` takes the
    gate slot, clears the identity-guarded release-map entry, and
    audits `gate=expired` before the normal `clear` record; the method
    moved to a `RelayContext`-taking form so the tests drive the real
    message path — `relay_clear_cancels_a_held_write` +
    `relay_clear_leaves_the_other_selections_hold_alone`.)*
11. **✔ `src/proxy/copy_out_gate.rs:170` — release replays the held
    `set_selection` without re-checking the `wl_data_device`** still
    exists with that id; a released/reused device gets the compositor to
    kill the app. *(fixed: `HeldWrite` now carries the `device_id` the
    write was sent on; `release_held` re-checks it against the
    connection's `ObjectTables` (new `object_state`) before forwarding
    and expires the hold — audited `gate=expired`, release-map entry
    dropped — when the device is gone or client-destroyed; symmetrically
    a client destructor request on the device (`release` for
    `wl_data_device`, `destroy` for `zwp_primary_selection_device_v1`)
    expires the hold via the new `CopyOutGate::expire_device`, same
    id-reuse caveat as `expire_source` — worst case drops a pending
    copy. Tests: `release_held_rechecks_the_device_object` +
    `destroy_of_the_device_object_expires_the_hold` + the two
    `gate_expire_device_*` gate tests.)*
12. **✔ `src/proxy/mod.rs:1848,1858` — any non-`WouldBlock` `accept` error
    ends the whole proxy**, and fds received but never consumed pile up in
    `down_fds` without bound, so a client can drive it into `EMFILE`. Fix:
    log-and-continue on `EMFILE`/`ENFILE`/`ECONNABORTED`/`EINTR`; cap
    queued fds per relay and fail that relay closed. *(fixed — both
    halves: a new `accept_is_transient` classification (`WouldBlock`/
    `Interrupted`/`ConnectionAborted` kinds, plus raw `EAGAIN`/`EMFILE`/
    `ENFILE`; on this toolchain `ErrorKind::TooManyOpenFiles` is
    unstable, so the errno is matched raw) makes both accept arms
    log-and-continue instead of returning; and `pump` now checks the
    per-direction fd queue against `MAX_QUEUED_FDS` (256) *before* the
    `recvmsg`, failing that relay closed with a protocol error — the
    fds drop with the relay. Tests: `accept_transient_classification` +
    `pump_caps_the_queued_fds`.)*
13. **✔ `src/proxy/mod.rs:1442` (`intercept_registry`) — a `bind` racing a
    `global_remove` gets a fatal injected error**; libwayland makes this
    harmless. Fix: keep a removed-but-shown set and forward those binds.
    *(fixed: `GlobalInterceptor` gained a `removed_but_shown` set — a
    `global_remove` of a *shown* global moves its id there instead of
    dropping it entirely, and a `bind` of such an id is forwarded (the
    compositor rejects it harmlessly) rather than answered with a fatal
    injected `wl_display.error`. Test:
    `bind_racing_a_global_remove_is_forwarded`, driven through the real
    `RelayContext::intercept` path.)*
14. **`src/broker.rs:925,947` — every `notify-send` child is dropped
    unwaited**, a zombie per prompt/notice for the session. And the
    copy-out notice is worded as "placed data on your clipboard" even for
    a *held* write, never mentioning `apse arm --out`. *(fixed — both
    halves: a shared `notify` helper spawns `notify-send` and reaps it on
    a detached thread (`Child` is `Send`; `notify-send` exits in ~8 ms,
    so the thread is short-lived; a missing binary just loses the
    notice), so no zombie accumulates over the broker's long life; and
    the copy-out body no longer claims the data is "placed" — it says the
    app "copied" it and names the release mechanism, `apse arm --out`,
    since the wire note carries no held/released flag. Test
    `copy_out_notice_is_accurate_for_a_held_write`.)*
15. **`src/sandbox/keyringd.rs:848-947` — daemon stdout/stderr go to
    `/dev/null` before exec**, so the `stderr_fd`/`stdout_fd` spec values
    are no-ops and an exec failure shows only as "exited (126)".
    **FIXED (second half)** — `reap_by_pid` mapped a `waitpid` error (and
    an unexpected status) to exit code 0 (`Restart=on-failure` never
    fires), and the `Pid(-1)` "reaped" sentinel would make a later
    `terminate_pid` `kill(-1, …)`, signalling every process the caller can.
    `DaemonChild.pid` is now `Option<Pid>`; `reap` returns `Option<i32>`
    (`None` on error, clears the handle) and `terminate_pid` no-ops on a
    reaped handle (0a380f3). **FIXED (first half)** — the ctty-detach
    `/dev/null` fill moved out of `daemon_child_pre_exec` into
    `DaemonChild::spawn`, applied *after* the spec's `stdout_fd`/
    `stderr_fd` dup2s and gated on the slot being unset, so the spec
    values are no longer clobbered and a child's exec-failure `eprintln!`
    reaches the real stderr instead of `/dev/null`. Regression test
    `spawn_applies_the_spec_stdio_fds_before_the_devnull_detach`.
16. **`src/ps.rs:196,256` — `apse ps` only probes the instance dir's
    direct children**, missing the `x/` and `bus/` sockets (such instances
    show `stale`; the module doc says `other`), and one `EACCES` aborts
    the whole listing despite the documented per-row degradation.
    **FIXED** — `probe_instance`'s scan moved into a `Scan` helper that
    recurses one level into subdirs (so an instance whose only listener
    is a sidecar's `x/` socket reports `other`, not `stale`), and a
    `read_dir` failure now degrades the row (`probe_failed`) instead of
    returning `Err` that aborted the whole listing. Regression tests
    `sidecar_socket_in_a_subdir_reports_other` and
    `unreadable_dir_degrades_the_row_not_the_listing`. Note: the bus
    sidecar's socket is a direct child (`bus.sock`), already probed;
    the subdir gap was the `x/` one.
17. **`src/xwayland.rs:641-686`, `src/dbus_proxy.rs:251` — startup
    readiness reads have no deadline while `SIGTERM` is blocked**; a child
    that hangs before its handshake makes the sidecar deaf to
    `systemctl stop`. Fix: poll `[readiness fd, sigfd]` with a deadline.
    **FIXED** — new shared gate `fds::poll_readable_until_stop` polls
    `[readiness fd, sigfd]` with the remaining time as the poll
    timeout (a `None` timeout would block forever on a fd that never
    becomes readable), bounded by a 30 s deadline, and drains the
    signalfd record before returning (a pending stop signal would be
    delivered the moment the caller's mask changes). Both sidecars'
    readiness reads now go through it: `xwayland`'s `read_to_eof` and
    `dbus-proxy`'s sync byte (the side end made `O_NONBLOCK` for the
    poll/read dance). Regression tests `readiness_gate_*` in
    `src/fds.rs` (readable → Ok; timeout → Err + mask restored;
    stop signal → Err + record drained, mask left in place).
18. **`src/sandbox/mod.rs:923-931` — S's early returns** (`waitpid_retry`
    error, unexpected status) skip stopping the supervisor/forwarder
    threads and the scratch/cgroup/runtime-dir teardown.
    **FIXED (threads)** — the reap result is now bound first and the
    supervisor/forwarder `stop`+`join` run on *every* path, before the
    status is matched; a failed reap or unexpected status returns only
    after both threads are joined (the kill guard still sweeps the app
    lineage on the error path). The filesystem teardown (scratch/
    cgroup/runtime-dir) is deliberately left on the success path only:
    an error reap means the child's state is unknown, and the scratch
    dir is per-instance and reused by the next run.

## Cleanup

19. **`src/sandbox/mod.rs` `RunState` raw fds** — every branch was traced:
    no double close; the only leak is a failed first `fork`, which also
    leaves the tagged socket and runtime dir. Making the fields `OwnedFd`
    (fork copies the fd table, so a drop closes only that process's copy —
    `supervise::leak`'s rationale is a misconception) removes ~17 bare
    `unsafe` closes and the SAFETY-note gap in one change.
    *(fixed — the six channel fds are `OwnedFd`s now; the branches
    destructure-and-drop the ends they do not keep, `supervise::leak`
    is gone, and A's `ss` close is the one remaining explicit
    `close(2)` — a borrow, because a move would partially-move
    `state` and block the `b_branch(state)` move.)*
20. **Duplication:** `xwayland::run`'s supervision loop is an untested
    copy of `dbus_proxy`'s `supervise_fds`/`LoopOutcome` (move to
    `sidecar.rs`); `keyring::relabel_to` re-implements
    `pdeathsig::current_label`/`set_label`, and the `attr/current`
    user-split is written three times (move to `mcs.rs`);
    `supervise::create_pipe` duplicates `fds::create_pipe`; `wait_until`,
    `CaptureSink`, `SourceState`, `OfferState` are duplicated across
    `tests/chain_sandboxed.rs` and `tests/proxy_integration.rs`
    (→ `tests/common/`).
    *(fixed this round, except the two fake-compositor state structs:
    the supervision loop moved to `sidecar::supervise_fds`/
    `LoopOutcome` (the Xwayland satellite now runs the *tested*
    shared loop — its own copy is gone); the SELinux label helpers
    (`path_label`/`set_path_label`/`relabel_path_best_effort`) moved
    to `mcs.rs` and `keyring::relabel_to`, `mounts::relabel_to`,
    `pdeathsig::current_label`/`set_label` all delegate to them;
    `supervise::create_pipe` delegates to `fds::create_pipe`;
    `wait_until`/`CaptureSink` moved to `tests/common/` (with #24).
    `SourceState`/`OfferState` stay duplicated — the two fakes'
    per-resource state genuinely differs (the chain fake tracks a
    global current source, the proxy fake a per-client offer), so a
    shared struct would be a false abstraction.)*
21. **`src/cli.rs:162` — `arm` validation** accepts `--focus --app-id foo`
    (half pair silently ignored); `--out` silently ignores `--mime` and
    `--ttl-millis`; messages say `--app/--instance` (`cli.rs:164`,
    `main.rs:675`, `focus.rs:154,224,434`). Use clap
    `conflicts_with`/`requires`. *(fixed in `6547fa3`.)*

## Tests, CI, packaging

22. **`SANDBOX_LOCK` poisoning cascades** (`src/testutil.rs:30` users):
    one failing fork test turns every later one into "SANDBOX_LOCK
    poisoned", hiding the real cause. Recover with `e.into_inner()`.
    *(fixed in `033be81`.)*
23. **✔ `tests/phase0_interface_tables.rs:22-89` cannot fail** — every
    `check(name, &X)` compares a static with itself; nothing tests
    `proxy::interfaces::lookup`. `docs/repo-layout.md:263-264` overstates
    it. Fix: assert `lookup(name)` against the protocol XMLs.
    *(fixed in `ce51bf5` — `a1_interfaces_rs_matches_the_vendor_xmls`.)*
24. **Fixed-sleep synchronisation** — `tests/proxy_integration.rs`
    :1500,1539,2042,2191,2879,4309,4346 and `tests/chain_sandboxed.rs:812`
    wait 700–800 ms for probe records that need ≥500 ms
    (`PROBE_STABLE`×`PROBE_TICK`), then assert exact audit order. Use
    `wait_until` on the capture sink. *(Re-verified 2026-12-20: the
    cites had moved — the 800 ms probe-settle sleeps were
    `tests/proxy_integration.rs:2042`/`:2191` +
    `tests/chain_sandboxed.rs:812` (the 500 ms one at :1987 is a
    negative wait — "give a wrong follow-up a chance to show up" —
    which `wait_until` can't replace; the old :1500/:1539/:2879/
    :4309/:4346 cites were already gone).)*
    *(fixed this round: the two gate-relay 800 ms sleeps became
    `wait_for_lines` (wait for the last audit record — the actual
    settle condition); `chain_sandboxed`'s `pump_read` settle window
    became a memfd-size-stable wait; the source audit assertion waits
    for its third record. The shared `wait_until`/`CaptureSink` moved
    to `tests/common/` (the #20 test-helper duplication, done here
    because the helpers are what the fix needs).)*
25. **Tests that skip or miss their branch:** the Vulkan test still skips
    on `render`-group membership (`tests/sandbox_integration.rs:1290`;
    obsolete since `bb4cab6`, same stale claim at `src/sandbox/mod.rs:253`);
    the arm "EOF branch" test (`tests/proxy_integration.rs:4940`) drops
    the peer *before* the poke, so it hits `EPIPE`, not EOF (and the
    poke/reply sends lack `MSG_NOSIGNAL`); `examples/apps/*.toml` are
    never parsed by a test despite `deny_unknown_fields` *(fixed in
    `57c9470`)*; the forked
    helpers in `userns.rs:350` (waits before draining → hangs past 64 KiB)
    and `policy.rs:625-650` (panics unwind into a copy of libtest; child
    never reaped). *(The Vulkan-skip and example-profile bits fixed in
    `4c1c351`/`57c9470`; the arm-EOF and forked-helper bits remain.)*
    *(Re-verified 2026-12-20: the forked-helper bits are unchanged —
    `userns.rs` still waits before draining; `policy.rs`'s fork test
    (`deny_filter_blocks_ptrace_and_userns_in_a_child`) still reaps
    nothing and unwinds panics into the copy. The arm-EOF half has
    MOVED: `c08f1f6` rewrote the test and `630b95e` fixed the underlying
    spin — the poke and reply sends are `DONTWAIT`+`NOSIGNAL` (no
    `MSG_NOSIGNAL` gap), the reply read breaks on EOF (no spin), and
    the test now drives the real entry point (`event_loop` + arm
    listener) and asserts no-ack + <1 s. But it still misses its stated
    branch: it drops the relay's end *before* the poke, so the poke
    itself is rejected (`ConnectionAborted`, logged as "the holding
    relay's release end rejected the poke") — it never exercises the
    EOF-on-reply-read path it documents. The nit now is the test's
    coverage claim, not the handler's spin.)*
    *(Fixed this round: the test now waits for the poke to arrive on
    the relay's end *before* closing it, so the poke succeeds and the
    reply read genuinely sees EOF — the documented branch, end to end.
    It asserts a decodable `released: false` ack (no selection) and
    <1 s, proving the EOF branch ran rather than the poke being
    rejected. The earlier note's claim that the poke/reply sends carry
    `MSG_NOSIGNAL` was inaccurate: they are `DONTWAIT`-only
    (`mod.rs:1787`, `mod.rs:811`); the `NOSIGNAL` at `mod.rs:164` is the
    unrelated held-payload `send`. Harmless here — the peer is a local
    socketpair and a single 1-byte poke can't fill its buffer — so no
    code change, just the doc corrected.)*
    *(The forked-helper bits fixed this round: `run_in_child` now
    drains both pipes in a thread *concurrently* with the `waitpid`
    (the old wait-then-drain deadlocked past the ~64 KiB pipe
    buffer); `policy.rs`'s fork test reaps its child (`waitpid` +
    an exit-status assert) and reports setup failures through the
    pipe instead of asserting in the child (a panic there unwound
    into a copy of libtest). The arm-EOF half remains.)*
26. **CI and gates:** `release.yml` publishes on a tag without tests or
    clippy *(fixed in `93e6615` — CI triggers on tags and a
    release-gate job calls release.yml after the checks pass)*; nothing
    makes a local `cargo test` single-threaded (add
    `[env] RUST_TEST_THREADS = "1"` in `.cargo/config.toml`) *(fixed in
    `785cfae`)*;
    `check_doc_refs.py` scans only `*.md`, so hash cites in `.yml`/`.rs`
    go unchecked *(fixed in `93e6615` — the hash check now covers the
    code/workflow files)*. *(The MSRV-in-CI nit fixed in `ad8d686`.)*
27. **`scripts/diag_gpu_ioctl.sh:56-57`** — the (now correctly numbered)
    `AMDGPU_INFO` probe passes a zeroed struct, which the driver likely
    rejects with `EINVAL` (unverified against kernel source): a healthy
    sandbox would print `FAIL`.
    *(fixed — confirmed against `/usr/include/drm/amdgpu_drm.h`: a
    zeroed `query` is `AMDGPU_INFO_ACCEL_WORKING`, whose u32 return the
    kernel writes to `return_pointer` = address 0 → `EFAULT`. The probe
    now sends a real query (`AMDGPU_INFO_MEMORY`, 0x19) with a ctypes
    buffer as `return_pointer` and parses the six u64s back.)*
28. **`systemd/user/apse-broker.service`** — `NotifyAccess=main` without
    `Type=notify`, so the broker's `READY=1` is ignored. *(fixed in
    `506cd0c`.)*

## Nits (comments that contradict code) — *(fixed in `adb2bd1` and
`1d61bb9`, except the duplicated-doc-comment bullet; the keyringd
teardown-sleep bullet fixed this round — see below)*

- "fall through to the pidfd branch" where the code `continue`s:
  `dbus_proxy.rs` ~:334, `xwayland.rs` ~:479, `keyringd.rs:682`.
- `keyringd.rs:737` (`Ok(None)` now means EAGAIN/EINTR, not "closed");
  `:742` SAFETY note calls a `MaybeUninit` "fully-initialised".
- `dbus_proxy.rs:196`, `xwayland.rs:353` `pre_exec` SAFETY notes claim
  "only dup2/fcntl"; the closure also allocates and writes — sound only
  because the sidecars are single-threaded at spawn; say so.
- `broker.rs:616` ("single-threaded loop"; it runs per-connection threads);
  `proxy/mod.rs:130` ("`nix` here"; it is rustix); `proxy/mod.rs:1616`
  (`expect("checked by the caller")` — the caller does not check);
  `copy_out_gate.rs:8-9` (reads `release_write`, not `signal`);
  `wayland/context.rs:75` vs proxy mode's `drop(tagged)`;
  `proxy/signals.rs:287` (SIGUSR1's default is terminate);
  `proxy/broker.rs` timeout message lacks a unit and other errors print
  only the `ErrorKind`.
- `rust-toolchain.toml:10` (only `release.yml` checks the MSRV floor);
  `ci.yml:75-77` (actionlint config declares `ubuntu-26.04`).
- ~~`docs/repo-layout.md` lacks `tests/chain_sandboxed.rs`,
  `scripts/diag_vulkan.sh`, `scripts/diag_gpu_ioctl.sh`.~~ *(stale —
  all three are now documented: `chain_sandboxed.rs` at
  `docs/repo-layout.md:294`, the diag scripts at `:319`.)*
- `protocol::read_line` has no length cap (trusted local peers; low risk)
  *(fixed in `1d61bb9` — a 64 KiB `MAX_LINE`, `InvalidData` past it.)*
- ~~`keyringd.rs:972-979` teardown always sleeps 2 s per child (~4 s);
  wait on the pidfd instead.~~ *(fixed — `terminate_pid` now polls the
  child's pidfd (bounded by the 2 s grace) when the caller has one;
  the `wait_without_signals` fallback keeps the plain sleep.)*
- ~~`tests/proxy_integration.rs:4909-4926` — the arm-EOF test's doc
  comment is duplicated verbatim (two copies of the same `///` block,
  introduced by `c08f1f6`).~~ *(Fixed this round: the arm-EOF rewrite
  collapsed the two `///` copies into one.)*

## Suggested triage order

1. ~~#1 (shim plant — an escape)~~ *(fixed — `dccb22d`, decision #69)*,
   #2 (`..` app id), #8 (supervisor stops).
2. ~~#3 (`pivot_root` or deny `CLONE_NEWUSER`)~~ *(done — proposal C)*,
   #4 (`--focus` trust), #5/#6 (audit escaping, memfd classification).
3. #9–#13 (copy-out gate and relay robustness), #14–#18.
4. #22–#26 (test/CI trust), then #19–#21 and the nits.

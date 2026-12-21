# LESSONS

Short, living record of hard-won lessons from working on apse, so future
sessions (human or agent) don't have to re-learn them. Each entry is a
takeaway; for full context follow the `source:` link to the relevant
post-mortem (in `docs/postmortems/`) or commit.

**Cultivate this file.** When a change teaches something durable, add one line.
Keep entries to a few sentences; if one grows long, promote it to a post-mortem
under `docs/postmortems/` and link here. This file is a *pointer*, not the
write-up.

## Working with the code

1. **For "first/last N" logic, test the multi-element path, not just the
   one-element path.** `VecDeque::split_off(n)` keeps `0..n` and *returns*
   `n..len`; to consume the first N in arrival order the primitive is
   `drain(0..take)`. The fd-misrouting bug was invisible in single-fd tests
   where `take == len` made the wrong call accidentally correct.
   — *`docs/postmortems/fd-swap-fix-plan.md` §1, §5; commit `03613f6`.*

2. **In a security-sensitive path, name the category of the bug before
   fixing or reporting it.** The fd mispairing sat in the clipboard path but
   was a *data-integrity* bug, not a *security* regression: the gate's
   forward/drop decision keys on the object id + origin, never on the fd
   itself. — *post-mortem §4.*

3. **Read the load-bearing lines at the actual line numbers before trusting
   a handoff doc.** The confidence in the fix came from reading the real
   `split_off` call and the `wire::parse_message` `pop_front` contract, not
   from the document alone. — *post-mortem §2, §9.*

10. **Anchor a rate-limit window on the last *emitted* event, not on every
    suppressed one.** If every event reset the window, a continuous stream
    would suppress itself forever; anchoring on the emission gives one event
    per window. The copy-out rate limit does this; the audit log keeps the
    suppressed ones on record.
    — *commit `f80a12d` (the Phase 6 follow-up).*

11. **A daemon with a long-lived control channel plus many short-lived
    clients: run the control channel in the main thread and the client work
    on spawned threads — never the reverse.** The old design parked the main
    loop in the 30-second consent wait, making a second pending prompt
    structurally impossible. Fix: main owns the decision socket on `poll(2)`;
    each connection parks on a per-prompt condvar; decision and queue removal
    stay under one lock. — *commits `4350f92`, `5222ad9`.*

## Writing tests

4. **Write the test, watch it fail, then fix (red → green).** Confirm the
   test fails on the current buggy code with the *exact* expected symptom,
   then apply the fix and confirm it passes. — *post-mortem §6–7.*

5. **Prove batching is structural, not a race, before calling a test
   "deterministic".** Here `blocking_dispatch` drains all pending events
   before flushing, so two requests in one dispatch pass always coalesce
   into one `sendmsg`. — *post-mortem §3.*

6. **Reuse the existing harness; don't reinvent the scaffolding.** The
   regression test reused the clipboard harness, adding only a second data
   offer plus two back-to-back `receive` calls. — *post-mortem §6.*

## Toolchain and scope

7. **Establish the toolchain baseline before blaming your own diff.** The 44
   `cargo fmt --check` hunks were *pre-existing* rustfmt 1.10.0 drift.
   Determine the baseline (which files, which tool version) before
   attributing a gate failure to your edits.

8. **Keep the diff to the defect.** The fix touched exactly `forward()` in
   `src/proxy/mod.rs` and the new test. Related defects found in the same
   review get their own `TASKS.md` entry and commit.

## Gotchas

9. **Wayland macros live at `impl` level, not inside `fn event`.** Placing
   `event_created_child!` inside `fn event` produces a confusing *runtime*
   panic deep in `wayland-client`'s event queue. The macro must be a sibling
   of `fn event`, inside the `impl`. — *`tests/proxy_integration.rs` (Srv4).*

12. **In a mode-based binary, global clap `required*` attributes break the
    modes that don't need the argument.** `--listen` had
    `required_unless_present = "socket_activation"`, so the `--decide`
    one-shot demanded a fake listen path. Keep such arguments optional at
    parse time; enforce in `validate()` for the specific modes that bind.
    — *commit `8658067`.*

13. **Don't re-exec a socket-activated process to "reload" it.** The
    activated fd may carry `FD_CLOEXEC` (`execve` closes it), and where the
    security context is stamped *on* that fd the compositor may refuse to
    re-stamp it. The SIGHUP rebuild branches: `--listen` re-execs in place;
    socket-activated exits cleanly for a systemd restart. — *commits
    `489ddb2`, `d8e316a`.*

14. **`CString::new` and `CString::from_vec_with_nul` have opposite
    conventions about the trailing NUL.** `new` treats a trailing NUL as an
    *interior* NUL and rejects it; `from_vec_with_nul` requires the last
    byte to already be NUL and never appends one. To convert NUL-free bytes,
    append the NUL first, then call `from_vec_with_nul`.
    — *`src/proxy/signals.rs` (`osstring_bytes_to_cstring`).*

15. **A forked child must inherit no live OS threads — from any runtime,
    global *or* local.** (a) `zbus::blocking` (v5) drives futures on a
    process-global `tokio` runtime in a `static OnceLock`; in a forked child
    the `OnceLock` still reports it built while its workers are gone, so
    `block_on` hangs silently. (b) Even a fresh **local** multi-thread
    runtime is unsafe: dropping it does not join its workers, so they linger
    across the fork and `std`'s global `thread_info` mutex is left owned by
    a vanished thread — the first thread the child creates deadlocks on it.
    Fix: drive the *async* API on a **current-thread** runtime.
    — *the clipboard-branch merge (Phase 7); `src/systemd.rs`
    (`with_local_runtime`), `src/sandbox/mod.rs` §5.4.*

16. **Env-mutating tests must run single-threaded; a lock only against other
    `setenv` callers is not enough.** `std::env::set_var`/`remove_var` are C
    `setenv`/`unsetenv` and are UB when *any* other thread reads the
    environment concurrently — not just another `with_env`, but plain
    readers like `temp_dir`, xdg, and clap `getenv`. Fix:
    `cargo test -- --test-threads=1` (wired into CI).

17. **A queue filled by concurrent threads is ordered by a sequence stamped
    at the sequential entry point, never by lock order.** The broker's
    prompts were registered by per-connection threads, so *which* thread
    grabbed the lock first decided the order — and the integration test
    flaked. Fixed by stamping each connection with a monotonic sequence in
    the `poll(2)` accept loop and ordering by `(seq, id)`.

18. **When a spawner passes an fd to a child, the argv is half the contract
    — and its absence fails silently.** Phase 7.2's socketpair rewrite
    handed `xdg-dbus-proxy` its lifetime fd on fd 3 but dropped the
    *`--fd=3` flag*: the proxy never wrote its sync byte, so the sidecar
    parked forever. Related (GLib 2.90): `g_io_add_watch(G_IO_ERR|G_IO_HUP)`
    is polled with *zero* requested events (GLib masks those bits out); the
    fd must be **non**-CLOEXEC to survive `execve`.

19. **The `-listenfd` contract: the *spawner* must `listen(2)` before the
    handoff.** Xwayland's `-listenfd` path (libXtrans `SocketReopen`) adopts
    the fd *as-is* and never calls `listen`. Hand over an unlistened socket
    and `accept(2)` fails `EINVAL` on every readiness wake: an infinite
    flood at 100% CPU. sway's own spawn is the model.

20. **The kernel clears `PR_SET_PDEATHSIG` on any exec that changes the
    process's *security credentials* — not just setuid, and not just
    `AT_SECURE`.** On this (SELinux-enforcing) machine `Xwayland` execs into
    `xserver_t`; `security_bprm_committing_creds` clears the death signal
    while `AT_SECURE` stays *unset* (so `LD_PRELOAD` still works). Fix: a
    3-line `LD_PRELOAD` shim whose constructor re-sets
    `PR_SET_PDEATHSIG(SIGTERM)` after the transition. Xwayland's `-once` is
    *XDMCP-session* semantics (a no-op for non-XDMCP rootless). — *the
    Phase 7.3 verification; `src/pdeathsig.rs` (`ensure_shim`), decision #37.*

21. **checkpolicy 3.11 (Fedora 45): module compilation is `checkmodule`, not
    `checkpolicy`.** A module `.te` must start with `module <name> <ver>;`
    and carry a `require { … }` block; the policy version tops out at 24;
    base *type attributes* referenced in rules are re-declared in the module
    and merge by name at load. — *the phase 8.2 module; `selinux/`.*

22. **Build a capability set against paths that exist *where the set is
    built*.** S builds the supervisor's `CapabilitySet` against the
    *in-sandbox* instance-dir path, but nono's `allow_path` validates
    existence at build time — that path exists on the host only when the
    session XDG *is* `/run/user/<uid>`. With a divergent XDG the build
    fails, the supervisor disables itself *silently*, and every trapped
    syscall dies `ENOSYS`. — *`tests/sandbox_integration.rs`
    (`session_xdg`), decision #28.*

23. **Podman is two SELinux domains, and they map onto apse's two sides.**
    `crun` is `container_runtime_t`; the in-container payload is
    `container_t` (reached by *setexecfilecon* — no file `type_transition`
    into `container_t` exists). The permissive probe ran apse in both: zero
    genuine denials. The rebuilt rootfs gets `container_file_t` for free
    (the fresh `seclabel` tmpfs inherits the mounting process' exec label);
    the in-sandbox EACCESes on socket `bind` and cgroup writes are nono's
    (landlock/seccomp), not SELinux. — *the container-selinux probe
    (permissive); PLAN.md 8.2, `selinux/`.*

24. **`semodule -i file.cil` *is* a valid install path — the CIL reader
    lives in libsepol, not in the checkpolicy CLI.** A test `.cil`
    installed, committed, and its rules appeared in the live policy. The
    checkpolicy binary has no CIL input mode in this build. Gotchas:
    `mounton` is checked on *file* objects for bind-mounts; on Fedora 45
    the user session bus is dbus-broker as `unconfined_dbusd_t` with
    `/run/user/<uid>/bus` labeled `session_dbusd_tmp_t`. — *the CIL
    verification + module rework; `selinux/`.*

25. **The 3.11 module store is CIL-based, so the CIL reader is the
    universal install gatekeeper — and it validates against the *live*
    policy.** Every `semodule -i` converts to CIL at commit time. The
    reader: has **no** `(module …)` header (that is a checkpolicy *output*
    convention); validates **every** (class, permission) pair against the
    live policy's class table (permissions that *compile* under checkmodule
    can fail at install); the `.pp`→CIL writer serializes an *unresolved*
    `gen_context(…)` filecon verbatim → "Bad filecon declaration". Fix:
    embed `(filecon …)` in the module CIL. (The CIL lexer accepts `;`
    line comments — an earlier version of this entry claimed it had no
    comment rule; wrong, `selinux/apse.cil` is built on them.) — *the
    CIL install debug; `selinux/`.*

26. **`/proc/self/attr/exec` is consumed by the next exec, so a "preserve
    state across re-exec" helper must not clobber a pending write.** The MCS
    self-narrowing writes the exec context and then re-execs through a
    shared helper whose range-preservation write would silently overwrite
    the just-written target context. Fix: read the exec attribute first and
    skip when an explicit context is already pending
    (`mcs::preserve_range`). Setting the exec context to the *same type*
    still needs `dyntransition` on the (type, type) pair. New *objects* take
    the parent's low level (`s0`) via `default_range … target low` (see
    #29). — *the MCS wiring; `src/mcs.rs`.*

27. **`checkmodule -C` (3.11) writes `typetransition` with the raw `.te`
    class — and the kernel's bprm lookup consumes only `process`.** The
    classic pipeline turns `type_transition src filetype:file target` into
    *both* a file-class and a process-class entry; `checkmodule -C` writes
    only the literal class, so its `(typetransition … file …)` compiled and
    installed fine but never fired — no AVC, no error. Fix: hand-written CIL
    `(typetransition src type process target)`. — *the transition-not-firing
    debug; `selinux/apse.cil`.*

28. **A process context is *valid* only when its role is associated with
    its type — and `setprocattr` enforces that with a silent `EINVAL`.** A
    new module type gets only `(roletype object_r TYPE)`; a shell-spawned
    process inherits `unconfined_r`, so `unconfined_u:unconfined_r:apse_t`
    was invalid. Fix: `(roletype unconfined_r apse_t)` / `(… apse_app_t)`.
    Adding the types to `mcs_constrained_type` makes MCS categories *bind*
    (process-level only; files/dirs are all `s0`, see #29). Oracle:
    `runcon user:role:type:level /bin/true`. — *the MCS no-narrowing debug;
    `selinux/apse.cil`, `src/mcs.rs`.*

29. **New objects take the *parent's* low level, not the creator's range —
    so under an `s0` parent, files/dirs/sockets are always `s0`, and there
    is *no* cross-instance object isolation via MCS.** The live policy sets
    `default_range dir/file/sock_file target low`; in `mls_compute_sid` the
    transition path copies the **parent directory's** low level. Only
    classes with *no* `default_range` (process, `unix_stream_socket`) get
    the creator's **full** range. The MCS layer isolates the **process**
    level only; object separation comes from namespaces + landlock. A record
    that fails an MLS *constrain* carries `mls=1`. — *the default_range
    investigation; `src/mcs.rs`, `selinux/README.md`, kernel
    `security/selinux/ss/mls.c`.*

30. **The kernel NUL-terminates the selinuxfs attr strings, and `str::trim`
    will not strip that.** `read_to_string` returns
    `user:role:type:range\0`; the parsed range came back as `s0\0`, the
    loop guard never matched, and apse re-execed ~260k times. Fix: truncate
    at the first NUL (`mcs::parse_label`). Second trap:
    `mls_sid_to_context` *collapses a low==high range to a single level*, so
    a narrowed `s0-s0:cN` reads back as `s0:cN` — the guard's target must
    use that form. — *the 260k-execve incident; `src/mcs.rs`.*

31. **`std::fs::write` on `/proc/self/attr/exec` carries `O_CREAT`, and on a
    fresh in-sandbox procfs that first open runs a `may_o_create` probe that
    SELinux answers with an `add_name` denial on the `attr/` directory.**
    Non-fatal (the kernel clears `O_CREAT` and re-resolves), but it logs a
    denial every run, and granting the full chain does *not* fix it (the
    open then proceeds to `i_op->create`, which the procfs attr dir has no
    handler for → `-EACCES`). Fix: `OpenOptions::write(true).truncate(true)`
    (no `O_CREAT`). — *the attr/exec O_CREAT probe; `src/mcs.rs`,
    `selinux/apse.cil`.*

32. **A confined app that runs shell *pipelines* needs a *self*-`fifo_file`
    rule — intra-app pipes carry the creator's type.** `sh -c 'a | b'`
    creates a fifo labeled `apse_app_t`, so the pipeline's operations are
    all `apse_app_t → apse_app_t fifo_file` checks. Granting only the
    *external* pipe rule left every intra-app pipeline `EACCES`-denied.
    — *the intra-app pipe gap; `selinux/apse.cil`.*

33. **`signull` (kill 0) is a process permission this kernel's base policy
    does *not* mlsconstrain — and a module CIL can't add one.** The base
    mlsconstrain constrains `ptrace`/`signal`/`sigkill`/`sigstop`/
    `transition`/`dyntransition` but **not** `signull`, so any `cN` apse
    subject may kill -0 any apse process. It can't be fixed in the module
    (libsepol rejects `mlsconstrain` in a module CIL). The grant is needed
    for `terminate_app`'s kill -0 liveness probe; the cost is that the probe
    is not category-scoped. — *the signull investigation;
    `selinux/apse.cil`, `src/sandbox/mod.rs` (`terminate_app`).*

34. **A `stat`-based existence check conflates *absent* with *inaccessible*
    — and `Path::is_file()` is exactly that check, so a SELinux denial
    silently degrades the profile lookup.** A *denied* `getattr` or `search`
    on any ancestor makes `is_file()` return false *exactly the same way* as
    the file not existing. The fallback is **silent**: the sandbox runs with
    the *wrong effective configuration*. Defense: distinguish `NotFound`
    from every other `metadata` error, and grant the confined reader the
    full read chain. — *the profile-not-applied debug;
    `src/profile/mod.rs`, `selinux/apse.cil`.*

35. **Partial or *wrong-object* grants silently degrade — a symlink carries
    the label of the fs it sits on, and `open` is not `read` on a
    directory.** (a) The sandbox's `/dev/ptmx` is a relative symlink *on*
    the fresh tmpfs `/dev`, so it carries `tmpfs_t`, not `ptmx_t`. (b)
    Fontconfig `open()`s each font directory before `getdents`-ing it;
    `open` and `read` are *separate* `dir` permissions, so a `read`-only
    grant passes the enumeration while the `open(2)` is still denied. The
    discriminating test is always the consumer actually doing the op, not
    the absence of denials. — *the enforcing-mode pty+font debug;
    `selinux/apse.cil`, `src/sandbox/mounts.rs`.*

36. **SCM_RIGHTS receive is a *separate* MAC check against the *receiving*
    process — twice, against two different labels — and a denial drops the
    fd silently (only `MSG_CTRUNC` flags it).** The kernel's
    `security_file_receive` checks the **receiver**: first `fd:use` against
    the file object's SID (for a `memfd_create`'d file that is the
    **creator's** SID), then the permissions implied by the fd's `f_mode`
    against the **inode's label** (for an anonymous fresh-tmpfs inode,
    `tmpfs_t`). Both must pass; a failure drops the fd while the message
    *bytes* arrive intact. The grant set must cover every process the relay
    touches; `ProxySocket::recv` now checks `ReturnFlags::CTRUNC` after
    every `recvmsg`. — *the enforcing-mode relay fd debug;
    `selinux/apse.cil`, `src/proxy/mod.rs`, kernel
    `security/selinux/hooks.c`.*

37. **A reaper that must live must never die on an interrupt — and
    supervision that lives only inside a process orphans everything when
    that process dies.** (a) `EINTR` was fatal in both reapers' blocking
    `waitpid`s (they block *exactly* the three signals they forward, so
    every other signal is at default disposition and interrupts `wait4`).
    (b) The `AppKillGuard` is armed at handoff; its `Drop` reads the
    instance sub-cgroup's `cgroup.procs` and SIGKILLs what is still there.
    **Remaining boundary:** a default-terminate signal *to S itself* kills
    the guard with it (`Drop` runs only on unwinding exits, not on a
    fatal-signal death) — closed by the `PR_SET_PDEATHSIG` cascade (#42).
    — *the run-#1 orphan; `src/sandbox/mod.rs` (`waitpid_retry`,
    `AppKillGuard`), decisions #13/#14/#41.*

38. **Test tooling can outlive the session that spawned it — and leave
    *input* state behind.** (a) The ydotool daemon (root, nohup'd) survived
    a mid-sequence kill holding a key pressed; a pressed key on a wlroots
    keyboard is auto-repeated by the compositor — the user's terminal
    behaved as if [enter] were broken. The fix is to destroy the *virtual*
    device. (b) A `python3 -` test helper whose coordinator died kept its
    `while not data: data = sock.recv()` loop, which then got EOF (0 bytes)
    on every call and "retried" at 100% CPU for hours. `recv() == 0` is the
    *closed* state, not "empty, try again". — *the post-restart incident
    (2026-10-30); ydotoold, `swaymsg -t get_inputs`.*

39. **Never run a probe that unshares a PID namespace and signals by numeric
    PID from inside a live desktop session — and never one without `kill()`
    auditing.** The pdeathsig probe (2026-10-31) was run via the agent's
    `bash -c` inside the `foot` scope's cgroup; the same second the
    session's own `systemd` was SIGKILL'd, and systemd tore down the
    **entire** session until the user rebooted. (a) `unshare(CLONE_NEWPID)`
    changes only `pid_for_children`, not the caller's own namespace — the
    `kill(1)`s were **no-ops** (they targeted the host's init, un-killable
    from userspace). (b) The real hazard is that a freshly created pidns
    inside a session cgroup interacts with systemd's session machinery in a
    way you cannot safely reason about; when it misfires it takes the
    session's *manager* with it. (c) Isolate and audit before you probe: run
    pidns/signal experiments in a context you can afford to lose, and arm a
    `kill()`/`tgkill()` audit rule *beforehand*. — *the 2026-10-31
    desktop-kill; pid_namespaces(7); the pdeathsig cascade (decision #42).*

40. **On 7.2, `PR_SET_PDEATHSIG` is neither inherited nor stable across
    exec — `fork` *resets* it to 0, and `execve` clears it *unconditionally*
    on any exec that changes the process's SELinux SID.** `selinux_bprm_
    committing_creds` (`security/selinux/hooks.c:2545`, commit
    `4ac212ad4e8f`) sets `current->pdeath_signal = 0` whenever the exec
    changes the SID — a confined run does — and no permission can prevent it
    (this policy *grants* `noatsecure` on the `apse_t` → `apse_app_t`
    transition, so the `secureexec` path does not even fire). Consequences:
    (a) every cascade link must set its value *after its own fork*; (b) a
    process that execs into a different SELinux domain needs the post-exec
    `LD_PRELOAD` shim to re-arm the signal (belt and bridle are both
    load-bearing); (c) a signal the process will have *blocked* at delivery
    never fires, so a pdeathsig must be one the receiver handles (A keeps
    TERM/INT/HUP blocked, hence `SIGUSR1`). `PR_GET_PDEATHSIG` writes the
    value to the pointer in `arg2` and returns 0/`-EFAULT` (the ≤ 6.x
    convention of returning the value is gone). — *the decision-#42
    implementation; `src/pdeathsig.rs`, `src/sandbox/mod.rs`,
    `src/xwayland.rs`.*

41. **A confined consumer can `mmap(PROT_EXEC)` a file only against labels
    its policy explicitly grants `file:execute` on — and on 7.2 a `filecon`
    is dead weight for created files, so the shim `.so` gets a dedicated
    type applied with `setxattr`.** On 7.2.11 a `PROT_EXEC` mapping is
    mediated as `FILE__EXECUTE` (`file_map_prot_to_av`); no base-policy type
    grants `file:execute` to `apse_app_t`/`xserver_t` on `user_tmp_t`, so
    the shim `.so` has `apse_shim_t`. `filecon` does not label created
    inodes (`OCON_FILE` is gone), so `ensure_shim` applies the label with
    `setxattr("security.selinux")`. The relabel check ends in
    `FILESYSTEM__ASSOCIATE` whose **subject is the *new* label's SID** and
    whose target is the **mount's** SID. A failed relabel degrades silently;
    the symptom is `ld.so`'s "cannot be preloaded (failed to map segment
    from shared object)". — *the decision-#42 shim; `selinux/apse.cil`,
    `src/pdeathsig.rs` (the `ensure_shim` relabel),
    `security/selinux/hooks.c`.*

42. **A vforked (or forked) child shares the parent's cred — so a pending
    one-shot exec context is consumed by the *child's* `exec`, not the
    parent's.** `ensure_shim` compiles with `cc` vforked by the std
    `Command`; in confined mode that child would be carried by the
    `typetransition` into the *app* domain. Fix: `pin_self_exec_context`
    writes the process's *current* context into `attr/exec` before
    spawning; the child's `exec` copies the cred and consumes the pending
    SID, so `cc` lands in exactly `apse_t:s0:cN`. The parent's cred keeps
    the pending SID (the child got a *copy*), so `clear_exec_context` (an
    *empty* write zeroes it) runs after the spawn on every path.
    — *the decision-#42 shim compile; `src/pdeathsig.rs`
    (`pin_self_exec_context`/`clear_exec_context`),
    `security/selinux/hooks.c`.*

43. **Rust `String`/`Vec<u8>` are *not* NUL-terminated — passing one as a
    C-string argument to a raw libc FFI call makes the kernel read past the
    allocation into stale heap bytes, producing a mangled path that fails
    `ENOENT` while every log shows the path correctly.** Fix: pass a
    `CString` (which appends the NUL). The *path* is a C string (you
    terminate it); the *value* is a counted length (the kernel NUL-terminates
    it, `kmemdup_nul`). Detector: a path-based syscall failing `ENOENT` on
    a path that logs correctly in the host language. — *the decision-#42
    shim relabel; `src/pdeathsig.rs` (`current_label`/`relabel_if_needed`).*

44. **The decision-#42 B←A belt *fires* — and only strace can see it: a
    pdeathsig delivery is a kernel-internal signal send
    (`forget_original_parent` → `group_send_sig_info`), not a `kill`/`tgkill`
    syscall, so it is invisible to any audit exit filter.** A strace of the
    S→A→B pipeline caught the delivery: on SIGKILL of A, B (inside its
    pidns) shows `--- SIGUSR1 {si_signo=SIGUSR1, si_code=SI_USER,
    si_pid=0, si_uid=<sender's uid>} ---`. `si_pid = 0` is the *marker* of
    a pdeathsig delivery (the dying A is in the *ancestor* PID namespace,
    invisible in B's pidns). The cascade completes: S's `wait4` returns,
    the `AppKillGuard` sweep SIGKILLs what is left, the run exits 137.
    **Open question:** B *survived* the USR1 (the trace shows
    `restart_syscall`, which only exists when the action carried
    `SA_RESTART`); the final SIGKILL was the guard's, not the belt's. The
    leading suspect is an `SA_RESTART` USR1 action set somewhere in the Rust
    binary's ELF/dynamic-linker startup. Net: *delivery* is verified,
    *termination* is verified (by the guard); the belt's own
    terminate-disposition is not cleanly isolated and is not load-bearing
    while the guard exists. — *the decision-#42 B←A field test
    (2026-11-03); `src/pdeathsig.rs`, `src/sandbox/mod.rs`
    (`AppKillGuard`); kernel `kernel/exit.c` (`forget_original_parent`),
    `kernel/signal.c` (`send_signal_locked`).*

45. **`/proc/<pid>/` is labeled with the *target process's own context*, not
    by the `proc_t` genfs rules — so self-`/proc` access runs against the
    process's *own type*, and the 7.2 `comm_write` no longer strips the
    newline you feed it.** `security_task_to_inode` sets each `/proc/<pid>/`
    inode's sid from the task's sid; `pid_update_inode` re-labels the whole
    subtree on every credential change. So a process that execs with
    `setexecfilecon` re-labels its *own* `/proc/self/` tree into the new
    domain; the MCS narrowing's `attr/exec` write and `/proc/self/exe`
    re-exec both run against self-typed files (covered by the existing
    `apse_t → apse_t` file allow). Traps: (a) granting `proc_t file:write`
    never applies (the file is the process's own type); (b) 7.2's
    `comm_write` copies into a zero-padded buffer and passes it to
    `set_task_comm` as-is — the old `memchr('\n')` stripping is gone — so
    writing `"name\n"` leaves the newline *inside* the 15-char comm; the
    same `comm_write` only accepts the write from the owning thread group
    (`same_thread_group`, else `EINVAL`) — cross-process comm renames are
    dead. — *the comm-restore fix; `src/main.rs`, `selinux/apse.cil`;
    kernel `fs/proc/base.c` (`comm_write`, `pid_update_inode`),
    `security/selinux/hooks.c` (`selinux_task_to_inode`).*

46. **A `typetransition` makes the exec *possible*; the exec-time cred hooks
    then check `noatsecure`/`rlimitinh`/`siginh` against the *new* SID, and
    their denial is a *silent degradation*, not a failure — while the real
    blockers of a satellite are its *inherited* fds (checked against the
    creator's type, `accept` included) and the teardown signals.** The
    `xwayland` satellite's exec into `xserver_t` was never blocked by the
    transition itself. On 7.2.15 three exec hooks each check the new SID
    and *none aborts the exec*: you only find out from the audit log, and
    the child runs with quietly-downgraded state (the `apse_app_t` leg
    never showed the triple because this policy grants `noatsecure` on that
    transition). The real failures: (a) the displayfd socketpair, the
    listening X socket, and the /dev/null dup carry the *creator's* SID
    (`apse_t`); the load-bearing one is `accept` — without it every X
    client connection piles up in the kernel backlog, the server spins on
    `accept() failed`, and the display looks *up* while serving nothing.
    (b) The TERM→2s→KILL teardown needs `process (signal sigkill)` on the
    transition rule. Lifecycle surprise: Xwayland *creates* its `-auth`
    file on startup and **unlinks it again on a clean shutdown** — the
    missing-file error is non-fatal. — *the confined-mode verification of
    the `xwayland` satellite (2026-11-04, kernel 7.2.15);
    `selinux/apse.cil`, `src/xwayland.rs`; kernel
    `security/selinux/hooks.c`.*

47. **The `wl_data_source` wire does not say whether its `send` (serve) is
    clipboard or drag — a source object is shared by both — and the v4
    protocol has no `finished` event: a drag ends only on `cancelled`,
    `dnd_finished`, or `destroy`, and `dnd_drop_performed` does *not* end
    it.** The 6.5.5 refinement tracks the active drag in the relay: the
    last `start_drag`'s source (client-side only), cleared on
    `cancelled`/`dnd_finished`/`destroy`. Serves on that source get
    `selection=drag`; every other stable source's stays `clipboard`.
    — *the 6.5.5 `serve`-label drag refinement;
    `src/proxy/clipboard.rs` (`active_drag_source`), `src/proxy/mod.rs`,
    `tests/proxy_integration.rs`.*

48. **In ripgrep 15, `--no-ignore` does *not* search hidden directories —
    the hidden-file axis is a separate flag (`-./--hidden`; `-u` is now
    `--unrestricted`).** `--no-ignore` only disables *ignore files*; the
    hidden-file skipping is its own axis. A "zero matches" sweep done with
    `--no-ignore` silently misses everything under `.github/`, `.idea/`, and
    friends. The reliable "is it in the repo" check is `git grep` (searches
    the index — every tracked file, hidden or not). — *the wlsctx→apse
    rename (2026-11-06); ripgrep 15.2.0 `--help`.*

49. **Baked lettering (one `<path>` per glyph, no `<text>`) is a *snapshot
    of a font*, not text — reword or rename and every glyph must be
    rebaked; and fontTools' `getBestCmap()` is keyed by *integer codepoint*,
    so a string-keyed lookup fails silently.** The `wlsctx`→`apse` rename
    updated the header SVGs' `aria-label`/`<title>` but left the wordmark's
    six baked glyphs spelling `wlsctx`: a rename sweep that greps the string
    finds nothing. The string-keyed cmap trap: `c in cmap` with `c` a `str`
    against integer keys silently drops every face; the correct form is
    `cmap[ord(c)]`. — *the header rebake (2026-11-06);
    `assets/apse-header{,-tagline}.svg`, `AGENTS.md` (`assets/`).*

50. **SVG has no quadratic Bézier syntax, and fontTools' `Qu2CuPen` keeps
    quadratics by default — a baker that records only `curveTo` drops every
    segment it did not convert.** `Qu2CuPen`'s default `all_cubic=False`
    converts only the quadratic runs it deems necessary and passes the rest
    through as `qCurveTo`; a recording pen handling
    `moveTo`/`lineTo`/`curveTo`/`closePath` only silently drops them. A
    uniform y-flip reverses *all* contours together and the nonzero rule
    only cares about *relative* winding — so a uniform flip is never the
    culprit. Fix: `Qu2CuPen(rec, max_err, all_cubic=True)` plus an assert
    that no other pen op reaches the recorder. — *the header rebake fix
    (2026-11-06); `scripts/bake_header.py`, `scripts/verify_header.py`.*

51. **The exit status of a failed *redirection* is shell-specific (bash: 1,
    dash: 2, POSIX only guarantees "non-zero").** The supervisor's
    write-denial probe asserted `a=1` (bash) but got `a=2` on Ubuntu (dash).
    Fix: normalise *in the script* (`cmd && a=0 || a=1`). — *the
    ubuntu-26.04 CI second pass (2026-11-06); `src/sandbox/supervise.rs`.*

52. **A sandboxed app inherits the *launcher's* CWD, not its own — and in a
    private-home sandbox that path may not exist, so an app that
    `chdir(cwd)`s before its exec (foot's `slave_spawn`) dies on a vanished
    directory.** B inherits S's CWD (the host launch dir); in private-home
    mode the rootfs build replaces the real home, so the inherited CWD
    points at a path that no longer resolves. Fix: B `chdir`s to the app's
    home *before* the exec, and before the seccomp-notify filter and
    Landlock floor are installed. — *decision #43 private-home, the foot
    `slave_spawn` failure (2026-11-11, kernel 7.2.15); `src/sandbox/mod.rs`
    (the B-side chdir), `src/sandbox/mounts.rs` (`chdir`); foot 1.28
    `slave.c:397–401,554`.*

53. **A *module* type joins no base-policy attributes by default, so the
    sweeping grants that make stock `*_exec_t` binaries manageable (unconfined's
    `file_type` file lifecycle, including `unlink`) never reach it — and the
    fix is to opt the type into the *standard attribute set*, not to enumerate
    permissions by hand.** `unconfined_t` (via `files_unconfined_type`) has a
    catch-all `allow … file_type:file { … unlink … }`; base types like
    `ssh_exec_t` are `file_type` members, so `sudo rm` "just works". A module
    type (`apse_exec_t`) joins no attribute unless the module says so — so
    the *delete* leg (`unlink`) had been omitted, and `sudo rm
    /usr/local/bin/apse` failed with a bare `{ unlink }` denial. Fix: opt
    into the same attribute set the base policy gives `ssh_exec_t`/
    `sudo_exec_t` (`file_type`, `exec_type`, `entry_type`,
    `application_exec_type`, `non_auth_file_type`, `non_security_file_type`).
    Auditing *before* joining (`sesearch --allow -t <attr> -dt -p write`)
    shows the feared write hole does not exist: the only user-space writer
    of `file_type` is `unconfined` itself, the writers on
    `non_auth_file_type`/`non_security_file_type` apply *identically* to the
    ssh binaries (parity, not a delta), and no write grant reaches
    `apse_t`/`apse_app_t`. `entrypoint` is the one permission the attributes
    do not cover — granted explicitly. Related trap: `filesystem:associate`
    is per-filesystem-*type* — the module grants it for `fs_t` but not
    `tmpfs_t`, so a scratch file can be `chcon`'d on `/` but not on `/tmp`.
    — *the `sudo rm /usr/local/bin/apse` failure and the attribute-parity
    rework (2026-11-11/12, kernel 7.2.15, enforcing); `selinux/apse.cil`.*

54. **On 7.2 the inotify watch is a MAC check (`inotify_add_watch` is
    mediated against the `watch` permission — the permission existed for
    years but this kernel is the first to enforce it) — and an interactive
    shell's full state pattern is a predictable denial class, every fix of
    which is user-data-scoped or read-only — none opens the jail.** Fish in
    the private home produced ~120 denials: (a) `dir (lock watch)` on its
    *own* config dir; (b) `file (setattr rename)` on its *own* state files
    (atomic save); (c) `dir (read)` — and, once granted, `dir (open)` — on
    every enumerated dir (`open(2)` on a dir is a *separate* check from
    `getdents`, #35); (d) probe ioctls against files (the loader probes the
    just-opened exe/`.so` with a tty ioctl at exec); (e) `dir (getattr)` on
    the root dir's remaining entry types. All fixes are additions to the
    existing per-type grant sets — user-data-scoped or read-only. Detector:
    a 7.2 `watch` denial on a directory the app *owns* is not a jail
    escape. — *the fish-in-foot denial round (2026-11-12, kernel 7.2.15,
    enforcing); `selinux/apse.cil`.*

55. **On audit 4.2.1 (Fedora 45), `ausearch -ts <time>` — and `--start`
    with a relative or bare-keyword spec (`10min`, `60min`, `today`) —
    silently matches *zero* records, so a "zero denials" verification
    passes vacuously.** `--start recent` and absolute timestamps work; the
    relative forms return an *empty result set without error*. Detector: a
    "clean" audit window that contradicts observed behavior — sanity-check
    against a record you *know* exists, or use a file-grep baseline.
    — *the fish-in-foot denial round's verification (2026-11-12); audit
    4.2.1 (`ausearch --start`/`-ts`).*

56. **The module-store CIL dialect has no `filetrans` keyword — a
    *filename* transition is spelled as the five-field `typetransition`
    (`src tgt class "name" child`), the quoted name distinguishing it from
    the four-field process form.** `semodule -i` on `(filetrans …)` fails
    `Unknown keyword filetrans`. The CIL reader has only `typetransition`,
    with the arity selecting the meaning. — *introducing `apse_state_t`
    (2026-11-12, libsepol 3.11, kernel 7.2.15); `selinux/apse.cil`.*

57. **On 7.2, `filecon` does not label *created* inodes — a new inode's
    label comes only from (a) the mountpoint default, (b) the process'
    `create_sid`, or (c) a filetrans; and the no-rule default of
    `security_compute_sid` is the *parent's* own type, so one named
    filetrans labels an entire subtree, any depth, on any fs.**
    `selinux_determine_inode_label` consults exactly those three sources; a
    filecon matching the path is used by `restorecon`/`setfiles`, never at
    creation. Making the per-app state tree a dedicated type takes: a named
    filetrans on the *root* dir, no per-child rules (children fall through
    to the parent's type), and the MLS range follows the parent's low level
    (`s0`). Pre-existing inodes need a one-time setxattr walk
    (`relabel_state_tree`). Detector: a newly created dir keeps the
    parent's or fs-default label even though a filecon "should" match —
    check that something actually *transitions* to the type at creation.
    — *`apse_state_t` (2026-11-12, kernel 7.2.15, `hooks.c`
    `selinux_determine_inode_label` + `ss/services.c`
    `security_compute_sid`); `selinux/apse.cil`,
    `src/sandbox/mounts.rs` (`relabel_state_tree`).*

58. **The unconfined home-dir access on the stock home types is
    *attribute-mediated* — a dedicated non-attribute type gets none of it,
    so the user's lifecycle must be mirrored by explicit grants; and the
    private-home rootfs makes `mounton` on that tree load-bearing for
    *both* the confined A and the unrelabeled test-suite pipeline.**
    `apse_state_t` joins no attribute, so `unconfined_t` needed the full
    lifecycle mirrored by name (dir `add_name create getattr ioctl lock
    mounton open read remove_name rmdir search setattr unlink watch write`,
    file `… rename …`, lnk_file). The test suite's apse is unrelabeled
    (`unconfined_t`) and runs the *same* pipeline — the missing `mounton`
    surfaced as 18 `rootfs construction failed: … Permission denied` test
    failures. `mounton` matters for the binds *specifically because of the
    home substitution*: once the home bind has replaced `/home/user`, every
    later XDG bind target resolves to a dir *of the tree* — source and
    target are both `apse_state_t`. Detector: an EACCES on `mount(2)` where
    both source and target dirs are your own dedicated type — think
    `mounton`, not `search`/`read`. — *`apse_state_t` (2026-11-12, kernel
    7.2.15, enforcing); `selinux/apse.cil`.*

59. **`/proc/<pid>` carries the *target process's* context (its whole
    subtree does), so a tool that stats or ioctls its own process entry in
    /proc needs a *self-referential* grant.** `ps` in a sandboxed foot
    produced: (a) `proc_t:dir open` + `read`; (b) `sysfs_t:dir open` +
    `read`; (c) `sysctl_kernel_t:dir search` + `file read` (`pid_max`); (d)
    `apse_app_t:dir ioctl` on its *own* `/proc/<pid>` dir (the tty probe).
    (d) is MCS-safe: a single-level `s0:cN` subject dominates only
    same-category objects. Detector: a `denied { ioctl }` on a `/proc/<pid>`
    path with scontext == tcontext modulo level — the object is self-
    labeled; the fix is a self grant, not a `proc_t` grant. — *`ps ax` in
    the sandboxed foot (2026-11-12, kernel 7.2.15, enforcing);
    `selinux/apse.cil`.*

60. **`statfs(2)` is mediated against the *mounted filesystem's* type — the
    `filesystem` class, the `filesystem_type` attribute family — never
    against the path's label, so `df` needs a grant on that family, and one
    attribute covers all of it.** The check's target is the superblock's
    SID; `getattr` on this class is superblock metadata (fs type name,
    total/free size) and reads no file content — which is what makes the
    attribute grant safe. One adjacent shape: `df` also stats
    `/proc/sys/fs/binfmt_misc` — `sysctl_fs_t`, needing `dir (getattr
    search)` plus `file (getattr open read)`. Detector: a `denied {
    getattr }` with `tclass=filesystem` — grant the *attribute*, not the
    one type in the denial line. — *the `df /run` denials (2026-11-12,
    kernel 7.2.15, enforcing); `selinux/apse.cil`.*

61. **`lnk_file:getattr` (the lstat of the link itself) and `lnk_file:read`
    (the readlink) are *separate* checks — without the former, `ls -la`
    prints `l??????????`.** The sandbox's ptmx is a *relative* symlink on
    the fresh tmpfs `/dev`, so it carries `tmpfs_t`, not `ptmx_t`. A
    listing lstats the link before it readlinks it; a `read`-only grant
    degrades the entry to `l??????????`. Detector: an `l??????????` entry
    alongside a `lnk_file` *getattr* denial — add the getattr, not another
    read. — *the `ls -la /dev` ptmx denial (2026-11-12, kernel 7.2.15,
    enforcing); `selinux/apse.cil`.*

62. **Fedora labels most of `/usr/bin/*` with per-purpose exec types, not
    `bin_t` — so a tool that stats every entry it enumerates (fish's
    completion) targets the `exec_type` attribute, the superset of every
    `*_exec_t`.** The directory grant lets you see the names, but the
    per-entry stat is a separate check against each entry's own type. The
    complete target is `exec_type` (`file:getattr`, `lnk_file:(getattr
    read)`). The grant is read-only by construction. Detector: per-entry
    `getattr` denials spread across a *set* of `*_exec_t` types — the
    target is an attribute. — *fish completion in the sandbox
    (2026-11-12, kernel 7.2.15, enforcing); `selinux/apse.cil`.*

63. **A tool that maps its controlling tty back to a `/dev/pts/<N>` name
    *enumerates* the devpts root — in the sandbox, the fresh per-instance
    one — so the `devpts_t:dir` grant needs `open` + `read`, not just
    `search`.** Fish asks the kernel for its tty, then walks `/dev/pts/`
    looking for the matching inode. This is the #54/#59 open-vs-read class:
    `open(2)` on a dir is a separate check from `getdents`, and `search`
    covers neither. Scope: the enumeration is against the *fresh* per-
    instance devpts (only this instance's ttys, `s0`) — the host's devpts
    is never visible inside the sandbox. — *the pty-driven fish
    verification (2026-11-12, kernel 7.2.15, enforcing);
    `selinux/apse.cil`.*

64. **The `cwd`/`exe`/`root` links of `/proc/<pid>` are labeled with the
    *target process's own* type (the whole pident tree, #45) — so a listing
    of `/proc/self` hits a *self*-labeled `lnk_file`, and the fix is a
    *self* grant with *both* `getattr` and `read` (#61's split applied to a
    self object).** `ls -laZ /proc/self/` printed `l??????????` for `cwd`
    and `exe`: scontext and tcontext identical. The existing self grant
    `(lnk_file (read))` covered the readlink but not the lstat. The grant
    grew to `(lnk_file (getattr read))`. The *top-level* self links
    (`/proc/self`, `/proc/mounts`) are `proc_t` (not self), needing only
    `getattr` added to the existing `proc_t:lnk_file` grant. — *`ls -laZ
    /proc/self/` in the sandbox (2026-11-12, kernel 7.2.15, enforcing);
    `selinux/apse.cil`.*

65. **`/proc/net` is a *relative* symlink (`self/net`) — the link and the
    content behind it are different types, so following it needs grants on
    *both* layers.** Fish (which readlinks `/proc/net`) produced
    `denied { read } … tcontext=…:proc_net_t:s0 tclass=lnk_file`. Following
    the link lands in the process's *own* `/proc/<pid>/net` dir (self-
    labeled `apse_app_t` by #45), whose *files* are `proc_net_t` again — so
    content needs `file (getattr open read)` on `proc_net_t` in addition to
    `lnk_file (getattr read)` on the link. Trap: fixing the link makes
    `stat /proc/net` work, but `head /proc/net/dev` is still denied — the
    content is a separate check. — *fish and `head /proc/net/dev` in the
    sandbox (2026-11-12, kernel 7.2.15, enforcing); `selinux/apse.cil`.*

66. **Top-level `/proc` entries are mostly *not* `proc_t` — each has its own
    dedicated genfs type, and `ls /proc` stats them all, so the grants are
    per-type `getattr` (and `getattr`-only is the safe bound).** The
    `/proc` root is a grab-bag: `sysctl_irq_t`, `proc_psi_t`, `proc_kmsg_t`,
    `mtrr_device_t`, `proc_kcore_t`, `proc_mdstat_t`, `system_map_t`,
    `sysctl_t` — the rest of the tree is `proc_t`. A listing only stats
    (no content read), so `getattr` alone is the right bound: deliberately
    no `open`/`read` on `proc_kcore_t` or `proc_kmsg_t`. — *`ls /proc` in
    the sandbox (2026-11-12, kernel 7.2.15, enforcing);
    `selinux/apse.cil`.*

67. **The module-store CIL reader takes *one* class per `allow` rule — the
    multi-class form is rejected at install with a terse `Bad allow rule`.**
    `(allow apse_app_t proc_type (file (getattr)) (dir (getattr)) (lnk_file
    (getattr)))` fails; the one-class-per-`allow` form installs cleanly. The
    constraint is in the reader's AST builder, not in CIL as a language: the
    classic checkpolicy pipeline emits one class per rule, so no installed
    module has ever exercised the multi-class path. A second trap: an
    unprivileged `semodule -l` fails and shows *nothing*; a load check needs
    `sudo`. — *the attribute-based /proc stat redesign (2026-11-12,
    libsepol 3.11, kernel 7.2.15, enforcing); `selinux/apse.cil`.*

68. **A module domain's self-grants stay an *explicit* mirror of the base
    policy's own `domain` set, not `domain`-attribute membership — the
    attribute is two-sided and the *subject*-side (`domain → X`) is the one
    that matters.** The v2.25 pass rejected `typeattribute apse_app_t
    domain`. (a) The *subject*-side adds **121 active `domain → X` rules
    across 74 host types** — the escape surface: reads across the base file
    families, `setrans_t` translate, `systemd_resolved_t` `connectto`,
    `kernel_t module_request`, process probes, socket-receive against
    `unconfined_domain_type`. (b) `container_t` is a safe member because a
    *normal* sandbox gates most of that reach with the primary controls
    (mapped uids, the container runtime's own seccomp/landlock); apse has
    no such net (the app runs as its *real* uid, every primary control is
    built by apse in one process tree) — that is why the module stays the
    *independent second layer* and the explicit mirror is what the tuning
    loop audits (a denial → a grant), whereas the imported set would drift
    silently with base updates. (c) The *target*-side (851 active
    `X → domain` rules) is the *intended* host→app direction — verified live
    with zero AVCs. (d) The base process neverallows block nothing here
    (a violation is refused at `semodule -i`; joining adds none). Authoring
    traps: the `sem`/`shm` classes have **no `ioctl` permission** (a
    `Failed to resolve permission` at `semodule -i` is the detector); on a
    `fips_mode`-on box the fifo self-grant must be the
    `manage_fifo_file_perms` superset. Detector: a *module* type whose
    denial audit keeps surfacing grants the *base policy's own* users of the
    class already have — audit the attribute on *both* sides before joining;
    `domain` is the canonical case. — *the v2.25 completeness pass
    (2026-11-12, kernel 7.2.15, enforcing); a 24-point grant probe in a live
    `apse run` (zero denials, the audit `denied` baseline flat).
    *Superseded in part (2026-11-13, v2.28): the per-prot premise does not
    hold on the running 7.2.15-300.fc45 build — the A/B that dropped the
    broad `file_type:* map` grant; #71.*

69. **`id -Z` failing in the sandbox with "works only on an SELinux-enabled
    kernel" is a rootfs artifact, not a policy denial.** libselinux's
    "is the kernel SELinux-enabled" probe `statfs`es `/sys/fs/selinux` and
    expects `SELINUX_MAGIC`. The rebuilt rootfs leaves `/sys/fs` **empty**
    (fresh `/sys` tmpfs; the cgroup2 fs is not re-rooted — decisions #12/
    #20), so the probe gets `ENOENT` and `id` bails out *before ever trying
    the attr read* — which would have succeeded (zero AVCs for the whole
    run). Fix if it matters: bind the `/sys/fs/selinux` mount into the
    sandbox; the dangerous files there are root-owned with no group/other
    write, and the app is its real uid (uid 0 unmapped, #9), so DAC keeps
    them unwritable. — *diagnosed 2026-11-13 (kernel 7.2.15, enforcing,
    v2.25): `id -Z` in a confined `apse run`; the strace / `stat -f` /
    empty-audit triangle closed the chain.*

70. **SELinux attributes expand in `semodule -i` CIL mode, but this
    `sesearch` cannot see that expansion — verify attribute membership with
    a controlled exec or an AVC, never a sesearch hit/miss.** A probe module
    using the base policy's `exec_type` *attribute* in the *target* slot of
    an allow installs cleanly and the compiled policy's access vectors carry
    the full set of tagged types. A runcon exec oracle confirmed: **141/141**
    of the `/usr/bin` + `/usr/sbin` file types have `exec_type`, zero
    denials. The trap: `sesearch --allow -t <type>` against an attribute-
    valued rule returns the *raw* rule for *any* type (even `usr_t`, a
    directory type); the `-ds`/`-dt` "match attributes" flags take no
    argument (the `Errno 2` came from passing the attribute as a *positional*
    argument, which the CLI parses as a policy-file path). Supplement: for
    pure membership questions, `seinfo -a <attr> -x` lists the attribute's
    compiled member types straight from the loaded policy. Supplement
    (user-corrected): the `-ds`/`-dt` flags *do* work for the literal-
    matching direction — combined with `-s`/`-t`/`-A` they suppress
    expansion of the attribute named there, so `sesearch -ds -s domain -A -c
    filesystem` lists only rules whose source slot literally says `domain`
    (here: `base_file_type` / `base_ro_file_type` plus named types — *not*
    `non_auth_file_type`); `-dt` is the target-side mirror. That is the
    right tool for "does X grant on attribute A as written"; for the reverse
    question, `seinfo -a <attr> -x` remains the oracle. — *probe module
    `execprobe`, installed and removed the same hour; the runcon oracle is
    the reusable technique.*

71. **On kernel 7.2.15-300.fc45 the plain `mmap()` path enforces no SELinux
    file permissions — `open()` is the gate — so the v2.25/#68 per-prot
    premise (and the broad `file_type:* map` grant it justified) is dead;
    the grant is dropped (v2.28).** v2.25 modeled `mmap(2)` on the pre-7.2
    `file_mmap` hook: checked per *protection* with only the PROT_NONE case
    (`map`) ungranted. The v2.28 A/B (module reinstalled with the broad grant
    present, then absent, an identical probe run both times) shows that
    model does not hold on this kernel's running build: a probe running as
    `apse_app_t` mmaps an `etc_t` file private with all four prots; all
    succeed with **zero AVCs**, and the results are identical with and
    without the grant — the grant was inert. The source side, from the
    vanilla 7.2.15 tag: the old `file_mmap` hook is gone, replaced by
    `mmap_file` (`selinux_mmap_file` → `inode_has_perm(FILE__MAP)` +
    `file_map_prot_check`), but the tag *does* call
    `security_mmap_file` from `vm_mmap_pgoff` (the x86-64 `mmap()` path) —
    which the running build's observed behavior contradicts (a Fedora
    mm/LSM patch, or the probe not hitting the check's path, would each
    explain it). Practical upshot: file access is gated by `open()`
    (`file_permission` read/write), exactly as the per-type rules model; the
    per-type `map` grants stay (the `domain.te` shape, and they cover the
    paths the hook is wired to in the vanilla source: `mremap`, the
    backing-file check, `mprotect`); the revisit trigger for the broad grant
    is an *actual* `map` AVC. Probe trap: `vm.mmap_min_addr` (65536 on this
    box) shadows the `mmap_addr` hook — a low-address `MAP_FIXED` probe
    fails the VFS threshold check first (a zero-AVC `EPERM`), so it is a
    useless canary for that check. — *v2.28 (2026-11-13, kernel
    7.2.15-300.fc45, enforcing): the A/B behind the broad-grant drop; the
    open detail is vanilla-vs-Fedora wiring of the 7.2 `mmap_file` hook.*

72. **A plain `bind(2)` shares the dentry tree — writes on either side are
    visible through the other; "the bind hides the target" only holds when
    the target is *replaced* (a fresh tmpfs/mounted on top of the
    directory).** The task 8.10 confusion was the write going into a
    scratch subdir that had *never been bound* (a plain btrfs directory),
    not a bind snapshotting content. — *v2.30 (2026-11-13, task 8.10: the
    `/etc` sources moved from the /var/tmp scratch to
    `$XDG_RUNTIME_DIR/apse/<inst>/etc/`).*

73. **Two validation gotchas around the XDG runtime dir.** (a)
    `tempfile::TempDir` creates its dir **0755**, but
    `xdg::BaseDirectories::get_runtime_directory()` enforces the XDG spec's
    **0700** — a test that fakes `$XDG_RUNTIME_DIR` must `chmod` the dir
    0700 before spawning or the daemon exits before binding anything. (b)
    glibc's `gethostbyname` for the *local* hostname consults the nss
    `myhostname` module, which maps it to `127.0.0.1`/`::1` independently of
    `/etc/hosts`; a `files` entry on a different loopback address
    (`127.0.1.1`) would show up only through `gethostbyname_ex`/
    `getaddrinfo`. The 8.10 generated file deliberately uses `127.0.0.1`
    (the user's call), so all three paths agree. — *v2.30 (2026-11-13).*

74. **A one-shot exec context (`/proc/self/attr/exec`) protects only the
    `exec` that consumes it — grandchildren that exec later fall through to
    the domain's default transition rules, so a compiler pinned in place
    drags its own children into the app domain.** #42 pins the shim
    compiler's `cc` by writing S's own `apse_t` context into `attr/exec`,
    but `cc` vforks `collect2`/`ld` and their `exec`s come *after* the
    one-shot context is consumed — so the module's `typetransition` fires
    for them and they run as `apse_app_t` in the **host** mount view. Fix:
    two traversal-only grants, `user_home_t`/`gconf_home_t` `dir (getattr
    search)` (no `read`). — *task 8.9 tuning; `selinux/apse.cil`, the
    LESSONS #42 follow-on.*

75. **On this kernel inotify watches are mediated as `file:watch_reads` on
    the watched dir — not `watch` — and dash probes the script file it is
    about to exec with a `TCGETS` `ioctl` (a no-op on regular files, denied
    only in the audit sense).** `inotify_add_watch()` on a dir whose grant
    carries `watch` but not `watch_reads` fails `EPERM` (the AVC asks for
    `watch_reads`). The companion file-permission gap: `ioctl` on the
    state-tree file grant, for dash's `TCGETS` probe. — *task 8.9 tuning;
    `selinux/apse.cil`.*

76. **`application_exec_type` is the *dedicated* per-purpose set, not "most
    normal binaries" — the attribute's name is a trap.** On this system the
    attribute has 311 compiled members and is a *strict subset* of
    `exec_type` (1048 members). What it excludes is exactly what a real-uid
    app should never exec: init scripts, server daemons, inetd services —
    *and* the generic catch-alls `bin_t`/`shell_exec_t`/`usr_t`. So
    "attribute grant + the existing enumerated catch-all rules" is
    precisely "everything but the daemon/init dedicated types". Membership
    oracle: `seinfo -a <attr> -x` — this `sesearch` does *not* resolve
    attribute membership in rule queries. — *task 8.8 (v2.32);
    `selinux/apse.cil`.*

77. **A generic attribute-object `typetransition` is infeasible, not just
    unverified — the transition table is single-valued on (subject, objtype,
    class).** Writing `(typetransition apse_t application_exec_t process
    apse_app_t)` would expand the attribute into its 311 members and map
    *every* of them — including `xserver_exec_t`, which must keep its own
    `xserver_t` target — to `apse_app_t`, colliding with the existing
    `xserver_exec_t → xserver_t` rule at install. The app transition set
    stays enumerated (one line per dedicated-type app actually run). —
    *task 8.8 (v2.32); `selinux/apse.cil`.*

78. **On this 7.2 kernel the netlink socket classes carry *separate*
    `nlmsg_read`/`nlmsg_write` permissions — plain `read`/`write` is not
    the check for recvmsg/sendmsg.** `ip`'s RTNL round trip failed in three
    stages: `create`, `getsockname` (the distinct `getattr`), and finally
    `nlmsg_read` on `netlink_route_socket`. The companion finding that makes
    the whole grant safe: there is no `sockcreate` filetrans for
    `apse_app_t`, so a socket the app creates is born in the *creator's*
    own context — every socket operation is self-targeted and therefore
    MCS-bounded. — *task 8.8 (v2.32); `selinux/apse.cil`.*

79. **This libsepol (3.11) CIL reader does not take the TE boolean syntax —
    and selinuxfs boolean files hold two fields, not one.** `gen_bool`/`if`
    are rejected as "Unknown keyword"; the CIL forms are `(boolean NAME
    true|false)` (declaration) and `(booleanif NAME ( true
    <statements…> ))` (conditional) — the condition is the *bare* boolean
    name and the body's first child must be the *bare* `true` keyword.
    Reading side: `/sys/fs/selinux/booleans/<name>` holds `<value> <state>`
    (two fields, space-separated) — so a `s.trim() == "1"` reader misreads
    an *on* boolean as off. A confined supervisor that wants to read *its
    own module's* boolean needs explicit grants (`security_t` labelled
    selinuxfs: `apse_t` got `dir { search getattr }` and `file { open read
    getattr }`). — *task 8.7 (v2.33); `selinux/apse.cil`, `src/mcs.rs`.*

80. **A per-sandbox seccomp gate is a second stacked classic-BPF filter,
    with three sharp edges in its BPF.** (a) The X32 marker bit
    (`0x40000000`) lives in the syscall *number* field, not the arch field:
    a guard that loads `arch` and compares against the X32 bit treats
    *every* native 64-bit syscall as X32 and bricks the process — the guard
    must load `nr` and mask the bit. (b) `SECCOMP_SET_MODE_FILTER`
    requires `PR_SET_NO_NEW_PRIVS` or `CAP_SYS_ADMIN` — an unprivileged
    test child must set NNPS first or it dies inside the install. (c) Only
    *one* filter per process may use `SECCOMP_FILTER_FLAG_NEW_LISTENER` —
    nono's notify filter owns it, so the gate is a plain filter, installed
    *after* nono's (filters evaluate newest-first / LIFO). Also: JSET
    encoding convention (nono's): `jt=0, jf=1` — "taken" falls to the
    *next* instruction, "not taken" skips one. — *task 8.7 (v2.33);
    `src/sandbox/policy.rs`.*

81. **Unprivileged `mount(2)` in a self-created user+mount ns works
    *before* the first `execve` and returns EPERM *after* it (single-extent
    non-root uid map); never use `unshare(1)` for probe harnesses.**
    Decisive A/B on 7.3.3/F45: one process does `unshare` + writes the maps
    directly, then `rbind / → /` succeeds before the `execve` and the
    identical operation after `execve` into bash fails with EPERM. That is
    why `unshare(1)` (which always `exec`s its command) got EPERM on
    *every* mount. apse is immune by construction: A (the ns creator, never
    exec'd) performs all rootfs steps and B (a fork) mounts `/proc` before
    its own exec. *(Amended 2026-11-15: later probe harnesses on this same
    kernel got EINVAL on the self-bind; the harness-vs-production
    divergence is recorded as open in #84. Production apse is unaffected:
    all 42 of its `mount(2)` calls succeed.)* — *toolchain exploration;
    `docs/toolchains.md` finding #8, commit `1de378f`.*

82. **A setuid-root binary is *inert* in apse's single-extent user
    namespace — the euid grant is gated on the file owner being *mapped*,
    and the capability upgrade on `root_privileged()`.** `bprm_fill_uid`
    (`fs/exec.c:1650`) skips the euid grant unless
    `vfsuid_has_mapping(user_ns, owner)`: in the single-extent `<uid> <uid>
    1` map the owner uid 0 is unmapped, so the euid stays the real uid;
    `handle_privileged_root` (`security/commoncap.c:829`) skips the
    capability upgrade unless `root_privileged()` (also false for an
    unmapped root). The effect is a **namespace** property, not a mount
    property. Even in the worst-case nested `0→<uid>` mapping (the podman
    shape), the suid bit is **indistinguishable** from a non-suid file.
    There is no setuid path to privilege in the apse design. — *setuid-in-
    sandbox investigation (2026-11-15); 8-child probe.*

83. **On 7.3.3-300.fc45, unprivileged overlayfs works (upper+workdir,
    plain-directory lowers, both `1000:1000:1` and nested `0→1000`
    mappings) — but `lowerdir=/`, the *original* root mount of the init
    mount namespace, fails EINVAL.** The failure sits in the new mount
    subsystem's clone path (`ovl_clone_private_mount` →
    `clone_private_mount` → an ns-capability check against the mount's
    *owning* namespace): the init-ns root is owned by the init user
    namespace, which an unprivileged creator cannot satisfy. So an
    unprivileged overlay's lower must be a plain dir or a creator-owned
    mount: the toolchain store in `/var/tmp` (plain dir) is the working
    shape, and the whole-root runtime overlay must use the step-2
    self-bind as its second lower. — *toolchain / setuid investigation
    (2026-11-15); `docs/toolchains.md` §10.4.*

84. **On 7.3.3-300.fc45, legacy `mount(2)` behaves differently in probe
    harnesses than in production apse — open question; do not restructure
    `mounts.rs` on it.** A minimal probe (every unshare ordering, with and
    without `MS_REC|MS_PRIVATE`, with and without pid/cgroup ns; root and
    uid 1000) gets **EINVAL** on `mount("/", "/", MS_BIND|MS_REC)` and on
    every other bind of a host mount, while the production `apse` binary
    performs the **identical sequence** and all **42** of its `mount(2)`
    calls succeed (strace; zero `open_tree`/`move_mount`/`fsopen` — pure
    legacy API), and the app runs to a clean exit. No SELinux AVC denials
    (same result for both labels). The 7.3.3 source tarball does not match
    the running kernel's UAPI, so its `MNT_NS_INTERNAL`/`check_mnt`
    explanation may not apply. The one untested variable: production passes
    **non-NULL** `type` (`"none"`) and **non-NULL** `data` (`""`) on the
    self-bind while the probes passed NULL for both. **Do not** rewrite
    `mounts.rs` to the new mount API on the strength of the tarball
    analysis: the production path is field-verified end-to-end. Next
    diagnostic if pursued: a minimal C probe passing `("none", "")` on the
    self-bind. — *setuid-in-sandbox investigation (2026-11-15); production
    `apse run` strace vs probe harnesses.*

85. **On 3.11, a filecon carrying the `HOME_DIR` template keyword is routed
    to `file_contexts.homedirs`, not the main `file_contexts` — and
    `matchpathcon`/`restorecon` consult *both*, so it is fully
    effective.** On `semodule -i`, libsemanage runs `semanage_split_fc`
    over the CIL's `cil_filecons_to_string` output: any line beginning with
    `HOME_DIR`/`HOME_ROOT`/`ROLE`/`USER` goes to the separate
    `file_contexts.homedirs` template, which `genhomedircon` expands into
    `file_contexts.homedirs.bin`. The 3.11 file backend opens *both* `.bin`
    files and descends the path tree to the **deepest literal match** — so
    the deeper `…/state/apse(/.*)?` beats the gnome module's broader
    `HOME_DIR/\.local(/.*)?` → `gconf_home_t`. Verified: `restorecon -nvR
    ~/.local/state/apse/` is silent, `matchpathcon` on a deep file returns
    `apse_state_t`, and the sibling `~/.local/state/other` still resolves to
    `gconf_home_t`. A *custom* `XDG_STATE_HOME` outside `~/.local/state` is
    unreachable by any filecon — S's relabel walk self-heals that case.
    — *state-tree filecon investigation (2026-11-15); the 3.11
    libsemanage/libselinux sources (`semanage_split_fc`, `matchpathcon`)
    and the installed module's CIL.*

86. **On this kernel, a `PF_UNIX` socket's bound inode carries the
    *creator's* label, not the parent dir's — a filetrans on the socket's
    home dir does not touch the socket file.** `selinux_sock_graft`
    (`security/selinux/hooks.c`, 7.2.15) runs at `bind(2)`: for `PF_UNIX`
    (and IPv4/6) it copies the socket *object's* SID — the creator's — onto
    the bound inode, and the socket object keeps that SID for its life; the
    inode's label therefore tracks the creator's domain, never the parent
    dir's filetrans. Decision #47 (`apse_xsocket_t`) is built on it: the
    named filetrans labels the `x/` subdir (born the module's type), and the
    no-rule default makes the MIT auth file — created under it by
    `xserver_t` — inherit the label, but the X socket file is `apse_t` (its
    creator), so `xserver_t`, which holds the listener purely by fd and
    never opens it by path, needs no `sock_file`/`unix_stream_socket` grant
    on the new type at all — the three pre-change `xserver_t → user_tmp_t`
    base→base rules collapse into one module→module grant. Corollaries: the
    self-heal of a stale pre-filetrans `x/` is remove+recreate, not a
    setxattr relabel (a relabel would need `relabelto`, which the module
    deliberately does not grant), and the static-half filecon
    (`/run/user/%{USERID}/…` → the type; `%{USERID}` → `[0-9]+` in 3.11's
    `file_contexts.homedirs`) registers the *expected* label for
    `matchpathcon`/`restorecon`, which the filetrans alone never does.

    **Correction (2026-12-11, docs sweep; decision #48):** this entry is
    7.2.15-era history and two claims above are superseded: on kernel 7.3
    `unix_bind_bsd` does *not* call `selinux_sock_graft` (that is the
    accept path only), so the bound socket file keeps the dir's label —
    `apse_xsocket_t` at the dir's level (`cN`; the satellite relabels the
    `x/` dir to its instance category) — and the module *does* grant
    `relabelto`/`relabelfrom` on `apse_t → apse_xsocket_t` plus the
    `sock_file`/`file` ops the dir lifecycle and chmods need. The current
    description lives in `selinux/README.md`.

    — *`apse_xsocket_t` design (2026-11-15, decision #47); the 7.2.15 kernel
    source (`selinux_sock_graft`) and the installed 3.11 filecon table.*

87. **nix 0.32 gated `getuid`/`getgid`/`getgroups` behind a new `user`
    feature (they were ungated in 0.31).** The other 0.32 breaking
    changes — `sys::socket::accept`/`accept4` returning `OwnedFd` and
    taking `AsFd`, `fcntl::vmsplice` going `unsafe` — are unused here,
    so only the feature list needed `user` added. Note the graph now
    carries *two* nix versions (0.32 for apse, 0.31.x for nono's linux
    target dep) — expected, not a conflict. — *nix 0.32.0 changelog
    (`user` feature gate, `accept` → `OwnedFd`).*

88. **An exec that changes the SID checks `noatsecure`, `rlimitinh`
    and `siginh` — not just `transition`/`entrypoint` (7.2.15).**
    Writing an *explicit* exec context skips the `type_transition`
    table (the kernel takes the pending `exec_sid` as the new SID
    directly), and that was all the first 8.6 module rule granted —
    but the new-SID branch of the exec check does further
    `avc_has_perm` calls: `noatsecure` (a denial flips the exec into
    secure mode) and `rlimitinh`/`siginh` (the inherited rlimit and
    signal state). Reading the source found the visible `noatsecure`
    check only; the audit trail of the first `--no-selinux` run
    (2026-11-18, all three denied, non-fatal) is what enumerated the
    set. The MCS self-narrowing re-exec already carries the trio via
    the `apse_t` self-grant — when a new SID-changing exec path is
    added to the module, grant it there too; when in doubt, trust
    `ausearch -m avc` over a source reading. — *the first
    `--no-selinux` run's audit trail (enforcing, 7.2.15),
    `security/selinux/hooks.c`.*

89. **User-visible text that embeds a CLI invocation is a second CLI
    surface.** The broker's consent-notification body carries a
    ready-made reply command; the 7.1 subcommand rename (the branch-era
    global `--decide` flag → the `decide` subcommand) rewrote the
    units and the docs but not that body, so the one command a user
    copy-pastes out of the *only* documented channel no longer parsed.
    The fix pins the body in a unit-tested `prompt_body`. When a CLI
    grammar changes, grep the tree — notification bodies included —
    for embedded invocations. — *the 7.1 rename's leftover
    (2026-11-18); the same class as #49 (baked header lettering).*

90. **The i3-IPC dialect is version-dependent, and a socket's `/proc/<pid>/fd/<n>` file cannot be opened.**
    Classic i3's framing (4-byte magic `0x5043490a`, 12-byte header, `GET_TREE` = 2, socket
    `sway-ipc-<uid>-<pid>.sock`) is *rejected with a connection reset* by sway 1.12, which speaks a
    6-byte `i3-ipc` magic and a 14-byte header with `GET_TREE` = 4 and names its socket
    `sway-ipc.<uid>.<pid>.sock` — detect the dialect by the response magic instead of assuming it.
    Related: on this kernel (7.2.x) `open(2)` of `/proc/<pid>/fd/<n>` for a *socket* fd fails with
    ENXIO even same-uid, so no correlation may be built on borrowing a process's fd to
    `getpeername()` — readlink the fd and match the socket's inode against `/proc/net/unix`
    (the *bound* side carries its path there); `ss -xp` is the eyeball verification tool.
    Both facts shape `--focus` resolution (PLAN 6.5.8/6.5.9): the window's *pid* — never its
    `app_id`, which is the app's self-reported identity — is the identity anchor.
    — *found checking two live `foot` instances for the paste-arm/copy-out plan items (2026-11-19).*

91. **An `EACCES` on a file you own is SELinux talking, and the audit log is the only
    record of a silent denial.** `the_rootfs_matches_the_reference` failed writing
    `/run/user/<uid>/apse/<inst>/etc/hosts` with Permission denied. DAC was exonerated
    (owner, mode 0644 — the write succeeds from a plain user-namespace child), and
    *every* namespace combination was exonerated by a probe (user, mount, pid, cgroup,
    ipc, uts, net — any subset, all pass); the app's own logs carried no denial (a
    seccomp-notify or Landlock floor would have named itself). The machine was
    SELinux-*Enforcing* with the custom module installed, and the denial was silent
    everywhere except `/var/log/audit/audit.log`, where one `sudo grep 'denied'` gave
    the whole truth: `avc: denied { write } … scontext=…unconfined_t:s0-s0:c0.c1023
    tcontext=…apse_etc_t:s0` — the file's label (born by a *creator-type-scoped* named
    filetrans in a confined run) is unwritable by the unconfined run that tried to
    rewrite it. Two durable facts: (1) when a write fails EACCES on a file you own,
    check `audit.log`/`ausearch` *before* theorizing about namespaces or mount flags —
    on this kernel DAC, namespaces, seccomp and Landlock all leave other traces, but
    an enforcing-SELinux denial leaves only the audit record; (2) a named filetrans
    labels inodes by **name in the creator's type**, the label sticks to the inode
    across modes, and the rule is invisible to `matchpathcon` — so an artifact of one
    confinement mode can be unwritable (and unidentifiable) to the other; the safe fix
    is *recreate* (a fresh inode is re-labelled by the new creator's filetrans), never
    `relabelto`, and a reader holding a **bound** copy of the old inode is unaffected
    by the unlink (the mount holds the inode). — *found from the 2026-11-13/11-19
    `etc/hosts` failures; fixed in v2.36 (decision #52).*

92. **`/proc/net/unix` rows have exactly six numeric columns before the path
    (`Num RefCount Protocol Flags Type St Inode`), not nine.** When correlating a
    process's socket fd (via `/proc/<pid>/fd/<n>` readlink → inode, #90) against
    the socket's bound path, the hand-rolled parser invented extra columns and
    read the *state* field as the inode. Count the fields once against a live
    line (`awk '{print NF}' /proc/net/unix`) and parse by position, not by
    guesswork. — *found while resolving `--focus`'s broker-socket correlation for
    the paste-arm plan items (2026-11-19/11-23).*

93. **Rust does not concatenate adjacent string literals in expression position,
    and `\0` immediately followed by a digit trips `clippy::octal_escapes`.** An
    N-D-JSON fixture built by gluing `"\0"` next to a numeric literal neither
    compiles into one string nor passes a deny-warnings clippy (the escape looks
    like an octal); use `"\x00"` for the NUL byte in any string literal. — *found
    writing the broker `clipboard-arm` unit-test fixtures (v2.37, decision
    #53).*

94. **sway keeps an i3-IPC connection open after it replies, so the read must be
    framed.** `read_to_end` on the GET_TREE reply blocks until the 5 s read
    timeout (EWOULDBLOCK) — the tree JSON is ~11 KB, the declared header length
    is authoritative, and the compositor simply never closes the socket (a
    python probe confirmed: length declared, no EOF for 3 s). Read the 14/12-byte
    header first (`read_exact`), then exactly the declared payload length, for
    both the sway and classic dialects. — *found during the 2026-11-23
    `--focus` field verification of the paste-arm hotkey; fixed in v2.37
    (decision #53).*

95. **A blocking `read_to_end` on the *peer end* of a live socketpair hangs
    forever — a stream socket delivers EOF only when its peer shuts it down
    or drops it.** The gate's release *forwards* the held bytes and never
    shuts the socket, so a test reading its half with `read_to_end` blocked
    on EOF that would never come — the whole suite stalled with zero output
    (the previous session's hang). Drain with a non-blocking `recv` loop
    (`DONTWAIT`, break on EAGAIN) — exactly how the relay's own read loop
    works — instead; a `shutdown(SHUT_WR)` works but corrupts a socket that
    other tests still use as a protocol channel. — *found writing the 6.5.9
    copy-out-gate unit tests; v2.38.*

96. **A GitHub-hosted runner image ships a fully usable rustup toolchain
    (stable + rustfmt + clippy) — build-and-test workflows need no
    third-party toolchain action, and the main alternative
    (`dtolnay/rust-toolchain`) is a branch-based repo (a `stable`/`nightly`
    branch plus a single `v1` tag, no semver tags) that can't be pinned to a
    version in the first place.** The image's `install-rust.sh` sets the
    stable default profile and adds rustfmt/clippy, so the workflow just
    records the versions in the log and asserts the `rust-version` floor in
    `Cargo.toml` against the runner's `rustc` (an `awk` extraction, a
    `sort -V` compare). `rust-version` is a *floor*, not a pin — the Rust
    analogue of Go's `go` directive: a deterministic minimum on a rolling
    image, never a lock (both `ubuntu-24.04` and `ubuntu-26.04` shipped
    1.100.0 at check time, well above the 1.99 floor). — *found adapting
    flue's release workflow to Rust; `62e270b` (ci) and the release
    workflow's toolchain step.*

97. **actionlint's built-in runner-label table lags GitHub's image
    migrations — `ubuntu-26.04` (what `ubuntu-latest` migrated to in
    stages from 2026-10-19) was rejected as an unknown label by
    v1.7.12 — and the error hint's `runner-label` key is stale.** The
    config lives at `.github/actionlint.yaml` (repo root doesn't work) and
    the key is `self-hosted-runner.labels` (a list); when the hint lies,
    read the source — it's a small `Config` struct. — *found bumping both
    workflows to ubuntu-26.04; committed in `e386f2f`.*

98. **`mount(2)` follows a symlinked target (`LOOKUP_FOLLOW` in
    `do_mount`), but only while the target is still reachable — so a
    fresh mount placed through a symlink whose target sits under an
    already-masked ancestor fails with ENOENT.** Hosts put `/srv` on a
    `/var` partition by symlinking it (`/srv` → `/var/srv`), and the
    mask order has `/var` before `/srv`: the fresh empty tmpfs over
    `/var` hides the link's target, and the next mask fails ENOENT —
    the v0.1.0 field failure on exactly that layout (the other error
    seen on that system, an EACCES on the `/root` mask, is #99). Fix in `mask_paths`: canonicalize every mask
    path *before* mounting anything, then mask the deepest paths
    first (a later ancestor tmpfs simply *covers* the already-masked
    descendant), and exempt the app's own home by canonical path (the
    home dir may itself be a symlink, and `$HOME` may be either the
    link or the target). Side finding from the isolation probe:
    capture uid/gid *before* `unshare(CLONE_NEWUSER)` — in the fresh
    namespace `getuid()` returns 65534 (the overflow uid) until the
    map is written, and mapping 65534→65534 is exactly what the
    kernel rejects with EPERM. — *found from the 2026-12-02 v0.1.0
    field failure; reproduced and verified both layouts on the dev
    box; the whitelist build keeps the same rule for its bind
    targets — `bind_etc` canonicalizes both ends before mounting.*

99. **On an rpm-ostree (Fedora Atomic) layout the top-level trees are
    symlinks into `/var`, and the kernel checks `lnk_file` on the
    link's OWN label when the rootfs build follows them — the check
    is split and kernel-version-dependent.** `stat`-ing a link
    (lstat/statx) is a `getattr` on every kernel; *following* a link
    during a path walk (an `open` through it, or `mount(2)`'s
    `LOOKUP_FOLLOW` target resolution — a bind's source resolves the
    same way, `do_loopback`'s `kern_path`) is an enforced `read` on
    the v0.1.0 field machine's kernel (the avc: `denied { read } …
    tclass=lnk_file` on each of `/root` `/home` `/opt` `/srv`, then
    `mount(none, /root, tmpfs): Permission denied`) — but NOT on the
    7.3.6 dev kernel (probed, Enforcing: readlink/stat/follow all
    clean with the grant-less module, on a real fs *and* on an
    overlay mount), and no mainline `fs/namei.c` from v4.18 through
    7.3.7 contains such a check (the follow path is
    `may_follow_link` (DAC-only) + `security_inode_follow_link`
    (SELinux no-op) + `get_link()`), so it is a kernel-specific
    check; the field machine's `uname -r` would pin the range. The
    module therefore carries `lnk_file (getattr read)` on the ostree
    link types (`admin_home_t`, `home_root_t`, `usr_t`, `var_t`) plus
    `var_run_t` (a demoted `/var` enumerates the `/var/run` → `/run`
    child): required on a kernel with the follow check, dead weight
    on one without (and on a non-ostree layout the links are absent).
    Second half of the same layout: a wholesale `/var` mask hides a
    bind target under it (the ostree home at `/var/home/<user>`), so
    the mask plan now *demotes* a mask tree that has a protected path
    (the app's home, an existing XDG bind target, an existing
    `rw_bind`) beneath it to a cover of each direct child — the
    branch holding a protected path recurses (a visited set breaks
    link loops; children whose canonical lands in the rebuilt `/dev`
    `/sys` `/run` `/tmp` trees are never covered, or the fresh `/run`
    would be hidden), covers land deepest-first (hidden mounts keep
    their `/proc/mounts` lines, which the rootfs test's assertions
    rely on), and a target a shallower cover swallows is re-created
    as an empty dir behind its link (a symlinked `/srv` keeps the
    empty-dir look instead of dangling). The app side needed only
    `var_t (dir (getattr open read search))` to traverse the
    unmasked branch of the real `/var`; its own top-level
    link-follow already worked via the `non_security_file_type`
    grant. The demotion is also what makes the `read_dir`
    enumeration of `/home`/`/opt` fail-lout (only `NotFound`
    skippable — a stale module must not silently drop other users'
    home masks, the #35 class). — *found from the 2026-12-02 v0.1.0
    field failure (the avc log of `lnk_file read` denials on the four
    links); the follow-check kernel range pinned as far as a local
    kernel source tree allows; **superseded for the build path by
    phase 8.11 (the whitelist root, decision #54)**: the build no
    longer enumerates or masks the top-level trees — the remaining
    host-side link reads are `host_trees`' `lstat`/readlink of the
    carried names, the canonical target of an out-of-carried link, a
    profile bind's source, and the state-tree carry, all of which
    these grants cover.*

100. **The whitelist root (decision #54) resolves the chicken-and-egg
    by building the new root *beside* the old one.** The fresh tmpfs
    is mounted at the build scratch's `root/` dir — a plain subpath of
    the host's `/` — so every bind source stays resolvable *against
    the host root* for the whole build; the swap is a bare `chdir` +
    `chroot(".")` at the end, and only then is the scratch (and with
    it `/var`, `/boot`, `/srv`, `/media`, `/mnt`, `/root`, other
    users' homes) unreachable *by path* — the isolation the old mask
    step provided, only the protected trees are now *absent*, not
    empty. Three implementation gotchas: (1) bind **targets** must be
    created *at bind time* — a later tree bind clobbers any
    pre-created subdir of the same name, so only the top-level
    home-bind target is pre-created in the skeleton; (2) the skeleton
    pre-creates only `usr`/`etc`/`opt`, so `host_trees` must
    `create_dir_all` before every bind and tolerate the missing
    placeholder of the usrmerge names (a non-usrmerge layout's
    real-dir `/bin` would otherwise `mount()` onto a nonexistent
    target — caught in review, never in a test); (3) in
    `/proc/mounts` lookups the root mount's path is `/` and its
    prefix is `/` itself — `format!("{mp}/")` yields `//`, which no
    path starts with. B mounts the namespaced `/proc` over the plain
    skeleton dir (the rootless-container pattern — verified working on
    the dev VM). — *implemented in `1954071` (the build + unit test),
    `5c03515` (the integration test), `643605a` (the conditional
    `/opt` grant), `414abd7` (the `mask` field is now a hard parse
    error), `9feeacb` (the comments); full suite green single-threaded
    on the dev VM (kernel 7.3.6, enforcing).*
101. **The audit loop is the module's test suite: the 8.11 dev-VM
    field run (confined, enforcing, kernel 7.3.6) closed exactly
    five grant gaps, each as one precise AVC record** (all in
    `7c1731f`; the whole record is now zero denials — the shell
    probe, the foot GUI, and the `/opt` → `/usr` conversion).
    The module's grant set had been predicted for the *old*
    build's operations and for ostree; the whitelist build's new
    operations each needed their own. (a) The #99 `lnk_file`
    family is layout-dependent: ostree's layout links are
    `var_t`/`usr_t`/`var_run_t`, a plain usrmerge box's *same
    names* are `bin_t`/`lib_t` links (`host_trees` lstat's each),
    and a top-level link created by hand (the manual `/opt` →
    `/usr` conversion) carries `root_t` — all three now in the
    family. (b) #99's kernel-split note is not universal: the
    7.3.6 dev kernel probed clean on the host's own layout links
    but **does** enforce the follow-`read` on the `tmpfs_t`
    links the new root carries — B, still `apse_t` before its
    exec, canonicalizes the capability set against them. (c)
    `rmdir(2)` is a dedicated hook: `remove_name` on the
    *parent* and `rmdir` on the dir — both, for
    `clear_placeholder`'s skeleton placeholder in the new-root
    tmpfs. (d) The shim compile's PATH walk (decision #42) stats
    `~/.local/bin` — `home_bin_t`, because its last component is
    `bin` — in *both* domains: the pinned `cc` (`apse_t`) and
    its children (cc1/as/ld/collect2, out of the `bin_t` exec
    transition). Field-run methodology that bit:
    `/var/log/audit/audit.log` is root-only — an unprivileged
    `ausearch` silently returns nothing (a false zero-denial
    baseline; use `sudo ausearch` with BEFORE/AFTER deltas — the
    log holds ~28k historical AVCs); GNU `stat` does not
    dereference by default (a probe's inode "mismatch" was the
    link's own tmpfs inode — `stat -c %F` saying `symbolic link`
    is the tell); foot's exit 230 after the TERM cascade is
    normal (its pty slave gets SIGHUP); the dev VM has no
    `script` (use a python pty runner); and a nested `awk`
    inside `$(…)` inside a double-quoted `bash -c` string breaks
    the parse and aborts the *rest* of the script — keep probe
    scripts awk-free.

102. **`cargo fmt` on the dev machine rewrites two committed-clean
    files.** The local rustfmt 1.11.0 drifts from the toolchain that
    formatted `src/sandbox/mounts.rs` + `tests/sandbox_integration.rs`
    (the `1954071` era): a blanket `cargo fmt` during a refactor
    sweeps them, and CI's runner toolchain does *not* agree with the
    local one. In an in-scope refactor: `cargo fmt`, then
    `git checkout` those two files if the sweep touched them — never
    commit the drift (LESSONS #8). **Resolved 2026-12-11:** the drift
    was absorbed in `a535fdb` (a standalone rustfmt commit, checked
    clean), so `cargo fmt` is now a no-op tree-wide and
    `cargo fmt --check` passes; the revert step only applies again if
    a future toolchain bump re-drifts the tree. — *phase-9 refactors,
    2026-12-11.*

103. **This container's sandbox-test baseline is 23 env failures.**
    No session bus + read-only `/sys/fs/cgroup` → 23 sandbox tests
    fail here regardless of the diff (they need the dev VM — AGENTS.md
    "CI runs on a headless runner"). Verify refactors with
    `cargo test --locked --no-fail-fast -- --test-threads=1` (plain
    `cargo test` fail-fasts after the first failing binary and hides
    the later targets) and prove zero new failures by diffing the
    failure list against a stashed-HEAD run. — *phase-9 refactors,
    2026-12-11.*

104. **The release tag and Cargo.toml's version are two separate
    numbers — bump the crate version with every release.** The release
    workflow stamps asset names from the *tag* (`v0.2.0` →
    `apse_0.2.0_linux_amd64`), but the binary's own metadata
    (`apse --version`) comes from `Cargo.toml`; v0.2.0 shipped a
    binary that reported `apse 0.1.0` (found 2026-12-13 after the
    release was published — the tag was cut without the bump).
    Checklist per release: bump `version` in Cargo.toml (+ `cargo
    update -p apse` for the lockfile), *then* cut and push the tag.
    — *v0.2.0 release, 2026-12-13.*

105. **A GPU in the sandbox needs the whole device-*discovery* chain,
    not just the device nodes — and the failure is silent.** `--gpu`
    binds `/dev/dri` (card + render nodes, ACLs and `dri_device_t`
    labels intact) and the `/usr` mirror carries the Vulkan loader +
    Mesa drivers, yet `vkcube` fell back to llvmpipe with RADV logging
    "Removing driver ... due to not having any physical devices". Every
    permission layer was healthy (the card node opened, `DRM_IOCTL_VERSION`/
    `AMDGPU_INFO`/`MODE_GETRESOURCES` all answered, PCI IDs readable via
    `/sys/class/drm`) — the blocker was a **missing sysfs bind**: libdrm's
    device matching maps each `/dev/dri` node (read from its `st_rdev`)
    back to its DRM device via `/sys/dev/char/<major>:<minor>/device/drm`,
    and the `/sys` rebuild bound only `devices/` + `class/`, so every
    probe got `ENOENT` and no device was ever correlated. Fix: carry and
    bind `/sys/dev` too (`scratch_and_carry` + `rebuild_sys`, decision
    #56). The diagnostic that found it: strace the enumeration and grep
    the `/sys/dev/char` probes — the delta against a host strace is the
    missing piece. Lesson: when a GPU/Vulkan app "can't see" hardware in
    a sandbox, check the *discovery* paths (sysfs correlation, udev,
    `/sys/dev`) before the permission layers — a raw-ioctl probe proves
    the node works but says nothing about discovery. — *task 10.1 field
    verification, 2026-12-13.*

106. **A confined supervisor's AVC wave can be glibc NSS, not apse's
    logic.** The first confined GPU run's denials were dominated by the
    *supervisor* (`apse_t`) reaching `systemd_userdbd_t`/`homed_t`/
    `machined_t`/`nsresourced_t` and reading `/etc/passwd`/sysctls —
    which looks like apse over-reaching but isn't: the render-group
    precheck (`getgrnam("render")`, run in S before the fork) resolves
    through Fedora's `nsswitch.conf` (`group: files systemd`), so glibc
    reads the group/passwd files *and* the `systemd` NSS backend talks
    to the user-identity services over the session bus. apse never names
    those services (its only D-Bus peer is `org.freedesktop.systemd1`).
    Lesson: before granting a confined process's "mysterious" D-Bus/
    file denials, check whether glibc NSS (or another libc facility) is
    the *real* caller — the fix is usually a deliberate grant of the
    resolution path, not a reversal of the confinement model. (This was
    *not* the `domain`-attribute question — the app's own denials were
    four ordinary oversights; decision #57.) — *task 10.1 confined AVC
    wave, 2026-12-13.*

107. **A liveness probe and a bind refusal must agree by construction
    — `apse ps` reuses decision #40's exact rule.** The new `ps`
    subcommand classifies each per-instance socket with the same
    `connect(2)` probe `prepare_bind_path` uses (accepted → live,
    `ECONNREFUSED` → stale, anything else → *unknown*, never a guess),
    so "what `ps` says is running" is exactly "what a new `run` would
    collide with" — no second source of truth, no drift. The same
    discipline caught a real test bug during development: the probe
    helper enumerated the *parent* apse dir while the tests bound their
    sockets in the *instance* dir, and every "live" assertion failed
    with a plausible-looking `Stale` — when a liveness test fails,
    check *which directory* was enumerated before suspecting the probe.
    — *task 11.1, 2026-12-14.*

108. **A derived identity file is only as good as the symlink that
    makes the consumers agree — re-create the tmpfiles.d invariant in
    the new root.** The per-instance machine-id (task 8.12) is bound
    over `/etc/machine-id`, but dbus reads
    `/var/lib/dbus/machine-id` — a symlink the *host's*
    tmpfiles.d(5) config maintains. In a fresh whitelist root that
    symlink does not exist, so the two identity sources would
    silently disagree (systemd says X, dbus says "none" or invents
    one). The build re-creates `/var/lib/dbus` + the symlink
    unconditionally — mirroring a host-side invariant is part of
    carrying the file, not optional polish. — *task 8.12,
    2026-12-14.*

109. **A `pre_exec` that forgets the signal mask hands the child a
    SIGKILL-only lease — and a doc claiming a backstop the code never
    set is worse than no doc.** The first cut of the keyring sidecar
    (task 6.6) blocked the signal mask around the spawn loop (the
    signalfd pattern) but did *not* reset it in the children's
    `pre_exec`, so `dbus-daemon` and `gnome-keyring-daemon` inherited
    a mask with SIGTERM blocked: every teardown ran the 2 s + KILL
    path, and a SIGKILL'd sidecar would have left the bus daemon
    holding the instance socket forever. The module doc meanwhile
    claimed a `PR_SET_PDEATHSIG` backstop that the code never armed.
    The satellites (`dbus_proxy.rs`, `xwayland.rs`) already carry the
    fix — reset the mask in `pre_exec`, arm `PR_SET_PDEATHSIG` — so
    the rule is: **any child spawned from a signalfd loop must reset
    the mask in `pre_exec`**, and when a module doc names a safety
    mechanism, the mechanism must exist (or the doc must not). The
    `LD_PRELOAD` re-arm shim is *not* needed for a plain pdeathsig:
    the signal is delivered at exec time, before any constructor
    runs. — *task 6.6, 2026-12-14.*

110. **Two mediation layers that never intersect deny everything —
    and the user's probe is the only instrument that sees it.** The
    supervisor's AF_UNIX mediation consulted *only* the socket grants,
    and every grant apse creates is `Connect`-mode (nono's
    `permits_bind()` is false), so `bind(2)` was denied **everywhere,
    unconditionally** — while the fs grants (`/tmp` RW, the private
    home) said the app could write there. Neither layer was buggy in
    isolation; the gap was that they never consulted each other
    (decision #59a: pathname AF_UNIX now falls back to the `ReadWrite`
    fs grants — Landlock already enforces the write side, so the
    fallback only stops the supervisor contradicting the floor).
    Detected in the field by a Chromium/Electron app that would not
    start (its SingletonSocket bind denied) — and *confirmed* by a
    three-line python probe run inside the sandbox (`bind` EACCES in
    every granted dir, everywhere): when two mechanisms disagree,
    probe the boundary directly instead of reading either
    implementation. The app's own log line (`deny bind … (not
    granted)`) named the mechanism but not the contradiction; the
    probe proved it. — *the Goose field run, 2026-12-14.*

111. **A bind target the build cannot create is a field failure, not
    a code bug — the XDG config dir is the app's own.** The fontconfig
    hook (decision #60) was first bound at `/etc/fonts/local.conf`
    (the task-8.10 per-instance /etc carry). Three dev-VM failures in
    a row: the top-level bind list required the target to pre-exist
    (Fedora ships none); creating it hit the host's **root-owned**
    `/etc` (EACCES — the build runs as the user's uid); and the
    capability-set grant assumed the bind had happened (a grant on a
    missing path is a hard error). The fix was not a better bind — it
    was **not binding at all**: the hook was written into the app's
    own `$XDG_CONFIG_HOME/fontconfig/` (the private state tree's
    `config/` subdir), where the stock `conf.d/50-user.conf` already
    includes it via `prefix="xdg"`. The app's private config dir needs
    no bind, no file-level grant, and no SELinux label of its own
    (it is `apse_state_t`, already fully granted). When a customization
    hook needs a host-owned path, prefer the app's own XDG dirs — the
    host's `/etc` is root-owned and the user-uid build can't write it.
    — *the fontconfig field runs, 2026-12-14.*

112. **A whole-tree bind of `/etc` carries the systemd-resolved
    *symlink* — and the sandbox's fresh `/run` has no target for it.**
    The whitelist rootfs binds the host's `/etc` tree as-is, so the
    sandbox's `/etc/resolv.conf` is the symlink into
    `/run/systemd/resolve/…` — but the sandbox's `/run` is a fresh
    tmpfs, so the target is missing and `getaddrinfo` finds no
    nameservers: every lookup fails with "Could not resolve host"
    (decision #61, found by the Goose field run — `curl` in the sandbox
    failed while the supervisor's only denial was the
    `io.systemd.Resolve` socket connect, Chromium's D-Bus resolver
    probe, which is *not* the cause — glibc's fallback then hit the
    dangling link). The fix: read the host's effective resolv.conf
    **host-side, before the swap** (the symlink resolves fine there),
    copy it into the per-instance runtime dir, and single-file-bind it
    over the new root's `/etc/resolv.conf` — **without canonicalizing
    the target** (it dangles inside the sandbox; the kernel covers the
    symlink dentry, and the host's own file stays untouched). General
    shape: any tree bind that crosses into a fresh tmpfs can carry a
    dangling symlink; the fix is to materialize the content into a
    granted dir, like `hosts`/`hostname` already do.
    — *the DNS field run, 2026-12-14.*

113. **A headless VM without the `render` group breaks two
    assumptions the test suite made.** (1) The vulkan-wiring
    integration probe runs `--gpu`, and the `--gpu` precheck fails
    *before the fork* with the render-group error — a host where the
    user is not in `render` must skip the probe, not fail it (the
    suite's skip-guard family). (2) With the user-fonts overlay
    (decision #60) on, `capability_set` grants `/run/host`, which
    the **supervisor (S)** builds on the *host* side: a host
    without `/run/host` (it is not standard; the dev box has it)
    makes the capability set fail and the supervisor disables
    itself — and with the supervisor off, every trapped syscall
    (the loader's `openat`s included) is answered with the notify
    filter's default `ENOSYS`, which surfaces inside the sandbox as
    `error while loading shared libraries: …: Error 38` for *every*
    dynamic binary — a misleading symptom for a host-side problem.
    **The real fix is in the code, not the host:** `/run/host` is a
    *sandbox-only* path (the build creates it in the new root's
    fresh `/run`; it never exists on the host), so the fonts grant
    must be keyed on a predicate that answers per view
    (`mounts::user_fonts_target_exists()` — false in S, true in B
    after the build), the same shape as the resolv-target guard.
    An unconditional `allow_path("/run/host")` makes S's copy of
    the set fail on any host without the dir — which is *every*
    stock host, since nothing standard creates it.
    — *the VM test run, 2026-12-15.*

114. **The keyring-daemon micro-sandbox cannot use the run
    pipeline's seccomp-notify supervisor — it must be Landlock-only.**
    `nono`'s `apply` installs a seccomp-notify filter that traps
    `openat` *before* the path is resolved, and expects a supervisor to
    answer each trapped call against the capability set. The keyring
    daemons (`dbus-daemon`, `gnome-keyring-daemon`) open `/proc` paths
    (`/proc/sys/kernel/*`, `/proc/machine-id`, …) that a minimal daemon
    rootfs — which deliberately carries no `/proc` — cannot resolve. A
    trapped `/proc` open the supervisor cannot answer deadlocks the
    daemon (LESSONS #113's `ENOSYS` cascade, one floor up). The fix is
    to skip the notify filter entirely and apply **only** the Landlock
    half (`policy::apply_landlock_only`): Landlock resolves paths itself
    and denies everything not granted, which is exactly the path-confined
    floor a daemon needs, with no syscall mediation and no supervisor
    thread. **The general rule:** a sandbox whose workload opens paths
    its rootfs does not carry cannot run a path-mediating notify
    supervisor — use Landlock-only, or carry the paths.
    — *the keyring-sandbox implementation, 2026-12-16.*

115. **A forked sandbox host that spawns the workload must own *and reap*
    it — child handles cannot cross the fork.** The first cut of the
    keyring daemon host tried to spawn `dbus-daemon`/`gnome-keyring-daemon`
    and hand the `Child` handles back to the sidecar's poll loop. That is
    impossible: the host enters a **pid namespace**, so its children live
    in a different pid space, and a `Child` (a pid + a wait slot) is only
    meaningful in the process that spawned it. The host must spawn the
    daemons *itself* and run the signalfd/poll teardown loop itself (the
    host is the daemons' parent and reaper inside the pidns); the sidecar
    just `waitpid`s the host and forwards its exit code. The same shape
    as the run pipeline's S-branch (which reaps A, which carries B) — one
    fork layer per namespace boundary.
    — *the keyring-sandbox implementation, 2026-12-16.*

116. **A Unix socket a daemon *creates* cannot be single-file bound
    before it exists — bind its directory instead.** The keyring
    sandbox's first rootfs build tried to bind the private bus socket
    as a single file (the §4 decision as first written). Field run on
    the enforcing box: ENOENT — `dbus-daemon` **creates** the socket at
    its `--address` path (unlink + rebind, replacing the inode), and
    the sidecar only probes for a *stale* socket, never binds one. Two
    failure modes in one: (1) the file does not exist at build time, so
    `mount` has nothing to bind; (2) even a pre-bound file would be
    dead — the daemon's unlink+rebind replaces the bound dentry's
    inode. The fix: bind the socket's **directory** at the identical
    sandbox-side path (a dedicated per-run dir — *not* the host
    instance dir, whose `wayland-1`/`dconf/`/`etc/` would leak into the
    daemon's reach), and move the Landlock grant from `allow_file` on
    the (absent) socket to `allow_path` on the dir. **The general
    rule:** you can only bind what exists; a bind of a path a process
    creates later must bind an ancestor that exists.
    — *the keyring-sandbox field runs, 2026-12-16.*

117. **A `setxattr security.selinux` context string must carry a valid
    (user, role, type) triple — a missing `roletype` is EINVAL, not an
    AVC.** The keyring daemon's `/tmp` relabel wrote
    `unconfined_u:unconfined_r:apse_tmp_t:s0:cN` and the kernel
    rejected it outright: `SELINUX_ERR op=setxattr invalid_context` +
    `EINVAL` — and **permissive does not absorb it** (it is a context
    validation, not a policy decision). Cause: `apse_tmp_t` had only
    `(roletype object_r apse_tmp_t)`; the relabel builds its string
    from the *current* label's user/role (post-MCS-narrowing that is
    `unconfined_r`), and the triple `unconfined_u:unconfined_r:apse_tmp_t`
    had no roletype mapping. `apse_t`/`apse_app_t` already carried
    `(roletype unconfined_r …)` for exactly this reason — the same fix
    shape as the earlier `unconfined_u:unconfined_r:apse_t` failure.
    Fix: `(roletype unconfined_r apse_tmp_t)`. **The general rule:**
    when relabelling by explicit context string, the type must have a
    roletype for every role the string may carry — check both roles,
    not just `object_r`.
    — *the keyring-sandbox field runs, 2026-12-16.*

118. **A bind of a file a daemon *recreates* must bind the directory —
    an inode-pinned bind dies on restart.** The keyring sandbox's dir
    bind (LESSONS #116's fix) first used a per-run scratch dir as the
    source: it worked for one run, but the daemon and the app restart
    *independently*, and every restart of `dbus-daemon` unlinks +
    rebinds the socket — a file-bound inode would go stale the moment
    the daemon crashed. The stable shape: the socket lives in a
    sidecar-created, run-surviving `<inst>/bus` dir; the daemon and the
    app each bind **that dir** at the identical in-sandbox path, and a
    dir bind shares the dentry, so the socket's churn is invisible to
    both sides. **The general rule:** before binding a file, ask who
    creates it and whether it can be replaced in place — if yes, bind
    the nearest ancestor dir that outlives every replacement.
    — *the keyring-sandbox field runs, 2026-12-16.*

119. **The same roletype trap as #117, on the exec-context path:**
    `/proc/self/attr/exec` builds its context string from the current
    label's user/role (`unconfined_u:unconfined_r:apse_keyringd_t:s0:cN`),
    and the kernel validates the `(user, role, type)` triple in
    `security_context_to_sid` — a missing `roletype unconfined_r
    apse_keyringd_t` is EINVAL at the write, **not an AVC**, so
    permissive does not absorb it and the daemons stay `apse_t` with
    no denial logged. Diagnosis marker: the s0-range retry (commit
    `0e424c0`) also EINVAL'd, proving the failure was the triple, not
    the category. Fix: the roletype (`9a98ac1`); both daemons then
    ran `apse_keyringd_t:s0:cN` on the next field run. **The general
    rule:** any code path that *writes a context string* (exec,
    create, relabel) needs the type to carry a roletype for every role
    the string may carry — the check is in `policydb_context_isvalid`,
    upstream of any policy decision, so permissive never sees it.
    — *the keyring-sandbox field runs, 2026-12-16.*

120. **A socket object carries its creator's label, not the
    filetrans label — so the app's `connectto` is checked against the
    *creator domain*.** The keyring sandbox's one-domain shape
    (`apse_keyringd_t` for both children) meant the app's connect to
    `bus-priv.sock` was checked against `apse_keyringd_t`; under
    enforcing it would be denied, and the tempting quick fix
    (`allow apse_app_t apse_keyringd_t connectto`) hands the *app* a
    rule against the sensitive daemon — and the bus will grow
    portals/services, so the socket must not carry a `keyringd` label
    at all. Fix: a separate `apse_busd_t` domain for `dbus-daemon`
    (the creator), the app's connect rules landing on it, and each
    daemon forked by hand with **its own** `/proc/self/attr/exec` write
    + **its own** Landlock floor in the forked child (real code before
    the exec — *not* a `pre_exec` closure, which is async-signal-safe
    only) — a shared pending exec SID cannot give two children
    different domains. The `unconfined_r` roletype is mandatory on the
    new type (LESSONS #119's trap again). **The general rule:** when a
    socket's *consumer* needs an allow, ask whose label the socket
    object carries — the creator's — and make the creator's domain the
    right one for the consumer, instead of granting the consumer
    against whatever domain happens to create it.
    — *the keyring-sandbox field runs, 2026-12-16.*

121. **A forked daemon child inherits the parent's controlling
    terminal — `setsid()` before the exec, and `dup2` *before* the
    `close` when redirecting fd 1/2.** The keyring micro-sandbox's
    daemon children reached the *user's* PTY through the inherited
    ctty (glib/dbus `/dev/tty` opens → the `user_devpts_t` wave),
    independent of any fd 1/2 redirect. `setsid()` in the child
    pre-exec drops the ctty (a new session has none), so a
    `/dev/tty` open fails ENXIO and the daemon falls back to no
    terminal — the right posture for a service. The fd redirect has
    its own trap: **both `dup2`s must run before the `close` of the
    `/dev/null` fd** — closing it after the first dup2 leaves the
    second reading a closed fd (the fd-2-still-the-log bug). And the
    bus's stdout (fd 1) is the address pipe, dup2'd by the spawner
    *after* pre-exec runs, so the redirect must not clobber it.
    — *the keyring zero-AVC closure, 2026-12-17 (`30c5819`).*

122. **Relabel the mount root *and* its pre-existing child dirs —
    and bind daemons at the host-shaped path, never through a
    relabeled `/run`.** Relabeling the `/run` mount root to
    `apse_tmp_t` alone leaves an existing child dir (`/run/apse-keyringd`)
    on the old `tmpfs_t` label, so a socket created inside it lands on
    the wrong type. And a daemon that binds at the *sandbox-shaped*
    path (under the relabeled `/run`) resolves its bind source inside
    the fresh `/run` and comes up ENOENT — the bind target and both
    Landlock sets must use the same **host-shaped** path the daemon
    actually binds at (`sandbox_bus_socket_dir_in_daemon`).
    — *the keyring zero-AVC closure, 2026-12-17 (`30c5819`).*

123. **The whitelist rootfs build's bind targets need explicit
    `mounton` grants on the scratch's types — and a module type joins
    no base attribute, so attribute rules never reach them.** The
    first confined Firefox run hit two silent EACCES failures: the
    carried `/dev` nodes and per-instance `/etc` files bind over
    `user_tmp_t` scratch files, and the user-fonts overlay mounts over
    a dir on the fresh `/run` tmpfs. The fix is explicit grants
    (`user_tmp_t` dir+file `mounton`, `tmpfs_t` dir `mounton`), **not**
    the `file_type` attribute rule — a module type joins no base
    attribute (LESSONS #53), so `(allow … file_type …)` never reaches
    `user_tmp_t`. The overlay's EACCES produced **no AVC** (the
    mount-on check fails before the audit hook for a compound
    overlay mount) — diagnosed by `--no-selinux` succeeding and C
    replicas in the exact userns layout passing.
    — *the confined Firefox run, 2026-12-17 (`8d499e1`).*

124. **The GPU precheck must probe render-node access, not group
    membership.** On Fedora, systemd-logind drops a per-seat
    `user:<seat-user>:rw-` ACL on the `/dev/dri/*` nodes at graphical
    login, so a user can have full GPU access without being in the
    `render` group — the old `getgrnam("render")` check refused a box
    that could render. The honest check is a real `open(O_RDWR)`
    probe of the `renderD*` nodes (sorted by major/minor): it resolves
    the group, the ACL, and the mode bits in one syscall, and matches
    what the `/dev/dri` bind actually delivers to the app.
    — *the confined Firefox run, 2026-12-17 (`bb4cab6`).*

125. **overlayfs leaves a `work/work` marker dir with mode `000` —
    `remove_dir_all` cannot recurse into it, so the scratch teardown
    fails and the scratch leaks.** The kernel's `ovl_workdir_create`
    creates the internal workdir marker with `ia_mode = S_IFDIR | 0`
    (`fs/overlayfs/super.c`) — an unopenable dir. `remove_dir_all`
    recurses by opening each subdir, hits EACCES on the marker, and
    the whole teardown fails with "Permission denied", leaving the
    per-run scratch on `/var/tmp`. The fix (`make_scratch_removable`)
    walks the scratch before the removal and restores a walkable mode
    on any 000-mode dir — it is the run's own discarded content, so
    the chmod is safe. **The general rule:** when tearing down a tree
    that a kernel filesystem populated, expect internal nodes with
    hostile modes and fix them before the recursive removal.
    — *the confined Firefox run, 2026-12-17 (`f5e0a25`).*

    **Addendum (2026-12-18, the 8.12 dev-VM run):** the chmod alone
    is not enough under SELinux — the kernel's `ovl_workdir_create`
    also leaves a `#NNNNNN` **char device** node (0,0) inside the
    marker, and `remove_dir_all` needs `getattr` + `unlink` on it.
    The `chr_file` denials in the audit log looked like a mis-parse
    of the GLib atomic-write pair; they were real (a separate class
    and object). The module needed `apse_t → tmp_t (chr_file
    (getattr unlink))` or the scratch kept leaking (EACCES) even
    with the chmod in place — field-verified: the leak persisted
    until the grant landed, then every run tore down clean.

126. **A `capability_set` grant for a sandbox-only path must key on
    the *current view's* existence — S and B disagree on purpose, and
    `allow_path` turns a missing path into a hard error.** The
    capability set is built identically in S (the supervisor, forked
    pre-build, never chrooted) and B (post-build, pre-exec), from one
    pure function. That works for host paths, but a path the *build
    creates* — `/run/host/user-fonts` (#113), `/opt/apse/<app-id>`
    (decision #63's mount point) — exists only in B's view: S sees the
    host root, where it does not exist, and nono's `allow_path`
    hard-fails on a missing path. The unguarded grant killed the
    supervisor ("capability set unavailable … Path does not exist"),
    and the LESSONS #113 cascade followed: the seccomp-notify filter
    still trapped the app's syscalls with no responder → default
    ENOSYS → the dynamic loader failed (`libtinfo.so.6: cannot open
    shared object file`, exit 127) — a loader error that looked like a
    separate bug but was the disabled-supervisor symptom. The guard
    (`user_fonts_target_exists`, `app_dir_mount_point_exists`) answers
    per view: S skips the grant, B makes it. **The general rule:**
    any grant whose path is created by the rootfs build needs a
    view-differing existence guard, or the S-side build of the shared
    pure function dies before B ever runs.
    — *the app_dir field run, 2026-12-17.*
127. **A signalfd built without `SFD_NONBLOCK` can hang a `poll`
    loop, and a `None` signalfd read is a race, not a closed fd.**
    Every apse loop reads with nix's `SignalFd::read_signal`, which is
    a **blocking** `read` that only returns `Ok(None)` on `EAGAIN` — on
    a blocking signalfd it parks until a signal arrives, so a single
    non-stop signal (the `SIGCHLD` a forked fake child raises) would
    hang the loop instead of falling through to the other fds; and
    once the fd *is* nonblocking, `poll`-then-`read` still races (the
    record can be consumed between the two), so `None` means "nothing
    to act on, re-poll" — treating it as "the fd is closed" killed the
    loop on a race that happens under load. Both fixed in
    `fds::setup_signalfd` and the three loops (`479b3be`). The test
    harness's own lesson: a forked child inherits the parent's *blocked*
    signal mask and ignores the teardown's SIGTERM — clear the mask
    **before** the fork (`testutil::unblock_all`), never in the child's
    `pre_exec`, which races the exec (the ~40%-hang version).
    — *the Task 1 harness, 2026-12-18.*

128. **A fix to a shared contract must chase *every* consumer, not just
    the ones in the diff.** LESSONS #127's `None`-means-re-poll fix landed
    in `fds::setup_signalfd` and the three satellite loops (`479b3be`) but
    left the two shared proxy consumers behind: `handle_signal` still mapped
    the nonblocking read's `Ok(None)` to a fatal "signalfd closed" and
    `run_signal_loop` read without polling first — so every `apse wayland`
    mode died instantly in the field (`d01ce88`). When a primitive's
    contract changes, grep for every reader of it, not just the call sites
    the original bug report named.
    — *the 6.5.9 field run, 2026-12-18.*

129. **The audit stream is `info!`-level, and the default `RUST_LOG`
    filter is `warn` — a field run without `RUST_LOG=info` sees *no
    audit records at all*, and the gate looks broken when it is only
    unobserved.** The 6.5.9 field run's first leg "failed" for exactly
    this reason: the relay held the copy (the host clipboard was
    unchanged — the gate *was* working), but the `audit` target's
    `gate=held`/`gate=released` lines were filtered out of the relay's
    log, so there was nothing to read the state from. The docs say it
    (`RUST_LOG=warn` silences the stream, `src/proxy/audit.rs`), and
    the CLI has the same trap elsewhere (`--print-address` prints
    instead of logging for it, `src/main.rs`). When verifying a
    logging-backed feature in the field, set the log level first —
    or verify through an observable that is not a log line.
    — *the 6.5.9 field run, 2026-12-18.*

130. **Rebasing a branch rewrites every hash its own docs cite.** The
    morning quality sweep's commits cited each other by hash in
    `docs/quality-sweep-2026-12.md`, `docs/test-coverage-plan.md` and
    LESSONS #127/#128; a later rebase rewrote all 13, leaving 26 dead
    references (`f586077` remapped them by subject). Run
    `scripts/check_doc_refs.py` *after* any history rewrite, not only
    when docs change — and it scans `*.md` only, so grep `.yml`/`.rs`
    comments for backticked hashes too.
    — *quality sweep B, 2026-12-18.*

131. **A `-1` "reaped" sentinel on a pid handle is a `kill(-1, …)`
    waiting to happen.** `keyringd`'s `DaemonChild.pid` was marked
    `Pid::from_raw(-1)` after `waitpid` so a second `reap` would not
    double-wait, but `terminate_pid` `kill()`ed the handle's pid
    unconditionally — a reaped-then-terminated handle signalled *every
    process the caller can* (`kill(-1, …)` is a broadcast). The same
    `reap` mapped a `waitpid` **error** to exit code 0, so a failed
    reap read as "exited cleanly". Fix: `Option<Pid>`, `reap` returns
    `Option<i32>` (None on error, clears the handle), `terminate_pid`
    no-ops on a cleared handle. An "invalid" sentinel that is still a
    *valid-looking* value (a pid, an fd, a length) is a bug magnet;
    make absence representable (`Option`/`-1`→None), not encoded.
    — *keyringd reap audit, 2026-12-19; `src/sandbox/keyringd.rs`,
    quality-sweep-2026-12-b.md #15.*

132. **A `pdeathsig` is a wake-up, not a death guarantee — for a
    pid-ns init.** `keyringd` tried a `pdeathsig` SIGKILL cascade
    sidecar→A→B to reap the daemons when the sidecar died. Field-
    disproved: the signal *is* delivered across the pidns boundary
    (`si_code=SI_USER`, `si_pid=0` — decision #42's strace marker) but
    B, being pid-ns init, **ignores the default-action signal**
    (decision #13) and survives. Delivery and killability are two
    separate kernel steps; pid-ns-init breaks the second. Fix: port
    decision #42's A←S leg (sidecar `pdeathsig = SIGUSR1` on A →
    flag-only handler → `EINTR` wake-up) and add the **explicit
    `kill(B, SIGKILL)`** that the run pipeline gets from its
    `AppKillGuard` — a SIGKILL from an ancestor namespace *is*
    delivered to a pid-ns init. The daemons keep `pdeathsig = SIGTERM`
    (they are ordinary children, so it does kill them). Never assume a
    `pdeathsig` will *kill* a pid-ns init; pair it with an explicit
    SIGKILL from the ancestor namespace.
    — *keyringd lifetime backstop, 2026-12-19; PLAN.md decision #66,
    `src/sandbox/keyringd.rs`.*

133. **A dedicated type's "user inspection" floor must cover the actions
    users actually take — `rm -rf` of a non-empty store needs the dir
    write-side perms, not just `getattr`.** The `apse_keyring_t`
    (per-app keyring store, `~/.local/share/apse-keyring/<app-id>`)
    floor for `unconfined_t` was `dir (getattr open read search)` +
    `file (getattr unlink)` — "inspection" only. But a user who is done
    with an app expects to delete its store, and `rm -rf` of a
    **non-empty** dir needs `dir remove_name` (unlink a member),
    `rmdir`+`write` on the dir itself, and `file`/`lnk_file unlink`;
    creating the store needs `dir add_name`+`create`. Field-confirmed
    2026-12-19: even root (`unconfined_t`) was denied `write`/`add_name`
    on the dir, so neither creating nor deleting worked — the same
    creator-scoped-filetrans-label-is-unwritable-to-unconfined family as
    #91, just on the keyring store. Fix: extend the floor to the full dir
    management set + `file`/`lnk_file` unlink, **still no file
    read/write/create of the keyring material** (the "uses the keyring
    but cannot extract it" boundary is the point of the dedicated type —
    contrast `apse_state_t`, whose floor does carry file read/write).
    Durable rule: when a type gets a "user floor", enumerate the user's
    real lifecycle actions (create, inspect, **delete**) and grant each;
    a stat-only floor that blocks `rm -rf` is a bug users hit first.
    — *keyring-store management, 2026-12-19; `selinux/apse.cil`, see
    #91 for the diagnosis method.*
134. **A `poll` with no timeout on a never-ready fd blocks forever —
    the deadline check never runs.** The readiness gate for the
    sidecars (quality-sweep-B #17) first polled `[readiness fd,
    sigfd]` with `None` as the timeout and checked the deadline each
    iteration; on a child that hangs before its handshake the fd never
    becomes readable and the poll parks indefinitely — the deadline is
    only consulted *between* polls, so it never bounds anything. Fix:
    pass the *remaining* time as the poll timeout and recompute it per
    iteration (`EINTR` just loops; the deadline still bounds the whole
    wait). Second half of the same lesson: **drain the signalfd record
    before returning on a stop signal** — leaving SIGTERM *pending*
    means it is delivered the moment the caller's signal mask changes
    (the test harness's `MaskGuard` restore, in production any
    unblock), and the default disposition terminates the process. The
    gate reads the record (EAGAIN → re-poll) before returning, exactly
    like the supervision loops already do.
    — *sidecar readiness gates, 2026-12-19; `src/fds.rs`.*
135. **A mirrored CLI struct needs a lockstep parse test, and `flatten`
    is the wrong tool when the two structs disagree on a required field.**
    `apse shell` (decision #68 task 13.5) must carry every `run` flag, so
    `ShellArgs` mirrors `RunArgs` field-by-field. The obvious `#[command
    (flatten)] run: RunArgs` is wrong: `RunArgs.command` is
    `required = true` (a `run` needs a command), and `shell`'s payload is
    optional (`$SHELL` → `/bin/sh`), so flatten would inherit the
    requirement and move every flag path to `args.run.<flag>`. The mirror
    plus `to_run_args()` costs a little duplication, but the drift that
    duplication invites is caught by `shell_flags_match_run_defaults`:
    parse the same argv under both subcommands and compare every field.
    Durable rule: when one struct must stay flag-identical to another but
    differs in *one* field's optionality, mirror it explicitly and pin the
    equivalence with a parse test — do not flatten.
    — *`apse shell`, 2026-12-20; `src/cli.rs` (`ShellArgs`,
    `shell_flags_match_run_defaults`).*
136. **A `LD_PRELOAD` shim compiled on demand is a plant surface — and
    a cc-less host silently loses the belt.** The pdeathsig restore shim
    (decision #42/#37) was compiled at run time into the per-instance
    runtime dir, which the sandbox bind-carries read-write: an app could
    plant a `.so` there and the *host* Xwayland sidecar would
    `LD_PRELOAD` it (S1 — code exec on the host, full user privileges).
    Even without the plant, a stock Fedora Sway Atomic desktop has no
    `cc`, so the compile failed and the post-exec belt degraded silently
    (a SIGKILL'd supervisor would leave its child behind). Fix (decision
    #69): compile the shim at **apse's build time** (`build.rs` + the C
    source in the repo), embed the bytes with `include_bytes!`, and
    write them never-reused into `$XDG_RUNTIME_DIR/apse/` — the parent
    of the instance dirs, the arm-socket location class, unreachable by
    the sandbox. The app's copy is bound into the sandbox at a dedicated
    read-only path (`/run/apse-shim/...`, outside the RW-granted
    instance dir) with a Landlock `Read`-only grant. Durable rule: a
    security-relevant artifact that a sandboxed process could *write*
    must not be produced by a run-time compiler writing into a
    sandbox-reachable dir — build it at build time, write it into a dir
    the sandbox cannot reach, and never reuse an existing file.
    — *the pdeathsig shim, 2026-12-21; `build.rs`, `src/pdeathsig.rs`,
    decision #69.*
137. **A bind shares the *source's* inode — so a copied bind source must
    be relabelled to match, or the confined consumer cannot map it.** The
    decision-#69 shim carry copies the host `.so` into the `/var/tmp`
    scratch and `MS_BIND`s the copy into the sandbox. A plain bind
    shares the *copy's* inode, so the label the sandbox's loader sees is
    the copy's default `user_tmp_t` — not `apse_shim_t` — and the
    confined app's `file:execute` grant (only on `apse_shim_t`, LESSONS
    #41) never matched. The live enforcing run exposed it only after
    the copy itself failed on a missing `setattr` (`std::fs::copy`
    fchmods the destination) — two denials, one root cause: the carry's
    copy is a *new* inode whose label must be set deliberately. Durable
    rule: when a rootfs build carries a file by copy+bind, relabel the
    copy to the label the confined consumer's grant keys on, and grant
    the copy's own write path (`setattr`, the `associate` of the scratch
    fs) — a fresh inode inherits neither the source's label nor a grant
    you assumed.
    — *the pdeathsig shim carry, 2026-12-21; `src/sandbox/mounts.rs`,
    `selinux/apse.cil`, decision #69.*

138. **`env_clear` + an allow-list base breaks every test harness that
    handed the app its variables through the launcher's environment.**
    The S5 fix (the app's environment is the *whole* environment: a
    curated allow-list base + the profile's `[env]` + the apse-set
    vars, `env_clear`ed at the exec) is correct for the product, but
    the integration suite's python probes read their own variables
    (`APSE_TEST_INST`, `PROBE_PORT`) with `os.environ[...]` — and those
    used to arrive by inheritance. The fix is not to weaken S5 for the
    tests: the probes' variables now travel through the *sanctioned*
    channel (`APSE_PROFILE_ENV` / `--env KEY=VALUE`, layered onto the
    profile's `[env]`), which is exactly the path a real caller uses to
    hand a variable over. Durable rule: when a confinement change
    narrows what reaches the sandboxed process, audit the test harness
    and any wrapper scripts for variables they assumed would ride
    along — and route them through the new sanctioned channel, never
    through a hole in the confinement.
    — *the S5 env allow-list, 2026-12-21; `src/sandbox/mod.rs`,
    `src/main.rs`, `tests/sandbox_integration.rs`.*

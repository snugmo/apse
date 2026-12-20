//! Per-instance MCS categories (confined mode only; phase 8.2,
//! decision #38): each app instance gets one category `cN` of the
//! user's `s0-s0:c0.c1023` range (a stable foldhash of
//! app-id + instance-id; decision #68 task 13.1 replaced the
//! hand-rolled FNV-1a).
//!
//! The category isolates the instance's **processes**, *not* its
//! **objects**: a `cN` subject may only signal/ptrace/transition a
//! same-`cN` process (a single category is incomparable with any
//! other — stronger than podman's `cNNN,cMMM`), but a
//! `dir`/`file`/`sock_file` created under the `s0` runtime parent
//! takes the *parent's* low level (target-low), so it is `s0`, not
//! `cN`, and any category may access it — file-level separation is
//! the work of the namespaces + landlock rootfs, not SELinux
//! (LESSONS #29).
//!
//! How the category gets there:
//!
//! - **S** (and the standalone proxy/satellites) narrows its *own*
//!   label to the instance's category (`self_reexec_with_category` —
//!   an `apse_t` self-`dyntransition` re-exec of `/proc/self/exe`,
//!   once, before it binds or creates anything). Every child it forks
//!   inherits the range, so the pipeline and satellites all run at
//!   `cN`.
//! - **B** writes the exec context `apse_app_t:<current range>` before
//!   execing the app (`set_exec_context`); the Xwayland and
//!   dbus-proxy satellites do the same for their `xserver_t` /
//!   `apse_app_t` execs, so those *processes* run at `cN`.
//! - The **broker** (shared by all instances) narrows to
//!   **single-level `s0`** the same way (`self_reexec_to_s0`) before
//!   it binds or creates anything, keeping its own subject range
//!   minimal.
//!
//! In unconfined mode (the current label is not `apse_t`) every
//! function here is a no-op and the historical behavior stands.
//!
//! The *why* (the process-vs-object model, the MCS mechanics, the
//! signull gap) lives in `selinux/README.md` ("Per-instance MCS") and
//! `PLAN.md` (decisions #38, #48); keep this module doc a map, not a
//! re-statement.

use anyhow::{Context, Result, bail};
use std::io;

/// The categories available in the user's `s0-s0:c0.c1023` range.
const NUM_CATEGORIES: u32 = 1024;

/// The category space is split in two halves (decision #68, task
/// 13.2): the low half `c0..c511` carries the **app** dimension, the
/// high half `c512..c1023` carries the **full-instance** dimension.
/// A label carries both (`s0:c{a},c{512+b}`); MCS dominance is
/// per-category, so a subject dominates an object iff both halves
/// match — same app + same instance allowed, same app + different
/// instance denied (high half differs), different app denied (low
/// half differs). The two halves are *independent*: an app-half
/// collision does not corrupt the instance-half and vice versa, and
/// a full collision needs two independent hash hits at once.
const HALF: u32 = NUM_CATEGORIES / 2;

/// The fixed seed for the category hash (decision #68). Any constant
/// works — the hash is not adversarial-resistant (the app/instance
/// ids are the user's own strings, decision #68) — but it must be
/// stable: every process computing a category must use the same one.
/// The two halves use different seeds so their hashes are independent.
const APP_SEED: u64 = 0x6170_7365_5f61_7070; // "apse_app"
const INST_SEED: u64 = 0x6170_7365_5f69_6e73; // "apse_ins"

/// foldhash of `input` under `seed`, mod `HALF` — one half of the
/// category pair. `FixedState` is deterministic across processes (the
/// category's stability contract); `finish()` is avalanche-complete,
/// so the modulo samples uniform bits.
fn category_half(input: &str, seed: u64) -> u32 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = foldhash::fast::FixedState::with_seed(seed).build_hasher();
    h.write(input.as_bytes());
    (h.finish() % HALF as u64) as u32
}

/// The **app** dimension (the low half, `c0..c511`): a stable
/// category per app-id, independent of the instance. The same app-id
/// yields the same value in every process.
pub fn app_category(app_id: &str) -> u32 {
    category_half(app_id, APP_SEED)
}

/// The **full-instance** dimension (the high half, `c512..c1023`
/// before the offset): a stable category per (app-id, instance-id).
/// It is a function of the *whole* tuple, so it differs per app even
/// when the instance-id is a shared static default (the realistic
/// case — every app at `instance-id=1`): the coupling is what keeps
/// the instance dimension alive there (decision #68).
pub fn instance_category(app_id: &str, instance_id: &str) -> u32 {
    category_half(&format!("{app_id}\0{instance_id}"), INST_SEED)
}

/// The instance's MCS range, in the canonical single-level form the
/// kernel reports and the re-exec loop guard compares: `s0:c{a},c{512+b}`
/// with `a = app_category(app)`, `b = instance_category(app, inst)`.
/// The two halves are disjoint by construction (`a < 512 <= 512+b`),
/// asserted by `category_pair_is_disjoint`.
pub fn category_range(app_id: &str, instance_id: &str) -> String {
    format!(
        "s0:c{},c{}",
        app_category(app_id),
        HALF + instance_category(app_id, instance_id)
    )
}

pub fn current_label() -> Option<(String, String, String, String)> {
    let s = std::fs::read_to_string("/proc/self/attr/current").ok()?;
    parse_label(&s)
}

/// Parse a canonical category range (`s0:c{a},c{512+b}`, the form
/// [`category_range`] emits and the kernel reports) into its two
/// halves. `None` if the string is not in that form (a plain `s0`,
/// a legacy single-`cN` range, garbage).
pub fn parse_pair(range: &str) -> Option<(u32, u32)> {
    let rest = range.strip_prefix("s0:c")?;
    let mut halves = rest
        .split(',')
        .map(|p| p.trim_start_matches('c').parse::<u32>().ok());
    let a = halves.next()??;
    let b = halves.next()??;
    if halves.next().is_some() {
        return None; // more than two categories: not our form
    }
    Some((a, b))
}

/// Task 13.6 (decision #68's collision backstop): before a run
/// narrows to its pair, check no *other live* instance holds the
/// same `(app, instance)` — the same enumeration and liveness rule
/// `apse ps` uses (decision #58: one row per per-instance runtime
/// dir under `$XDG_RUNTIME_DIR/apse/`, probed with decision #40's
/// `connect(2)` rule). A collision means two concurrent sandboxes
/// would share one MCS pair (and one state tree), so the run refuses
/// instead of silently degrading the isolation.
///
/// The check is **best-effort**: an unreadable apse dir (a first run
/// on a fresh host, a permissions quirk) skips it with a warning
/// rather than failing the run — the namespaces + Landlock floor
/// still separate the instances, and a failed check must never brick
/// a run. The check runs *before* the narrowing (the re-exec would
/// otherwise race the very instance it probes).
pub fn check_no_live_pair_collision(app_id: &str, instance_id: &str) -> Result<()> {
    if !is_confined() {
        return Ok(()); // unconfined mode: no category to collide
    }
    let apse_dir = apse_runtime_dir();
    let rows = match crate::ps::list_instances(&apse_dir) {
        Ok(rows) => rows,
        Err(e) => {
            // Best-effort: an unreadable dir (a first run, a
            // permissions quirk) skips the check rather than bricking
            // the run — the namespaces + Landlock floor still separate
            // the instances.
            log::warn!(
                "collision check skipped: reading {}: {e}",
                apse_dir.display()
            );
            return Ok(());
        }
    };
    let name = format!("{app_id}-{instance_id}");
    if let Some(row) = rows.iter().find(|r| r.name == name)
        && row.state == crate::ps::State::Running
    {
        bail!(
            "another live apse instance already holds {app_id} {instance_id} \
             (MCS pair {} — see `apse ps`); stop it first, or pick a different \
             --instance-id",
            category_range(app_id, instance_id)
        );
    }
    Ok(())
}

/// The per-instance runtime dir root (`$XDG_RUNTIME_DIR/apse/`).
/// Same resolution as `sandbox::mounts::instance_runtime_dir` (the
/// `/run/user/<uid>` fallback) so the collision check and the run
/// agree on where the instance dirs live.
fn apse_runtime_dir() -> std::path::PathBuf {
    let xdg = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let uid = nix::unistd::getuid().as_raw();
            std::path::PathBuf::from(format!("/run/user/{uid}"))
        });
    xdg.join("apse")
}

/// Read the `security.selinux` xattr of a path (its current label).
/// `None` if the xattr is absent (no SELinux on this fs, or the
/// path does not exist). No MAC check on this kernel
/// (`selinux_inode_getsecurity` only converts the inode's SID), so
/// it is safe to call from any label.
///
/// The single `getxattr` wrapper for the relabel paths (the state
/// tree, the keyring tree, the pdeathsig shim — quality-sweep-
/// 2026-12-b.md #20). The *path* must be a `CString`: the kernel
/// reads it as a NUL-terminated string, and a raw Rust byte buffer
/// is not guaranteed to carry a NUL at `len` (a reused allocator
/// block carries stale bytes past it — the kernel walks into them
/// and the call fails `ENOENT` on a mangled path; LESSONS #43).
pub fn path_label(path: &std::path::Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = [0u8; 256];
    // SAFETY: `cpath` is a valid NUL-terminated C string; `buf` is
    // valid for `buf.len()` bytes.
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            c"security.selinux".as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    (0 < n).then(|| {
        let n = n as usize;
        String::from_utf8_lossy(&buf[..n])
            .trim_end_matches('\0')
            .to_string()
    })
}

/// Set a path's `security.selinux` xattr to the exact context
/// `want` — the 7.2 setxattr relabel path
/// (`selinux_inode_setxattr`): `relabelto` (subject → the new
/// label), `relabelfrom` (subject → the old one), and
/// `filesystem:associate` (the new SID → the mount's SID), all
/// checked against the caller, so the caller needs the module's
/// grants for the *pair* of labels. The kernel NUL-terminates the
/// value itself (`kmemdup_nul`), so the exact length is passed for
/// it; the *path* is read as a C string (see [`path_label`],
/// LESSONS #43).
pub fn set_path_label(path: &std::path::Path, want: &str) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    // SAFETY: `cpath` is a valid NUL-terminated C string; `want`
    // is a valid byte sequence of length `want.len()` (the kernel
    // appends the NUL).
    let r = unsafe {
        libc::setxattr(
            cpath.as_ptr(),
            c"security.selinux".as_ptr(),
            want.as_bytes().as_ptr() as *const libc::c_void,
            want.len(),
            0,
        )
    };
    if r != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Best-effort relabel of one path to `want`: skip when it already
/// carries the label, warn (never fail) when the label cannot be
/// set. The shared relabel step of the tree walks (the state tree,
/// the keyring tree — quality-sweep-2026-12-b.md #20).
pub fn relabel_path_best_effort(path: &std::path::Path, want: &str) {
    if path_label(path).as_deref() == Some(want) {
        return; // already labelled
    }
    if let Err(e) = set_path_label(path, want) {
        eprintln!(
            "apse: warning: could not relabel {} to {}: {e}",
            path.display(),
            want
        );
    }
}

/// Parse a `user:role:type:range` context string.
///
/// The kernel NUL-terminates the selinuxfs attr strings, and
/// `str::trim` does *not* strip a NUL (it is not Unicode whitespace)
/// — truncate at the first NUL first. Without that, the range comes
/// back as `s0\0`, the `range == target` loop guard in
/// [`self_reexec_to_range`] never matches, and the one-time self
/// re-exec becomes an infinite loop (260k execves in one strace
/// session).
fn parse_label(s: &str) -> Option<(String, String, String, String)> {
    let s = &s[..s.find('\0').unwrap_or(s.len())];
    let mut parts = s.trim().splitn(4, ':');
    let user = parts.next()?.to_string();
    let role = parts.next()?.to_string();
    let ty = parts.next()?.to_string();
    let range = parts.next()?.to_string();
    Some((user, role, ty, range))
}

/// Confined mode: the current label's type is the module's
/// `apse_t` (the binary carries `apse_exec_t`).
pub fn is_confined() -> bool {
    current_label().is_some_and(|l| l.2 == "apse_t")
}

/// Task 8.7: the module's `apse_app_ptrace` boolean (the SELinux
/// half of the in-sandbox debugging gate). Readable unprivileged —
/// `/sys/fs/selinux/booleans/` is world-readable. `None` when
/// selinuxfs is absent (SELinux disabled) or the boolean is not in
/// the loaded policy (module uninstalled, or older than the v2.33
/// that introduced it).
///
/// The file holds `<value> <state>` (the current value and the
/// "persisted" flag, space-separated) — not a bare digit — so the
/// first field is what counts.
pub fn ptrace_boolean() -> Option<bool> {
    let s = std::fs::read_to_string("/sys/fs/selinux/booleans/apse_app_ptrace").ok()?;
    Some(s.split_whitespace().next() == Some("1"))
}

/// The `--debug` fail-fast gate (task 8.7). SELinux has no
/// per-invocation policy — the boolean is the *global* master
/// switch of the SELinux layer (toggling it is root-only: an
/// unprivileged `setsebool` is `EACCES`); the *per-sandbox* gate
/// is the seccomp filter (`run --debug` skips the ptrace-deny
/// filter for that run only). Both layers must pass (AND).
///
/// In unconfined mode (no module, no boolean) the flag stands on
/// the seccomp gate alone, so this is a no-op. In confined mode
/// with the boolean off (or the module too old to carry it),
/// calling this *before* the sandbox is built turns a would-be
/// denial at first `ptrace` into an early, actionable error.
pub fn require_ptrace_boolean() -> Result<()> {
    if !is_confined() {
        return Ok(());
    }
    match ptrace_boolean() {
        Some(true) => Ok(()),
        Some(false) => bail!(
            "--debug requires the SELinux boolean apse_app_ptrace (currently off); \
             as root: setsebool -P apse_app_ptrace on"
        ),
        None => bail!(
            "--debug: the apse_app_ptrace boolean is not in the loaded SELinux \
             policy (is the installed apse module up to date?)"
        ),
    }
}

/// Write the process' exec context (the setexecfilecon
/// equivalent). The kernel validates the context on the *exec*; a
/// write failure here (bad type, out-of-range category) degrades
/// the caller (MCS narrowing) or fails the run (the stock
/// re-exec) at the call site.
///
/// The open deliberately omits `O_CREAT`: the file always exists
/// (procfs instantiates it on lookup), while `O_CREAT` turns the
/// first open in a fresh in-sandbox procfs into a `may_o_create`
/// probe (namei.c) that SELinux answers with an `add_name` denial
/// on the self-labeled `attr/` directory — non-fatal (the kernel
/// drops `O_CREAT` and re-resolves, and the open still succeeds),
/// but an audit record on every run. The plain open hits only the
/// file's own permissions, which the module grants.
fn write_exec_context(ctx: &str) -> io::Result<()> {
    use std::io::Write;
    let mut b = ctx.as_bytes().to_vec();
    b.push(0); // attr files take NUL-terminated contexts
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open("/proc/self/attr/exec")?;
    f.write_all(&b)
}

/// S (and the standalone proxy/satellites): narrow our own range to
/// the instance's category by a one-time self re-exec.
///
/// No-op in unconfined mode and when the range is already narrowed
/// (the post-re-exec invocation) — that double call is the loop
/// guard. On a write failure (logged) the run simply continues
/// without MCS.
pub fn self_reexec_with_category(app_id: &str, instance_id: &str) -> Result<()> {
    // The kernel reports a low==high range as a *single* level
    // (`mls_sid_to_context` collapses it — `s0:cN`, not `s0-s0:cN`),
    // and the loop guard in `self_reexec_to_range` compares the
    // current range against this target, so the target must be in
    // that canonical form. Writing either form as the exec context
    // parses to the same range; reporting only happens on read.
    // Decision #68 task 13.2: the range is the coupled pair
    // `s0:c{app},c{512+instance}` (disjoint halves), not a single
    // `cN`.
    self_reexec_to_range(&category_range(app_id, instance_id))
}

/// The **broker** (shared by all instances): narrow our own range to
/// single-level `s0` by a one-time self re-exec, before it binds or
/// creates anything.
///
/// The session-level objects it serves — the runtime dir and the
/// decision socket inside it — are `s0` *by construction* (the
/// parent's low level, not the creator's range — `default_range …
/// target low`), so they stay reachable from every per-instance
/// `cN` no matter who creates them first. The narrowing is a
/// *range-hygiene* measure: it keeps the broker's own **subject**
/// range minimal (a single `s0`, not the full spawn range
/// `s0-s0:c0.c1023`), so a compromised broker cannot act as a
/// full-range subject or reach another instance's `cN` processes (an
/// `s0` high does not dominate a `cN`). No-op in unconfined mode and
/// when already at `s0` (the post-re-exec invocation — the loop
/// guard).
pub fn self_reexec_to_s0() -> Result<()> {
    self_reexec_to_range("s0")
}

/// Task 8.6: the type the **stock** (unrelabeled) binary takes —
/// `selinux/README.md`, "Operating modes": unconfined mode runs
/// the whole stack `unconfined_t`. This is the *process* type, not
/// the file type: the stock *file* label is `usr_t` (the `/usr`
/// catch-all), yet the stock *process* context after the exec is
/// `unconfined_t` (no transition from `unconfined_t` on `usr_t`).
/// A box whose stock *process* context differs must update this
/// constant.
const STOCK_TYPE: &str = "unconfined_t";

/// Task 8.6 (`--no-selinux` / `APSE_NO_SELINUX`): run *this
/// invocation* outside the apse SELinux module — a one-time self
/// re-exec to the binary's **stock** context (`STOCK_TYPE` with the
/// process's **current** range). The re-exec'd process (and
/// everything it forks) is then exactly what the unrelabeled binary
/// would be: no MCS narrowing, no shim, no exec-context writes, and
/// the app keeps its own file label.
///
/// Must run *before* the MCS narrowing: the stock context carries
/// the user's **full** spawn range, and a process may only *narrow*
/// its range through an exec context (a widening write is refused),
/// so this has to happen while `S` still holds the full range (it is
/// the first thing the `run` pipeline does).
///
/// No-op in unconfined mode — and that is also the loop guard: the
/// re-exec preserves argv (the flag is still present on the second
/// pass), but the label is now the stock type, not `apse_t`.
///
/// A failure here (the installed module lacks the transition, or the
/// stock type is wrong) is a **hard error**: this run was explicitly
/// asked to be *un*confined, so silently degrading to confined would
/// be the opposite of the request. (The kernel checks the target
/// context lazily — the `noatsecure`/`rlimitinh`/`siginh` trio, no
/// `type_transition` rule; `selinux/README.md`, "Operating modes".)
pub fn self_reexec_to_stock() -> Result<()> {
    let Some((user, role, ty, range)) = current_label() else {
        return Ok(());
    };
    if ty != "apse_t" {
        return Ok(()); // unconfined mode (and the loop guard)
    }
    let ctx = format!("{user}:{role}:{STOCK_TYPE}:{range}");
    write_exec_context(&ctx).map_err(|e| {
        anyhow::anyhow!(
            "writing /proc/self/attr/exec ({ctx}): {e} — the module may \
             not grant the {ty} → {STOCK_TYPE} transition"
        )
    })?;
    crate::proxy::re_exec().with_context(|| {
        format!(
            "--no-selinux re-exec (execve of /proc/self/exe) refused: the \
             module may not allow the {ty} → {STOCK_TYPE} transition (is \
             the installed module current?)"
        )
    })
}

/// The one-time self re-exec to a target range, shared by
/// [`self_reexec_with_category`] (an instance's `s0-s0:cN`) and
/// [`self_reexec_to_s0`] (the broker's `s0`).
///
/// No-op in unconfined mode and when the current range is already
/// the target (the post-re-exec invocation — the loop guard). A
/// write failure means the target is outside the user's exp-range
/// (a non-standard MCS setup) or the module lacks the
/// self-`dyntransition`; the caller degrades to a run without MCS
/// rather than aborting.
///
/// The guard compares the range *as the kernel reports it* from
/// `/proc/self/attr/current`: a low==high range is collapsed to a
/// single level (`s0:cN`, not `s0-s0:cN`; plain `s0` stays `s0`),
/// so `target` must be in that canonical form, or the guard never
/// matches and this becomes an infinite re-exec loop.
fn self_reexec_to_range(target: &str) -> Result<()> {
    let Some((user, role, ty, range)) = current_label() else {
        return Ok(());
    };
    if ty != "apse_t" {
        return Ok(()); // unconfined mode
    }
    if range == target {
        return Ok(()); // already at the target (post-re-exec invocation)
    }
    let ctx = format!("{user}:{role}:apse_t:{target}");
    if let Err(e) = write_exec_context(&ctx) {
        log::warn!(
            "writing /proc/self/attr/exec ({ctx}): {e} — the module may \
             not be installed or the category may be out of the user's \
             range; continuing without per-instance MCS"
        );
        return Ok(());
    }
    // `re_exec`'s `preserve_range` skips a pending explicit context
    // (it writes only when none is set), so the target range above
    // survives the exec.
    crate::proxy::re_exec().context("MCS re-exec (execve of /proc/self/exe) failed")
}

/// Before an exec from the `apse_t` domain, set the exec context's
/// *type* to `target_type` while carrying the current (instance)
/// range — the dyntransition the module allows. No-op in unconfined
/// mode.
pub fn set_exec_context(target_type: &str) -> Result<()> {
    let Some((user, role, ty, range)) = current_label() else {
        return Ok(());
    };
    if ty != "apse_t" {
        return Ok(()); // unconfined mode: keep the stock behavior
    }
    let ctx = format!("{user}:{role}:{target_type}:{range}");
    match write_exec_context(&ctx) {
        Ok(()) => Ok(()),
        Err(e) => {
            // The kernel may reject the (type, range) pair even when
            // the same range works for another type. Retry once with
            // the range dropped (`s0`): a success pins the type and
            // loses only the per-instance category (the daemons run
            // un-categorized, still confined); a failure keeps the
            // original error, which names the rejected context.
            let ctx_plain = format!("{user}:{role}:{target_type}:s0");
            if let Ok(()) = write_exec_context(&ctx_plain) {
                log::warn!(
                    "exec-context write rejected for {ctx} ({e}); pinned \
                     {ctx_plain} instead — the target runs without the \
                     per-instance category"
                );
                return Ok(());
            }
            Err(anyhow::anyhow!(
                "writing /proc/self/attr/exec ({ctx}): {e} — continuing the \
                 exec without the per-instance range"
            ))
        }
    }
}

/// Preserve the current label (type *and* range) across a
/// `/proc/self/exe` re-exec: without an exec context the exec would
/// reset the range to the file context's `s0`, losing the category.
/// Called by `proxy::re_exec`; no-op in unconfined mode. If an
/// explicit exec context is already pending (the self-narrowing in
/// [`self_reexec_with_category`] sets one right before its re-exec),
/// it is left untouched — writing the *current* label here would
/// clobber the target range and the narrowing would loop forever.
pub fn preserve_range() -> Result<()> {
    let Some((user, role, ty, range)) = current_label() else {
        return Ok(());
    };
    if ty != "apse_t" {
        return Ok(());
    }
    // Same NUL-termination trap as `current_label`: the pending
    // context (and the literal `default`) is NUL-terminated, and
    // `trim` does not strip that — without the truncation
    // `default\0` would look like an explicit context.
    let pending = std::fs::read_to_string("/proc/self/attr/exec").unwrap_or_default();
    let pending = &pending[..pending.find('\0').unwrap_or(pending.len())];
    let pending = pending.trim();
    if !pending.is_empty() && pending != "default" {
        return Ok(()); // an explicit context is already set; keep it
    }
    let ctx = format!("{user}:{role}:{ty}:{range}");
    write_exec_context(&ctx).map_err(|e| {
        anyhow::anyhow!(
            "writing /proc/self/attr/exec ({ctx}): {e} — the re-exec will \
             reset the range to the file context's"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel NUL-terminates the selinuxfs attr strings; the parse
    /// must strip it, or the `range == target` loop guard never
    /// matches and the one-time self re-exec loops forever.
    #[test]
    fn parse_label_strips_nul_termination() {
        let l = parse_label("unconfined_u:unconfined_r:apse_t:s0\0").unwrap();
        assert_eq!(
            l,
            (
                "unconfined_u".into(),
                "unconfined_r".into(),
                "apse_t".into(),
                "s0".into()
            )
        );
        // The canonical single-level form the kernel reports for a
        // low==high category range (post instance re-exec).
        let l = parse_label("unconfined_u:unconfined_r:apse_t:s0:c264\0").unwrap();
        assert_eq!(l.3, "s0:c264");
        // A low!=high range is not collapsed; both sides are reported.
        let l = parse_label("unconfined_u:unconfined_r:apse_t:s0-s0:c0.c1023\0").unwrap();
        assert_eq!(l.3, "s0-s0:c0.c1023");
        // And a payload that stops carrying a NUL still parses.
        let l = parse_label("u:r:ty:s0").unwrap();
        assert_eq!(l.3, "s0");
    }

    #[test]
    fn parse_label_rejects_garbage() {
        assert!(parse_label("").is_none());
        assert!(parse_label("u:r:ty\0").is_none());
        assert!(parse_label("u:r\0:ty:range").is_none()); // NUL inside the string
    }

    #[test]
    fn instance_category_is_stable_and_in_range() {
        assert_eq!(
            instance_category("claw", "1"),
            instance_category("claw", "1")
        );
        assert!(instance_category("claw", "1") < HALF);
        // foldhash (fixed seed): these two inputs hash to distinct
        // categories. The exact values are not asserted — they are an
        // implementation detail of the hash — only that they differ
        // (the contract the re-exec and the relabel paths rely on).
        assert_ne!(
            instance_category("claw", "1"),
            instance_category("claw", "2")
        );
    }

    #[test]
    fn app_category_is_stable_and_in_the_low_half() {
        assert_eq!(app_category("claw"), app_category("claw"));
        assert!(app_category("claw") < HALF);
        // Distinct apps hash to distinct app-halves (the exact values
        // are an implementation detail; only the differ-ness matters).
        assert_ne!(app_category("claw"), app_category("goose"));
    }

    #[test]
    fn category_pair_is_disjoint_and_independent() {
        // Decision #68 task 13.2: the two halves are disjoint by
        // construction (a < 512, 512 <= 512+b), and each dimension is
        // independent — the invariant the MCS dominance check relies on.
        for (app, inst) in [
            ("claw", "1"),
            ("claw", "2"),
            ("goose", "1"),
            ("firefox", "dev"),
        ] {
            let a = app_category(app);
            let b = instance_category(app, inst);
            assert!(a < HALF, "app half {a} must be < {HALF}");
            assert!(HALF + b >= HALF && HALF + b < NUM_CATEGORIES);
        }
        // Same app, different instance: the app half is identical, the
        // instance half differs (the instance dimension is alive).
        assert_eq!(app_category("claw"), app_category("claw"));
        assert_ne!(
            instance_category("claw", "1"),
            instance_category("claw", "2")
        );
        // Different apps sharing a static default instance-id (the
        // realistic case): the instance halves differ *because the
        // input is the whole tuple* — this is what the coupling buys
        // over an independent split (where hash("1") would be shared).
        assert_ne!(
            instance_category("claw", "1"),
            instance_category("goose", "1")
        );
        // The range string carries both halves, disjoint. The format
        // is `s0:c{a},c{512+b}` — strip the `s0:c` / `c` prefixes by
        // splitting on the commas and trimming the leading `c`.
        let r = category_range("claw", "1");
        assert!(r.starts_with("s0:c"), "{r}");
        let halves: Vec<u32> = r["s0:c".len()..]
            .split(',')
            .map(|p| p.trim_start_matches('c').parse().unwrap())
            .collect();
        assert_eq!(halves.len(), 2, "{r}");
        assert!(halves[0] < HALF);
        assert!(halves[1] >= HALF);
    }

    /// `parse_pair` round-trips `category_range` and rejects every
    /// form it is not (task 13.6's collision backstop uses it to read
    /// a live instance's range off its label).
    #[test]
    fn parse_pair_round_trips_and_rejects_foreign_forms() {
        for (app, inst) in [("claw", "1"), ("goose", "dev"), ("firefox", "2")] {
            let r = category_range(app, inst);
            let (a, b) = parse_pair(&r).expect("our own form must parse");
            assert_eq!(a, app_category(app));
            assert_eq!(b, HALF + instance_category(app, inst));
        }
        // A plain `s0` (the broker's range, the unconfined default):
        // no category half, so not our form.
        assert!(parse_pair("s0").is_none());
        // The kernel's collapsed single-category form (`s0:cN`):
        // one half, not two.
        assert!(parse_pair("s0:c264").is_none());
        // A full spawn range and garbage: not our form.
        assert!(parse_pair("s0-s0:c0.c1023").is_none());
        assert!(parse_pair("").is_none());
        assert!(parse_pair("c1,c2").is_none()); // no `s0:` prefix
        assert!(parse_pair("s0:c1,c2,c3").is_none()); // more than two
    }

    /// Task 8.6: the stock re-exec must be a no-op in unconfined
    /// mode (this suite's own label is not `apse_t` — the test
    /// binaries are never relabeled), and *that* is what keeps it
    /// safe to call: if the guard ever failed in a confined
    /// environment, the call would re-exec the test binary.
    #[test]
    fn stock_reexec_is_a_noop_when_unconfined() {
        assert!(
            !is_confined(),
            "the suite must not run confined (the stock re-exec would re-exec the test binary)"
        );
        self_reexec_to_stock().expect("a no-op in unconfined mode");
    }
}

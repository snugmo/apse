//! The `PR_SET_PDEATHSIG` lifetime backstop: when a process's parent dies —
//! by exit, `SIGKILL`, or crash — the kernel delivers the signal the process
//! armed, and no parent-side masking or handler can stop it. That is exactly
//! what a "the supervisor is gone" backstop needs. Users: the `xwayland`
//! satellite (decision #37, `SIGTERM`) and the run pipeline (decision #42,
//! `SIGUSR1`).
//!
//! ## The 7.2 semantics the design depends on
//!
//! (source-level verification in LESSONS and `selinux/README.md`)
//!
//! * `fork(2)` **resets** the value to 0 — it is *not* inherited, so every
//!   link in a cascade must arm it itself, after its own fork.
//! * `execve` **clears** it on any SID-changing exec — every *confined* exec
//!   does (`apse_t` → `apse_app_t` / `xserver_t`), so a process that execs
//!   across the transition loses the belt; a same-domain (unconfined) exec
//!   changes no SID and keeps it.
//! * `PR_GET_PDEATHSIG` writes the value to the pointer in `arg2` and returns
//!   0 (the ≤6.x convention of returning the value is gone).
//!
//! ## The belt is two layers for an execing process
//!
//! * **pre-exec**: set the signal after the fork, before the exec (the fork
//!   reset makes this the only way to arm it);
//! * **post-exec (the shim)**: a small on-demand-compiled `LD_PRELOAD` `.so`
//!   whose constructor re-arms the signal after the transition. `prctl(2)` is
//!   not trapped by the sandbox's seccomp-notify filter, so the constructor is
//!   safe under it; the loader's `openat` of the `.so` *is* trapped but
//!   permitted (the file sits in the app's own writable runtime dir). In
//!   confined mode the `.so` is relabelled to the module's `apse_shim_t` and
//!   the on-demand `cc` runs under a pinned exec context — see
//!   `selinux/README.md` (LESSONS #41–43).
//!
//! A failed shim build (no `cc` on the host) degrades to the pre-exec belt
//! alone: the protected process then runs without the post-exec backstop, and
//! a supervisor that dies with a cleared belt leaves it behind until something
//! else kills it (the same degradation decision #37 documents for the
//! `Xwayland` satellite).

use std::path::PathBuf;

pub(crate) fn shim_src(sig: i32) -> String {
    format!(
        r#"
#define _GNU_SOURCE
#include <signal.h>
#include <sys/prctl.h>
__attribute__((constructor)) static void apse_restore_pdeathsig(void) {{
    prctl(PR_SET_PDEATHSIG, {sig});
}}
"#
    )
}

/// Compile (or reuse) the pdeathsig-restore shim in `dir` for
/// `sig` (numeric signal number).
///
/// The object is named `pdeathsig-restore-<sig>.so`: the
/// per-instance runtime dir is shared by the `run` pipeline
/// (`SIGUSR1`) and the satellites (`SIGTERM`), and
/// `ensure_shim` reuses whatever file is already there — so
/// different signals must not collide on one name.
///
/// In confined mode the `.so` is (re)labeled to the module's
/// `apse_shim_t` type after compilation — and on the reuse
/// path, when a file left by an older build does not carry it yet
/// (see the module docs for why a confined consumer cannot map a
/// mislabeled `.so`).
///
/// In confined mode the `cc` spawn additionally runs under a
/// pinned exec context (`pin_self_exec_context` /
/// `clear_exec_context` below): the compiler is vforked from
/// this process and shares its cred, and the module's
/// `typetransition` rules would otherwise carry it into
/// `apse_app_t` (see those functions for why that matters).
///
/// Returns the `.so` path, or `None` (with a warning) when no
/// compiler is available (see the module docs for the
/// degradation).
pub fn ensure_shim(dir: &str, sig: i32) -> Option<PathBuf> {
    let dir = std::path::Path::new(dir);
    let so = dir.join(format!("pdeathsig-restore-{sig}.so"));
    if so.exists() {
        relabel_if_needed(&so);
        return Some(so);
    }
    let c = dir.join(format!("pdeathsig-restore-{sig}.c"));
    if std::fs::write(&c, shim_src(sig)).is_err() {
        eprintln!("apse: warning: could not write the pdeathsig-restore shim source {c:?}");
        return None;
    }
    pin_self_exec_context();
    let compiled = match std::process::Command::new("cc")
        .arg("-shared")
        .arg("-fPIC")
        .arg("-o")
        .arg(&so)
        .arg(&c)
        .status()
    {
        Ok(s) if s.success() => true,
        _ => {
            eprintln!(
                "apse: warning: could not compile the pdeathsig-restore shim {c:?}; \
                 a SIGKILL'd supervisor would leave its child behind"
            );
            false
        }
    };
    clear_exec_context();
    if !compiled {
        return None;
    }
    relabel_if_needed(&so);
    Some(so)
}

/// Write the current process's own context into the one-shot exec
/// context (`/proc/self/attr/exec`), so that a child which `exec`s
/// out of this process's *shared cred* — the `cc` below, vforked by
/// the std `Command` — lands in **exactly this** context. The
/// explicit context bypasses the module's `typetransition` rules
/// (`apse_t + bin_t:process` → `apse_app_t` would otherwise
/// carry the compiler into the app domain, which lacks the
/// `tmp_t` dir/file grants for its temp files — a hard failure when
/// the CWD is not a writable `user_tmp_t` dir, and denials even
/// when it is) — and because the old and new SID are identical,
/// `check_nnp_nosuid` (`security/selinux/hooks.c`) takes its
/// `new_crsec->sid == old_crsec->sid` fast path: no `noatsecure`,
/// no NNP/NOSUID checks at all.
///
/// The write is *one-shot per cred*: the consuming child's `exec`
/// copies the cred (`bprm_set_creds`) and zeroes its own copy of
/// `exec_sid`, while this process's cred keeps the pending SID
/// until `clear_exec_context` — so the two are always paired.
fn pin_self_exec_context() {
    if !crate::mcs::is_confined() {
        return;
    }
    let cur = match std::fs::read_to_string("/proc/self/attr/current") {
        Ok(c) => c.trim().to_string(),
        Err(_) => return, // no readable current context; nothing to pin
    };
    if std::fs::write("/proc/self/attr/exec", &cur).is_err() {
        eprintln!(
            "apse: warning: could not pin the exec context before the shim compile \
             ({cur:?}); the compiler may transition into apse_app_t (the module's \
             typetransition) and hit temp-file denials"
        );
    }
}

/// Clear the one-shot exec context pending on this process's cred
/// (an empty `attr/exec` write zeroes `exec_sid` — the 7.2 setattr
/// path treats a zero-length value as "no context"), so that
/// children forked *later* (the S→A→B pipeline, the satellite
/// processes) do not inherit a stale one: if their own
/// `attr/exec` write ever fails, a stale pending context would
/// make them `exec` into *this* context instead of the module's
/// `typetransition` target.
fn clear_exec_context() {
    if !crate::mcs::is_confined() {
        return;
    }
    let _ = std::fs::write("/proc/self/attr/exec", "");
}

/// The SELinux context the shim `.so` must carry for a confined
/// consumer to map it: the module's `apse_shim_t` type at level
/// `s0` (objects created in the instance dir take the parent's low
/// level, and `s0` is dominated by every `s0:cN`, so every
/// instance's consumers can map it).
fn shim_context() -> Option<String> {
    // The user comes from the current process context (the
    // context must belong to a user allowed to use `object_r`).
    let user = std::fs::read_to_string("/proc/self/attr/current")
        .ok()?
        .split(':')
        .next()?
        .trim()
        .to_string();
    Some(format!("{user}:object_r:apse_shim_t:s0"))
}

/// Read a path's `security.selinux` xattr — delegates to
/// [`crate::mcs::path_label`] (the single implementation,
/// quality-sweep-2026-12-b.md #20); kept as this module's name
/// because the shim relabel and the satellites read through it.
pub(crate) fn current_label(so: &std::path::Path) -> Option<String> {
    crate::mcs::path_label(so)
}

/// Set a path's `security.selinux` xattr — delegates to
/// [`crate::mcs::set_path_label`] (the single implementation,
/// quality-sweep-2026-12-b.md #20).
pub(crate) fn set_label(path: &std::path::Path, want: &str) -> std::io::Result<()> {
    crate::mcs::set_path_label(path, want)
}

/// Set the shim's SELinux label to the module's `apse_shim_t`
/// (confined mode only) when it does not already carry it. A
/// failed relabel only warns — the degradation is the documented
/// one (a confined consumer cannot map a mislabeled `.so`, and a
/// SIGKILL'd supervisor would leave its child behind).
fn relabel_if_needed(so: &std::path::Path) {
    if !crate::mcs::is_confined() {
        return;
    }
    let want = match shim_context() {
        Some(c) => c,
        None => return, // no readable current context; nothing to do
    };
    if current_label(so).as_deref() == Some(want.as_str()) {
        return;
    }
    if let Err(e) = set_label(so, &want) {
        eprintln!(
            "apse: warning: could not label the pdeathsig-restore shim {so:?} \
             as {want:?} ({e}); a confined consumer cannot map it \
             (`file:execute` is granted only on apse_shim_t) — a \
             SIGKILL'd supervisor would leave its child behind"
        );
    }
}

/// Set the calling process's parent-death signal to `sig`
/// (numeric signal number). The kernel delivers it when the
/// parent dies, whatever the cause (exit, any signal).
///
/// Returns `true` on success.
///
/// # Safety
/// Fixed `PR_SET_PDEATHSIG` opcode; the remaining arguments are
/// zeros.
pub fn set(sig: i32) -> bool {
    // SAFETY: see the function docs.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, sig, 0, 0, 0) == 0 }
}

/// Read the calling process's current parent-death signal (0 =
/// none). Used by the tests to verify the set/fork-reset mechanics.
///
/// Returns -1 when the syscall itself fails.
///
/// # Safety
/// Fixed `PR_GET_PDEATHSIG` opcode. Linux ≥ 7.0 writes the value
/// to the pointer passed in `arg2` (the return is 0 on success,
/// -EFAULT on a bad pointer) — the ≤ 6.x convention of returning
/// the value is gone; the pointer must be the *second* argument.
pub fn get() -> i32 {
    let mut v: i32 = 0;
    let r = unsafe { libc::prctl(libc::PR_GET_PDEATHSIG, &mut v as *mut i32, 0, 0, 0) };
    if r != 0 {
        return -1;
    }
    v
}

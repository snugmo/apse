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
//! * **post-exec (the shim)**: a small `LD_PRELOAD` `.so` whose ELF
//!   constructor re-arms the signal after the transition. The `.so` is
//!   compiled at **apse's build time** (`build.rs` + the C source in
//!   `shim/pdeathsig-restore.c`) and the bytes are embedded with
//!   `include_bytes!` — a run never invokes a compiler, so a host
//!   without one (a stock Fedora Sway Atomic desktop) still gets the
//!   belt (decision #69). `prctl(2)` is not trapped by the sandbox's
//!   seccomp-notify filter, so the constructor is safe under it; the
//!   loader's `openat` of the `.so` *is* trapped but permitted. In
//!   confined mode the `.so` is relabelled to the module's
//!   `apse_shim_t` — see `selinux/README.md` (LESSONS #41–43).
//!
//! A host whose build host had no C compiler produces empty stub
//! artifacts; `ensure_shim` then degrades to the pre-exec belt alone
//! (the protected process runs without the post-exec backstop, and a
//! supervisor that dies with a cleared belt leaves it behind until
//! something else kills it — the same degradation decision #37
//! documents for the `Xwayland` satellite).

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// The embedded shim bytes, compiled by `build.rs` (decision #69).
/// An empty slice means the build host had no C compiler — the
/// runtime degrades to the pre-exec belt alone.
const SHIM_USR1: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/shim-10.so"));
const SHIM_TERM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/shim-15.so"));

/// The embedded shim bytes for `sig` (numeric signal number), or
/// `None` when the build produced no real artifact (no C compiler on
/// the build host — see `build.rs`).
fn embedded_shim(sig: i32) -> Option<&'static [u8]> {
    let bytes = match sig {
        10 => SHIM_USR1,
        15 => SHIM_TERM,
        _ => return None,
    };
    if bytes.is_empty() { None } else { Some(bytes) }
}

/// The directory the pdeathsig shim is written to: the **parent** of
/// the per-instance runtime dirs (`$XDG_RUNTIME_DIR/apse/`), the same
/// location class as the arm socket (decision #6.5.9) — a dir the
/// sandbox never sees (the instance dir is bind-carried into the
/// sandbox read-write; the parent is not), so an app cannot plant a
/// shim there (decision #69 / S1). Same resolution as
/// `sandbox::mounts::instance_runtime_dir`'s parent (the
/// `/run/user/<uid>` fallback).
pub fn shim_dir() -> Option<std::path::PathBuf> {
    let xdg = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let uid = nix::unistd::getuid().as_raw();
            std::path::PathBuf::from(format!("/run/user/{uid}"))
        });
    Some(xdg.join("apse"))
}

/// Write the embedded pdeathsig-restore shim for `sig` into `dir`,
/// **never reusing** an existing file (decision #69 — the S1
/// shim-plant fix).
///
/// The object is named `pdeathsig-restore-<sig>.so`. It is written
/// via a unique temp name + `rename(2)` (atomic publish — a host
/// consumer never sees a partial or a swapped-in file), and any
/// pre-existing file is replaced, never trusted: an app that plants
/// one is overwritten, not loaded.
///
/// In confined mode the `.so` is relabelled to the module's
/// `apse_shim_t` type (a confined consumer cannot map a mislabeled
/// `.so` — LESSONS #41).
///
/// Returns the `.so` path, or `None` when no embedded artifact exists
/// (the build host had no C compiler — see the module docs for the
/// degradation).
pub fn ensure_shim(dir: &str, sig: i32) -> Option<PathBuf> {
    let bytes = embedded_shim(sig)?;
    let dir = std::path::Path::new(dir);
    // The shim dir (`$XDG_RUNTIME_DIR/apse/`) may not exist yet — a
    // fresh host, or the first run before any instance dir is made.
    // Create it (owner-only: it holds the shims every instance maps).
    if let Err(e) = std::fs::create_dir_all(dir) {
        eprintln!(
            "apse: warning: could not create the pdeathsig shim dir {}: {e}",
            dir.display()
        );
        return None;
    }
    // Owner-only, like the arm socket's dir and the instance dir:
    // the shims are apse's own artifacts, no other user may read or
    // replace them. Best-effort (a pre-existing dir keeps its mode).
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    let so = dir.join(format!("pdeathsig-restore-{sig}.so"));
    // A unique temp name in the same dir, so the `rename` is atomic
    // and a concurrent reader never sees a partial file.
    let tmp = dir.join(format!(
        ".pdeathsig-restore-{sig}.{}.tmp",
        std::process::id()
    ));
    if std::fs::write(&tmp, bytes).is_err() {
        eprintln!(
            "apse: warning: could not write the pdeathsig-restore shim {}",
            tmp.display()
        );
        return None;
    }
    if let Err(e) = std::fs::rename(&tmp, &so) {
        let _ = std::fs::remove_file(&tmp);
        eprintln!(
            "apse: warning: could not publish the pdeathsig-restore shim {}: {e}",
            so.display()
        );
        return None;
    }
    relabel_if_needed(&so);
    Some(so)
}

/// The SELinux context the shim `.so` must carry for a confined
/// consumer to map it: the module's `apse_shim_t` type at level
/// `s0` (objects created in the runtime parent take the parent's low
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

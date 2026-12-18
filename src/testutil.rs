//! Shared test utilities: environment-mutating helpers and temporary
//! directories, used across the crate's test modules.
//!
//! **These helpers are only safe with the test binary run
//! single-threaded** (`cargo test -- --test-threads=1`): env
//! mutation is undefined behaviour while *any* other thread touches
//! the environment, so the single-threaded run is what keeps
//! arbitrary readers (xdg, clap, `temp_dir`) out of it, and
//! `ENV_LOCK` serialises the `with_env` callers against each other.
//! The full lesson (the env UB, the fork deadlock) lives in
//! `LESSONS.md` #15/#16.
#![cfg(test)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path;
use std::sync::Mutex;

pub static ENV_LOCK: Mutex<()> = Mutex::new(());

/// systemd passes socket-activated fds starting at 3 (SD_LISTEN_FDS_START);
/// only one test at a time may install a fd there.
pub static LISTEN_FD_LOCK: Mutex<()> = Mutex::new(());

/// Only one full-sandbox test at a time: `run_sandboxed` tests share
/// per-instance state on the **host** (the
/// `$XDG_RUNTIME_DIR/apse/<app>-<inst>` runtime dir and its rootfs
/// build scratch), so concurrent runs with the same instance id race
/// on it (a supervisor's cleanup can remove another run's scratch).
///
/// Every acquisition recovers a poisoned lock with `into_inner()`
/// (quality-sweep-2026-12-b.md #22): one failing test must not
/// cascade into every later sandbox test as "SANDBOX_LOCK poisoned",
/// hiding the real failure. The lock guards a *resource*, not an
/// invariant — a panic mid-test leaves no half-taken state worth
/// refusing to serve.
pub static SANDBOX_LOCK: Mutex<()> = Mutex::new(());

/// A uniquely named directory under the system temp dir, removed on
/// drop. The counter makes every instance unique *within* a test
/// binary, so parallel tests never share (or drop) the same
/// directory even when they pass the same label.
pub struct TmpDir {
    path: path::PathBuf,
}

static TMP_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

impl TmpDir {
    pub fn new(name: &str) -> Self {
        let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("apse-test-{}-{name}-{n}", std::process::id()));
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("creating {path:?}: {e}"));
        Self { path }
    }

    pub fn path(&self) -> &path::Path {
        &self.path
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A TmpDir made usable as XDG_RUNTIME_DIR (which xdg requires to
/// have exactly 0700 permissions).
pub fn xdg_runtime_dir(mode: u32) -> TmpDir {
    let dir = TmpDir::new("runtime");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("chmod {}: {e}", dir.path().display()));
    dir
}

/// Set (Some) or unset (None) the given environment variables for the
/// duration of `f`, restoring whatever was there before — on unwind
/// too, so a panicking test does not leak its environment into other
/// tests.
pub fn with_env(vars: &[(&str, Option<&str>)], f: impl FnOnce()) {
    let _lock_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env_guard = EnvGuard::new(vars);
    f();
}

/// RAII half of [`with_env`]: records the current value of each
/// variable, applies the requested values, and restores the recorded
/// ones in `Drop` (which also runs when the protected closure
/// panics). Must only be used while holding `ENV_LOCK`.
pub struct EnvGuard<'a> {
    restore: Vec<(&'a str, Option<String>)>,
}

impl<'a> EnvGuard<'a> {
    fn new(vars: &[(&'a str, Option<&'a str>)]) -> Self {
        let restore = vars
            .iter()
            .map(|(name, _)| (*name, std::env::var(name).ok()))
            .collect();
        // SAFETY: ENV_LOCK guarantees no other test or code path
        // reads or writes these variables while they are held.
        unsafe {
            for (name, value) in vars {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        Self { restore }
    }
}

impl Drop for EnvGuard<'_> {
    fn drop(&mut self) {
        // Runs on every exit path of the protected closure,
        // including panic.
        // SAFETY: as in EnvGuard::new — ENV_LOCK is held by the
        // with_env that created this guard and outlives it (the
        // lock guard is declared first, so it drops last).
        unsafe {
            for (name, value) in &self.restore {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

/// RAII: the supervision-loop tests block the full event-loop mask
/// on the calling thread (`fds::setup_signalfd` does — the production
/// loops rely on it too); restore the previous mask on drop
/// (panics included) so the mask never leaks into the next test on
/// this thread.
pub struct MaskGuard(libc::sigset_t);

impl MaskGuard {
    /// Capture the current mask (the guard restores exactly it).
    pub fn arm() -> Self {
        let mut old = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: `old` is a valid out param for sigprocmask; the
        // call only reads the process mask (NULL set = "don't
        // change it").
        unsafe { libc::sigprocmask(libc::SIG_SETMASK, std::ptr::null(), old.as_mut_ptr()) };
        Self(unsafe { old.assume_init() })
    }
}

impl Drop for MaskGuard {
    fn drop(&mut self) {
        // SAFETY: restore the mask captured on arm; SIG_SETMASK
        // takes a pointer to the stored set, NULL old-set.
        unsafe { libc::sigprocmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

/// Save the calling thread's signal mask (for [`restore_mask`]).
///
/// NOTE: `setup_signalfd` blocks the *event-loop* mask on the calling
/// thread as a side effect — keep the thread unblocked around forks
/// (see [`unblock_all`]).
pub fn save_mask() -> libc::sigset_t {
    let mut old = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `old` is a valid out param for sigprocmask; NULL set =
    // "don't change it", so this only reads the mask.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, std::ptr::null(), old.as_mut_ptr()) };
    // SAFETY: sigprocmask wrote a full sigset_t into `old`.
    unsafe { old.assume_init() }
}

/// Restore a mask saved by [`save_mask`].
pub fn restore_mask(saved: &libc::sigset_t) {
    // SAFETY: `saved` is a full sigset_t captured by `save_mask`;
    // SIG_SETMASK takes a pointer to it, NULL old-set.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, saved, std::ptr::null_mut()) };
}

/// Unblock **every** signal on the calling thread and return the
/// previous mask. For fork-based tests: the event-loop mask blocked
/// by `setup_signalfd` would be inherited by the forked child and
/// make it ignore the teardown's SIGTERM — clear it *before* the
/// fork, never in the child's `pre_exec` (which races the exec).
/// Callers must [`restore_mask`] when done.
pub fn unblock_all() -> libc::sigset_t {
    let saved = save_mask();
    // SAFETY: an empty set with SIG_SETMASK unblocks everything;
    // NULL old-set (the mask is already saved above).
    let empty: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) };
    saved
}

/// RAII watchdog for the fork-based loop tests: SIGKILLs the given
/// pids after 5 s unless stopped first, so a hung loop fails instead
/// of hanging CI (the `f310daa` lesson — every fork test arms one).
/// On `Drop` the watchdog is disarmed, so a passing test does not
/// stall the runtime's thread-join at exit for the full delay.
pub struct Watchdog {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Watchdog {
    pub fn arm(pids: &[i32]) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&stop);
        let owned: Vec<i32> = pids.to_vec();
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !flag.load(std::sync::atomic::Ordering::Relaxed)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if !flag.load(std::sync::atomic::Ordering::Relaxed) {
                for pid in owned {
                    // SAFETY: the fake children's pids, which the
                    // test owns; SIGKILL of our own children.
                    let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        });
        Self { stop }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn without_apse_env(f: impl FnOnce()) {
    with_env(
        &[
            ("APSE_APP_ID", None),
            ("APSE_INSTANCE_ID", None),
            ("APSE_SANDBOX_ENGINE", None),
            ("APSE_SOCKET_PATH", None),
            ("APSE_ALLOW_GLOBALS", None),
            ("APSE_CLIPBOARD_POLICY", None),
            ("APSE_BROKER_SOCKET", None),
            ("APSE_NOTIFY_COPY_OUT", None),
            ("APSE_BROKER_TIMEOUT_MILLIS", None),
            ("APSE_NO_SELINUX", None),
        ],
        f,
    );
}

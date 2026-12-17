//! The per-instance private session bus + Secret Service (task 6.6):
//! a host-side supervisor that owns a `dbus-daemon` **private bus** in
//! the per-instance runtime dir and a `gnome-keyring-daemon` on it, so
//! a sandboxed app that hard-requires `org.freedesktop.secrets` gets
//! its **own** keyring — the desktop's keyring is never on this bus,
//! and the passphrase that unlocks it never enters the sandbox.
//!
//! The shape (PLAN.md task 6.6):
//!
//! - **Private bus**: `dbus-daemon --session --print-address=1
//!   --fork` — the one standalone-capable broker (dbus-broker needs a
//!   controller fd + socket activation and has no standalone mode).
//!   Its socket lands in the per-instance runtime dir (`bus-priv.sock`
//!   by default), owner-only, and its address is what the app's
//!   `DBUS_SESSION_BUS_ADDRESS` points at.
//! - **Keyring**: `gnome-keyring-daemon --components=secrets
//!   --unlock` on that bus, reading the passphrase on **stdin** (the
//!   same channel `pam_gnome_keyring` uses). Its keyring file lives
//!   in a dedicated host-side tree — `$XDG_DATA_HOME/apse-keyring/
//!   <app-id>` — **deliberately not the per-app state tree**: that
//!   tree's subdirs are bound over the sandbox's home and XDG dirs
//!   (decision #43), and a keyring file parked inside a tree the
//!   sandbox can reach would defeat the "use but cannot extract"
//!   boundary. Never the desktop's `~/.local/share/keyrings` either.
//! - **Provisioning** (the passphrase never crosses into the sandbox):
//!   (a) the host desktop keyring via `secret-tool lookup` — works
//!   whenever PAM auto-unlocked the login keyring; (b) a `0600` file
//!   in the keyring root as the fallback — **created on first run**
//!   (32 random bytes, hex, atomically, owner-only) so the sidecar
//!   provisions itself; only the *default* path is auto-created (an
//!   explicit `--passphrase-file` that is missing stays a hard
//!   error); (c) *derivation is rejected* — that is obfuscation, not
//!   secrecy. The sandbox can
//!   **use** the unlocked keyring for the run's lifetime; it cannot
//!   extract the passphrase (the pipe's write end lives here, and the
//!   keyring file is in a tree bound nowhere and granted nowhere).
//! - **Lifetime**: the `dbus-proxy` sidecar's shape — block the signal
//!   mask, spawn, `poll(signalfd, pidfd)`; TERM/INT/HUP stop both
//!   children (TERM, then KILL after 2 s). No lifetime fd (neither
//!   daemon can hold one), so the backstop is a plain
//!   `PR_SET_PDEATHSIG` armed in each child's `pre_exec` — and no
//!   `LD_PRELOAD` shim: a parent death signal is delivered at *exec*
//!   time, before the child's own constructor would run, and the
//!   backstop only matters for the exec it is armed by (the shim's
//!   re-arm is for SID changes *after* exec — not our case).
//!
//! In unconfined mode the children run as-is; in confined mode the
//! bus socket and the daemon's files need the module's treatment (the
//! denial-driven loop names the grants — PLAN.md 6.6 item 5).

use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process;

use anyhow::{Context, Result, bail};
use log::{debug, info, warn};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::OpenOptionsExt as _;

/// The private bus socket's file name in the instance runtime dir
/// (default `bus-priv.sock`).
pub const DEFAULT_BUS_SOCKET: &str = "bus-priv.sock";

/// How the keyring is unlocked: the passphrase comes from the host
/// desktop keyring (via `secret-tool`) or from a `0600` file.
#[derive(Debug, Clone)]
pub enum PassphraseSource {
    /// `secret-tool lookup <service>` — the host desktop keyring.
    DesktopKeyring {
        /// The `secret-tool` service attribute.
        service: String,
        /// The `secret-tool` attribute attribute (default `attribute`).
        attribute: String,
        /// The `secret-tool` binary (default `secret-tool`, on PATH).
        bin: String,
    },
    /// A `0600` file whose contents are the passphrase.
    File {
        /// The file's path.
        path: String,
    },
}

/// How the sidecar runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Application id (part of the instance name).
    pub app_id: String,
    /// Instance id (part of the instance name).
    pub instance_id: String,
    /// The private bus socket's file name in the instance runtime dir.
    pub bus_socket_name: String,
    /// The keyring daemon binary (default `gnome-keyring-daemon`, on
    /// PATH).
    pub keyring_bin: String,
    /// The `dbus-daemon` binary (default `dbus-daemon`, on PATH).
    pub bus_bin: String,
    /// The `secret-tool` binary (default `secret-tool`, on PATH).
    pub secret_tool_bin: String,
    /// Where the passphrase comes from.
    pub passphrase: PassphraseSource,
    /// The keyring root the keyring file lives in. Defaults to
    /// `$XDG_DATA_HOME/apse-keyring/<app-id>` — a dedicated tree,
    /// **not** the per-app state tree (whose subdirs the sandbox
    /// binds); the test overrides it.
    pub state_dir: Option<String>,
    /// Whether the app's env should be told the bus address (the
    /// `run` pipeline does this itself from the socket name; the
    /// standalone sidecar only logs it).
    pub print_address: bool,
}

impl Config {
    /// A config with the defaults, the ids validated by the caller.
    pub fn new(app_id: String, instance_id: String) -> Self {
        Self {
            app_id,
            instance_id,
            bus_socket_name: DEFAULT_BUS_SOCKET.into(),
            keyring_bin: "gnome-keyring-daemon".into(),
            bus_bin: "dbus-daemon".into(),
            secret_tool_bin: "secret-tool".into(),
            passphrase: PassphraseSource::File {
                path: String::new(),
            },
            state_dir: None,
            print_address: false,
        }
    }
}

/// The private bus socket's host path.
/// The bus socket's **directory** on the host: `<instance dir>/bus`.
/// A stable dir created by [`provision`], NOT the daemon's scratch —
/// the daemon restarts independently of the app (and of itself), and
/// a *directory* bind shares the dir dentry, so the socket file can
/// come and go (crash → restart → dbus unlinks + rebinds) without
/// either side's bind going stale. The single-file bind this replaced
/// pinned an inode that a restart invalidates (docs/keyring-sandbox-
/// plan.md §4, revised 2026-12-16).
pub fn bus_socket_dir(cfg: &Config) -> String {
    format!(
        "{}/bus",
        crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id)
    )
}

/// The bus socket's directory *inside the sandbox* — the identical
/// string the daemon binds it at and the app's env resolves through.
pub fn sandbox_bus_socket_dir(cfg: &Config) -> String {
    format!(
        "{}/bus",
        crate::sidecar::sandbox_instance_dir(&cfg.app_id, &cfg.instance_id)
    )
}

/// The bus socket's directory **inside the daemon micro-sandbox** —
/// the identical string `dbus-daemon` binds the socket at and
/// `gnome-keyring-daemon`'s `DBUS_SESSION_BUS_ADDRESS` resolves
/// through (`sandbox_bus_socket_path`), and the **bind target** in
/// `keyringd::build_rootfs`. It must NOT be the app-facing
/// `sandbox_bus_socket_dir`: that path lives under `/run/user/`, which
/// the micro-sandbox binds *into* its relabeled `/run` (the
/// `apse_tmp_t` relabel, 2026-12-17) — binding through it would
/// resolve the source **inside** the just-mounted `/run` and fail
/// ENOENT (the 2026-12-17 field run: the bind target came up
/// empty and the bus never got its socket). The micro-sandbox keeps
/// the app-facing path out of its rootfs and uses this host-shaped
/// path instead; the app is unaffected — its own sandbox binds the
/// host instance dir at the in-sandbox path the env resolves
/// through (the same string, different namespace).
pub fn sandbox_bus_socket_dir_in_daemon(cfg: &Config) -> String {
    format!(
        "{}/bus",
        crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id)
    )
}

pub fn bus_socket_path(cfg: &Config) -> String {
    format!("{}/{}", bus_socket_dir(cfg), cfg.bus_socket_name)
}

/// The private bus socket's path *inside the sandbox* (the app's
/// `DBUS_SESSION_BUS_ADDRESS` uses this).
pub fn sandbox_bus_socket_path(cfg: &Config) -> String {
    format!("{}/{}", sandbox_bus_socket_dir(cfg), cfg.bus_socket_name)
}

/// The bus socket's path **inside the daemon micro-sandbox** — the
/// `--address`/`<listen>` string for the private bus conf and the
/// keyring daemon's `DBUS_SESSION_BUS_ADDRESS` (see
/// [`sandbox_bus_socket_dir_in_daemon`] for why it is *not* the
/// app-facing path).
pub fn sandbox_bus_socket_path_in_daemon(cfg: &Config) -> String {
    format!(
        "{}/{}",
        sandbox_bus_socket_dir_in_daemon(cfg),
        cfg.bus_socket_name
    )
}

/// The app's `DBUS_SESSION_BUS_ADDRESS` value for this instance.
pub fn bus_address(cfg: &Config) -> String {
    format!("unix:path={}", sandbox_bus_socket_path(cfg))
}

/// The keyring store's home on the **host**:
/// `$XDG_DATA_HOME/apse-keyring/<app-id>` (or `cfg.state_dir`, the
/// test override). **Deliberately not the per-app state tree**: its
/// subdirs are bound over the sandbox's home/XDG dirs (decision
/// #43), and a keyring file inside a tree the sandbox can reach
/// would defeat the "uses the keyring but cannot extract it"
/// boundary. This tree is bound and granted nowhere; per-app, not
/// per-instance.
pub fn keyring_root(cfg: &Config) -> Result<String> {
    match &cfg.state_dir {
        Some(d) => Ok(d.clone()),
        None => {
            let home = std::env::var("HOME").context("HOME is required for the keyring dir")?;
            let xdg =
                std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| format!("{home}/.local/share"));
            Ok(format!("{xdg}/apse-keyring/{}", cfg.app_id))
        }
    }
}

/// `<root>/keyrings` — the keyring file's dir. The name is **not**
/// arbitrary: the daemon's secret store module always uses
/// `$XDG_DATA_HOME/keyrings` (plural — `gkm_util_locate_keyrings_directory`),
/// and [`spawn_keyring`] points `XDG_DATA_HOME` at the keyring root,
/// so this is exactly where the app's keyring file lands.
pub fn keyring_file(cfg: &Config) -> Result<String> {
    Ok(format!("{}/keyrings", keyring_root(cfg)?))
}

/// The keyring root as a path, `None` when it cannot be resolved
/// (the relabel walk's entry point — a failure here is not fatal,
/// the walk is best-effort).
fn keyring_root_path(cfg: &Config) -> Option<std::path::PathBuf> {
    keyring_root(cfg).ok().map(std::path::PathBuf::from)
}

/// One-time migration of the keyring tree to the module's
/// `apse_keyring_t` (task 6.6): a pre-module tree carries the
/// `data_home_t` label the gnome module's `~/.local/share(/.*)?`
/// filecon gives it; the named filetrans in `selinux/apse.cil`
/// labels only trees the sidecar creates *after* the module is
/// installed. Same mechanism and posture as the state tree's
/// `relabel_state_tree` (`src/sandbox/mounts.rs`): confined mode
/// only, best-effort — a failure is a warning, the tree keeps the
/// label it has and the `data_home_t` baseline applies.
fn relabel_keyring_tree(root: &Path) {
    // The target context is the current user's (the sidecar may
    // already sit at a per-instance `s0:cN` after the MCS
    // narrowing) with the range forced to `s0`: target-low,
    // dominated by every `s0:cN` — the tree is per-app and shared
    // across the app's instances, so it stays reachable from all
    // of them (the access wall is the module's *missing*
    // `apse_app_t` rule, not the level).
    let user = match std::fs::read_to_string("/proc/self/attr/current")
        .ok()
        .and_then(|l| l.split(':').next().map(str::to_string))
    {
        Some(u) => u,
        None => return,
    };
    let want = format!("{user}:object_r:apse_keyring_t:s0");
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        relabel_to(&p, &want);
        let Ok(rd) = std::fs::read_dir(&p) else {
            continue; // not a dir (or unreadable) — nothing below it
        };
        for e in rd.flatten() {
            let Ok(m) = e.file_type() else {
                continue;
            };
            if m.is_symlink() {
                continue; // symlinks carry no label of their own
            }
            stack.push(e.path());
        }
    }
}

/// The setxattr relabel of one path (the `relabel_state_tree`
/// mechanism, lifted verbatim: the pre-check read has no MAC check
/// on this kernel, and the relabel path checks ownership,
/// `relabelfrom`/`relabelto`, the class `validatetrans` and
/// `associate` — the module's grants cover all of them).
fn relabel_to(p: &Path, want: &str) {
    use std::os::unix::ffi::OsStrExt as _;
    let cpath = match std::ffi::CString::new(p.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut buf = [0u8; 256];
    // SAFETY: `cpath` is a valid, NUL-terminated CString; the
    // name is a c-string literal; `buf` is valid for its length.
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            c"security.selinux".as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Unsupported {
            eprintln!("apse: warning: getxattr on {} failed: {e}", p.display());
        }
        return; // no selinux xattr on this fs — nothing to relabel
    }
    if n > 0 {
        let cur = String::from_utf8_lossy(&buf[..n as usize])
            .trim_end_matches('\0')
            .to_string();
        if cur == want {
            return;
        }
    }
    // SAFETY: `cpath` is a valid, NUL-terminated CString (a raw
    // Rust byte buffer is not one — LESSONS #43); the value
    // pointer is valid for its exact byte length (the kernel
    // NUL-terminates the stored value itself, kmemdup_nul).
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
        let e = io::Error::last_os_error();
        eprintln!(
            "apse: warning: could not relabel {} to {}: {e}",
            p.display(),
            want
        );
    }
}

/// The passphrase file's default path (the keyring root).
fn default_passphrase_file(cfg: &Config) -> Result<String> {
    Ok(format!("{}/keyring-passphrase", keyring_root(cfg)?))
}

/// Generate a passphrase: 32 random bytes, hex-encoded (64 chars).
/// 32 bytes of entropy is far past what the daemon's KDF needs; the
/// keyring is local-only behind the private bus. No fallback path:
/// a short read from `getrandom` is a hard error (a degenerate
/// "random" passphrase is worse than none).
fn generate_passphrase() -> Result<String> {
    let mut b = [0u8; 32];
    // SAFETY: `b` is a stack array of 32 bytes; the length is exact
    // and `buf.len()` cannot exceed what the call writes. Flags 0:
    // the blocking default is fine for a one-shot provisioning.
    let r = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if r < 0 {
        return Err(io::Error::last_os_error()).context("getrandom failed for the passphrase");
    }
    let mut s = String::with_capacity(64);
    for x in b {
        use std::fmt::Write as _;
        write!(s, "{x:02x}")?;
    }
    Ok(s)
}

/// Create the default passphrase file if it is absent (the first-run
/// UX: the sidecar provisions itself — no manual `openssl rand`).
/// **Auto-create only for the default path**: an explicit
/// `--passphrase-file <PATH>` that does not exist stays a hard error
/// — the user named a path, respect it. Written atomically (temp file
/// in the same dir + `rename`) at mode `0600` under the caller's tight
/// umask, so the file is owner-only from birth and a crashed run
/// never leaves a half-written passphrase.
pub fn ensure_default_passphrase(cfg: &Config) -> Result<()> {
    let path = default_passphrase_file(cfg)?;
    if std::fs::symlink_metadata(&path).is_ok() {
        return Ok(()); // exists (even a dangling symlink — respect it)
    }
    let dir = std::path::Path::new(&path)
        .parent()
        .context("the passphrase path has no parent dir")?;
    // The root is created here too (the `run` path creates it before
    // calling this; a direct caller gets it created owner-only).
    std::fs::create_dir_all(dir).with_context(|| format!("creating the keyring dir {dir:?}"))?;
    let secret = generate_passphrase()?;
    let tmp = format!("{path}.tmp");
    // create_new so a concurrent run cannot clobber a just-created
    // file; the mode is set explicitly (not umask-dependent) before
    // the secret is written.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating the passphrase temp file {tmp}"))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .with_context(|| "setting the passphrase file mode 0600".to_string())?;
    std::fs::write(&tmp, format!("{secret}\n"))
        .with_context(|| format!("writing the passphrase to {tmp}"))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("renaming {tmp} into place"))?;
    info!("keyring: created the passphrase file {path} (first run)");
    Ok(())
}

/// Resolve the passphrase source to the actual bytes. The passphrase
/// is read **here, host-side** — it is written to the keyring
/// daemon's stdin and never enters the sandbox.
pub fn read_passphrase(cfg: &Config) -> Result<String> {
    match &cfg.passphrase {
        PassphraseSource::DesktopKeyring {
            service,
            attribute,
            bin,
        } => {
            let out = process::Command::new(bin)
                .args(["lookup", attribute, service])
                .output()
                .with_context(|| format!("running {bin} lookup {service}={attribute}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                // secret-tool exits 1 with *empty* stderr when the
                // service matches nothing (nothing stored); a locked
                // login keyring (or any other failure) reports on
                // stderr. Point at the file source either way — it is
                // the fallback by design.
                if stderr.is_empty() {
                    bail!(
                        "{bin} lookup found no secret for service {service} \
                         (nothing stored — the desktop keyring may be locked or empty); \
                         fall back to the passphrase file source (the default file is \
                         created on first run)"
                    );
                }
                bail!(
                    "{bin} lookup failed for {service} (the desktop keyring may be \
                     locked; the passphrase file source is the fallback): {stderr}"
                );
            }
            // secret-tool prints the secret + a newline; the daemon's
            // stdin wants the passphrase and a newline (pam_gnome_keyring
            // writes the password then a '\n').
            let s = String::from_utf8_lossy(&out.stdout).into_owned();
            Ok(s.trim_end_matches('\n').to_string())
        }
        PassphraseSource::File { path } => {
            let path = if path.is_empty() {
                default_passphrase_file(cfg)?
            } else {
                path.clone()
            };
            let s = std::fs::read_to_string(&path)
                .with_context(|| format!("reading the passphrase file {path}"))?;
            Ok(s.trim_end_matches('\n').to_string())
        }
    }
}

/// The `dbus-daemon` private-bus command line. `--session` makes it a
/// session bus; `--address=unix:path=<sock>` is the listen address (the
/// option is `--address`, **not** `--listen` — dbus-daemon has no
/// `--listen` flag); `--print-address=1` prints the address to stdout
/// (fd 1) so the sidecar can read it; `--nofork` keeps it as our child
/// (the sidecar tracks it by pidfd — a daemonising `--fork` would exit
/// 0 instantly and fire the pidfd before the loop can supervise it).
/// The private bus's **minimal** dbus-daemon config (sandbox-side path).
///
/// The default session bus (`dbus-daemon --session`) reads
/// `/usr/share/dbus-1/session.conf`, whose `<standard_session_servicedirs>`
/// and `<includedir>session.d` make it a *full* session bus. The
/// 2026-12-16 field run's private bus activated the at-spi bus
/// launcher, gvfsd, and the xdg desktop/document portals — each
/// `execve`'d with no typetransition from `apse_keyringd_t`, so it
/// inherited the daemon's domain and grants (the `execute_no_trans`
/// AVC wave). A private bus needs none of that: it exists only to
/// carry `org.freedesktop.Secret.Service` between the app and
/// `gnome-keyring-daemon`.
///
/// The fix is **not** `--config-file` on top of `--session` — the field
/// binary proved that collides (`--config-file specified but configuration
/// file /usr/share/dbus-1/session.conf already requested`): `--session`
/// pre-registers the default conf path and `--config-file` refuses to
/// override it. The working shape (verified against the field binary) is
/// to **drop `--session`** and run a bare `--config-file` with a
/// self-contained conf: `<type>session</type>` makes it a session bus
/// (so `DBUS_SESSION_BUS_ADDRESS` clients behave normally), the `<listen>`
/// is the socket path, and there is **no** `<standard_session_servicedirs>`,
/// `<includedir>`, or `<servicedir>` — so no desktop service is ever
/// activated and the host's session conf is never read.
pub const BUS_CONF: &str = "/etc/apse-keyringd-bus.conf";

/// The minimal private-bus config text (see [`BUS_CONF`]). `socket` is
/// the sandbox-side socket path the bus listens on (the same string the
/// app's `DBUS_SESSION_BUS_ADDRESS` resolves through).
pub fn bus_conf_text(socket: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!-- apse private keyring bus: minimal config, no service \
              activation (docs/keyring-sandbox-plan.md section 5). Run \
              via a bare config-file so the host session.conf is never \
              read. (No double-hyphen sequences: illegal in XML \
              comments.) -->\n\
         <busconfig>\n\
         \x20 <type>session</type>\n\
         \x20 <keep_umask/>\n\
         \x20 <listen>unix:path={socket}</listen>\n\
         \x20 <auth>EXTERNAL</auth>\n\
         \x20 <policy context=\"default\">\n\
         \x20   <allow user=\"*\"/>\n\
         \x20   <allow own=\"*\"/>\n\
         \x20   <allow send_destination=\"*\"/>\n\
         \x20   <allow receive_sender=\"*\"/>\n\
         \x20 </policy>\n\
         </busconfig>\n"
    )
}

pub fn bus_argv(cfg: &Config, socket: &str) -> Vec<String> {
    // The **minimal** config file path (sandbox-side). The bus is run
    // with a bare `--config-file` — **no `--session`** — because
    // `--session` pre-registers the host's `/usr/share/dbus-1/session.conf`
    // and `--config-file` refuses to override it (the field binary's
    // `--config-file specified but configuration file … already requested`).
    // The minimal conf carries `<type>session</type>` + a single `<listen>`
    // and **no** `<standard_session_servicedirs>`/`<includedir>`/
    // `<servicedir>`, so the host's session conf is never read and no
    // desktop service is activated (the 2026-12-16 field run's
    // `execute_no_trans` wave). `socket` is the sandbox-side socket path
    // the conf's `<listen>` and the app's `DBUS_SESSION_BUS_ADDRESS`
    // both resolve through.
    let _ = socket; // the listen address lives in the conf, not the CLI
    vec![
        cfg.bus_bin.clone(),
        format!("--config-file={BUS_CONF}"),
        "--print-address=1".into(),
        // `--nofork`, **not** `--fork`: with `--fork` the daemon
        // daemonises — the direct child prints the address and exits
        // 0, the pidfd fires instantly, and the sidecar loses the
        // daemon it is supposed to supervise. `--nofork` keeps it as
        // our child (the conf does not fork on its own).
        "--nofork".into(),
        // The conf's <pidfile> would write into the runtime dir;
        // --nopidfile keeps the instance dir to just the socket.
        "--nopidfile".into(),
    ]
}

/// The `gnome-keyring-daemon` command line: the `secrets` component,
/// unlocked from stdin. The bus it serves is set by the
/// `DBUS_SESSION_BUS_ADDRESS` env in [`spawn_keyring`], not on the
/// command line.
///
/// **No `--dir`**: the daemon has no such option (it exits on an
/// unknown one). The keyring *file* location is not a daemon option
/// either — the secret store module defaults to
/// `$XDG_DATA_HOME/keyrings` (`gkm_util_locate_keyrings_directory`),
/// so [`spawn_keyring`] points `XDG_DATA_HOME` at the keyring root
/// to keep the app's keyring out of the desktop's
/// `~/.local/share/keyrings`. `--replace` is dropped: it replaces a
/// daemon found via `GNOME_KEYRING_CONTROL`, which on a private bus
/// there is none — and pointing that variable at the desktop's would
/// make the daemon *adopt the desktop's session*, the one thing this
/// sidecar must never do.
pub fn keyring_argv(cfg: &Config) -> Vec<String> {
    vec![
        cfg.keyring_bin.clone(),
        "--components=secrets".into(),
        "--unlock".into(),
        // `--foreground`, **not** the default: gnome-keyring-daemon
        // forks by default (`fork_and_print_environment` — the initial
        // process waits on a wakeup pipe, then exits 0), so the direct
        // child would exit 0 instantly and the pidfd would fire before
        // the loop can supervise the real daemon — the same
        // daemonisation trap as `dbus-daemon --fork`, in reverse.
        // `--foreground` keeps it as our child (and `--daemonize` is
        // then incompatible, so it is left off).
        "--foreground".into(),
    ]
}

/// Spawn the private bus and read its address. Returns
/// `(child, address)`.
fn spawn_bus(cfg: &Config, socket: &str) -> Result<(process::Child, String)> {
    let argv = bus_argv(cfg, socket);
    let mut cmd = process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(process::Stdio::null())
        // `--print-address=1` writes the address to fd 1; capture it.
        .stdout(process::Stdio::piped())
        .stderr(process::Stdio::inherit());
    // SAFETY: pre_exec runs in the forked child before exec; the
    // closure only calls sigprocmask/prctl/setexecfilecon
    // (async-signal-safe) and returns an Err on failure, which
    // aborts the child without exec.
    unsafe {
        cmd.pre_exec(|| {
            // The sidecar runs with its full mask blocked; the child
            // must not inherit that: a daemon orphaned with every
            // signal blocked could only be killed with SIGKILL.
            // Reset to the default disposition.
            nix::sys::signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
                .map_err(io::Error::other)?;
            // Lifetime backstop: a SIGKILL'd sidecar leaves the bus
            // holding the instance socket; the parent-death signal
            // reaches the daemon when we die and it shuts down. No
            // shim is needed: a parent death signal fires at *exec*
            // time, before any constructor could re-arm it, and the
            // backstop only covers the exec it is armed by.
            if !crate::pdeathsig::set(libc::SIGTERM) {
                return Err(io::Error::last_os_error());
            }
            // Phase 8.2 (MCS): carry the instance's category into the
            // child's exec, so the bus socket the daemon creates in
            // the instance dir carries it. A write failure just drops
            // the range (noted on stderr; the child's stderr is
            // inherited); the exec goes on. The dedicated type
            // (`apse_keyringd_t`, docs/keyring-sandbox-plan.md §3)
            // replaces the former `unconfined_dbusd_t` carry-over —
            // the project rule is "no allow rules to types we do not
            // define".
            if let Err(e) = crate::mcs::set_exec_context("apse_keyringd_t") {
                let _ = writeln!(io::stderr(), "apse: {e}");
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning the private bus {}", argv[0]))?;

    // `--print-address=1` writes one line then the daemon keeps the
    // pipe open (it is `--nofork` — the child *is* the daemon), so
    // read exactly one line, not to EOF (that would block forever).
    let mut addr = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::BufRead as _;
        let mut lines = std::io::BufReader::new(&mut out);
        lines
            .read_line(&mut addr)
            .context("reading the private bus address")?;
    }
    let addr = addr.trim().to_string();
    if addr.is_empty() {
        bail!("the private bus printed no address");
    }
    Ok((child, addr))
}

/// Spawn the keyring daemon on the private bus, feeding it the
/// passphrase on stdin. Returns the child.
fn spawn_keyring(cfg: &Config, bus_address: &str, passphrase: &str) -> Result<process::Child> {
    let argv = keyring_argv(cfg);
    let mut cmd = process::Command::new(&argv[0]);
    // `XDG_DATA_HOME` at the keyring root: the secret store module
    // defaults its keyring *file* dir to `$XDG_DATA_HOME/keyrings`
    // (gnome-keyring's `gkm_util_locate_keyrings_directory`), so this
    // is what puts the app's keyring in the keyring root — outside
    // every tree the sandbox sees, and out of the desktop's
    // `~/.local/share/keyrings`. The daemon has no `--dir` option.
    cmd.args(&argv[1..])
        .env("DBUS_SESSION_BUS_ADDRESS", bus_address)
        .env("XDG_DATA_HOME", keyring_root(cfg)?)
        .stdin(process::Stdio::piped())
        .stdout(process::Stdio::inherit())
        .stderr(process::Stdio::inherit());
    // SAFETY: pre_exec runs in the forked child before exec; the
    // closure only calls sigprocmask/prctl/setexecfilecon
    // (async-signal-safe) and returns an Err on failure, which
    // aborts the child without exec.
    unsafe {
        cmd.pre_exec(|| {
            // The sidecar runs with its full mask blocked; the child
            // must not inherit that: a daemon orphaned with every
            // signal blocked could only be killed with SIGKILL.
            // Reset to the default disposition.
            nix::sys::signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
                .map_err(io::Error::other)?;
            // Lifetime backstop, as in `spawn_bus`.
            if !crate::pdeathsig::set(libc::SIGTERM) {
                return Err(io::Error::last_os_error());
            }
            // Phase 8.2 (MCS): carry the instance's category into the
            // child's exec; a failure just drops the range (noted on
            // stderr). The dedicated type (`apse_keyringd_t`,
            // docs/keyring-sandbox-plan.md §3).
            if let Err(e) = crate::mcs::set_exec_context("apse_keyringd_t") {
                let _ = writeln!(io::stderr(), "apse: {e}");
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning the keyring daemon {}", argv[0]))?;

    // Feed the passphrase on stdin (the pam_gnome_keyring channel):
    // the password line, then a newline, then close so the daemon
    // sees EOF and proceeds.
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{passphrase}").context("writing the passphrase to the keyring daemon")?;
    }
    Ok(child)
}

/// The host-side preparation the sidecar does **before** spawning the
/// two daemons: id validation, the MCS narrowing, the instance +
/// keyring dirs, the keyring-tree migration walk, the bus socket bind
/// (decision #40's probe), and the passphrase resolution. Returns the
/// bus socket's host path and the passphrase.
///
/// Extracted from [`run`] so the micro-sandbox path
/// ([`crate::sandbox::keyringd`], binary-side) can reuse it: the
/// sandbox forks *after* this, so the socket file exists host-side and
/// is single-file-bound into the daemon's rootfs (the §4 decision —
/// docs/keyring-sandbox-plan.md). The umask is left as found: the
/// socket's mode is set by the caller after the bind.
pub fn provision(cfg: &Config) -> Result<(String, String)> {
    crate::sidecar::validate_id(&cfg.app_id, "--app-id")?;
    crate::sidecar::validate_id(&cfg.instance_id, "--instance-id")?;

    // Phase 8.2 (MCS): narrow our range to the instance's category
    // before creating anything (instance dir, bus socket), so they
    // carry the category. No-op in unconfined mode.
    crate::mcs::self_reexec_with_category(&cfg.app_id, &cfg.instance_id)?;

    let dir = crate::sidecar::host_instance_dir(&cfg.app_id, &cfg.instance_id);
    let socket = bus_socket_path(cfg);

    // Tight umask before creating anything: the instance dir (if new)
    // and the bus socket are owner-only from birth.
    let old_umask = unsafe { libc::umask(0o077) };
    let res = (|| -> Result<()> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("creating the per-instance runtime dir {dir:?}"))?;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

        // The keyring dir in the keyring root (persistent across runs,
        // outside every tree the sandbox sees): created here, owner-only.
        let kr = keyring_file(cfg)?;
        std::fs::create_dir_all(&kr).with_context(|| format!("creating the keyring dir {kr}"))?;
        let _ = std::fs::set_permissions(&kr, std::fs::Permissions::from_mode(0o700));
        // The one-time migration of the keyring root to the module's
        // `apse_keyring_t` (confined mode only): a pre-module tree is
        // `data_home_t` (the gnome module's `~/.local/share(/.*)?`
        // filecon); the named filetrans labels only trees created
        // *after* the module is installed, so an existing tree needs
        // this walk — the same mechanism as the state tree's
        // `relabel_state_tree`, and best-effort for the same reason.
        if crate::mcs::is_confined()
            && let Some(root) = keyring_root_path(cfg)
        {
            relabel_keyring_tree(&root);
        }

        // The bus socket's **dir** (the stable bind target — see
        // `bus_socket_dir`): created owner-only, surviving daemon
        // restarts. The socket *inside* it: refuse a live server,
        // remove a stale one (decision #40's probe — the same rule
        // `apse ps` uses). The probe still runs on the socket path
        // itself: a live bus means a duplicate run, exactly as before.
        let bus_dir = bus_socket_dir(cfg);
        std::fs::create_dir_all(&bus_dir)
            .with_context(|| format!("creating the bus socket dir {bus_dir:?}"))?;
        let _ = std::fs::set_permissions(&bus_dir, std::fs::Permissions::from_mode(0o700));
        crate::sockets::prepare_bind_path(&socket)?;

        // The passphrase, read host-side. A failure here is fatal
        // *before* any child is spawned: a keyring the user cannot
        // unlock is worse than no keyring (the app would hang waiting
        // for it). The default file is created first if absent (the
        // first-run UX — the sidecar provisions itself); an explicit
        // `--passphrase-file` is not auto-created (see
        // `ensure_default_passphrase`).
        if matches!(cfg.passphrase, PassphraseSource::File { ref path } if path.is_empty()) {
            ensure_default_passphrase(cfg)?;
        }
        Ok(())
    })();
    let _ = unsafe { libc::umask(old_umask) };
    res?;

    let passphrase = read_passphrase(cfg).context("resolving the keyring passphrase")?;
    Ok((socket, passphrase))
}

/// Run the private bus + keyring sidecar **host-side** (the plain
/// path — the micro-sandbox path is
/// [`crate::sandbox::keyringd`]). Blocks until a stop signal or a child
/// dies; tears both children down on the way out.
pub fn run(cfg: Config) -> Result<()> {
    let (socket, passphrase) = provision(&cfg)?;
    let sigfd = crate::fds::setup_signalfd().context("creating the signalfd")?;

    // 1) The private bus.
    let (mut bus, bus_addr) = spawn_bus(&cfg, &socket)?;
    info!("keyring: private bus up at {bus_addr}");

    // 2) The keyring daemon on that bus.
    let mut keyring = spawn_keyring(&cfg, &bus_addr, &passphrase)?;
    info!("keyring: gnome-keyring-daemon spawned on the private bus");

    let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600));

    let bus_pidfd = crate::fds::pidfd_open(bus.id() as i32, true)
        .with_context(|| format!("opening a pidfd for the bus (pid {})", bus.id()))?;
    let kr_pidfd = crate::fds::pidfd_open(keyring.id() as i32, true)
        .with_context(|| format!("opening a pidfd for the keyring (pid {})", keyring.id()))?;

    if cfg.print_address {
        info!(
            "keyring: profile [env] → DBUS_SESSION_BUS_ADDRESS={}",
            bus_address(&cfg)
        );
    }

    // The poll loop: two pidfds (the bus and the keyring) and the
    // signalfd. A dead child tears the whole sidecar down (the
    // keyring dying means the app's Secret Service is gone).
    loop {
        let mut polls = [
            PollFd::new(&sigfd, PollFlags::IN),
            PollFd::new(&bus_pidfd, PollFlags::IN),
            PollFd::new(&kr_pidfd, PollFlags::IN),
        ];
        match poll(&mut polls, None) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(anyhow::anyhow!("poll(2) in the keyring loop: {e}")),
        }

        if polls[0].revents().intersects(PollFlags::IN) {
            let siginfo = sigfd
                .read_signal()
                .map_err(|e| anyhow::anyhow!("reading the signalfd: {e}"))?
                .ok_or_else(|| anyhow::anyhow!("signalfd closed"))?;
            let action = match Signal::try_from(siginfo.ssi_signo as i32) {
                Ok(signal) => crate::sidecar::action(signal),
                Err(_) => {
                    debug!(
                        "ignoring signal number {} (real-time range)",
                        siginfo.ssi_signo
                    );
                    "continue"
                }
            };
            if action == "stop" {
                info!("keyring: stop signal; tearing down the bus and keyring");
                crate::sidecar::terminate_child(&mut keyring);
                crate::sidecar::terminate_child(&mut bus);
                return Ok(());
            }
        }

        if polls[1].revents().intersects(PollFlags::IN) {
            let code = bus.wait().map(|s| s.code().unwrap_or(0)).unwrap_or(0);
            warn!("keyring: the private bus exited ({code}); tearing down");
            crate::sidecar::terminate_child(&mut keyring);
            let _ = std::fs::remove_file(&socket);
            return Err(anyhow::anyhow!("the private bus exited with {code}"));
        }

        if polls[2].revents().intersects(PollFlags::IN) {
            let code = keyring.wait().map(|s| s.code().unwrap_or(0)).unwrap_or(0);
            warn!("keyring: the keyring daemon exited ({code}); tearing down");
            crate::sidecar::terminate_child(&mut bus);
            let _ = std::fs::remove_file(&socket);
            if code != 0 {
                return Err(anyhow::anyhow!("the keyring daemon exited with {code}"));
            }
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_paths_land_in_the_instance_dir() {
        let cfg = Config::new("firefox".into(), "1".into());
        // The §4 dir-bind revision (revised 2026-12-16): the socket
        // lives in the instance dir's `bus/` subdir (the stable,
        // run-surviving dir both sandboxes bind — LESSONS #118), not
        // at the instance-dir root.
        let host = bus_socket_path(&cfg);
        assert!(host.ends_with("apse/firefox-1/bus/bus-priv.sock"), "{host}");
        let sand = sandbox_bus_socket_path(&cfg);
        assert!(
            sand.starts_with("/run/user/") && sand.ends_with("apse/firefox-1/bus/bus-priv.sock"),
            "{sand}"
        );
        assert_eq!(bus_address(&cfg), format!("unix:path={sand}"));
    }

    #[test]
    fn keyring_file_lands_in_the_keyring_root() {
        let dir = std::env::temp_dir().join("apse-keyring-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            state_dir: Some(dir.to_string_lossy().into_owned()),
            ..Config::new("firefox".into(), "1".into())
        };
        assert_eq!(
            keyring_file(&cfg).unwrap(),
            format!("{}/keyrings", dir.display())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn passphrase_file_source_reads_the_file() {
        let dir = std::env::temp_dir().join("apse-passphrase-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pw");
        std::fs::write(&path, "hunter2\n").unwrap();
        let cfg = Config {
            passphrase: PassphraseSource::File {
                path: path.to_string_lossy().into_owned(),
            },
            ..Config::new("firefox".into(), "1".into())
        };
        assert_eq!(read_passphrase(&cfg).unwrap(), "hunter2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_passphrase_is_64_hex_chars() {
        let a = generate_passphrase().unwrap();
        assert_eq!(a.len(), 64, "32 bytes hex-encoded");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        // Random: two runs differ (a degenerate constant would pass
        // the shape check alone).
        let b = generate_passphrase().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn default_passphrase_is_created_on_first_run() {
        let dir = std::env::temp_dir().join("apse-keyring-first-run-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            state_dir: Some(dir.to_string_lossy().into_owned()),
            ..Config::new("firefox".into(), "1".into())
        };
        let path = default_passphrase_file(&cfg).unwrap();
        assert!(!std::path::Path::new(&path).exists());

        // First run: created 0600, 64 hex chars + newline, and
        // `read_passphrase` reads it back.
        ensure_default_passphrase(&cfg).unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "the passphrase file is owner-only"
        );
        let s = std::fs::read_to_string(&path).unwrap();
        let body = s.trim_end_matches('\n');
        assert_eq!(body.len(), 64);
        assert!(body.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(read_passphrase(&cfg).unwrap(), body);

        // Second run: untouched (no re-generation, no truncation).
        ensure_default_passphrase(&cfg).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), s);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bus_argv_is_a_private_session_bus() {
        let cfg = Config::new("firefox".into(), "1".into());
        let argv = bus_argv(&cfg, "/run/user/1000/apse/firefox-1/bus/bus-priv.sock");
        assert_eq!(argv[0], "dbus-daemon");
        // The bare `--config-file` pointing at the minimal conf — and
        // **no `--session`**: `--session` pre-registers the host's
        // `/usr/share/dbus-1/session.conf` and `--config-file` refuses
        // to override it (the field binary's "already requested" error),
        // so the session conf is read and its `<standard_session_servicedirs>`
        // activates desktop services inheriting `apse_keyringd_t`. The
        // minimal conf carries `<type>session</type>` itself.
        assert!(argv.contains(&format!("--config-file={BUS_CONF}")));
        assert!(!argv.contains(&"--session".to_string()));
        assert!(argv.contains(&"--print-address=1".to_string()));
        // `--nofork`: with `--fork` the daemon daemonises, the
        // direct child exits 0, and the pidfd fires before the loop
        // can supervise it.
        assert!(argv.contains(&"--nofork".to_string()));
        assert!(!argv.contains(&"--fork".to_string()));
        assert!(argv.contains(&"--nopidfile".to_string()));
        // The listen address is the conf's `<listen>`, not a
        // `--address` option — there is no `--address` on the command
        // line (and no `--listen` flag, which dbus-daemon does not have).
        assert!(!argv.iter().any(|a| a.starts_with("--address")));
        assert!(!argv.iter().any(|a| a.starts_with("--listen")));
    }

    /// The minimal conf is well-formed XML (no `--` inside the comment,
    /// which is illegal), carries `<type>session</type>` + a `<listen>`
    /// at the socket path, and **no** `<standard_session_servicedirs>`/
    /// `<includedir>`/`<servicedir>` — the three that made the "private"
    /// bus a full session bus that activated desktop services.
    #[test]
    fn bus_conf_is_minimal_and_service_free() {
        let socket = "/run/user/1000/apse/firefox-1/bus/bus-priv.sock";
        let conf = bus_conf_text(socket);
        // Well-formedness guards: the XML declaration, a root element,
        // and no double-hyphen sequences inside the comment (the field
        // run's first cut had `--config-file`/`--session` in the comment
        // and dbus-daemon rejected it as "not well-formed").
        assert!(conf.starts_with("<?xml"), "{conf}");
        assert!(conf.contains("<busconfig>"), "{conf}");
        assert!(conf.contains("</busconfig>"), "{conf}");
        // The comment *body* must not carry `--` (illegal in XML
        // comments) — check between the delimiters, not including them.
        if let Some(start) = conf.find("<!--") {
            let body_start = start + 4; // skip "<!--"
            if let Some(rel) = conf[body_start..].find("-->") {
                let body = &conf[body_start..body_start + rel];
                assert!(
                    !body.contains("--"),
                    "XML comment body carries '--': {body}"
                );
            }
        }
        // A session bus (so `DBUS_SESSION_BUS_ADDRESS` clients behave
        // normally) listening at the socket path.
        assert!(conf.contains("<type>session</type>"), "{conf}");
        assert!(
            conf.contains(&format!("<listen>unix:path={socket}</listen>")),
            "{conf}"
        );
        // The three service-activation sources are absent.
        assert!(!conf.contains("standard_session_servicedirs"), "{conf}");
        assert!(!conf.contains("<includedir"), "{conf}");
        assert!(!conf.contains("<servicedir"), "{conf}");
    }
}

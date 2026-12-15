//! The in-process sandbox, integration-tested end to end through
//! the real `apse run` subcommand (the built binary, spawned as a
//! subprocess) with a small python3 probe as the app. The probe
//! prints structured `KEY=VALUE` lines from inside the sandbox; the
//! tests assert on them:
//!
//! * **identity** — non-root uid (locked: `setuid(0)` fails), the
//!   single-extent `uid_map`, PID 1 of its own pid namespace, the
//!   cgroup-namespace root `0::/`, the `apse-<app>-<instance>` hostname;
//! * **the whitelist rootfs** — a fresh tmpfs root carrying only
//!   the explicit binds (decision #54): the host's content trees
//!   arrive as their own mounts, the uncarried trees (`/root`,
//!   `/srv`, `/media`, `/mnt`, `/boot`) are simply absent, fresh
//!   `/dev` (only the standard nodes), fresh `/sys` (`/sys/fs`
//!   empty), fresh `/run` (only the per-instance tree), fresh
//!   `/tmp`, a namespaced `/proc`; the app's `$HOME` is a private
//!   per-app tree disconnected from the real home (decision #43);
//! * **the Landlock floor** — writes denied outside the granted
//!   subtrees (the ungranted `/run/user/<uid>` root) and allowed
//!   inside them (the instance dir, `/tmp`, the private `$HOME`,
//!   decision #43); read-granted paths unwritable; the seccomp
//!   filter active (`PR_GET_SECCOMP` reports the filter mode);
//! * **the network** — `shared` keeps the host netns (a host-side
//!   listener is reachable through loopback); `--network=none`
//!   denies `bind`/`connect` (even on loopback) and its netns
//!   holds only loopback;
//! * **the per-instance `/etc` (task 8.10)** — the generated
//!   `hosts`/`hostname` (bound over the new root's `/etc` tree)
//!   carry the sandbox's own name (`/etc/hostname` matches the UTS
//!   hostname, the name resolves to loopback from the `hosts`
//!   line), read-only;
//! * **the tagged Wayland socket** — the app sees only the tagged
//!   socket (`WAYLAND_DISPLAY` points at it; the only other entry
//!   in the instance dir is the `etc` dir, task 8.10) and
//!   connects through it; after the run the socket is no longer
//!   served. Skipped without a running wlroots compositor;
//! * **lifecycle** — `READY=1` sd-notify when the app is up;
//!   SIGTERM forwarded to a handling app (clean exit 0), and
//!   escalated to SIGKILL two seconds later for one that ignores
//!   it (exit 137).
//!
//! Everything runs as a regular user (unprivileged user + mount +
//! pid + cgroup + ipc + uts + net namespaces, the single-extent
//! map, the Landlock floor, the seccomp-notify filter). The suite
//! skips cleanly when `/usr/bin/python3` is absent, when the
//! session `XDG_RUNTIME_DIR` is not the systemd-standard
//! `/run/user/<uid>` (LESSONS.md #22), or when the environment
//! will not grant an unprivileged user namespace — the run then
//! fails before the fork, with a diagnostic naming the refused
//! `unshare` or the setgroups write it denied (Ubuntu's AppArmor
//! case; see `.github/workflows/ci.yml`).
//!
//! The *why* — the S→A→B pipeline, the whitelist rootfs, the
//! Landlock + seccomp floor, the signal/lifecycle behaviour —
//! lives in `README.md` (Architecture, What the sandboxed app
//! sees, Threat model) and the decision log in `PLAN.md` (Phase
//! 8.4 describes this suite; decisions #28, #43); keep this header
//! a map, not a re-statement.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const PYTHON: &str = "/usr/bin/python3";
/// The app id of every run below (no profile TOML or built-in
/// exists for it, so each run gets the ad-hoc default profile).
const APP: &str = "itest";

/// The probe's view of the per-instance dir name
/// (`<app>-<instance>`), handed over as an env var.
fn instance_name(inst: &str) -> String {
    format!("{APP}-{inst}")
}

fn host_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// The session `$XDG_RUNTIME_DIR`, which the product (and this
/// suite) require to be the systemd-standard `/run/user/<uid>`
/// (decision #28): the supervisor builds its capability set against
/// the *in-sandbox* instance-dir path, which only exists on the
/// host when the host's XDG is that same path, and
/// `run --wayland` reaches the upstream compositor's socket through
/// the session XDG. A divergent XDG (e.g. a test harness redirecting
/// it) silently disables the supervisor (trapped syscalls then die
/// with ENOSYS) and breaks the upstream connection, so the suite
/// skips rather than asserts there.
fn session_xdg() -> Option<PathBuf> {
    let uid = host_uid();
    let std_path = PathBuf::from(format!("/run/user/{uid}"));
    let xdg = PathBuf::from(std::env::var("XDG_RUNTIME_DIR").unwrap_or_default());
    if xdg == std_path {
        Some(xdg)
    } else {
        eprintln!(
            "skipping (the session XDG {xdg:?} is not the systemd-standard \
             {std_path:?} the in-sandbox path translation (decision #28) \
             assumes)"
        );
        None
    }
}

/// The per-instance runtime directory as it lives **on the host**
/// (`$XDG/apse/<app>-<instance>`).
fn host_instance_dir(inst: &str) -> Option<PathBuf> {
    Some(session_xdg()?.join("apse").join(instance_name(inst)))
}

/// Remove a host instance directory — pre-run hermeticity (a fresh
/// per-instance tree, no stale socket or state from a previous run)
/// and post-run tidiness. A missing or half-removed directory is
/// not an error.
fn clean_instance(inst: &str) {
    if let Some(p) = host_instance_dir(inst) {
        let _ = std::fs::remove_dir_all(&p);
    }
}

/// The probe: in-ns identity.
const IDENTITY: &str = r#"
import os, socket
print("UID=%d" % os.getuid())
print("EUID=%d" % os.geteuid())
print("PID=%d" % os.getpid())
try:
    print("CGROUP=" + open("/proc/self/cgroup").read().strip())
except Exception as e:
    print("CGROUP_ERR=%r" % (e,))
print("HOSTNAME=" + socket.gethostname())
try:
    os.setuid(0)
    print("SETUID0=OK-BAD")
except OSError as e:
    print("SETUID0=ERR:%d" % e.errno)
print("UIDMAP=" + open("/proc/self/uid_map").read().strip())
# private-home mode (decision #43): B chdirs the app to its home
# before the exec, so the working directory is $HOME (a dir that
# exists in the sandbox), not the host's launch dir.
print("CWD_IS_HOME=" + ("YES" if os.getcwd() == os.environ.get("HOME", "") else "NO"))
"#;

/// The probe: the rebuilt rootfs. For each mountpoint the *last*
/// match in `/proc/mounts` is the topmost mount (the recursive
/// self-bind leaves the host's `/dev`/`/sys` shadows under the
/// fresh ones in the stack).
const ROOTFS: &str = r#"
import os, glob
def fstype(mp):
    r = None
    for l in open("/proc/mounts"):
        p = l.split()
        if len(p) >= 3 and p[1] == mp:
            r = p[2]
    return r or "ABSENT"
for k, mp in [("MT_DEV","/dev"),("MT_DEVSHM","/dev/shm"),("MT_SYS","/sys"),
              ("MT_RUN","/run"),("MT_TMP","/tmp"),("MT_PROC","/proc")]:
    print(k + "=" + fstype(mp))
# 8.11: the whitelist root. The content trees arrive as their own
# binds (their host's containing fstype) or as re-created in-root
# links (no mount of their own: fstype ABSENT); the uncarried
# trees are simply gone.
for k, mp in [("MT_USR", "/usr"), ("MT_ETC", "/etc"), ("MT_OPT", "/opt"),
              ("MT_BIN", "/bin"), ("MT_LIB", "/lib"),
              ("MT_LIB64", "/lib64"), ("MT_SBIN", "/sbin")]:
    print(k + "=" + fstype(mp))
def lks(p, name):
    if os.path.islink(p):
        print(name + "=" + os.readlink(p))
    elif os.path.isdir(p):
        print(name + "=DIR")
    else:
        print(name + "=ABSENT")
for n in ["usr", "etc", "opt", "bin", "lib", "lib64", "sbin"]:
    lks("/" + n, "LKS_" + n.upper())
lks("/var/run", "LKS_VARRUN")
for n in ["root", "srv", "media", "mnt", "boot"]:
    print("ABSENT_" + n.upper() + "=" +
          ("ABSENT" if not os.path.lexists("/" + n) else "PRESENT"))
print("DEV_NODES=" + "|".join(sorted(os.path.basename(x) for x in glob.glob("/dev/*"))))
print("SYS_FS=" + "|".join(sorted(os.listdir("/sys/fs"))))
print("SYS_NET=" + "|" .join(sorted(os.listdir("/sys/class/net"))))
# The GPU device-correlation tree (decision #56): /sys/dev must be
# present so libdrm can map a /dev/dri node's st_rdev to its DRM
# device via /sys/dev/char/<major>:<minor>/device/drm.
print("SYS_DEV=" + ("DIR" if os.path.isdir("/sys/dev/char") else "ABSENT"))
ru = "/run/user/%d" % os.getuid()
print("RUN_USER=" + "|".join(sorted(os.listdir(ru))))
inst = ru + "/apse/" + os.environ["APSE_TEST_INST"]
print("RUN_INST=" + ("DIR" if os.path.isdir(inst) else "ABSENT"))
# The app's $HOME is its private per-app home (decision #43): a
# marker planted in the *real* home by the test must not be visible
# through it.
home = os.environ.get("HOME", "")
print("SEES_MARKER=" + ("YES" if os.path.exists(home + "/.apse-hermetic-probe") else "NO"))
"#;

/// The probe: the Landlock floor and the seccomp filter.
/// `PR_GET_SECCOMP` (21) reports 2 when a BPF filter is installed.
const LANDLOCK: &str = r#"
import os, ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
print("SECCOMP_MODE=%d" % libc.prctl(21, 0, 0, 0, 0))
ru = "/run/user/%d" % os.getuid()
inst = ru + "/apse/" + os.environ["APSE_TEST_INST"]
def attempt(tag, path):
    try:
        open(path, "w").close()
        print(tag + "=OK")
    except OSError as e:
        print(tag + "=ERR:%d" % e.errno)
# user-owned (DAC-writable) but not in the capability set: a pure
# Landlock write-deny target
attempt("RUNUSER_WRITE", ru + "/apse-probe-deny")
# granted subtrees
attempt("INST_WRITE", inst + "/probe-ok")
attempt("TMP_WRITE", "/tmp/apse-probe-tmp")
# the app's $HOME is its private per-app home (decision #43):
# write-granted (it is the app's state)
attempt("HOME_WRITE", os.environ.get("HOME", "") + "/apse-probe-home")
# read-granted, not write-granted
attempt("ETC_WRITE", "/etc/apse-probe-deny")
"#;

/// The probe: the shared netns reaches a host-side listener. `IFACES`
/// comes from `/proc/net/dev` (the namespaced view) — `/sys/class/net`
/// is a host sysfs bind and would show the host's devices either way.
const NET_SHARED: &str = r#"
import os, socket
port = int(os.environ["PROBE_PORT"])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(("127.0.0.1", port))
    s.sendall(b"ping")
    print("HOSTLISTEN=" + repr(s.recv(4)))
except OSError as e:
    print("HOSTLISTEN=ERR:%d" % e.errno)
finally:
    s.close()
print("IFACES=" + "|".join(sorted(l.split(":")[0].strip() for l in open("/proc/net/dev").readlines()[2:] if l.strip())))
"#;

/// The probe: `--network=none` denies every real communication; the
/// `IFACES` from `/proc/net/dev` must hold only loopback (the bare
/// netns is the second, kernel-level layer under the seccomp block).
const NET_NONE: &str = r#"
import os, socket
port = int(os.environ["PROBE_PORT"])
for tag, addr in [("BIND", ("127.0.0.1", 0)),
                  ("CONNECT", ("127.0.0.1", port))]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        if tag == "BIND":
            s.bind(addr)
        else:
            s.connect(addr)
        print(tag + "=OK-BAD")
    except OSError as e:
        print(tag + "=ERR:%d" % e.errno)
    finally:
        s.close()
print("IFACES=" + "|".join(sorted(l.split(":")[0].strip() for l in open("/proc/net/dev").readlines()[2:] if l.strip())))
"#;

/// The probe: the per-instance /etc (task 8.10). The generated
/// `hosts`/`hostname` are bound over the self-bind /etc; the
/// sandbox's own name must resolve to loopback from them, and an
/// open for write must be denied (the Landlock file grants are
/// `Read`; in confined mode `apse_etc_t` is read-only).
const ETC: &str = r#"
import os, socket
h = socket.gethostname()
print("UTS=" + h)
print("ETC=" + open("/etc/hostname").read().strip())
try:
    addrs = socket.gethostbyname_ex(h)[2]
except Exception as e:
    addrs = ["ERR:%s" % e.__class__.__name__]
print("BYNAME_EX=" + ",".join(addrs))
try:
    lines = open("/etc/hosts").read().splitlines()
    ok = sum(
        1
        for l in lines
        if l.split() and l.split()[0] == "127.0.0.1" and h in l.split()
    )
    print("HOSTS_LINE_OK=%d" % ok)
except Exception as e:
    print("HOSTS_LINE_OK=ERR:%s" % e.__class__.__name__)
try:
    os.close(os.open("/etc/hosts", os.O_WRONLY))
    print("WRITE=OK")
except OSError as e:
    print("WRITE=ERR:%d" % e.errno)
# Task 8.12: the machine-id. The derived id must differ from the
# host's (the host's file is never bound through), be 32 hex chars
# with no trailing newline, and the /var/lib/dbus symlink must
# resolve to the same file (the tmpfiles.d invariant re-created in
# the sandbox).
try:
    mid = open("/etc/machine-id").read()
    print("MID=" + mid.strip())
    host = open("/etc/machine-id.host").read() if os.path.exists("/etc/machine-id.host") else ""
    print("MID_NE_HOST=%d" % (1 if mid.strip() != host.strip() else 0))
except OSError as e:
    print("MID=ERR:%s" % e.__class__.__name__)
try:
    link = os.readlink("/var/lib/dbus/machine-id")
    print("DBUS_LINK=" + link)
    same = open("/var/lib/dbus/machine-id").read() == open("/etc/machine-id").read()
    print("DBUS_SAME=%d" % (1 if same else 0))
except OSError as e:
    print("DBUS_LINK=ERR:%s" % e.__class__.__name__)
try:
    os.close(os.open("/etc/machine-id", os.O_WRONLY))
    print("MID_WRITE=OK")
except OSError as e:
    print("MID_WRITE=ERR:%d" % e.errno)
"#;

/// The probe: the tagged Wayland socket.
const WAYLAND_PROBE: &str = r#"
import os, socket, stat
wd = os.environ.get("WAYLAND_DISPLAY", "")
xdg = os.environ.get("XDG_RUNTIME_DIR", "")
print("WD=" + wd)
print("XDG=" + xdg)
p = os.path.join(xdg, wd)
print("FILE=" + ("SOCK" if stat.S_ISSOCK(os.lstat(p).st_mode) else "NO"))
# Only sockets and directories — the per-instance runtime dir
# also holds regular files (the pdeathsig shim source and
# library), which are not security-relevant to this check.
d = os.path.dirname(p)
entries = sorted(
    e for e in os.listdir(d)
    if stat.S_ISSOCK(os.lstat(os.path.join(d, e)).st_mode)
    or os.path.isdir(os.path.join(d, e))
)
print("RUNDIR_SOCKETS=" + "|".join(entries))
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(p)
    print("CONNECT=OK")
except OSError as e:
    print("CONNECT=ERR:%d" % e.errno)
finally:
    s.close()
"#;

/// The lifecycle app: handles SIGTERM (a handler runs even for
/// pid-namespace init; only the *default action* is ignored).
const TERM_APP: &str = r#"
import signal, sys, time
def h(sig, frm):
    print("GOT-TERM", flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, h)
print("UP", flush=True)
time.sleep(60)
"#;

/// The lifecycle app: no SIGTERM handler (as pid-namespace init it
/// ignores the default action, so only the escalation kills it).
const SLEEP_APP: &str = r#"
import time
print("UP", flush=True)
time.sleep(60)
"#;

/// A finished probe run. The per-instance dir is left in place
/// (`$XDG/apse/<app>-<inst>`) so a test can inspect it after the
/// run; each test cleans it up at the end.
struct ProbeRun {
    code: i32,
    out: String,
    err: String,
}

/// Run `apse run --app-id itest --instance-id <inst> <extra> --
/// /usr/bin/python3 -c <script>` to completion (30 s deadline),
/// against the (systemd-standard) session `$XDG_RUNTIME_DIR`: the
/// per-instance dir is removed first, so every run starts from a
/// fresh one. Returns `None` when the test should skip (no python3,
/// a non-standard session XDG, or the environment cannot create a
/// user namespace — the run then fails before the fork with a
/// diagnostic naming the failed `unshare`); a non-zero exit is
/// returned as-is for the test to judge.
fn run_probe(
    inst: &str,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
    script: &str,
) -> Option<ProbeRun> {
    if !Path::new(PYTHON).exists() {
        eprintln!("skipping ({PYTHON} is not present in this environment)");
        return None;
    }
    let xdg = session_xdg()?;
    clean_instance(inst);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_apse"));
    cmd.arg("run");
    cmd.args(["--app-id", APP, "--instance-id", inst]);
    for a in extra_args {
        cmd.arg(a);
    }
    cmd.args(["--", PYTHON, "-c", script]);
    cmd.env("XDG_RUNTIME_DIR", &xdg);
    cmd.env("APSE_TEST_INST", instance_name(inst));
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // Its own process group: a timed-out run is killed as a group
    // (the whole S->A->B tree; the supervisor blocks TERM, but
    // SIGKILL cannot be blocked).
    cmd.process_group(0);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("skipping (could not spawn the apse binary: {e})");
            return None;
        }
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() > deadline {
                    let pid = child.id() as i32;
                    // SAFETY: the child's pid is a valid pid_t and,
                    // being its own process-group leader, names the
                    // group we created.
                    unsafe { libc::killpg(pid, libc::SIGKILL) };
                    let _ = child.wait();
                    panic!("the sandbox run timed out after 30 s and was killed as a group");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("waiting on the apse run failed: {e}"),
        }
    };
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut so) = child.stdout.take() {
        let _ = so.read_to_string(&mut out);
    }
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_string(&mut err);
    }
    // Skip rather than fail when the environment simply will not
    // grant an unprivileged userns: either the `unshare` itself was
    // refused, or (Ubuntu 24.04+'s AppArmor case) the unshare
    // succeeded but the kernel/LSM denied the setgroups write that
    // precedes the maps. A uid_map/gid_map rejection is *not* in
    // this check — that is a design failure that must fail loudly
    // (the same split as the probe in sandbox::userns::tests).
    if !status.success()
        && (err.contains("unshare(") || err.contains("setgroups: Permission denied"))
    {
        eprintln!("skipping (environment cannot use an unprivileged user namespace):\n{err}");
        return None;
    }
    Some(ProbeRun {
        code: status.code().unwrap_or(-1),
        out,
        err,
    })
}

/// Expect a successful probe run (the skip reasons were already
/// printed); panic with the child's output on any other failure.
fn expect_ok(r: Option<ProbeRun>, what: &str) -> ProbeRun {
    let run = r.expect("the probe was skipped (see the skip reason above)");
    assert_eq!(
        run.code, 0,
        "{what}: the run exited {}:
{}
{}",
        run.code, run.out, run.err
    );
    run
}

/// Whether the current process is in the `render` group (primary
/// or supplementary) — the same test the `apse run --gpu` precheck
/// makes before the fork.
fn user_in_render_group() -> bool {
    use std::ffi::CString;
    let name = CString::new("render").unwrap();
    // SAFETY: a valid NUL-terminated name; `getgrnam` returns a
    // static, libc-owned group entry (or NULL).
    let grp = unsafe { libc::getgrnam(name.as_ptr().cast()) };
    if grp.is_null() {
        return false;
    }
    let gid = unsafe { (*grp).gr_gid }; // SAFETY: non-null from getgrnam
    nix::unistd::getgid().as_raw() == gid
        || nix::unistd::getgroups()
            .map(|gs| gs.iter().any(|g| g.as_raw() == gid))
            .unwrap_or(false)
}

/// A `KEY=VALUE` line of a probe's output.
fn kv<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().find_map(|l| {
        l.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v.trim())
    })
}

/// The fstype of the host mount **containing** the path: the
/// longest `/proc/mounts` mount point that is a prefix of it (the
/// root's prefix is `/` itself, not `//`). A subpath bind carries
/// that superblock, so the in-sandbox mount of a bound tree has
/// this fstype.
fn host_containing_fstype(path: &str) -> String {
    let mut best: Option<(usize, String)> = None;
    for l in std::fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
    {
        let p = l.split_whitespace().collect::<Vec<_>>();
        if p.len() < 3 {
            continue;
        }
        let m = p[1];
        let prefix = if m == "/" {
            "/".to_string()
        } else {
            format!("{m}/")
        };
        if (m == "/" || path == m || path.starts_with(&prefix))
            && best.as_ref().is_none_or(|(n, _)| m.len() > *n)
        {
            best = Some((m.len(), p[2].to_string()));
        }
    }
    best.map(|(_, fs)| fs).unwrap_or_default()
}

/// The host-side shape of a path: the link string (a symlink),
/// `"DIR"` (a real dir), or `"ABSENT"`. The whitelist build
/// resolves every path against this same host root, so this is
/// exactly what the build sees.
fn host_shape(p: &str) -> String {
    match std::fs::symlink_metadata(p) {
        Err(_) => "ABSENT".into(),
        Ok(m) if m.file_type().is_symlink() => std::fs::read_link(p)
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
            .unwrap_or_default(),
        Ok(_) => "DIR".into(),
    }
}

#[test]
fn identity_is_namespaced() {
    let run = expect_ok(run_probe("it-id", &[], &[], IDENTITY), "the identity probe");
    let uid = host_uid();
    assert_ne!(
        uid, 0,
        "this suite is the unprivileged design and runs as a regular user"
    );
    let want = uid.to_string();
    assert_eq!(
        kv(&run.out, "UID"),
        Some(want.as_str()),
        "the in-ns uid is not the real uid (the single-extent self-map):\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "EUID"),
        Some(want.as_str()),
        "the in-ns euid is not the real uid:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "PID"),
        Some("1"),
        "the app is not PID 1 of its own pid namespace:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "CGROUP"),
        Some("0::/"),
        "the app is not the cgroup-namespace root:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "HOSTNAME"),
        Some(format!("apse-{APP}-it-id").as_str()),
        "the hostname is not apse-<app>-<instance> (uts namespace):\n{}",
        run.out
    );
    assert!(
        matches!(kv(&run.out, "SETUID0"), Some("ERR:1" | "ERR:22")),
        "setuid(0) did not fail (EPERM/EINVAL) — the identity is not locked:\n{}",
        run.out
    );
    // The kernel column-pads the map's fields; compare them
    // whitespace-normalised so the single-extent shape is what is
    // asserted, not the padding.
    let uidmap = kv(&run.out, "UIDMAP").map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "));
    assert_eq!(
        uidmap.as_deref(),
        Some(format!("{uid} {uid} 1").as_str()),
        "the uid_map is not the single extent (0 must be unmapped):\n{}",
        run.out
    );
    // decision #43: the app's CWD is its home, not the host's launch
    // dir (which the private-home build replaces and would leave a
    // dangling CWD for a fork+chdir+exec app).
    assert_eq!(
        kv(&run.out, "CWD_IS_HOME"),
        Some("YES"),
        "the app's CWD is not its $HOME (private-home mode chdirs to it):\n{}",
        run.out
    );
    clean_instance("it-id");
}

#[test]
fn rootfs_is_a_whitelist() {
    // Decision #43: the app's $HOME is its private per-app home,
    // disconnected from the real home. Plant a marker in the real
    // home; the probe must not see it through its $HOME.
    let home = std::env::var("HOME").unwrap_or_default();
    let marker = format!("{home}/.apse-hermetic-probe");
    let planted = Path::new(&home).is_dir() && std::fs::write(&marker, b"hermetic").is_ok();
    let run = expect_ok(run_probe("it-fs", &[], &[], ROOTFS), "the rootfs probe");
    for (k, want) in [
        ("MT_DEV", "tmpfs"),
        ("MT_DEVSHM", "tmpfs"),
        ("MT_SYS", "tmpfs"),
        ("MT_RUN", "tmpfs"),
        ("MT_TMP", "tmpfs"),
        ("MT_PROC", "proc"),
    ] {
        assert_eq!(
            kv(&run.out, k),
            Some(want),
            "{k} is not the fresh filesystem (the whitelist rootfs):\n{}",
            run.out
        );
    }
    // 8.11: the host trees the whitelist carries. Each is either a
    // bind (its own mount: the host's *containing* fstype — the
    // build binds subpaths of /, never the self-bind) or a
    // re-created in-root link (no mount of its own; the host's
    // string kept). The expectation is computed here from the
    // host's layout — the build resolves against the same host
    // root.
    for name in ["usr", "etc", "opt", "bin", "lib", "lib64", "sbin"] {
        let p = format!("/{name}");
        let got_mnt = kv(&run.out, &format!("MT_{}", name.to_uppercase())).unwrap_or_default();
        let got_lks = kv(&run.out, &format!("LKS_{}", name.to_uppercase())).unwrap_or_default();
        match std::fs::symlink_metadata(&p) {
            Err(_) => {
                assert_eq!(
                    (got_mnt, got_lks),
                    ("ABSENT", "ABSENT"),
                    "{p} is absent on the host: no entry in the whitelist root:\n{}",
                    run.out
                );
            }
            Ok(m) if m.file_type().is_symlink() => {
                let link = host_shape(&p);
                let abs = if link.starts_with('/') {
                    link.clone()
                } else {
                    format!("/{link}")
                };
                let canon =
                    std::fs::canonicalize(&abs).unwrap_or_else(|_| Path::new(&abs).to_path_buf());
                let bound = host_containing_fstype(&canon.to_string_lossy());
                assert!(
                    got_lks == link || got_lks == "DIR",
                    "wrong entry shape for {p} (the host has the link {link}):\n{}",
                    run.out
                );
                assert!(
                    got_mnt == "ABSENT" || got_mnt == bound,
                    "wrong mount at {p} (a re-created link has none; a bound target carries {bound}):\n{}",
                    run.out
                );
            }
            Ok(_) => {
                let bound = host_containing_fstype(&p);
                assert_eq!(
                    got_lks, "DIR",
                    "a real host dir must be a dir in the whitelist root:\n{}",
                    run.out
                );
                assert_eq!(
                    got_mnt, bound,
                    "the bound tree must carry the host's containing fstype (not a self-bind of /):\n{}",
                    run.out
                );
            }
        }
    }
    // /var/run: the build mirrors the host's entry (the same link
    // string, or a plain dir; an absent host entry becomes a dir).
    let host_varrun = host_shape("/var/run");
    let got_varrun = kv(&run.out, "LKS_VARRUN").unwrap_or_default();
    assert!(
        got_varrun == host_varrun || (host_varrun == "ABSENT" && got_varrun == "DIR"),
        "wrong /var/run shape (the host has {host_varrun}):\n{}",
        run.out
    );
    // The uncarried trees are **absent** — the isolation the
    // masks used to provide, one step stronger: a tree the
    // whitelist does not carry has no entry at all (there is
    // nothing to list), whatever the host has.
    for n in ["root", "srv", "media", "mnt", "boot"] {
        assert_eq!(
            kv(&run.out, &format!("ABSENT_{}", n.to_uppercase())),
            Some("ABSENT"),
            "/{n} is visible in the whitelist root:\n{}",
            run.out
        );
    }
    // `shm` is the build's own fresh tmpfs mount (the `wev`-class
    // apps need it to exist); everything else must be a bound node.
    assert_eq!(
        kv(&run.out, "DEV_NODES"),
        Some("full|null|ptmx|pts|random|shm|tty|urandom|zero"),
        "/dev holds more than the standard nodes + the fresh /dev/shm (it is not a fresh tmpfs of binds):\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "SYS_FS"),
        Some(""),
        "/sys/fs is not empty (the cgroup2 filesystem must stay out of the sandbox):\n{}",
        run.out
    );
    // The GPU device-correlation tree (decision #56): /sys/dev/char
    // must be present, or a Vulkan ICD cannot map a /dev/dri node to
    // its DRM device and reports "no physical devices".
    assert_eq!(
        kv(&run.out, "SYS_DEV"),
        Some("DIR"),
        "/sys/dev/char is absent (libdrm's device correlation would fail — the RADV/llvmpipe fallback):\n{}",
        run.out
    );
    assert!(
        kv(&run.out, "SYS_NET").is_some_and(|i| i.split('|').any(|n| n == "lo")),
        "loopback is missing from the netns:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "RUN_USER"),
        Some("apse"),
        "the fresh /run holds more than the per-instance tree (the host's runtime dir must be invisible):\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "RUN_INST"),
        Some("DIR"),
        "the per-instance dir is not in the sandbox at its systemd-standard path:\n{}",
        run.out
    );
    if planted {
        assert_eq!(
            kv(&run.out, "SEES_MARKER"),
            Some("NO"),
            "the real home is visible through the app's $HOME (decision #43: it must be a private tree):\n{}",
            run.out
        );
        let _ = std::fs::remove_file(&marker);
    }
    clean_instance("it-fs");
}

#[test]
fn landlock_denies_outside_the_grants() {
    let run = expect_ok(run_probe("it-ll", &[], &[], LANDLOCK), "the landlock probe");
    assert_eq!(
        kv(&run.out, "SECCOMP_MODE"),
        Some("2"),
        "no seccomp filter is installed (PR_GET_SECCOMP is not the filter mode):\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "RUNUSER_WRITE"),
        Some("ERR:13"),
        "a write outside the granted subtrees was not denied (the Landlock floor failed):\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "INST_WRITE"),
        Some("OK"),
        "a write inside the granted per-instance dir failed:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "TMP_WRITE"),
        Some("OK"),
        "a write inside the granted /tmp failed:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "HOME_WRITE"),
        Some("OK"),
        "a write inside the private $HOME failed (decision #43):\n{}",
        run.out
    );
    // The private home is the per-app state tree: the write lands
    // under $XDG_STATE_HOME/apse/<app>/home/ on the host, never in
    // the real home (computed exactly as the supervisor does — same
    // env).
    let home = std::env::var("HOME").unwrap_or_default();
    let xdg = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{home}/.local/state"));
    let landed = Path::new(&xdg)
        .join("apse")
        .join(APP)
        .join("home")
        .join("apse-probe-home");
    assert!(
        landed.is_file(),
        "the home write did not land in the per-app state tree: {landed:?}"
    );
    assert!(
        !Path::new(&format!("{home}/apse-probe-home")).exists(),
        "the home write reached the real home (it must be disconnected): {home}"
    );
    let _ = std::fs::remove_file(&landed);
    assert_eq!(
        kv(&run.out, "ETC_WRITE"),
        Some("ERR:13"),
        "a write to a read-granted path was not denied:\n{}",
        run.out
    );
    clean_instance("it-ll");
}

#[test]
fn network_shared_reaches_the_host() {
    // The host-side listener, answered by a helper thread (the app
    // waits for the reply, so the answer must come while the run is
    // still inside the sandbox).
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("binding the host-side listener");
    let port = listener.local_addr().expect("the listener's port").port();
    let responder = std::thread::spawn(move || -> bool {
        // Non-blocking accept polled against a deadline: a failed
        // probe must never leave this thread parked forever on the
        // accept (the caller joins it).
        listener.set_nonblocking(true).ok();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 4];
                    return s.read_exact(&mut buf).is_ok()
                        && &buf == b"ping"
                        && s.write_all(b"pong").is_ok();
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return false,
            }
        }
    });
    let run = expect_ok(
        run_probe(
            "it-net",
            &[],
            &[("PROBE_PORT", &port.to_string())],
            NET_SHARED,
        ),
        "the shared-network probe",
    );
    assert!(
        responder.join().expect("the responder thread panicked"),
        "the host-side listener never saw the app's connection"
    );
    assert_eq!(
        kv(&run.out, "HOSTLISTEN"),
        Some("b'pong'"),
        "the app did not complete the ping/pong with the host (shared netns broken):\n{}",
        run.out
    );
    assert!(
        kv(&run.out, "IFACES").is_some_and(|i| i.split('|').any(|n| n == "lo")),
        "the shared netns has no loopback:\n{}",
        run.out
    );
    clean_instance("it-net");
}

#[test]
fn network_none_denies_all_communication() {
    // The listener exists but must never see a connection: in none
    // mode the connect is denied before any packet leaves (the bare
    // netns is the second, kernel-level layer).
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("binding the host-side listener");
    let port = listener.local_addr().expect("the listener's port").port();
    let run = expect_ok(
        run_probe(
            "it-nonet",
            &["--network=none"],
            &[("PROBE_PORT", &port.to_string())],
            NET_NONE,
        ),
        "the none-network probe",
    );
    for k in ["BIND", "CONNECT"] {
        assert!(
            matches!(kv(&run.out, k), Some("ERR:13" | "ERR:1")),
            "{k} was not denied in --network=none mode:\n{}",
            run.out
        );
    }
    assert_eq!(
        kv(&run.out, "IFACES"),
        Some("lo"),
        "the bare netns holds more than loopback:\n{}",
        run.out
    );
    clean_instance("it-nonet");
}

#[test]
fn etc_files_are_per_instance_and_readonly() {
    // Both network modes: the generated files are static for the
    // instance, so resolution holds with and without a netns
    // (task 8.10).
    for (inst, args) in [
        ("it-etc", &[] as &[&str]),
        ("it-etc-none", &["--network=none"]),
    ] {
        let run = expect_ok(
            run_probe(inst, args, &[], ETC),
            "the per-instance /etc probe",
        );
        let name = format!("apse-{APP}-{inst}");
        assert_eq!(
            kv(&run.out, "UTS"),
            Some(name.as_str()),
            "the UTS hostname is not the per-instance name:\n{}",
            run.out
        );
        assert_eq!(
            kv(&run.out, "ETC"),
            Some(name.as_str()),
            "/etc/hostname does not match the UTS hostname:\n{}",
            run.out
        );
        assert_eq!(
            kv(&run.out, "HOSTS_LINE_OK"),
            Some("1"),
            "the generated /etc/hosts has no 127.0.0.1 line for the instance name:\n{}",
            run.out
        );
        let addrs = kv(&run.out, "BYNAME_EX").unwrap_or_default();
        assert!(
            addrs.contains("127.0.0.1") && addrs.split(',').all(|a| a.starts_with("127.0.")),
            "the sandbox's own name must resolve to loopback only: {addrs}\n{}",
            run.out
        );
        assert_eq!(
            kv(&run.out, "WRITE"),
            Some("ERR:13"),
            "the generated /etc/hosts must be read-only in the sandbox:\n{}",
            run.out
        );
        clean_instance(inst);
    }
}

/// Task 8.12: the per-instance machine-id. The derived id must
/// differ from the host's, be stable across runs of the same
/// instance, differ between instances, and the `/var/lib/dbus/
/// machine-id` symlink must resolve to it (the tmpfiles.d
/// invariant the host carries, re-created in the sandbox).
#[test]
fn machine_id_is_derived_per_instance_and_readonly() {
    let host_mid = std::fs::read_to_string("/etc/machine-id")
        .unwrap_or_default()
        .trim()
        .to_string();
    if host_mid.is_empty() {
        eprintln!("skipping (the host has no /etc/machine-id)");
        return;
    }
    let mut ids = std::collections::BTreeMap::new();
    for inst in ["it-mid-a", "it-mid-b"] {
        let run = expect_ok(run_probe(inst, &[], &[], ETC), "the machine-id probe");
        let mid = kv(&run.out, "MID").unwrap_or_default().to_string();
        assert_eq!(
            mid.len(),
            32,
            "the derived machine-id must be 32 hex chars, got {mid:?}:\n{}",
            run.out
        );
        assert!(
            mid.chars().all(|c| c.is_ascii_hexdigit()),
            "the derived machine-id must be hex, got {mid:?}:\n{}",
            run.out
        );
        assert_ne!(
            mid, host_mid,
            "the sandbox's machine-id must not be the host's:\n{}",
            run.out
        );
        assert_eq!(
            kv(&run.out, "DBUS_LINK"),
            Some("/etc/machine-id"),
            "the /var/lib/dbus/machine-id symlink is missing or wrong:\n{}",
            run.out
        );
        assert_eq!(
            kv(&run.out, "DBUS_SAME"),
            Some("1"),
            "the dbus machine-id symlink must resolve to /etc/machine-id:\n{}",
            run.out
        );
        assert_eq!(
            kv(&run.out, "MID_WRITE"),
            Some("ERR:13"),
            "the derived machine-id must be read-only in the sandbox:\n{}",
            run.out
        );
        ids.insert(inst, mid);
        clean_instance(inst);
    }
    assert_ne!(
        ids["it-mid-a"], ids["it-mid-b"],
        "two instances must not share a derived machine-id"
    );
    // Stability: a second run of the same instance keeps the id.
    let run = expect_ok(
        run_probe("it-mid-a", &[], &[], ETC),
        "the machine-id stability probe",
    );
    assert_eq!(
        kv(&run.out, "MID"),
        Some(ids["it-mid-a"].as_str()),
        "the derived machine-id must be stable across runs of the same instance:\n{}",
        run.out
    );
    clean_instance("it-mid-a");
}

#[test]
fn wayland_tagged_socket_is_the_only_socket() {
    let wd = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    if wd.is_empty() {
        eprintln!("skipping (no running wlroots compositor in this environment)");
        return;
    }
    let xdg = match session_xdg() {
        Some(x) => x,
        None => return, // the skip reason was already printed
    };
    // `run --wayland` reaches the upstream compositor through the
    // session XDG; if that socket is gone the compositor is not
    // running — skip rather than fail.
    let upstream = xdg.join(&wd);
    if !upstream.exists() {
        eprintln!("skipping (the session Wayland socket {upstream:?} is absent)");
        return;
    }
    let run = expect_ok(
        run_probe("it-wl", &["--listen", "wl-it"], &[], WAYLAND_PROBE),
        "the wayland probe",
    );
    let uid = host_uid();
    let inst = instance_name("it-wl");
    assert_eq!(
        kv(&run.out, "WD"),
        Some("wl-it"),
        "the app's WAYLAND_DISPLAY is not the tagged socket's name:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "XDG"),
        Some(format!("/run/user/{uid}/apse/{inst}").as_str()),
        "the app's XDG_RUNTIME_DIR is not the in-sandbox instance dir:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "FILE"),
        Some("SOCK"),
        "the tagged socket file is not a unix socket:\n{}",
        run.out
    );
    // The instance dir holds exactly the tagged socket and the
    // `etc` dir (task 8.10's per-instance /etc sources, bound into
    // the sandbox's /run with the instance dir).
    assert_eq!(
        kv(&run.out, "RUNDIR_SOCKETS"),
        Some("etc|wl-it"),
        "the app sees more than the tagged socket and the etc dir (the host's sockets must be invisible):\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "CONNECT"),
        Some("OK"),
        "the app could not connect to the tagged socket:\n{}",
        run.out
    );
    // 5.4: the run's cleanup removes the per-instance runtime dir —
    // the tagged socket (carried into the sandbox by a *bind*,
    // decision #28) is gone with it, so nothing a later process
    // could connect to remains on the host.
    let host_inst =
        host_instance_dir("it-wl").expect("the session XDG is the standard one (checked above)");
    assert!(
        !host_inst.exists(),
        "the per-instance runtime dir {host_inst:?} remains after the run (the 5.4 cleanup failed)"
    );
    clean_instance("it-wl");
}

/// Spawn a lifecycle run (session XDG + a `NOTIFY_SOCKET` datagram
/// in a scratch dir) and wait until the app is *demonstrably* up.
///
/// `READY=1` alone is not that: S sends it when B is *about to* exec
/// (B reports its pid pre-exec), and a TERM forwarded in that window
/// hits the pid-namespace init before the app has installed a
/// handler — the default action is ignored there — so the 2 s
/// escalation would SIGKILL the app (exit 137) instead of the clean
/// 0 the test asserts. Both lifecycle apps print `UP` as their first
/// line, after handler install, so the wait extends to that line.
/// Returns `(child, notify, up)`, `up` being the app output
/// consumed while waiting; the stdout handle is put back on the
/// child, so a test's post-run read continues after it.
fn spawn_lifecycle(inst: &str, app: &str) -> Option<(Child, UnixDatagram, String)> {
    let xdg = session_xdg()?;
    // Scratch dir for the notify datagram only; the XDG itself stays
    // at the session's standard path (see `session_xdg`).
    let scratch = TempDir::new().ok()?;
    let notify_path = scratch.path().join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).ok()?;
    clean_instance(inst);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_apse"));
    cmd.args(["run", "--app-id", APP, "--instance-id", inst]);
    cmd.args(["--", PYTHON, "-c", app]);
    cmd.env("XDG_RUNTIME_DIR", &xdg);
    cmd.env("NOTIFY_SOCKET", notify_path.to_str().unwrap_or_default());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.process_group(0);
    let mut child = cmd.spawn().ok()?;
    // `READY=1` when B is about to exec (within 15 s).
    notify
        .set_read_timeout(Some(Duration::from_millis(200)))
        .ok();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut buf = [0u8; 64];
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((n, _)) = notify.recv_from(&mut buf)
            && String::from_utf8_lossy(&buf[..n]).contains("READY=1")
        {
            ready = true;
            break;
        }
    }
    if !ready {
        let pid = child.id() as i32;
        // SAFETY: as in run_probe.
        unsafe { libc::killpg(pid, libc::SIGKILL) };
        let _ = child.wait();
        eprintln!("skipping (no READY=1 within 15 s)");
        return None;
    }
    // The app's first line (both apps print `UP` after handler
    // install): a forwarded TERM is only meaningful once it exists.
    // The read cannot hang: these apps print or exit within
    // milliseconds of the exec, and an EOF (a failed exec) ends it.
    let mut out = child.stdout.take().expect("the stdout pipe");
    let mut seen = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !seen.contains("UP") && Instant::now() < deadline {
        let n = out.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    child.stdout = Some(out);
    if !seen.contains("UP") {
        let pid = child.id() as i32;
        // SAFETY: as in run_probe.
        unsafe { libc::killpg(pid, libc::SIGKILL) };
        let _ = child.wait();
        eprintln!("skipping (no UP from the app within 15 s)");
        return None;
    }
    Some((child, notify, seen))
}

#[test]
fn lifecycle_term_reaches_the_app() {
    let (mut child, _notify, seen) =
        spawn_lifecycle("it-term", TERM_APP).expect("skipped (see above)");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("sending TERM");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let pid = child.id() as i32;
                // SAFETY: as in run_probe.
                unsafe { libc::killpg(pid, libc::SIGKILL) };
                let _ = child.wait();
                panic!("the run did not exit within 10 s of the TERM");
            }
        }
    };
    let mut out = seen;
    if let Some(mut so) = child.stdout.take() {
        let _ = so.read_to_string(&mut out);
    }
    assert_eq!(
        status.code(),
        Some(0),
        "a TERM to an app that handles it must be a clean exit 0, got {status:?}:\n{out}"
    );
    assert!(
        out.contains("UP"),
        "the app's startup output is missing:\n{out}"
    );
    assert!(
        out.contains("GOT-TERM"),
        "the app's SIGTERM handler never ran (the TERM was not forwarded):\n{out}"
    );
    clean_instance("it-term");
}

#[test]
fn lifecycle_term_escalates_to_kill() {
    let (mut child, _notify, _seen) =
        spawn_lifecycle("it-kill", SLEEP_APP).expect("skipped (see above)");
    let term_at = Instant::now();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("sending TERM");
    let deadline = term_at + Duration::from_secs(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let pid = child.id() as i32;
                // SAFETY: as in run_probe.
                unsafe { libc::killpg(pid, libc::SIGKILL) };
                let _ = child.wait();
                panic!("the run did not exit within 15 s of the TERM");
            }
        }
    };
    let elapsed = term_at.elapsed();
    assert_eq!(
        status.code(),
        Some(137),
        "an app that ignores TERM (pid-namespace init) must die by the 2 s KILL escalation (exit 137), got {status:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1500),
        "the escalation was immediate (the KILL follows after 2 s): {elapsed:?}"
    );
    clean_instance("it-kill");
}

/// Decision #56 (task 10.1): the Vulkan wiring. `--vulkan` pins the
/// loader's search explicitly — `VK_ICD_FILENAMES` curated from the
/// host's ICD dir, `VK_LAYER_PATH` at the mirrored implicit-layer
/// dir — so the app never falls back to the loader's default
/// discovery (the app's private home is writable; the default would
/// read `$HOME/.config/vulkan/icd/`, letting it inject its own
/// "driver"). This test asserts the env is set to the curated values
/// and — the negative that matters — that an ICD JSON planted in the
/// app's private home is *not* loaded (the explicit list is what
/// makes that true).
///
/// Skipped when the host has no `/usr/share/vulkan/icd.d` (no Vulkan
/// loader installed) — the wiring is meaningless without it.
#[test]
fn vulkan_wiring_is_explicit_and_home_cannot_inject() {
    if !Path::new("/usr/share/vulkan/icd.d").is_dir() {
        eprintln!("skipping (the host has no /usr/share/vulkan/icd.d)");
        return;
    }
    // The host's curated ICD list (the same scan the product runs).
    let host_icds: Vec<String> = std::fs::read_dir("/usr/share/vulkan/icd.d")
        .expect("reading the host ICD dir")
        .flatten()
        .map(|e| e.path().to_string_lossy().into_owned())
        .filter(|p| p.ends_with(".json"))
        .collect();
    if host_icds.is_empty() {
        eprintln!("skipping (the host ICD dir holds no JSON)");
        return;
    }
    // The probe runs with --gpu: skip on a host where the user is
    // not in the `render` group (the run precheck fails before the
    // fork there — no /dev/dri to render through anyway).
    if !user_in_render_group() {
        eprintln!("skipping (the user is not in the `render` group)");
        return;
    }
    let expected = host_icds.join(":");

    // The probe: print the two Vulkan env vars, then try to load an
    // ICD JSON planted in the app's private home through the loader's
    // *default* discovery — the explicit VK_ICD_FILENAMES must keep
    // the loader away from it. (A full vkEnumeratePhysicalDevices
    // probe needs a GPU + driver; this asserts the wiring, which is
    // the part apse owns.)
    let probe = r#"
import os, json
print("ICD=" + os.environ.get("VK_ICD_FILENAMES", "<unset>"))
print("LAYER=" + os.environ.get("VK_LAYER_PATH", "<unset>"))
# The negative: plant an ICD in the private home's config dir and
# confirm the loader's explicit list does not include it. The
# explicit VK_ICD_FILENAMES is exhaustive, so the planted file is
# simply not in the list the loader reads.
home = os.environ.get("HOME", "")
icd_dir = os.path.join(home, ".config", "vulkan", "icd")
os.makedirs(icd_dir, exist_ok=True)
planted = os.path.join(icd_dir, "evil.json")
with open(planted, "w") as f:
    json.dump({"ICD": {"library_path": "/usr/lib64/libevil.so"}}, f)
listed = os.environ.get("VK_ICD_FILENAMES", "").split(":")
print("PLANTED_IN_LIST=" + ("YES" if planted in listed else "NO"))
print("PLANTED_EXISTS=" + ("YES" if os.path.exists(planted) else "NO"))
"#;
    let run = expect_ok(
        run_probe("it-vk", &["--gpu", "--vulkan"], &[], probe),
        "the vulkan probe",
    );
    assert_eq!(
        kv(&run.out, "ICD"),
        Some(expected.as_str()),
        "VK_ICD_FILENAMES is not the curated host ICD list:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "LAYER"),
        Some("/usr/share/vulkan/implicit_layer.d"),
        "VK_LAYER_PATH is not the mirrored implicit-layer dir:\n{}",
        run.out
    );
    // The negative: the planted home ICD exists (the app can write
    // its home) but is NOT in the loader's explicit list.
    assert_eq!(
        kv(&run.out, "PLANTED_EXISTS"),
        Some("YES"),
        "the app must be able to write its private home:\n{}",
        run.out
    );
    assert_eq!(
        kv(&run.out, "PLANTED_IN_LIST"),
        Some("NO"),
        "the explicit VK_ICD_FILENAMES must not include the home-planted ICD:\n{}",
        run.out
    );
    clean_instance("it-vk");
}

/// Decision #56: `--vulkan` implies `--gpu` — a `--vulkan` run with
/// the GPU off is a hard error before the fork (no `/dev/dri` to
/// render through).
#[test]
fn vulkan_implies_gpu_and_errors_without_it() {
    if !Path::new("/usr/share/vulkan/icd.d").is_dir() {
        eprintln!("skipping (the host has no /usr/share/vulkan/icd.d)");
        return;
    }
    // `--vulkan` with the GPU explicitly off: the run must fail
    // before the fork with a message naming the implication.
    let run = run_probe("it-vk2", &["--vulkan", "--no-gpu"], &[], "print('OK')");
    match run {
        Some(r) => {
            assert_ne!(r.code, 0, "--vulkan --no-gpu must fail:\n{}", r.out);
            assert!(
                r.err.contains("--vulkan implies --gpu") || r.err.contains("--gpu"),
                "the error must name the implication:\n{}",
                r.err
            );
        }
        None => {
            // The run was skipped (environment cannot namespace) —
            // the implication check lives in build_run_state, which
            // runs before the fork; a skip here means the skip
            // predicate fired first. Not a failure.
        }
    }
    clean_instance("it-vk2");
}

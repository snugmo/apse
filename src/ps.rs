//! `apse ps` — list the apse instances this host knows about, the
//! way `docker ps` / `flatpak ps` list running ones.
//!
//! The source of truth is the per-instance runtime dirs under
//! `$XDG_RUNTIME_DIR/apse/` (one dir per `<app>-<instance>`, shared
//! by a `run` and its sidecars — the same dirs [`crate::focus`]
//! walks). Each dir is *probed*, never opened: a socket that refuses
//! connections is stale (no live listener), one that accepts is
//! live. The liveness rule is decision #40's — the same `connect(2)`
//! probe the bind skeleton ([`crate::sockets::prepare_bind_path`])
//! uses, so what `ps` calls live is exactly what a new `run` would
//! collide with.
//!
//! A *stale* dir — no live listener anywhere in it — is listed too
//! (with `--all`), marked `stale`: the dir outlives the run that
//! created it (it holds the app's persistent state, and sidecars
//! keep sharing it), and a user who just hit a confusing
//! duplicate-name error wants to see it.
//!
//! What a live instance is *doing* comes from the two listener
//! shapes apse binds:
//!
//! * `<instance>/wayland-1` — the tagged socket of a `run`
//!   supervisor or a `--proxy` relay (the two are not told apart —
//!   both serve the same socket; `ps` reports `wayland`);
//! * `arm-<app>-<inst>.sock` in the *parent* (the copy-out gate's
//!   release socket, Phase 6.5.9) — present only for a relay running
//!   with `--copy-out-gate`; a live one reports `copy-out-gate`.
//!
//! Any other live socket in the instance dir is reported as `other`
//! (a `dbus-proxy`/`xwayland` sidecar socket, or a leftover of an
//! older version) — `ps` never hides a live listener it cannot
//! name. The scan covers the instance dir's children *and* their
//! immediate subdirs (the `xwayland` sidecar's `x/` is the known
//! one; any other subdir gets the same treatment). A sidecar can be
//! up while the instance dir holds no live listener of its own;
//! that shows as live-only (`other`), which is the honest answer:
//! `ps` lists instances, not per-process roles it cannot attribute.
//!
//! The table goes straight to stdout (it is a query command, like
//! `docker ps`), not through the log stream.

use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::SystemTime;

/// The instance dir name that carries a `run`/`--proxy` relay's
/// tagged socket (the default `--listen` name; a custom
/// `--listen <path>` still lands in the same dir under a different
/// name, which the `other` flag catches).
const WAYLAND_SOCKET_NAME: &str = "wayland-1";

/// One instance's row in the listing.
#[derive(Debug, PartialEq, Eq)]
pub struct InstanceRow {
    /// The dir name (`<app>-<instance>`), as stored under
    /// `$XDG_RUNTIME_DIR/apse/`.
    pub name: String,
    /// The instance's derived state.
    pub state: State,
    /// The `wayland-1` socket is served by a live listener (a `run`
    /// supervisor or a `--proxy` relay).
    pub wayland_live: bool,
    /// The parent dir's `arm-<name>.sock` is served (a relay with
    /// `--copy-out-gate`), so `apse arm --out` has a target.
    pub arm_live: bool,
    /// Any *other* socket in the dir is live (a sidecar socket, or
    /// a leftover of an older version): reported, never hidden.
    pub other_live: bool,
    /// A probe failed in a way that is not a verdict (permissions,
    /// a vanished dir mid-probe): the row's flags are unreliable;
    /// the table shows `unknown`.
    pub probe_failed: bool,
    /// The runtime dir's modification time, when readable (a hint
    /// at the last activity; not authoritative).
    pub mtime: Option<SystemTime>,
}

/// The instance's derived state.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    /// At least one of the instance's listeners is live: a `run`
    /// supervisor or a `--proxy` relay (Wayland socket), or a
    /// copy-out-gate relay (arm socket).
    Running,
    /// The dir exists but every socket in it refuses connections:
    /// leftovers of dead runs/sidecars. The dir itself is kept (it
    /// holds the app's persistent state).
    Stale,
}

impl InstanceRow {
    /// The state string for the table.
    pub fn state_str(&self) -> &'static str {
        if self.probe_failed {
            "unknown"
        } else {
            match self.state {
                State::Running => "running",
                State::Stale => "stale",
            }
        }
    }

    /// The role hints, in table order.
    pub fn roles(&self) -> Vec<&'static str> {
        let mut roles = Vec::new();
        if self.wayland_live {
            roles.push("wayland");
        }
        if self.arm_live {
            roles.push("copy-out-gate");
        }
        if self.other_live {
            roles.push("other");
        }
        roles
    }
}

/// One socket's liveness: `Live`, `Stale` (refused, no listener),
/// `Absent` (not a socket, or gone), or the probe error itself.
enum Liveness {
    Live,
    Stale,
    Absent,
    Failed,
}

/// One instance's liveness scan state. `wayland_live` is keyed on
/// the entry name (`wayland-1`) and so is only meaningful at the
/// instance dir's top level — the recursion below never sets it from
/// a subdir entry (harmless: no subdir is named `wayland-1`).
#[derive(Default)]
struct Scan {
    wayland_live: bool,
    other_live: bool,
    failed: bool,
}

impl Scan {
    /// Probe `dir`'s entries and recurse one level into subdirs.
    /// The xwayland sidecar binds its socket under `x/` (decision
    /// #47), so an instance whose only listener is a sidecar's must
    /// not show `stale`; any subdir gets the same shallow scan.
    /// Deeper nesting is left alone (ps lists instances, not file
    /// trees). A dir that cannot be read degrades this *row* to
    /// `failed` — it must never abort the whole listing.
    fn scan_dir(&mut self, dir: &Path) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Raced away between listing and probing: nothing
                // to see.
                return;
            }
            Err(e) => {
                log::warn!("ps: reading {dir:?} failed: {e}; treating as unknown");
                self.failed = true;
                return;
            }
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            match probe(&path) {
                Liveness::Live if file_name == WAYLAND_SOCKET_NAME => self.wayland_live = true,
                Liveness::Live => self.other_live = true,
                Liveness::Stale | Liveness::Absent => {}
                Liveness::Failed => self.failed = true,
            }
            if entry.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                self.scan_dir(&path);
            }
        }
    }
}

/// Probe one path with decision #40's rule: a `connect(2)` that is
/// accepted means a live listener (the connection is closed right
/// away, as in the bind skeleton); `ECONNREFUSED` means stale;
/// anything else is a failed probe, never a guess — the failure is
/// logged (the row degrades to `unknown`) and the variant carries
/// no payload.
fn probe(path: &Path) -> Liveness {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Liveness::Absent,
        Err(e) => {
            log::warn!("ps: stating {path:?} failed: {e}; treating as unknown");
            return Liveness::Failed;
        }
    };
    if !meta.file_type().is_socket() {
        return Liveness::Absent;
    }
    match UnixStream::connect(path) {
        Ok(s) => {
            // No read happens — an accepted connect against a live
            // listener is the liveness signal; the socket is dropped
            // and closed immediately.
            drop(s);
            Liveness::Live
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Liveness::Stale,
        Err(e) => {
            log::warn!("ps: probing {path:?} failed: {e}; treating as unknown");
            Liveness::Failed
        }
    }
}

/// The three liveness flags for one instance: the sockets in its
/// own dir (`instance_dir`, `<apse_dir>/<name>`) split into
/// `wayland-1` vs. everything else, and the arm socket in the
/// *parent* (`apse_dir`), plus whether any probe failed in a
/// non-verdict way.
fn probe_instance(
    apse_dir: &Path,
    instance_dir: &Path,
    name: &str,
) -> Result<(
    bool, /* wayland */
    bool, /* arm */
    bool, /* other */
    bool, /* failed */
)> {
    let mut scan = Scan::default();
    scan.scan_dir(instance_dir);

    // The arm socket lives in the *parent* of the instance dir (the
    // app's in-sandbox XDG_RUNTIME_DIR must never reach it — see
    // the run pipeline's arm-socket comment), named
    // `arm-<name>.sock` (`proxy::arm_socket_name`).
    let arm_path = apse_dir.join(format!("arm-{name}.sock"));
    let arm_live = match probe(&arm_path) {
        Liveness::Live => true,
        Liveness::Failed => {
            scan.failed = true;
            false
        }
        Liveness::Stale | Liveness::Absent => false,
    };

    Ok((scan.wayland_live, arm_live, scan.other_live, scan.failed))
}

/// List every instance dir under `$XDG_RUNTIME_DIR/apse/`, sorted by
/// name, and probe each. One unreadable dir degrades to a
/// `probe_failed` row; the listing itself fails only when the apse
/// dir cannot be read at all. Stale rows are included — filtering
/// them for the default `ps` view is the caller's job (`--all`).
pub fn list_instances(apse_dir: &Path) -> Result<Vec<InstanceRow>> {
    let entries = fs::read_dir(apse_dir).with_context(|| {
        format!(
            "reading {}: is $XDG_RUNTIME_DIR set, and has apse ever run here?",
            apse_dir.display()
        )
    })?;
    let mut names: Vec<(String, Option<SystemTime>)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
        names.push((name, mtime));
    }
    names.sort();

    let mut rows = Vec::with_capacity(names.len());
    for (name, mtime) in names {
        let (wayland_live, arm_live, other_live, failed) =
            probe_instance(apse_dir, &apse_dir.join(&name), &name)?;
        let state = if wayland_live || arm_live || other_live {
            State::Running
        } else {
            State::Stale
        };
        rows.push(InstanceRow {
            name,
            state,
            wayland_live,
            arm_live,
            other_live,
            probe_failed: failed,
            mtime,
        });
    }
    Ok(rows)
}

/// Render the rows as the `ps`-style table (STATE / NAME / ROLES /
/// MODIFIED). Pure function of the rows so the CLI layer stays a
/// thin wrapper and the layout is testable.
pub fn render_table(rows: &[InstanceRow]) -> String {
    if rows.is_empty() {
        return "no apse instances (no per-instance dirs under $XDG_RUNTIME_DIR/apse)".to_string();
    }
    let state_w = rows
        .iter()
        .map(|r| r.state_str().len())
        .max()
        .unwrap_or(5)
        .max("STATE".len());
    let name_w = rows
        .iter()
        .map(|r| r.name.len())
        .max()
        .unwrap_or(4)
        .max("NAME".len());
    let roles_w = rows
        .iter()
        .map(|r| r.roles().join(",").len())
        .max()
        .unwrap_or(5)
        .max("ROLES".len());

    let mut out = String::new();
    out.push_str(&format!(
        "{:<state_w$}  {:<name_w$}  {:<roles_w$}  MODIFIED\n",
        "STATE",
        "NAME",
        "ROLES",
        state_w = state_w,
        name_w = name_w,
        roles_w = roles_w,
    ));
    for r in rows {
        let roles = r.roles().join(",");
        let modified = match r.mtime {
            Some(t) => format_utc(t),
            None => "-".to_string(),
        };
        out.push_str(&format!(
            "{:<state_w$}  {:<name_w$}  {:<roles_w$}  {modified}\n",
            r.state_str(),
            r.name,
            if roles.is_empty() {
                "-".to_string()
            } else {
                roles
            },
            state_w = state_w,
            name_w = name_w,
            roles_w = roles_w,
        ));
    }
    out
}

/// A compact UTC timestamp (`YYYY-MM-DD HH:MM:SS`). UTC keeps the
/// output deterministic and the column aligned without a libc
/// `localtime_r`/tzdb read; documented in the flag help.
fn format_utc(t: SystemTime) -> String {
    match Civil::try_from(t) {
        Ok(c) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        ),
        Err(_) => "-".to_string(),
    }
}

/// Civil-date form of a `SystemTime` since the Unix epoch (Hinnant's
/// `days_from_civil`, reversed). Times before the epoch are refused
/// (`ps` has no use for them; `-` is printed instead).
struct Civil {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

impl TryFrom<SystemTime> for Civil {
    type Error = ();

    fn try_from(t: SystemTime) -> Result<Self, Self::Error> {
        let secs = match t.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(_) => return Err(()),
        };
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Ok(Civil {
            year,
            month,
            day,
            hour: (rem / 3600) as u32,
            minute: (rem % 3600 / 60) as u32,
            second: (rem % 60) as u32,
        })
    }
}

/// Days since the epoch → (year, month, day). `z` shifts the era so
/// leap days fall at the year end (Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March-based month
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    /// A temp dir under the system tmp, removed on drop.
    struct TmpDir(PathBuf);

    impl TmpDir {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!("apse-ps-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TmpDir(p)
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Bind a listener and keep it alive for the test's duration.
    fn leave_live_socket(path: &Path) -> UnixListener {
        UnixListener::bind(path).unwrap()
    }

    /// Bind and immediately drop the listener: the socket *file*
    /// stays, but connections are refused (a stale socket).
    fn leave_stale_socket(path: &Path) {
        let l = UnixListener::bind(path).unwrap();
        drop(l);
    }

    #[test]
    fn empty_apse_dir_lists_nothing() {
        let tmp = TmpDir::new("empty");
        let rows = list_instances(&tmp.0).unwrap();
        assert!(rows.is_empty());
        assert!(render_table(&rows).contains("no apse instances"));
    }

    #[test]
    fn running_instance_with_wayland_and_arm() {
        let tmp = TmpDir::new("running");
        let inst = tmp.0.join("foot-1");
        std::fs::create_dir_all(&inst).unwrap();
        let _wl = leave_live_socket(&inst.join("wayland-1"));
        let _arm = leave_live_socket(&tmp.0.join("arm-foot-1.sock"));

        let rows = list_instances(&tmp.0).unwrap();
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.name, "foot-1");
        assert_eq!(r.state, State::Running);
        assert!(r.wayland_live && r.arm_live && !r.other_live);
        assert_eq!(r.state_str(), "running");
        assert_eq!(r.roles(), vec!["wayland", "copy-out-gate"]);
    }

    #[test]
    fn stale_dir_is_listed_as_stale() {
        let tmp = TmpDir::new("stale");
        let inst = tmp.0.join("firefox-work");
        std::fs::create_dir_all(&inst).unwrap();
        leave_stale_socket(&inst.join("wayland-1"));

        let rows = list_instances(&tmp.0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, State::Stale);
        assert_eq!(rows[0].state_str(), "stale");
        assert!(rows[0].roles().is_empty());
    }

    #[test]
    fn non_socket_files_do_not_make_a_dir_live() {
        let tmp = TmpDir::new("files");
        let inst = tmp.0.join("app-1");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("etc-hosts"), "127.0.0.1 x\n").unwrap();

        let rows = list_instances(&tmp.0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, State::Stale);
    }

    #[test]
    fn unknown_socket_shape_counts_as_other_not_hidden() {
        let tmp = TmpDir::new("other");
        let inst = tmp.0.join("app-2");
        std::fs::create_dir_all(&inst).unwrap();
        let _odd = leave_live_socket(&inst.join("bus.sock"));

        let rows = list_instances(&tmp.0).unwrap();
        assert_eq!(rows[0].state, State::Running);
        assert!(rows[0].other_live && !rows[0].wayland_live);
        assert_eq!(rows[0].roles(), vec!["other"]);
    }

    #[test]
    fn sidecar_socket_in_a_subdir_reports_other() {
        // sweep-B #16: the xwayland sidecar binds under `x/`
        // (decision #47), so an instance whose only listener lives in
        // a subdir must report `other` (live), not `stale`.
        let tmp = TmpDir::new("subdir");
        let inst = tmp.0.join("foot-1");
        std::fs::create_dir_all(inst.join("x")).unwrap();
        let _x = leave_live_socket(&inst.join("x").join("xwayland.sock"));

        let rows = list_instances(&tmp.0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, State::Running);
        assert!(rows[0].other_live && !rows[0].wayland_live);
        assert_eq!(rows[0].roles(), vec!["other"]);
    }

    #[test]
    fn unreadable_dir_degrades_the_row_not_the_listing() {
        // sweep-B #16: probe_instance must never return Err on an
        // unreadable dir — the old code propagated read_dir errors
        // and one bad dir aborted the whole listing. Call it
        // directly on a *file* (read_dir fails with ENOTDIR): the
        // row must come back degraded, not an Err.
        let tmp = TmpDir::new("eacces");
        let not_a_dir = tmp.0.join("bad-1");
        std::fs::write(&not_a_dir, b"not a dir\n").unwrap();

        let (wayland_live, arm_live, other_live, failed) =
            probe_instance(&tmp.0, &not_a_dir, "bad-1").unwrap();
        assert!(failed, "a read_dir error must degrade the row");
        assert!(!wayland_live && !arm_live && !other_live);

        // The listing itself survives: a real, live instance next to
        // it still renders.
        let good = tmp.0.join("good-1");
        std::fs::create_dir_all(&good).unwrap();
        let _wl = leave_live_socket(&good.join("wayland-1"));
        let rows = list_instances(&tmp.0).unwrap();
        assert!(
            rows.iter()
                .any(|r| r.name == "good-1" && r.state == State::Running)
        );
        // The file is skipped by list_instances (not a dir), so it
        // never even reaches probe_instance — the degradation path
        // above is what guards the *raced-away* or *EACCES* cases.
        assert!(!rows.iter().any(|r| r.name == "bad-1"));
    }

    #[test]
    fn civil_dates_match_known_days() {
        // Day 0 is 1970-01-01; day 10957 is 2000-01-01; day 19782
        // is the 2024 leap day.
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn format_utc_renders_a_known_instant() {
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        // 2023-11-14 22:13:20 UTC.
        assert_eq!(format_utc(t), "2023-11-14 22:13:20");
    }

    #[test]
    fn table_columns_align() {
        let rows = vec![InstanceRow {
            name: "a-1".into(),
            state: State::Stale,
            wayland_live: false,
            arm_live: false,
            other_live: false,
            probe_failed: false,
            mtime: None,
        }];
        let table = render_table(&rows);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 2);
        // Header and row share the same column layout.
        assert!(lines[0].starts_with("STATE"));
        assert!(lines[1].starts_with("stale"));
        assert!(lines[1].contains("a-1"));
    }
}

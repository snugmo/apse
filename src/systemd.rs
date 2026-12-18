//! Transient systemd scope attachment (phase 6, decision #35): before
//! the first fork, `S` asks *user* systemd over the session bus
//! (`Manager.StartTransientUnit`) for a transient scope containing
//! itself — `PIDs=[self]` (`au`, element type `u`) plus
//! `Description` — so both `S`'s sub-cgroup path and A's pre-unshare
//! cgroup capture (decision #20) root under the scope, and systemd
//! removes the scope and its children recursively when the last
//! member (the supervisor, which exits last) leaves.
//!
//! Invariants the code must hold:
//!
//! - **Best-effort, never an abort**: no session bus, no user systemd,
//!   or any call failure degrades to the raw-cgroup tier (proceed with
//!   wherever `S` currently is) — a logged degradation, never a
//!   failure of the run.
//! - **Asynchronous, so polled**: `StartTransientUnit` returns when
//!   the start *job* is queued, before the pid move lands, so the
//!   attempt ends in a short poll of `/proc/self/cgroup` (the next
//!   pipeline step reads it, decision #20) until the scope is the
//!   process's own cgroup — that poll is the arbiter of success.
//! - **Adopt, never stop a busy scope**: `StartTransientUnit` refuses
//!   a unit that is merely *loaded* (`UnitExists` — v261 does not
//!   distinguish active from inactive). If we are already a member,
//!   nothing to do; if the scope is empty (a stale leftover) it is
//!   stopped, its stored `PIDs` refreshed to us, and started again
//!   (`StartUnit`, also asynchronous — hence a short settle after the
//!   stop); if it is *not* empty (a live foreign process set) it is
//!   left alone and the run degrades, because `StopUnit` on a scope
//!   **kills its members** (decision #35).
//! - **No other properties**: no `StopWhenUnneeded` (actively harmful
//!   on v261 scopes) and no `Delegate=` (the user-session cgroup
//!   subtree is already user-owned) — the empty-cgroup auto-stop
//!   already gives the lifecycle we want (decision #35).
//!
//! The call is one one-shot method, made in the single-threaded
//! pre-fork part of the supervisor, on a **fresh, local,
//! current-thread** tokio runtime via zbus's async API — never a
//! process-global runtime and never `zbus::blocking` (both are dead
//! or unsafe in a process that has `fork(2)`-ed); see
//! [`with_local_runtime`] for why. (zbus 6 removed the blocking API,
//! so the async API used here is the only one left.)
//!
//! The *why* (the D-Bus-vs-varlink tier decision, the property
//! rationale, the adoption rules) lives in `PLAN.md` (decision #35)
//! and the fork-safety rationale in `LESSONS.md` (#15-#16); keep this
//! module doc a map, not a re-statement.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use log::{debug, info, warn};

use zbus::{Array, Connection, OwnedVariant, Proxy, Variant};

#[derive(Debug)]
pub(crate) enum ScopeTier {
    /// The supervisor now lives in this transient scope unit.
    Joined { unit: String },
    /// No scope (reason string for the log); proceed raw-cgroup. The
    /// *sandbox itself* is untouched — namespaces, rootfs,
    /// landlock/seccomp and signal forwarding are exactly as in the
    /// joined case; what is lost is only the unit's
    /// visibility/accounting (the run does not appear under
    /// `systemctl --user`, and there is no unit to `stop`). A's
    /// pre-unshare cgroup capture (decision #20) still creates and
    /// enters the instance sub-cgroup under `S`'s current cgroup, so
    /// the app's cgroup isolation remains. One visible `warn!`, never
    /// an abort.
    Unavailable(String),
}

/// Ask the user systemd for a transient scope containing the calling
/// process. Never fails: every error becomes [`ScopeTier::Unavailable`].
pub(crate) fn attach_scope(unit: &str, description: &str) -> ScopeTier {
    match start_transient(unit, description, std::process::id()) {
        Ok(()) => {
            info!(
                "phase 6: joined the systemd scope {unit} \
                 (the instance's cgroups now live under it)"
            );
            ScopeTier::Joined { unit: unit.into() }
        }
        Err(e) => {
            warn!(
                "no systemd scope ({e:#}); proceeding with the raw \
                 cgroup path (no unit visibility/accounting)"
            );
            ScopeTier::Unavailable(format!("{e:#}"))
        }
    }
}

/// Run `fut` to completion on a **fresh, local, current-thread** tokio
/// runtime.
///
/// Two constraints, pulling the same direction:
///
/// 1. **Never a process-global runtime.** zbus 5's `blocking` wrapper
///    hid one in an `OnceLock`; that global is dead in a `fork(2)`-ed
///    child (the worker threads vanish, the `OnceLock` still reports
///    the runtime as built, and `block_on` hangs) — and the wrapper
///    is gone in 6, so a local runtime is the only shape left.
/// 2. **Current-thread, not multi-thread.** `attach_scope` runs in `S`
///    *before* `run_sandboxed` forks `A`. A multi-thread runtime's
///    un-joined worker threads would linger across that fork and hand
///    the child a locked `std` process-global `thread_info` mutex
///    (the child's first thread deadlocks on it — LESSONS #15-#16); a
///    **current-thread** runtime has no background workers, so
///    dropping it is synchronous and leaves nothing for the fork to
///    inherit. The D-Bus calls here are sequential awaits, so a
///    cooperative single-thread runtime is exactly right.
fn with_local_runtime<F: std::future::Future>(fut: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("building the local tokio runtime for the session bus");
    rt.block_on(fut)
}

/// The `StartTransientUnit` body, exactly as systemd's D-Bus reader
/// expects: `(ssa(sv)a(sa(sv)))`. The property maps are **arrays of
/// `(s, v)` pairs** (`a(sv)`), not dicts: v261 rejects `a{sv}` with
/// `InvalidArgs` (verified on the Fedora 45 target; the GDBus probe
/// got away with a dict only because GVariant coerces on send).
type ManagerArgs = (
    String,
    String,
    Vec<(String, Variant<'static>)>,
    Vec<(String, Vec<(String, Variant<'static>)>)>,
);

/// Give an in-flight `StopUnit` job this long to complete before
/// writing properties (a stop in progress may clear the stored
/// `PIDs`).
const STOP_SETTLE: Duration = Duration::from_millis(200);
const MOVE_TIMEOUT: Duration = Duration::from_secs(3);
const MOVE_POLL: Duration = Duration::from_millis(5);

fn start_transient(unit: &str, description: &str, pid: u32) -> Result<()> {
    // `unit` must survive the async block (the `wait_in_scope` poll
    // below uses it), so the block captures a clone of it and the
    // original stays put. `description` is consumed inside.
    let unit = unit.to_string();
    let description = description.to_string();
    let call_unit = unit.clone();

    with_local_runtime(async move {
        let unit = call_unit;
        // --- The whole D-Bus interaction, on the fresh local runtime ---
        let conn = Connection::session().await.map_err(|e| {
            anyhow!(
                "connecting to the session bus: {e} \
                 (is DBUS_SESSION_BUS_ADDRESS / the user bus available?)"
            )
        })?;

        let proxy = Proxy::new(
            &conn,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .await
        .map_err(|e| anyhow!("building the systemd1 manager proxy: {e}"))?;

        // `PIDs` is `au`: build the array from the raw `u32` so its
        // element signature is `u` (an array of `Value` would serialize
        // as `av`, which systemd rejects with ENXIO/"Unexpected message
        // contents" in the scope property setter).
        let props: Vec<(String, Variant<'static>)> = vec![
            ("PIDs".into(), Variant::Array(Array::from(vec![pid]))),
            ("Description".into(), Variant::from(description)),
        ];

        let args: ManagerArgs = (unit.clone(), "replace".into(), props, Vec::new());

        match start_once(&proxy, &args).await {
            Ok(()) => {}
            Err(e) if is_unit_exists(&e) => {
                if own_cgroup_path()
                    .ok()
                    .is_some_and(|p| cgroup_ends_in_component(&p, &unit))
                {
                    // We are already a member of this scope (a second
                    // attach in the same run): the loaded unit is fine
                    // as-is; the wait below confirms it immediately.
                    debug!("unit {unit} already loaded and we are a member; keeping it");
                } else if unit_task_count(&conn, &unit).await? == 0 {
                    // An empty (or inactive) unit — a stale leftover:
                    // safe to stop, because there is nothing inside that
                    // the stop could kill. Let the asynchronous stop
                    // settle (a pending stop may clear the stored PIDs
                    // before our write), refresh PIDs to point at us,
                    // and start it again.
                    debug!("unit {unit} loaded but empty; adopting it (stop, refresh PIDs, start)");
                    let stop: &(&String, &str) = &(&args.0, "replace");
                    let _ = proxy.call_method("StopUnit", stop).await.map(|_| ());
                    tokio::time::sleep(STOP_SETTLE).await;
                    let pids: Vec<(String, Variant<'static>)> =
                        vec![("PIDs".into(), Variant::Array(Array::from(vec![pid])))];
                    let set = (&args.0, pids, false);
                    let _ = proxy
                        .call_method("SetUnitProperties", &set)
                        .await
                        .map(|_| ());
                    let start = (&args.0, "replace".to_string());
                    let _ = proxy.call_method("StartUnit", &start).await.map(|_| ());
                } else {
                    // A live, busy scope of some other process set holds
                    // the name (e.g. two runs of the same instance):
                    // stopping it would kill those processes, so leave
                    // it alone and degrade to the raw-cgroup tier.
                    let tasks = unit_task_count(&conn, &unit).await?;
                    bail!(
                        "the unit {unit} is already in use by other \
                         processes ({tasks} tasks); not stopping it"
                    );
                }
            }
            Err(e) => return Err(anyhow!("StartTransientUnit: {e:#}")),
        }
        Ok(())
    })?;

    // The start job is asynchronous: only now does the pid move
    // actually land. Wait for it before the caller captures
    // /proc/self/cgroup (decision #20). Pure file polling — no bus
    // round-trip — so it runs on the ordinary thread, after the local
    // runtime is done. This poll is what makes or breaks the attempt.
    wait_in_scope(&unit)
}

async fn start_once<'a>(
    proxy: &Proxy<'a>,
    args: &ManagerArgs,
) -> std::result::Result<(), zbus::Error> {
    proxy
        .call_method("StartTransientUnit", args)
        .await
        .map(|_| ())
}

fn is_unit_exists(e: &zbus::Error) -> bool {
    matches!(
        e,
        zbus::Error::MethodError(name, _, _) if name.contains("UnitExists")
    )
}

/// The `Tasks` property of the unit (the number of processes in its
/// cgroup; 0 for an inactive one).
async fn unit_task_count(conn: &Connection, unit: &str) -> Result<u64> {
    // systemd's D-Bus object-path escaping: every character outside
    // [A-Za-z0-9] becomes "_xx" (lowercase hex of the byte value) —
    // so "apse-foo.scope" → "apse_2dfoo_2escope".
    // (unit names are ASCII, per systemd's unit-name rules)
    let escaped: String = unit
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_string()
            } else {
                format!("_{:02x}", c as u8)
            }
        })
        .collect();
    let path = format!("/org/freedesktop/systemd1/unit/{escaped}");
    let props = Proxy::new(
        conn,
        "org.freedesktop.systemd1",
        path.as_str(),
        "org.freedesktop.DBus.Properties",
    )
    .await
    .map_err(|e| anyhow!("building the properties proxy for {unit}: {e}"))?;
    let body = (
        "org.freedesktop.systemd1.Unit".to_string(),
        "Tasks".to_string(),
    );
    let v: OwnedVariant = props
        .call("Get", &body)
        .await
        .map_err(|e| anyhow!("reading Tasks on {unit}: {e:#}"))?;
    let n: u64 = v
        .try_into()
        .map_err(|e| anyhow!("unexpected Tasks value on {unit}: {e}"))?;
    Ok(n)
}

/// The full cgroup v2 path of the calling process (`0::<path>`).
fn own_cgroup_path() -> Result<String> {
    let line = std::fs::read_to_string("/proc/self/cgroup").context("reading /proc/self/cgroup")?;
    let path = line
        .trim()
        .split("::")
        .nth(1)
        .ok_or_else(|| anyhow!("no cgroup v2 entry in /proc/self/cgroup"))?;
    Ok(path.to_string())
}

/// Is `unit` the **final** `/`-separated component of the cgroup
/// path? A bare `ends_with(unit)` would also match a sibling unit
/// whose name ends with the same bytes (`…/xab.scope` would match
/// the unit `b.scope`), so the match must start at a `/` boundary
/// (or at the string's start).
fn cgroup_ends_in_component(path: &str, unit: &str) -> bool {
    match path.rfind(unit) {
        Some(i) => i == 0 || path.as_bytes().get(i - 1) == Some(&b'/'),
        None => false,
    }
}

/// Block until the calling process's cgroup becomes the scope's
/// (i.e. the start job's pid move has landed), or fail after
/// [`MOVE_TIMEOUT`].
fn wait_in_scope(unit: &str) -> Result<()> {
    let deadline = Instant::now() + MOVE_TIMEOUT;
    loop {
        if cgroup_ends_in_component(&own_cgroup_path()?, unit) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "the scope {unit} was started, but the pid move did not \
                 complete within {MOVE_TIMEOUT:?}"
            );
        }
        std::thread::sleep(MOVE_POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reachable session bus? Driven on a fresh local runtime (see the
    /// module docs) so this probe never builds or touches the
    /// process-global tokio runtime either.
    fn bus_available() -> bool {
        with_local_runtime(async { Connection::session().await.is_ok() })
    }

    fn own_cgroup() -> String {
        own_cgroup_path().expect("reading /proc/self/cgroup")
    }

    #[test]
    fn component_match_is_not_a_plain_suffix() {
        // The sibling-unit case: `…/xab.scope` must NOT match the
        // unit `b.scope`.
        assert!(!cgroup_ends_in_component(
            "/user.slice/user-1000.slice/apse/xab.scope",
            "b.scope"
        ));
        // The real membership cases do match, with and without a
        // trailing sub-cgroup below the unit dir.
        assert!(cgroup_ends_in_component(
            "/user.slice/user-1000.slice/apse/b.scope",
            "b.scope"
        ));
        assert!(cgroup_ends_in_component(
            "/user.slice/user-1000.slice/apse/b.scope/child",
            "b.scope"
        ));
        // A unit at the very start of the path (no leading slash
        // boundary before it).
        assert!(cgroup_ends_in_component("b.scope/sub", "b.scope"));
        // No match at all.
        assert!(!cgroup_ends_in_component(
            "/user.slice/user-1000.slice/apse/c.scope",
            "b.scope"
        ));
    }

    #[test]
    fn attach_moves_self_and_replaces_a_stale_unit() {
        let unit = "apse-systest-scope.scope";

        let tier = attach_scope(unit, "apse test scope");
        if !bus_available() {
            // Degraded environment: assert the documented fallback
            // tier rather than silently skipping.
            assert!(
                matches!(&tier, ScopeTier::Unavailable(_)),
                "expected Unavailable without a session bus, got {tier:?}"
            );
            return;
        }
        assert!(
            matches!(&tier, ScopeTier::Joined { unit: u } if u == unit),
            "expected Joined({unit}), got {tier:?}"
        );
        assert!(
            own_cgroup().ends_with(unit),
            "expected /proc/self/cgroup to end in {unit}, got {}",
            own_cgroup()
        );

        // The scope dir is user-owned: a child cgroup accepts a pid
        // (the very operation A's enter_cgroupns performs below it).
        let child = format!("/sys/fs/cgroup{}/apse-systest-child", own_cgroup());
        std::fs::create_dir_all(&child).expect("mkdir child cgroup in the scope");

        // Same unit name again: exercises UnitExists → StopUnit →
        // retry, and the scope must end up containing us still.
        let tier2 = attach_scope(unit, "apse test scope (retry)");
        assert!(
            matches!(&tier2, ScopeTier::Joined { unit: u } if u == unit),
            "expected the retry to join {unit}, got {tier2:?}"
        );
        assert!(
            own_cgroup().ends_with(unit),
            "after the retry, got {}",
            own_cgroup()
        );

        let _ = std::fs::remove_dir_all(&child);
        // No explicit stop: the scope auto-removes when this test
        // process (its last member) exits — that is the phase-6
        // teardown contract.
    }
}

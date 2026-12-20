//! `--focus` resolution for `apse arm` (PLAN 6.5.8): map the
//! keyboard-focused window to the apse instance it belongs to.
//!
//! The chain: a dual-dialect i3-IPC `GET_TREE` from the compositor
//! (sway 1.12 vs. classic; the dialect is detected by the *response*
//! magic) yields the `focused` node's **pid** (never its `app_id`,
//! which is the app's self-reported Wayland identity, not the
//! security context's). The pid maps to (app, instance) via the
//! in-sandbox `XDG_RUNTIME_DIR` in `/proc/<pid>/environ`, or — for
//! the relay, whose env carries the host runtime dir — via its bound
//! instance listener's inode (the fd table's `socket:[N]` links) in
//! `/proc/net/unix` (the socket file itself is never opened; this
//! kernel answers that with ENXIO). The dir name `<app>-<inst>`
//! splits ambiguously, so a candidate is adopted only when a
//! **trusted** `apse` process names the same pair via
//! `--app-id`/`--instance-id` — trust requires the process to run
//! this binary from outside the target's pid namespaces, because
//! argv/environ are the app's to forge (quality-sweep-2026-12-b.md
//! #4); anything else is a refuse-to-guess error. The *why* (a wrong
//! guess is the cross-instance leak the arm's prompt closes) and the
//! reply framing live in `PLAN.md` (decision #53) and `LESSONS.md`
//! #94 — keep this module doc a map, not a re-statement.

use anyhow::{Result, anyhow, bail};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::os::unix::net::UnixStream;
use std::path;

/// The sway 1.12 IPC magic (six ASCII bytes) and the classic i3 magic
/// (written as a raw u32, not interpreted as ASCII).
pub(super) const SWAY_MAGIC: [u8; 6] = *b"i3-ipc";
pub(super) const CLASSIC_MAGIC: u32 = 0x5043_490a;

/// Header sizes: sway is magic(6) + u32 length + u32 type (14 total);
/// classic is u32 magic + u32 length + u16 type + u16 0 (12 total).
pub(super) const SWAY_HEADER_SIZE: usize = 14;
pub(super) const CLASSIC_HEADER_SIZE: usize = 12;

/// GET_TREE: 4 in sway 1.12, 2 in classic i3.
pub(super) const SWAY_GET_TREE: u32 = 4;
pub(super) const CLASSIC_GET_TREE: u16 = 2;

/// Build the GET_TREE request for a dialect.
pub(super) fn build_request(sway_dialect: bool) -> Vec<u8> {
    if sway_dialect {
        let mut b = Vec::with_capacity(SWAY_HEADER_SIZE);
        b.extend_from_slice(&SWAY_MAGIC);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&SWAY_GET_TREE.to_le_bytes());
        b
    } else {
        let mut b = Vec::with_capacity(CLASSIC_HEADER_SIZE);
        b.extend_from_slice(&CLASSIC_MAGIC.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&CLASSIC_GET_TREE.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b
    }
}

/// The payload length a reply header declares (`None` when the
/// buffer is shorter than the header). Sway puts the u32 after the
/// 6-byte magic (offset 6); classic after the 4-byte magic (offset 4).
pub(super) fn header_payload_len(sway_dialect: bool, buf: &[u8]) -> Option<usize> {
    let header_size = if sway_dialect {
        SWAY_HEADER_SIZE
    } else {
        CLASSIC_HEADER_SIZE
    };
    if buf.len() < header_size {
        return None;
    }
    Some(u32::from_le_bytes(
        buf[if sway_dialect { 6 } else { 4 }..][..4]
            .try_into()
            .unwrap(),
    ) as usize)
}

/// Parse a response: returns `Ok((magic_ok, payload))` where
/// `magic_ok` is true only for the dialect asked for. The payload is
/// the JSON body after the header.
pub(super) fn parse_response(sway_dialect: bool, buf: &[u8]) -> Result<(bool, Vec<u8>)> {
    let header_size = if sway_dialect {
        SWAY_HEADER_SIZE
    } else {
        CLASSIC_HEADER_SIZE
    };
    if buf.len() < header_size {
        bail!("the IPC reply is shorter than its header ({header_size} bytes)");
    }
    let magic_ok = if sway_dialect {
        buf[..6] == SWAY_MAGIC
    } else {
        u32::from_le_bytes(buf[..4].try_into().unwrap()) == CLASSIC_MAGIC
    };
    let len = header_payload_len(sway_dialect, buf).unwrap();
    let body = &buf[header_size..];
    if len > body.len() {
        bail!("the IPC reply's payload is truncated ({len} of its bytes arrived)");
    }
    let payload = body[..len].to_vec();
    Ok((magic_ok, payload))
}

/// Candidate i3-IPC socket paths in `$XDG_RUNTIME_DIR` for a dialect.
/// sway 1.12 names them `sway-ipc.<uid>.<pid>.sock`, classic i3
/// `sway-ipc-<uid>-<pid>.sock`; the pid is variable, so match by
/// prefix/suffix.
pub(super) fn socket_candidates(
    xdg: &path::Path,
    uid: u32,
    sway_dialect: bool,
) -> Vec<path::PathBuf> {
    let prefix = if sway_dialect {
        format!("sway-ipc.{uid}.")
    } else {
        format!("sway-ipc-{uid}-")
    };
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(xdg) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = match name.to_str() {
                Some(s) => s,
                None => continue,
            };
            if name.starts_with(&prefix) && name.ends_with(".sock") {
                out.push(entry.path());
            }
        }
    }
    out
}

/// Ask the compositor for its window tree, trying both dialects (sway
/// 1.12 first). The wrong one is rejected with a connection reset, so
/// the response magic (or the reset itself) tells us which to retry
/// with.
pub(super) fn get_tree(xdg: &path::Path, uid: u32) -> Result<Value> {
    let mut last_err = None;
    for sway in [true, false] {
        for socket in socket_candidates(xdg, uid, sway) {
            match ipc_get_tree(&socket, sway) {
                Ok(v) => return Ok(v),
                Err(e) => last_err = Some(e),
            }
        }
    }
    match last_err {
        Some(e) => Err(e),
        None => bail!(
            "no i3-IPC socket in {xdg:?} (sway-ipc.* or sway-ipc-*): \
             is the compositor running? Use --app-id/--instance-id to name the \
             instance directly"
        ),
    }
}

/// One GET_TREE round trip on one socket with one dialect.
fn ipc_get_tree(socket: &path::Path, sway: bool) -> Result<Value> {
    use std::io::{Read as _, Write as _};

    let mut stream =
        UnixStream::connect(socket).map_err(|e| anyhow!("connecting to {socket:?} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    stream
        .write_all(&build_request(sway))
        .map_err(|e| anyhow!("writing the GET_TREE request to {socket:?} failed: {e}"))?;
    // The compositor keeps the connection open after the reply (sway
    // never closes it), so `read_to_end` would block until the read
    // timeout: read the header, then exactly the declared payload
    // length.
    let header_size = if sway {
        SWAY_HEADER_SIZE
    } else {
        CLASSIC_HEADER_SIZE
    };
    let mut header = vec![0u8; header_size];
    stream
        .read_exact(&mut header)
        .map_err(|e| anyhow!("reading the reply header from {socket:?} failed: {e}"))?;
    let len = header_payload_len(sway, &header)
        .ok_or_else(|| anyhow!("the reply from {socket:?} is shorter than its header"))?;
    let mut buf = vec![0u8; header_size + len];
    buf[..header_size].copy_from_slice(&header);
    stream
        .read_exact(&mut buf[header_size..])
        .map_err(|e| anyhow!("reading the GET_TREE payload from {socket:?} failed: {e}"))?;
    let (magic_ok, payload) = parse_response(sway, &buf)?;
    if !magic_ok {
        bail!(
            "the compositor at {socket:?} answered with the {} magic, \
             not the {} one (dialect mismatch)",
            if sway { "classic" } else { "sway" },
            if sway { "sway" } else { "classic" }
        );
    }
    let text = String::from_utf8(payload).map_err(|e| {
        anyhow!("the GET_TREE reply is not UTF-8 ({e}); is {socket:?} really a compositor?")
    })?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| anyhow!("the GET_TREE reply is not valid JSON: {e}"))?;
    Ok(value)
}

/// Find the focused node's pid in the tree (recursing through
/// `nodes` and `floating_nodes`; both the normal and the floating
/// layouts can hold the focus).
pub(super) fn focused_node_pid(value: &Value) -> Result<u32> {
    let focused = walk(value).ok_or_else(|| {
        anyhow!(
            "no focused node in the compositor tree: the focused window \
             may not be an apse instance (refusing to guess)"
        )
    })?;
    focused
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| {
            anyhow!(
                "the focused node has no usable pid (it is not a normal application window); \
                 use --app-id/--instance-id instead"
            )
        })
}

fn walk(value: &Value) -> Option<&Value> {
    let obj = value.as_object()?;
    if obj.get("focused").and_then(Value::as_bool) == Some(true) {
        return Some(value);
    }
    for key in ["nodes", "floating_nodes"] {
        if let Some(children) = obj.get(key).and_then(Value::as_array) {
            for child in children {
                if let Some(f) = walk(child) {
                    return Some(f);
                }
            }
        }
    }
    None
}

/// Parse a NUL-separated environ buffer for `XDG_RUNTIME_DIR`; if it
/// names the in-sandbox instance dir (`/run/user/<uid>/apse/<name>`),
/// return the instance dir name (still the ambiguous `<app>-<inst>`).
///
/// The instance dir is the *final* component of the in-sandbox
/// `$XDG_RUNTIME_DIR`, so the whole remainder after `apse/` is the
/// name (no further split).
pub(super) fn instance_dir_from_environ(environ: &str) -> Option<String> {
    for entry in environ.split('\0') {
        if let Some((k, v)) = entry.split_once('=')
            && k == "XDG_RUNTIME_DIR"
        {
            return parse_instance_dir(v, true);
        }
    }
    None
}

/// Parse `/proc/net/unix` text into `(inode → socket path)` for the
/// bound sockets (path column non-empty). The columns are
/// `Num: RefCount Protocol Flags Type St Inode Path`.
pub(super) fn parse_unix_table(text: &str) -> Vec<(u64, String)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let _num = parts.next()?;
            let _refcnt = parts.next()?;
            let _proto = parts.next()?;
            let _flags = parts.next()?;
            let _type = parts.next()?;
            let _st = parts.next()?;
            let inode = parts.next()?.parse().ok()?;
            let path = parts.collect::<Vec<_>>().join(" ");
            if path.is_empty() {
                return None;
            }
            Some((inode, path))
        })
        .collect()
}

/// The socket inodes of `/proc/<pid>/fd/*` that are Unix sockets
/// (readlink targets of the form `socket:[N]` → the inode N).
pub(super) fn unix_socket_inodes(fd_links: &[(path::PathBuf, String)]) -> Vec<u64> {
    fd_links
        .iter()
        .filter_map(|(_, target)| {
            target
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|n| n.parse().ok())
        })
        .collect()
}

/// The shared in-sandbox path parser. Both the environ value and a
/// socket path live under `/run/user/<uid>/apse/<name>/…`. When
/// `final_component` is true (the environ case) the instance dir is
/// the last path element, so the whole remainder after `apse/` is the
/// name; when false (a socket path) the name is the *first* element
/// after `apse/` (the socket file is inside the dir).
fn parse_instance_dir(v: &str, final_component: bool) -> Option<String> {
    let rest = v.strip_prefix("/run/user/")?;
    let (_, after_uid) = rest.split_once('/')?;
    let rest = after_uid.strip_prefix("apse/")?;
    if final_component {
        // No further split: the dir name is the whole remainder.
        Some(rest.to_string())
    } else {
        let (name, _tail) = rest.split_once('/')?;
        Some(name.to_string())
    }
}

/// Extract the instance dir name from a Unix socket path that lives
/// in `$XDG_RUNTIME_DIR/apse/<app>-<inst>/` (the in-sandbox layout).
pub(super) fn instance_dir_from_socket_path(p: &str) -> Option<String> {
    parse_instance_dir(p, false)
}

/// All legal `(app, instance)` splits of an ambiguous
/// `<app>-<inst>` dir name: every `-` is a candidate boundary.
pub(super) fn split_candidates(name: &str) -> Vec<(String, String)> {
    name.match_indices('-')
        .map(|(i, _)| (name[..i].to_string(), name[i + 1..].to_string()))
        .collect()
}

/// The `--app-id`/`--instance-id` pair in a NUL-separated argv, if
/// present (both are required to count; the run pipeline and the
/// relay always carry both).
fn argv_app_instance(argv: &str) -> Option<(String, String)> {
    let args: Vec<&str> = argv.split('\0').filter(|s| !s.is_empty()).collect();
    let get = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| *a == flag)
            .and_then(|i| args.get(i + 1).copied())
            .map(str::to_string)
    };
    match (get("--app-id"), get("--instance-id")) {
        (Some(a), Some(i)) => Some((a, i)),
        _ => None,
    }
}

/// Chain (3)+(4): resolve a pid to (app, instance).
///
/// `environ` is `/proc/<pid>/environ`; `fd_links` is the
/// `(path, readlink-target)` pairs of `/proc/<pid>/fd/*`; `unix` is
/// the `/proc/net/unix` text; `self_and_ancestors` is the pid's own
/// argv first, then its ancestor chain (parents first), each a
/// NUL-separated argv.
///
/// A candidate (app, instance) is adopted only when a **trusted**
/// `apse` process names the same pair via `--app-id`/`--instance-id`.
/// Trust is decided by the caller (see [`ChainLink`]): argv alone is
/// app-controlled — a sandboxed app can re-exec itself as
/// `argv[0]="apse" --app-id B --instance-id 1` and forge the pair
/// (quality-sweep-2026-12-b.md #4). A dir name with exactly one legal
/// split is taken without an apse process; anything more ambiguous is
/// a refuse-to-guess error.
pub(super) fn resolve_pid_to_instance(
    pid: u32,
    environ: &str,
    fd_links: &[(path::PathBuf, String)],
    unix: &str,
    self_and_ancestors: &[ChainLink],
) -> Result<(String, String)> {
    // Collect the instance dir names this pid is associated with:
    // its own environ (the direct-app case) and its bound Unix
    // sockets (the relay case).
    let mut names: Vec<String> = Vec::new();
    if let Some(n) = instance_dir_from_environ(environ) {
        names.push(n);
    }
    let table = parse_unix_table(unix);
    let inodes = unix_socket_inodes(fd_links);
    for (inode, path) in &table {
        if inodes.contains(inode)
            && let Some(n) = instance_dir_from_socket_path(path)
        {
            names.push(n.clone());
        }
    }
    if names.is_empty() {
        bail!(
            "process {pid} is not associated with an apse instance dir \
             (no in-sandbox XDG_RUNTIME_DIR and no instance listener in \
             its fd table): refusing to guess"
        );
    }

    // The exact (app, instance) named by a *trusted* `apse` process,
    // if any (the trust test is the caller's — see [`ChainLink`]).
    let apse_pair = self_and_ancestors
        .iter()
        .filter(|l| l.trusted)
        .find_map(|l| argv_app_instance(&l.argv));

    if let Some((app, inst)) = apse_pair {
        for name in &names {
            if let Some(c) = split_candidates(name)
                .iter()
                .find(|(a, i)| *a == app && *i == inst)
            {
                return Ok((c.0.clone(), c.1.clone()));
            }
        }
        bail!(
            "the instance dir name(s) {:?} do not split into the \
             apse process's {app:?}/{inst:?}: refusing to guess",
            names
        );
    }

    // No trusted apse process names a pair: only a uniquely-split
    // name is safe to take.
    for name in &names {
        let c = split_candidates(name);
        if c.len() == 1 {
            return Ok((c[0].0.clone(), c[0].1.clone()));
        }
    }
    bail!(
        "the instance dir name(s) {:?} are ambiguous and no trusted apse \
         process names the exact pair: refusing to guess (use \
         --app-id/--instance-id)",
        names
    )
}

/// One link of the focused pid's ancestor chain: its argv plus the
/// trust verdict of the caller's test.
///
/// The argv alone is **app-controlled**: a sandboxed app can re-exec
/// itself as `argv[0]="apse" --app-id B --instance-id 1` with a
/// forged environ, and the ancestor walk starts at the focused pid —
/// so the chain is only as trustworthy as its links' provenance
/// (quality-sweep-2026-12-b.md #4). The trust test ([`trusted_link`])
/// requires the process to be outside the target's pid namespace and
/// its `/proc/<p>/exe` to be the *same binary* that is resolving
/// (canonically compared). The focused pid's own link is never
/// trusted: the app controls it wholesale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChainLink {
    pub pid: u32,
    pub argv: String,
    pub trusted: bool,
}

/// The pid's own argv plus its ancestor chain (parents first), read
/// from `/proc`. Stopped at a missing entry (process gone) or PID 1.
///
/// Every link is stamped with its trust verdict ([`link_trusted`]):
/// the focused pid's own link is never trusted (the app controls it
/// wholesale — #4), and an ancestor is trusted only when it runs
/// **this** binary from **outside** the target's pid namespace.
pub(super) fn self_and_ancestor_chain(pid: u32) -> Vec<ChainLink> {
    let self_exe = std::env::current_exe().ok();
    let target_pids = pid_namespace_pids(pid);
    let mut chain = Vec::new();
    if let Ok(argv) = fs::read_to_string(format!("/proc/{pid}/cmdline")) {
        chain.push(ChainLink {
            pid,
            argv,
            trusted: false,
        });
    }
    let mut cur = pid;
    let mut seen: HashSet<u32> = HashSet::new();
    while cur > 1 && seen.insert(cur) {
        let stat = match fs::read_to_string(format!("/proc/{cur}/stat")) {
            Ok(s) => s,
            Err(_) => break,
        };
        let ppid = stat_ppid(&stat);
        match ppid {
            Some(p) if p > 0 => {
                let argv = fs::read_to_string(format!("/proc/{p}/cmdline")).unwrap_or_default();
                let trusted = link_trusted(p, &target_pids, self_exe.as_deref());
                chain.push(ChainLink {
                    pid: p,
                    argv,
                    trusted,
                });
                cur = p;
            }
            _ => break,
        }
    }
    chain
}

/// The pid-namespace inode of `pid` (`/proc/<pid>/ns/pid_for_children`
/// is the *child* ns; `ns/pid` is this process's), or `None` when it
/// cannot be read. Two processes share a namespace iff their inodes
/// match.
fn pid_ns_inode(pid: u32) -> Option<u64> {
    let link = fs::read_link(format!("/proc/{pid}/ns/pid")).ok()?;
    // The target reads as `pid:[<inode>]`.
    let s = link.to_str()?;
    let inner = s.strip_prefix("pid:[")?.strip_suffix(']')?;
    inner.parse().ok()
}

/// The set of pid-namespace inodes the target lives in: its own plus
/// every pid in its (already-forked) tree — the app's descendants are
/// part of the attack surface too. Ancestor links are trusted only
/// when they live in none of them.
fn pid_namespace_pids(pid: u32) -> HashSet<u64> {
    let mut inodes = HashSet::new();
    if let Some(i) = pid_ns_inode(pid) {
        inodes.insert(i);
    }
    collect_tree_ns_inodes(pid, &mut inodes);
    inodes
}

/// Breadth-first over `/proc/<pid>/task/*/children` (each line is a
/// whitespace-separated pid list), stamping every descendant's pid-ns
/// inode. Bounded by the `seen` set (a pid cannot cycle) and by the
/// tree's own size.
fn collect_tree_ns_inodes(root: u32, inodes: &mut HashSet<u64>) {
    let mut queue = vec![root];
    let mut seen: HashSet<u32> = HashSet::new();
    while let Some(p) = queue.pop() {
        if !seen.insert(p) {
            continue;
        }
        let children = match fs::read_to_string(format!("/proc/{p}/task")) {
            Ok(t) => t,
            Err(_) => continue,
        };
        for tid in children
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
        {
            let kids =
                fs::read_to_string(format!("/proc/{p}/task/{tid}/children")).unwrap_or_default();
            for c in kids
                .split_whitespace()
                .filter_map(|c| c.parse::<u32>().ok())
            {
                if let Some(i) = pid_ns_inode(c) {
                    inodes.insert(i);
                }
                queue.push(c);
            }
        }
    }
}

/// The trust test for one ancestor link (quality-sweep-2026-12-b.md
/// #4): trusted only when
///
/// 1. its `/proc/<p>/exe` resolves (canonically) to **this** binary —
///    a re-exec'd fake (`argv[0]="apse"`) run from a copy of the
///    binary elsewhere fails the comparison, and the running binary
///    itself passes trivially;
/// 2. it lives **outside** every pid namespace of the target's tree —
///    an in-namespace ancestor is the app's own process (the classic
///    `unshare --fork` re-exec case), never a real `apse run`.
fn link_trusted(pid: u32, target_ns: &HashSet<u64>, self_exe: Option<&path::Path>) -> bool {
    let Some(self_exe) = self_exe else {
        return false;
    };
    let exe = match fs::canonicalize(format!("/proc/{pid}/exe")) {
        Ok(e) => e,
        Err(_) => return false,
    };
    let self_canon = match fs::canonicalize(self_exe) {
        Ok(e) => e,
        Err(_) => return false,
    };
    if exe != self_canon {
        return false;
    }
    match pid_ns_inode(pid) {
        Some(i) => !target_ns.contains(&i),
        None => false,
    }
}

/// Extract the ppid (field 4) from `/proc/<pid>/stat`, skipping the
/// `comm` (which is parenthesised and may contain spaces).
fn stat_ppid(stat: &str) -> Option<u32> {
    let close = stat.rfind(')')?;
    let mut rest = stat[close + 1..].split_whitespace();
    // After `) ` the first token is the state (field 3); the second
    // is the ppid (field 4).
    let _state = rest.next()?;
    rest.next()?.parse().ok()
}

/// The public entry: resolve the keyboard-focused window to an
/// (app, instance) pair.
pub fn resolve_focus(xdg: &path::Path, uid: u32) -> Result<(String, String)> {
    let tree = get_tree(xdg, uid)?;
    let pid = focused_node_pid(&tree)?;
    let environ = fs::read_to_string(format!("/proc/{pid}/environ")).unwrap_or_default();
    let mut fd_links = Vec::new();
    if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in entries.flatten() {
            if let Ok(target) = fs::read_link(entry.path())
                && let Some(t) = target.to_str()
            {
                fd_links.push((entry.path(), t.to_string()));
            }
        }
    }
    let unix = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    let chain = self_and_ancestor_chain(pid);
    resolve_pid_to_instance(pid, &environ, &fd_links, &unix, &chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_framing_sway_and_classic() {
        let s = build_request(true);
        assert_eq!(s.len(), SWAY_HEADER_SIZE);
        assert_eq!(&s[..6], &SWAY_MAGIC);
        assert_eq!(
            u32::from_le_bytes(s[6..10].try_into().unwrap()),
            0,
            "length field is zero in a request"
        );
        assert_eq!(
            u32::from_le_bytes(s[10..14].try_into().unwrap()),
            SWAY_GET_TREE
        );

        let c = build_request(false);
        assert_eq!(c.len(), CLASSIC_HEADER_SIZE);
        assert_eq!(
            u32::from_le_bytes(c[..4].try_into().unwrap()),
            CLASSIC_MAGIC
        );
        assert_eq!(u32::from_le_bytes(c[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u16::from_le_bytes(c[8..10].try_into().unwrap()),
            CLASSIC_GET_TREE
        );
        assert_eq!(u16::from_le_bytes(c[10..12].try_into().unwrap()), 0);
    }

    #[test]
    fn response_parse_sway() {
        let payload = b"{\"focused\":true,\"pid\":42}";
        let mut buf = Vec::new();
        buf.extend_from_slice(&SWAY_MAGIC);
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&SWAY_GET_TREE.to_le_bytes());
        buf.extend_from_slice(payload);
        let (ok, body) = parse_response(true, &buf).unwrap();
        assert!(ok);
        assert_eq!(body, payload);
        // A classic magic on a sway parse: not the right dialect.
        let mut bad = buf.clone();
        bad[..4].copy_from_slice(&CLASSIC_MAGIC.to_le_bytes());
        let (ok, _) = parse_response(true, &bad).unwrap();
        assert!(!ok);
    }

    #[test]
    fn response_parse_classic() {
        let payload = b"{\"focused\":true,\"pid\":7}";
        let mut buf = Vec::new();
        buf.extend_from_slice(&CLASSIC_MAGIC.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&CLASSIC_GET_TREE.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(payload);
        let (ok, body) = parse_response(false, &buf).unwrap();
        assert!(ok);
        assert_eq!(body, payload);
    }

    #[test]
    fn focused_pid_walks_nested_and_floating() {
        let nested = serde_json::json!({
            "type": "root",
            "focused": false,
            "nodes": [
                {"focused": false, "nodes": [
                    {"focused": false, "nodes": [
                        {"focused": true, "pid": 1234, "app_id": "foot"}
                    ]}
                ]},
            ]
        });
        assert_eq!(focused_node_pid(&nested).unwrap(), 1234);

        let floating = serde_json::json!({
            "type": "root",
            "focused": false,
            "nodes": [],
            "floating_nodes": [
                {"focused": true, "pid": 77, "app_id": "org.mozilla.firefox"}
            ]
        });
        assert_eq!(focused_node_pid(&floating).unwrap(), 77);

        let none = serde_json::json!({"type": "root", "focused": false, "nodes": []});
        assert!(focused_node_pid(&none).is_err());

        let no_pid = serde_json::json!({
            "type": "root",
            "focused": false,
            "nodes": [{"focused": true, "app_id": "swaync"}]
        });
        assert!(focused_node_pid(&no_pid).is_err());
    }

    #[test]
    fn environ_parse_in_sandbox_and_host() {
        let in_sandbox =
            "HOME=/home/u\0XDG_RUNTIME_DIR=/run/user/1000/apse/foot-1\0WAYLAND_DISPLAY=wayland-1\0";
        assert_eq!(
            instance_dir_from_environ(in_sandbox).as_deref(),
            Some("foot-1")
        );
        // A host env (the relay's) names the host runtime dir, which
        // is *not* the in-sandbox layout: no instance dir.
        let host = "HOME=/home/u\0XDG_RUNTIME_DIR=/run/user/1000\0";
        assert_eq!(instance_dir_from_environ(host), None);
        // No XDG_RUNTIME_DIR at all.
        let none = "HOME=/home/u\0PATH=/bin\0";
        assert_eq!(instance_dir_from_environ(none), None);
    }

    #[test]
    fn unix_table_and_inodes() {
        let table = concat!(
            "Num       RefCount Protocol Flags Type St Inode Path\n",
            "0000000000000000: 00000002 00000000 00010000 0001 22 3829107 /run/user/1000/apse/foot-1/wayland-1\n",
            "0000000000000000: 00000002 00000000 00010000 0001 22 3829108\n",
            "0000000000000000: 00000002 00000000 00010000 0001 22 3829109 /run/user/1000/apse/firefox-2/xwayland/xorg-0\n"
        );
        let parsed = parse_unix_table(table);
        assert_eq!(parsed.len(), 2, "the unnamed socket is skipped");
        assert_eq!(
            parsed[0],
            (3829107, "/run/user/1000/apse/foot-1/wayland-1".to_string())
        );
        assert_eq!(
            parsed[1],
            (
                3829109,
                "/run/user/1000/apse/firefox-2/xwayland/xorg-0".to_string()
            )
        );

        let links = vec![
            (
                path::PathBuf::from("/proc/9/fd/3"),
                "socket:[3829107]".to_string(),
            ),
            (
                path::PathBuf::from("/proc/9/fd/5"),
                "pipe:[3829200]".to_string(),
            ),
            (
                path::PathBuf::from("/proc/9/fd/7"),
                "socket:[3829999]".to_string(),
            ),
        ];
        assert_eq!(unix_socket_inodes(&links), vec![3829107u64, 3829999u64]);
    }

    #[test]
    fn socket_path_to_instance_dir() {
        assert_eq!(
            instance_dir_from_socket_path("/run/user/1000/apse/foot-1/wayland-1").as_deref(),
            Some("foot-1")
        );
        // A host-path socket is not the in-sandbox layout.
        assert_eq!(
            instance_dir_from_socket_path("/run/user/1000/wayland-1"),
            None
        );
    }

    #[test]
    fn split_candidates_enumerate_boundaries() {
        // A single '-' gives exactly one candidate.
        assert_eq!(
            split_candidates("foot-1"),
            vec![("foot".to_string(), "1".to_string())]
        );
        // Multiple '-' gives one candidate per boundary, left to right.
        let c = split_candidates("my-app-2");
        assert_eq!(
            c,
            vec![
                ("my".to_string(), "app-2".to_string()),
                ("my-app".to_string(), "2".to_string())
            ]
        );
        // No '-' gives none.
        assert!(split_candidates("plain").is_empty());
    }

    #[test]
    fn argv_app_instance_picks_up_both_flags() {
        let argv = "apse\x00run\x00--app-id\x00foot\x00--instance-id\x002\x00foot\x00";
        assert_eq!(
            argv_app_instance(argv),
            Some(("foot".to_string(), "2".to_string()))
        );
        // Only one flag present: not a usable pair.
        let one = "apse\0run\0--app-id\0foot\0";
        assert_eq!(argv_app_instance(one), None);
        // A non-apse process's argv: no flags.
        let app = "foot\0--title\0x\0";
        assert_eq!(argv_app_instance(app), None);
    }

    /// A chain link as the tests construct them: the trust verdict
    /// is what [`resolve_pid_to_instance`] consults, the argv alone
    /// no longer counts (#4).
    fn link(pid: u32, argv: &str, trusted: bool) -> ChainLink {
        ChainLink {
            pid,
            argv: argv.to_string(),
            trusted,
        }
    }

    #[test]
    fn resolve_direct_app_via_environ_and_ancestor() {
        let environ = "XDG_RUNTIME_DIR=/run/user/1000/apse/foot-1\0";
        let chain = vec![link(42, "python3\0probe.py\0", false)];
        // The app's own argv is not apse; a *trusted* ancestor names
        // the pair.
        let chain2 = vec![
            link(42, "python3\0probe.py\0", false),
            link(
                500,
                "apse\x00run\x00--app-id\x00foot\x00--instance-id\x001\x00python3\x00",
                true,
            ),
        ];
        let (app, inst) = resolve_pid_to_instance(42, environ, &[], "", &chain2).unwrap();
        assert_eq!((app, inst), ("foot".to_string(), "1".to_string()));
        // The app-only chain still resolves: the dir name "foot-1"
        // has a single legal split, so no ancestor is needed.
        let (app, inst) = resolve_pid_to_instance(42, environ, &[], "", &chain).unwrap();
        assert_eq!((app, inst), ("foot".to_string(), "1".to_string()));
    }

    #[test]
    fn resolve_relay_via_unix_and_own_argv() {
        let environ = "XDG_RUNTIME_DIR=/run/user/1000\0"; // host env
        let fd_links = vec![(
            path::PathBuf::from("/proc/99/fd/4"),
            "socket:[3829107]".to_string(),
        )];
        let unix = concat!(
            "Num       RefCount Protocol Flags Type St Inode Path\n",
            "0: 00000002 00000000 00010000 0001 22 3829107 /run/user/1000/apse/firefox-2/wayland-1\n"
        );
        // The relay *is* a trusted apse process; its argv names the
        // pair.
        let chain = vec![link(
            99,
            "apse\x00wayland\x00--proxy\x00--app-id\x00firefox\x00--instance-id\x002\x00",
            true,
        )];
        let (app, inst) = resolve_pid_to_instance(99, environ, &fd_links, unix, &chain).unwrap();
        assert_eq!((app, inst), ("firefox".to_string(), "2".to_string()));
    }

    /// #4: an ancestor that *looks* like `apse run --app-id my
    /// --instance-id app-2` but is not trusted (the focused app
    /// re-exec'd itself as such) must not name the pair — the
    /// resolver falls through to the unique-split path, which refuses
    /// an ambiguous name.
    #[test]
    fn resolve_ignores_an_untrusted_apse_argv() {
        let environ = "XDG_RUNTIME_DIR=/run/user/1000/apse/my-app-2\0";
        let forged = link(42, "apse\0run\0--app-id\0my\0--instance-id\0app-2\0", false);
        assert!(resolve_pid_to_instance(42, environ, &[], "", &[forged]).is_err());
        // Same argv, trusted: it names the pair.
        let real = link(500, "apse\0run\0--app-id\0my\0--instance-id\0app-2\0", true);
        let (app, inst) = resolve_pid_to_instance(42, environ, &[], "", &[real]).unwrap();
        assert_eq!((app, inst), ("my".to_string(), "app-2".to_string()));
    }

    #[test]
    fn resolve_refuses_when_ambiguous_and_unnamed() {
        // An ambiguous dir name (two '-') with no trusted apse process
        // naming it: refuse to guess.
        let environ = "XDG_RUNTIME_DIR=/run/user/1000/apse/my-app-2\0";
        let chain = vec![link(42, "some-other-process\0arg\0", false)];
        assert!(resolve_pid_to_instance(42, environ, &[], "", &chain).is_err());
    }

    #[test]
    fn resolve_refuses_when_not_an_apse_instance() {
        let environ = "HOME=/home/u\0";
        assert!(resolve_pid_to_instance(42, environ, &[], "", &[]).is_err());
    }

    /// #4's trust test against the real `/proc`: this test process
    /// (a) shares its own pid ns with a *target that is itself* (the
    /// degenerate case: nothing in the tree may be trusted then), and
    /// (b) is trusted for an *outside* target when `self_exe` is the
    /// running binary. A pid that does not exist is never trusted.
    #[test]
    fn trust_test_rejects_the_own_tree_and_missing_pids() {
        let me = std::process::id();
        let self_exe = std::env::current_exe().unwrap();
        let my_ns = pid_ns_inode(me).expect("own pid ns");

        // The target IS this process: its own ns is in the set, so
        // no ancestor of it can be trusted on that basis.
        let in_tree: HashSet<u64> = [my_ns].into_iter().collect();
        assert!(!link_trusted(me, &in_tree, Some(self_exe.as_path())));

        // A target in a *different* ns: this process is outside it,
        // and its exe is the running binary — trusted.
        let outside: HashSet<u64> = [my_ns + 0xdead_beef].into_iter().collect();
        assert!(link_trusted(me, &outside, Some(self_exe.as_path())));

        // A wrong self_exe (a different binary) is never trusted.
        let other = std::path::Path::new("/bin/sh");
        if other.exists() {
            assert!(!link_trusted(me, &outside, Some(other)));
        }

        // A missing pid is never trusted.
        assert!(!link_trusted(u32::MAX, &outside, Some(self_exe.as_path())));
        // Without a self_exe: never trusted.
        assert!(!link_trusted(me, &outside, None));
    }
}

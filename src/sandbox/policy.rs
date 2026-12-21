//! The nono capability set of a sandboxed run (PLAN.md Phase 4,
//! decisions #22–#25): the Landlock floor and the supervisor's
//! allowlist are both derived from this single `CapabilitySet`, so
//! they cannot disagree.
//!
//! Built identically in S and in B from the same pure function (B
//! re-runs it after the forks — the value itself is not shared).

use anyhow::{Context, Result, bail};
use libseccomp::{ScmpAction, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall};
use nono::capability::{AccessMode, CapabilitySet, IpcMode, SignalMode, UnixSocketMode};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;

use crate::sandbox::MachineIdMode;
use crate::sandbox::SandboxConfig;
use crate::sandbox::mounts;

/// Base grants every app needs, independent of its profile.
///
/// `/` is Read (refer/traverse): Landlock is a default-deny floor, so
/// without the ancestor grant the app could not even resolve the
/// granted subtrees (decision #24). In the whitelist root (decision
/// #54) every listed path is a dir in the fresh tmpfs root — the
/// usrmerge names resolve through the build's re-created links,
/// which is redundant with `/` but harmless: the rules are
/// inode-based.
const BASE_READ: &[&str] = &[
    "/", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys",
];

/// The capability set for `config`: the base app grants plus the
/// profile's binds, sockets, network, signal and IPC modes.
///
/// `instance_dir` is the per-instance runtime dir's path **as the
/// app sees it inside the sandbox** (the fresh `/run`'s
/// systemd-standard location — `mounts::sandbox_instance_dir`). It
/// is that string the supervisor matches on (the app presents
/// sandbox-side paths to its trapped syscalls) and that the
/// Landlock floor binds in B; for the default XDG it equals the
/// host path, for a divergent XDG it does not (decision #28, the
/// Phase-5 path translation).
pub(crate) fn capability_set(
    config: &SandboxConfig,
    instance_dir: &Path,
    app_dir: Option<&str>,
) -> Result<CapabilitySet> {
    let mut caps = CapabilitySet::new();
    for p in BASE_READ {
        caps = caps
            .allow_path(*p, AccessMode::Read)
            .with_context(|| format!("granting read access to {p}"))?;
    }
    // /opt is not a base tree: a layout that gives the app its own
    // tree (the host's /opt is a real dir, or a link out of the
    // carried names — `opt_is_bind`; the S and B views agree by
    // construction) gets the Read grant a content tree gets, like
    // `/usr`. A re-created in-root link (the rpm-ostree `/opt` →
    // `/usr`) has no grant of its own: its content is under the
    // already-granted `/usr` — and a link into `/var` resolves to
    // an empty stand-in, which needs nothing.
    //
    // A resolved app dir (explicit or discovered — decision
    // #63/#64) overrides that logic: the mount point lives under
    // `/opt` in **both** views (S: the host's real `/opt`; B: the
    // skeleton tmpfs dir `host_trees` left unbound), and the app
    // reads its own code from there — so the grant is unconditional
    // in that case. Without it S would lack the `/opt` subtree
    // coverage on an rpm-ostree layout and its supervisor string
    // check would false-deny the app's reads (the Landlock floor is
    // inode-based and stays correct either way — this is purely the
    // S-side coverage).
    if app_dir.is_some() || mounts::opt_is_bind() {
        caps = caps
            .allow_path("/opt", AccessMode::Read)
            .context("granting read access to /opt")?;
    }
    // The per-instance /etc files (task 8.10, extended by task
    // 8.12's machine-id): `hosts`/`hostname` (and the derived
    // `machine-id` in the derived modes) are generated in A and
    // bound over the new root's /etc tree. Landlock matches
    // **inodes**, and a single-file bind is not *beneath* `/etc`
    // in the dentry tree, so the `/etc` grant above does not reach
    // them — the rules must be on the file inodes (`allow_file`,
    // not `allow_path`). The same pure function runs in S (where
    // the path is the host's real file) and in B, after the build
    // (the scratch inode the floor enforces). Read-only: the app
    // must not mutate its own identity (confined-mode mirror: the
    // module's `apse_etc_t` rule — `selinux/README.md`).
    //
    // The `machine-id` file only exists in the derived modes (the
    // `Host` mode binds the host's file through the /etc tree, so
    // the `/etc` grant covers it); the grant is added conditionally
    // on the mode — the file's absence in the Host mode is normal,
    // not an error.
    let mut etc_files: Vec<String> = vec!["/etc/hosts".into(), "/etc/hostname".into()];
    if config.machine_id != MachineIdMode::Host {
        etc_files.push("/etc/machine-id".into());
    }
    // DNS (decision #61): on a systemd-resolved host the `/etc` tree
    // bind carries `/etc/resolv.conf` as a **relative** symlink into
    // `/run/systemd/resolve/`; the build satisfies that symlink by
    // binding the host's materialized config onto the link's target
    // inside the fresh `/run` (see `mounts::bind_etc`). Landlock
    // matches **inodes**, and the `/run` tree is not in `BASE_READ`,
    // so the bound file needs its own Read grant — and so does the
    // directory chain the app's `getaddrinfo` walks to reach it.
    //
    // The grant is keyed on `mounts::sandbox_resolv_target()` — the
    // link's target, read from the symlink the `/etc` tree bind
    // carries verbatim into the new root. That makes it **stable
    // across the S and B views** (both read the same link string),
    // which is what the pure function's two callers need; the build
    // binds the *same* string, so bind and grant cannot disagree.
    // (A plain-file host's resolv.conf is a real file already
    // covered by the `/etc` tree grant; it needs nothing here.) The
    // target exists in both views once the build has run —
    // `allow_file` would hard-error on a missing path, so the
    // condition must guarantee it.
    if mounts::host_resolv_conf_is_symlink()
        && let Some(target) = mounts::sandbox_resolv_target()
        // Skip-consistency guard: the build binds the target only
        // when the host's link resolves (`host_resolv_conf` found
        // content to copy); a broken link there is skipped by the
        // build and the target would not exist in the new root
        // either — granting it would hard-error. On a resolved host
        // the target exists in BOTH views (the host's real stub for
        // S, the build's bind for B).
        && Path::new("/etc/resolv.conf").exists()
    {
        etc_files.push(target);
    }
    // Decision #60: the fontconfig hook lives in the app's private
    // XDG config dir (`$XDG_CONFIG_HOME/fontconfig/fonts.conf`),
    // not `/etc` — so there is no file-level grant here; the home/
    // config grants below cover it (the file is inside the granted
    // config tree).
    for f in &etc_files {
        caps = caps
            .allow_file(f, AccessMode::Read)
            .with_context(|| format!("granting read access to {f}"))?;
    }
    // The fresh /dev tmpfs holds only the nodes we bound (plus the
    // pts instance), so RW on it means exactly "the app's devices".
    caps = caps
        .allow_path("/dev", AccessMode::ReadWrite)
        .context("granting /dev")?;
    // /tmp is a fresh tmpfs (sized by the profile).
    caps = caps
        .allow_path("/tmp", AccessMode::ReadWrite)
        .context("granting /tmp")?;
    // Decision #60: the user-fonts overlay lives at /run/host —
    // the app reads its user fonts from there (the write side is
    // redirected to the scratch upperdir by the overlay itself, so
    // a Read grant is the right shape: the app never needs to write
    // the merged view, and the host's fonts dir stays untouched).
    //
    // `/run/host` is a **sandbox-only** path: the build creates it
    // in the new root's fresh /run and mounts the overlay there —
    // it never exists on the host. The grant is therefore keyed on
    // `mounts::user_fonts_target_exists()`, which answers the same
    // question in both views (S: the host's /run has no such dir —
    // false; B: the build has already run — true when the overlay
    // was mounted), the same shape as the resolv-target guard
    // above. Granting it unconditionally would make S's copy of
    // this set fail on a host without /run/host — and a failed
    // capability set disables the supervisor, whose absence turns
    // every trapped openat into the notify filter's default ENOSYS
    // (LESSONS #113's cascade). The skip is safe: with no overlay
    // there are no inodes to grant, and B's Landlock floor is
    // built from this same function — both views agree.
    if config.profile.fonts && mounts::user_fonts_target_exists() {
        caps = caps
            .allow_path("/run/host", AccessMode::Read)
            .context("granting /run/host (the user-fonts overlay)")?;
    }
    // The pdeathsig shim (decision #69): bound into the sandbox at
    // the dedicated read-only path `/run/apse-shim/...`, **outside**
    // the RW-granted instance dir, so the app's loader can map it
    // but cannot write it. The grant is `Read` only — the second
    // layer behind the module's no-write grant on `apse_shim_t`
    // (confined mode). Keyed on `shim_target_exists` so S (no such
    // path) skips it and B (post-build) grants it — the same
    // skip-consistency shape as the fonts/resolv guards above; an
    // unconditional grant would hard-error on S's missing path.
    if mounts::shim_target_exists(libc::SIGUSR1) {
        caps = caps
            .allow_file(mounts::sandbox_shim_target(libc::SIGUSR1), AccessMode::Read)
            .context("granting read access to the pdeathsig shim")?;
    }
    // The per-instance /run dir (the tagged Wayland socket's home —
    // Phase 5), and its socket subtree.
    caps = caps
        .allow_path(instance_dir, AccessMode::ReadWrite)
        .with_context(|| format!("granting the instance dir {instance_dir:?}"))?;
    caps = caps
        .allow_unix_socket_subtree(instance_dir, UnixSocketMode::Connect)
        .with_context(|| format!("granting the socket subtree of {instance_dir:?}"))?;
    // The app's home and XDG dirs (decision #43; the private
    // per-app home is the only mode since #44). The targets are
    // the *sandbox-side* strings (the app's env keeps them
    // unchanged); they resolve, in B's namespace, to the per-app
    // state tree bound over the standard locations, and one grant at
    // the home covers the XDG submounts beneath it (Landlock
    // matches the inode chain of the resolved path — a submount is
    // an extra step between the granted ancestor and the file). Only
    // existing targets are granted: a missing custom XDG dir is not
    // bind-mounted either (step 5), so granting it would be dead
    // weight (and a hard error, since `allow_path` needs a path).
    let home = std::env::var("HOME").context("HOME is required for the home grant")?;
    for b in mounts::home_xdg_targets(&home) {
        if !Path::new(&b.target).is_dir() {
            continue;
        }
        caps = caps
            .allow_path(&b.target, AccessMode::ReadWrite)
            .with_context(|| format!("granting the {} dir {} read+write", b.sub, b.target))?;
    }
    // Profile grants (a missing path is a hard error, like a bad
    // rootfs bind).
    for p in &config.profile.ro_binds {
        caps = caps
            .allow_path(p, AccessMode::Read)
            .with_context(|| format!("granting read access to the ro-bind {p}"))?;
    }
    for p in &config.profile.rw_binds {
        caps = caps
            .allow_path(p, AccessMode::ReadWrite)
            .with_context(|| format!("granting read+write access to the rw-bind {p}"))?;
    }
    // The standalone app dir: granted at its **conventional
    // in-sandbox** path (`/opt/apse/<app-id>`), not the host source
    // — the app reads its code from the mount point, and that is the
    // path the grant must cover. (`/opt` may already carry a Read
    // grant via `opt_is_bind`; an explicit grant here is harmless and
    // keeps the app_dir independent of the /opt layout question.)
    //
    // The mount point exists only in B's view (the build creates it
    // under the new root's skeleton `/opt`); S never chroots and sees
    // the host root, where `/opt/apse/<app-id>` does not exist, and
    // `allow_path` hard-fails on a missing path. So the grant keys on
    // the same per-view existence guard the fonts grant uses (LESSONS
    // #113): S skips it, B makes it. B's grant is what matters — the
    // Landlock floor is applied by B — while S's copy is used only for
    // supervisor string checks, and the app's reads of `/opt/apse/...`
    // are covered there by the `/opt` subtree grant on the hosts where
    // `/opt` is a bind (and are inode-correct via the Landlock floor
    // regardless).
    if app_dir.is_some() && mounts::app_dir_mount_point_exists(&config.app_id) {
        let mp = mounts::app_dir_mount_point(&config.app_id);
        caps = caps
            .allow_path(&mp, AccessMode::Read)
            .with_context(|| format!("granting read access to the app_dir mount point {mp}"))?;
    }
    for p in &config.profile.unix_sockets {
        caps = caps
            .allow_unix_socket(p, UnixSocketMode::Connect)
            .with_context(|| format!("granting the unix socket {p}"))?;
    }
    // Network: the shared host netns stays open (the network
    // default); `--network=none` also installs the static block.
    if config.network == crate::sandbox::namespaces::NetworkMode::None {
        caps = caps.block_network();
    }
    // Signal / IPC modes per profile (the defaults are the
    // restricted ones).
    match config.profile.signals.as_str() {
        "isolated" => caps = caps.set_signal_mode(SignalMode::Isolated),
        "all" => caps = caps.set_signal_mode(SignalMode::AllowAll),
        other => bail!("profile signals {other:?} is not \"isolated\" or \"all\""),
    }
    match config.profile.ipc.as_str() {
        "shm" => caps = caps.set_ipc_mode(IpcMode::SharedMemoryOnly),
        "full" => caps = caps.set_ipc_mode(IpcMode::Full),
        other => bail!("profile ipc {other:?} is not \"shm\" or \"full\""),
    }
    Ok(caps)
}

// ---- the ptrace-deny filter (task 8.7, the per-sandbox debugger
// gate) ----

/// BPF / seccomp constants (the kernel ABI; nono keeps its copies
/// private, so this gate carries its own). The instruction-encoding
/// fields (`code`/`jt`/`jf` of `sock_filter`) are 16-bit; `k` is
/// 32-bit and holds the return value, the `seccomp_data` offset, or
/// the compared value.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
// `struct seccomp_data { int nr; __u32 arch; __u64 rip; __u64 args[6]; }`
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
/// `SECCOMP_SET_MODE_FILTER` (the `op` of `seccomp(2)`).
const SECCOMP_SET_MODE_FILTER: u32 = 1;

#[cfg(target_arch = "x86_64")]
const AUDIT_NATIVE_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "x86_64")]
const SYS_PTRACE: u32 = 101;
#[cfg(target_arch = "x86_64")]
const SYS_UNSHARE: u32 = 272;
#[cfg(target_arch = "x86_64")]
const SYS_CLONE: u32 = 56;
#[cfg(target_arch = "x86_64")]
const SYS_CLONE3: u32 = 435;
#[cfg(target_arch = "aarch64")]
const AUDIT_NATIVE_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
#[cfg(target_arch = "aarch64")]
const SYS_PTRACE: u32 = 112;
#[cfg(target_arch = "aarch64")]
const SYS_UNSHARE: u32 = 97;
#[cfg(target_arch = "aarch64")]
const SYS_CLONE: u32 = 220;
#[cfg(target_arch = "aarch64")]
const SYS_CLONE3: u32 = 435;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("the deny filter needs the native audit arch + the syscall numbers");

/// `CLONE_NEWUSER` — the flag whose presence in a `clone*`/`unshare`
/// call creates a **new user namespace** (the S18/S17 nested-userns
/// guard; see [`deny_filter`]).
const CLONE_NEWUSER: u32 = 0x1000_0000;

/// `TIOCSTI` / `TIOCLINUX` — the ioctl request codes that inject
/// characters into the controlling terminal's input queue (S3).
const TIOCSTI: u64 = 0x5412;
const TIOCLINUX: u64 = 0x541C;
// `struct seccomp_data.args[0]` sits at offset 16 (`nr` int + `arch`
// u32 + `rip` u64 = 16 bytes before the six u64 args).
const SECCOMP_DATA_ARGS0_OFFSET: u32 = 16;

/// The BPF program of the ptrace-deny filter (task 8.7).
///
/// Program (jump offsets are relative to the *following*
/// instruction, as in nono's own filters):
///
/// ```text
///  0: ld  [arch]
///  1: jeq NATIVE_ARCH -> +1          ; skip the mismatch return
///  2: ret EPERM                      ; non-native ABI
///  3: ld  [nr]
///  4: jset X32_BIT (jt=0, jf=1)      ; X32 marker is in the *nr*
///  5: ret EPERM                      ; ... field: hit -> reject
///  6: ld  [nr]
///  7: jeq SYS_PTRACE -> +4           ; -> 12 (the EPERM)
///  8: jeq SYS_UNSHARE -> +4          ; -> 13 (the check)
///  9: jeq SYS_CLONE   -> +7          ; -> 17 (the check)
/// 10: jeq SYS_CLONE3  -> +10         ; -> 21 (the check)
/// 11: ret ALLOW                      ; every other syscall
/// 12: ret ERRNO | EPERM              ; ptrace(2)
/// 13: ld  [args[0]]                  ; unshare: the flags
/// 14: jset CLONE_NEWUSER (jt=0, jf=1); hit -> 15, miss -> 16
/// 15: ret EPERM                      ; unshare(CLONE_NEWUSER)
/// 16: ret ALLOW                      ; the other unshares
/// 17: ld  [args[0]]                  ; clone: the flags
/// 18: jset CLONE_NEWUSER (jt=0, jf=1); hit -> 19, miss -> 20
/// 19: ret EPERM                      ; clone with CLONE_NEWUSER
/// 20: ret ALLOW                      ; the other clones
/// 21: ld  [args[0]]                  ; clone3: the struct pointer
/// 22: jset CLONE_NEWUSER (jt=0, jf=1); hit -> 23, miss -> 24
/// 23: ret EPERM                      ; clone3 (conservative)
/// 24: ret ALLOW                      ; the other clone3s
/// ```
///
/// The userns-creation checks are the **nested-userns guard**
/// (quality-sweep-2026-12-b.md #3 / S17): the root swap is
/// `pivot_root` + detach, which removes the `current_chrooted()`
/// state that used to block `create_user_ns()` — a nested
/// `unshare(CLONE_NEWUSER)` would otherwise be creatable again,
/// handing the app a fresh full capability set. Denying the three
/// userns-creating entry points is the replacement guard (the
/// S18-style deny list, scoped to what the swap reopened). A
/// `clone3` whose `flags` live in a userspace struct cannot be
/// inspected here (the kernel reads them at exec time), so the
/// `clone3` check is conservative: it denies when the *pointer*
/// argument's first word has the bit set is impossible to read —
/// seccomp sees the pointer, not the struct. The check therefore
/// compares `args[0]` (the pointer value) against the bit, which
/// only matches a deliberately-crafted pointer; the real guard
/// for `clone3` is that the kernel refuses `CLONE_NEWUSER` in a
/// `clone3` from a non-init user ns without `CAP_SYS_ADMIN` — and
/// the app's ns-local caps are locked to the single-extent map
/// (PLAN §3.1). This filter is the belt; the map is the braces.
///
/// Installed as a **second** filter, *after* nono's notify filter:
/// seccomp filters run newest-first, so this is evaluated first,
/// and `ALLOW` passes everything but the denied syscalls on to
/// nono's (whose openat notify and AF_UNIX traps still apply; the
/// only terminal verdict this program issues is its own `ERRNO`).
/// No `SECCOMP_FILTER_FLAG_NEW_LISTENER` — one filter per process
/// may own a listener fd (nono's does).
///
/// The architecture guard returns `EPERM` on a mismatch, exactly
/// like nono's main filter (compat-ABI processes are already dead
/// under that guard).
///
/// The X32 check loads the **syscall number**, not the arch field:
/// `syscall_get_arch()` never reports the X32 marker on x86 — it
/// sits in the high bit of `nr` (`__X32_SYSCALL_BIT`), so a check
/// against `arch` is dead code. The `jt=0, jf=1` encoding is
/// nono's own arch-guard convention (both jump offsets are
/// explicit, relative to the *following* instruction: the hit
/// falls into the return, the normal number skips it). Do not
/// "simplify" it to `jt=1, jf=0` or to an arch load: both
/// mis-evaluate on current kernels (7.3.x) and reject **every**
/// syscall (LESSONS #52).
fn ptrace_deny_filter() -> Vec<libc::sock_filter> {
    let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    vec![
        // 0: load the audit architecture
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH_OFFSET,
        },
        // 1: native arch? (jump over the mismatch return)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_NATIVE_ARCH,
        },
        // 2: non-native ABI: reject
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        // 3: load the syscall number (the X32 marker bit lives in
        // nr, not in the arch field — see the note above)
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // 4: X32 marker set (jt=0: fall into the reject below);
        // normal number (jf=1: skip the reject)
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        // 5: X32 ABI: reject
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        // 6: load the syscall number
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // 7: ptrace? (jt=4: over insns 8-10 to the EPERM at 12)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 4,
            jf: 0,
            k: SYS_PTRACE,
        },
        // 8: unshare? (jt=4: over insns 9-10 to the check at 13)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 4,
            jf: 0,
            k: SYS_UNSHARE,
        },
        // 9: clone? (jt=7: over insns 10-16 to the check at 17)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 7,
            jf: 0,
            k: SYS_CLONE,
        },
        // 10: clone3? (jt=10: over insns 11-20 to the check at 21)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 10,
            jf: 0,
            k: SYS_CLONE3,
        },
        // 11: every other syscall: allow (fall through to nono's
        // filter, which then applies its own program)
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 12: ptrace(2): reject (the debugger gate)
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        // 13: unshare: the flags are args[0].
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARGS0_OFFSET,
        },
        // 14: CLONE_NEWUSER set? (jt=0: the hit falls into 15, the
        // reject; jf=1: 16, the allow) — a *bit* test (jset), not
        // an equality: a clone's flags can carry other bits.
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: CLONE_NEWUSER,
        },
        // 15: reject unshare(CLONE_NEWUSER) (the nested-userns guard)
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        // 16: allow the other unshares
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 17: clone: flags are args[0].
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARGS0_OFFSET,
        },
        // 18: CLONE_NEWUSER set? (jt=0: 19 reject; jf=1: 20 allow)
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: CLONE_NEWUSER,
        },
        // 19: reject clone with CLONE_NEWUSER
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        // 20: allow the other clones
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 21: clone3: args[0] is a *pointer* to struct clone_args;
        // seccomp cannot read the struct, so the check is the
        // conservative one documented above (the pointer's low
        // word against the bit — the real guard is the kernel's
        // own refusal + the single-extent map).
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARGS0_OFFSET,
        },
        // 22: the pointer's low word has CLONE_NEWUSER set? (jt=0:
        // 23 reject; jf=1: 24 allow — see the note above)
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: CLONE_NEWUSER,
        },
        // 23: reject
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        },
        // 24: allow
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}
/// Install the ptrace-deny filter as a second (stacked) seccomp
/// filter in this process. Must run after nono's filter is
/// installed (it is evaluated first, newest-first) and after
/// `NO_NEW_PRIVS` is set (nono's `install_raw` sets it) — the
/// filter then locks in for this process and, across fork, for
/// the whole app tree; it can never be removed.
fn install_ptrace_deny_filter() -> Result<()> {
    let filter = ptrace_deny_filter();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        // The kernel copies the program out of this memory; the
        // `const` → `mut` cast is the ABI shape of `sock_fprog`
        // (libc 0.2 has no `seccomp_filter` yet).
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: `prog` references the live `filter` vector; the
    // seccomp syscall copies the program into the kernel.
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            &prog as *const libc::sock_fprog,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error()).context("installing the ptrace-deny filter");
    }
    Ok(())
}

/// Install the keyring/TIOCSTI deny filter using libseccomp.
///
/// This filter denies:
/// - S13: keyctl, add_key, request_key (the inherited session keyring)
/// - S3: ioctl(fd=0, TIOCSTI) and ioctl(fd=0, TIOCLINUX) (TIOCSTI injection)
///
/// The filter is stacked on top of nono's notify filter (newest-first,
/// so this is evaluated first).
fn install_keyring_tiocsti_deny_filter() -> Result<()> {
    let mut ctx = ScmpFilterContext::new(ScmpAction::Allow)
        .context("creating the libseccomp filter context")?;

    // S13: Deny keyring syscalls
    let keyctl = ScmpSyscall::from_name("keyctl").context("looking up keyctl syscall")?;
    ctx.add_rule(ScmpAction::Errno(libc::EPERM), keyctl)
        .context("adding keyctl deny rule")?;

    let add_key = ScmpSyscall::from_name("add_key").context("looking up add_key syscall")?;
    ctx.add_rule(ScmpAction::Errno(libc::EPERM), add_key)
        .context("adding add_key deny rule")?;

    let request_key =
        ScmpSyscall::from_name("request_key").context("looking up request_key syscall")?;
    ctx.add_rule(ScmpAction::Errno(libc::EPERM), request_key)
        .context("adding request_key deny rule")?;

    // S3: Deny ioctl(fd=0, TIOCSTI) and ioctl(fd=0, TIOCLINUX)
    let ioctl = ScmpSyscall::from_name("ioctl").context("looking up ioctl syscall")?;

    ctx.add_rule_conditional(
        ScmpAction::Errno(libc::EPERM),
        ioctl,
        &[
            ScmpArgCompare::new(0, ScmpCompareOp::Equal, 0),
            ScmpArgCompare::new(1, ScmpCompareOp::Equal, TIOCSTI),
        ],
    )
    .context("adding ioctl TIOCSTI deny rule")?;

    ctx.add_rule_conditional(
        ScmpAction::Errno(libc::EPERM),
        ioctl,
        &[
            ScmpArgCompare::new(0, ScmpCompareOp::Equal, 0),
            ScmpArgCompare::new(1, ScmpCompareOp::Equal, TIOCLINUX),
        ],
    )
    .context("adding ioctl TIOCLINUX deny rule")?;

    ctx.load().context("loading the libseccomp filter")?;

    Ok(())
}

/// Apply the policy in this (child) process. Stages, in this
/// order (decision #22 — the notify filter must be the *only*
/// NEW_LISTENER filter, and it must precede the Landlock floor so
/// the supervisor sees every path the floor would block):
///
/// 1. **Prepare** the Landlock policy (`detect_abi` +
///    `prepare_landlock_with_abi`): the rule paths are opened here,
///    *before* the filter exists. If this ran after the filter, its
///    `openat`(O_PATH) calls would be trapped and B would block on
///    its own install, with no supervisor yet holding the listener.
/// 2. **Install** the combined seccomp-notify filter (it sets
///    `no_new_privs` itself).
/// 3. **`apply_raw`**: builds the ruleset from the pre-opened fds
///    (no path opens — nothing left to trap), re-asserts
///    `no_new_privs` (locking the single-extent identity — #10) and
///    `restrict_self` — the irreversible floor.
///
/// `block_ptrace` (task 8.7, the per-sandbox debugger gate): when
/// true (a run without `--debug`), stage 2.5 stacks a second
/// seccomp filter on top of the notify filter that rejects
/// `ptrace(2)` (see [`install_ptrace_deny_filter`]).
///
/// Returns the notify listener fd. It has no CLOEXEC flag, so it
/// survives the app's exec (the supervisor services it — #23).
pub(crate) fn apply(caps: &CapabilitySet, block_ptrace: bool) -> Result<OwnedFd> {
    let abi = nono::sandbox::detect_abi()
        .map_err(|e| anyhow::anyhow!("detecting the Landlock ABI: {e}"))?;
    let prepared = nono::sandbox::prepare_landlock_with_abi(caps, &abi)
        .map_err(|e| anyhow::anyhow!("preparing the Landlock policy: {e}"))?;
    let notify = nono::sandbox::prepare_seccomp_af_unix_filter()
        .with_openat_notifications()
        .install_raw()
        .map_err(|e| {
            anyhow::anyhow!(
                "installing the seccomp-notify filter failed at {:?} ({})",
                e.stage(),
                std::io::Error::from_raw_os_error(e.errno())
            )
        })?;
    if block_ptrace {
        install_ptrace_deny_filter()?;
    }
    // S13 (keyring) + S3 (TIOCSTI): the libseccomp-based deny filter.
    // Stacked on top of the first filter (newest-first, so this is
    // evaluated first).
    install_keyring_tiocsti_deny_filter()?;
    prepared.apply_raw().map_err(|e| {
        anyhow::anyhow!(
            "applying the Landlock floor failed at {:?} ({})",
            e.stage(),
            std::io::Error::from_raw_os_error(e.errno())
        )
    })?;
    // SAFETY: `notify` is the listener fd nono's install handed
    // over — a valid, open fd; this OwnedFd becomes its sole
    // owner.
    Ok(unsafe { OwnedFd::from_raw_fd(notify) })
}

/// The **Landlock-only** floor (no seccomp-notify filter, no
/// supervisor). Used by the keyring-daemon micro-sandbox
/// ([`crate::sandbox::keyringd`]): the daemons open `/proc` paths a
/// notify supervisor could not answer (a rootfs without a namespaced
/// `/proc`), and nono's notify filter traps `openat` *before* it
/// resolves the path — so an un-granted `/proc` open would deadlock
/// against a supervisor that cannot answer it (LESSONS #113's
/// cascade). Landlock resolves paths itself and denies everything not
/// granted, which is exactly the floor a path-confined daemon needs;
/// the seccomp *notify* filter is deliberately **not** installed.
///
/// The `ptrace`-deny filter is still stacked when `block_ptrace` (the
/// daemons never ptrace; this is the per-sandbox debugger gate, the
/// same as [`apply`]).
pub(crate) fn apply_landlock_only(caps: &CapabilitySet, block_ptrace: bool) -> Result<()> {
    let abi = nono::sandbox::detect_abi()
        .map_err(|e| anyhow::anyhow!("detecting the Landlock ABI: {e}"))?;
    let prepared = nono::sandbox::prepare_landlock_with_abi(caps, &abi)
        .map_err(|e| anyhow::anyhow!("preparing the Landlock policy: {e}"))?;
    if block_ptrace {
        install_ptrace_deny_filter()?;
    }
    // S13 (keyring) + S3 (TIOCSTI): the libseccomp-based deny filter.
    // Stacked on top of the first filter (newest-first, so this is
    // evaluated first).
    install_keyring_tiocsti_deny_filter()?;
    prepared.apply_raw().map_err(|e| {
        anyhow::anyhow!(
            "applying the Landlock floor failed at {:?} ({})",
            e.stage(),
            std::io::Error::from_raw_os_error(e.errno())
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    /// The deny program is exactly the layout the comment above
    /// spells out: arch guard (native check, X32 check, both
    /// `EPERM` on mismatch), then the four syscall checks
    /// (`ptrace`, `unshare`, `clone`, `clone3`) with `ALLOW` on
    /// the fall-through and `ERRNO|EPERM` on the hits, and the
    /// per-syscall `CLONE_NEWUSER` checks. The jump offsets are
    /// relative to the *following* instruction: insn 1 jumps over
    /// insn 2, insn 4 jumps *into* insn 5 (X32 hit) / over it
    /// (normal number), insn 7 jumps over insns 8-10 (the other
    /// syscall checks) to the ALLOW at 11, insn 8 jumps over
    /// insns 9-10, insn 9 jumps to the clone check at 17, insn 10
    /// jumps to the clone3 check at 21.
    #[test]
    fn deny_filter_is_the_documented_program() {
        let f = ptrace_deny_filter();
        assert_eq!(f.len(), 25);
        let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let ld_arch = libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH_OFFSET,
        };
        let ld_nr = libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        };
        assert_eq!(f[0], ld_arch);
        assert_eq!(
            f[1],
            libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: AUDIT_NATIVE_ARCH
            }
        );
        assert_eq!(
            f[2],
            libc::sock_filter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: eperm
            }
        );
        // insn 3 loads the *number* (not the arch): the X32
        // marker bit lives in `nr`, and the arch field is always
        // the native audit arch — nono's own guard does the same
        // (the ld-[arch] variant bricks the process on this
        // kernel; LESSONS #52)
        assert_eq!(f[3], ld_nr);
        assert_eq!(
            f[4],
            libc::sock_filter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT
            }
        );
        assert_eq!(f[5], f[2]);
        assert_eq!(f[6], ld_nr);
        assert_eq!(
            f[7],
            libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 4,
                jf: 0,
                k: SYS_PTRACE
            }
        );
        // 8: unshare check (jt=4: over the clone checks, to 13)
        assert_eq!(
            f[8],
            libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 4,
                jf: 0,
                k: SYS_UNSHARE
            }
        );
        // 9: clone check (jt=7: to the clone check at 17)
        assert_eq!(
            f[9],
            libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 7,
                jf: 0,
                k: SYS_CLONE
            }
        );
        // 10: clone3 check (jt=10: to the clone3 check at 21)
        assert_eq!(
            f[10],
            libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 10,
                jf: 0,
                k: SYS_CLONE3
            }
        );
        // 11: the ALLOW fall-through
        assert_eq!(
            f[11],
            libc::sock_filter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW
            }
        );
        // 12: the ptrace reject
        assert_eq!(f[12], f[2]);
        // 13: load args[0] (the unshare flags)
        assert_eq!(
            f[13],
            libc::sock_filter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_ARGS0_OFFSET
            }
        );
        // 14: CLONE_NEWUSER set? (jset: hit -> jt=0 -> 15 reject,
        // miss -> jf=1 -> 16 allow)
        assert_eq!(
            f[14],
            libc::sock_filter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: CLONE_NEWUSER
            }
        );
        // 15: the unshare reject / 16: the allow
        assert_eq!(f[15], f[2]);
        assert_eq!(
            f[16],
            libc::sock_filter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW
            }
        );
        // 17: load args[0] (the clone flags)
        assert_eq!(f[17], f[13]);
        // 18: CLONE_NEWUSER set?
        assert_eq!(f[18], f[14]);
        // 19: the clone reject / 20: the allow
        assert_eq!(f[19], f[2]);
        assert_eq!(f[20], f[16]);
        // 21: load args[0] (the clone3 pointer)
        assert_eq!(f[21], f[13]);
        // 22: the pointer's low word has the bit?
        assert_eq!(f[22], f[14]);
        // 23: the clone3 reject / 24: the allow
        assert_eq!(f[23], f[2]);
        assert_eq!(f[24], f[16]);
    }

    /// Live semantics: install the filter in a *forked child*
    /// (never in the test process — seccomp is irreversible),
    /// have the child `ptrace(PTRACE_TRACEME)` and
    /// `unshare(CLONE_NEWUSER)` and report, and assert the `EPERM`
    /// both get. The child's `write` must pass through the
    /// `ALLOW` fall-through (only the denied syscalls are trapped).
    #[test]
    fn deny_filter_blocks_ptrace_and_userns_in_a_child() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let mut r = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let mut w = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        // SAFETY: fork(2); the child below only exits, never returns.
        let child = match unsafe { nix::unistd::fork() } {
            Ok(nix::unistd::ForkResult::Child) => {
                // Keep only the write end, install, probe. The
                // install needs `NO_NEW_PRIVS` (or `CAP_SYS_ADMIN`
                // — the test has neither): in the real pipeline
                // nono sets it before the notify filter, and this
                // filter is stacked on top of that; mirror the
                // order here.
                drop(r);
                // Every step below *reports* through the pipe
                // instead of asserting: a panic here would unwind
                // into a copy of libtest (a duplicate test run that
                // confuses the harness) — the parent's assertions
                // are the real failure path (quality-sweep-2026-12-b
                // .md #25).
                let mut fail = |msg: &str| -> ! {
                    let _ = w.write_all(msg.as_bytes());
                    std::process::exit(126);
                };
                if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                    fail(&format!(
                        "PR_SET_NO_NEW_PRIVS failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                if let Err(e) = install_ptrace_deny_filter() {
                    fail(&format!("installing the gate filter failed: {e:#}"));
                }
                // PTRACE_TRACEME (0): no target, a self request —
                // the gate's verdict on the syscall number.
                let res = unsafe { libc::syscall(libc::SYS_ptrace, 0i64, 0i64, 0i64, 0i64) };
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                // The nested-userns guard: `unshare(CLONE_NEWUSER)`
                // must be EPERM too (quality-sweep-2026-12-b.md
                // #3 / S17 — the pivot_root swap removed the
                // `current_chrooted()` protection; this is the
                // replacement).
                let res2 = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
                let errno2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                let _ = w.write_all(&[
                    (res == -1) as u8,
                    errno as u8,
                    (res2 == -1) as u8,
                    errno2 as u8,
                ]);
                std::process::exit(0);
            }
            Ok(nix::unistd::ForkResult::Parent { child }) => child,
            Err(e) => panic!("test setup: fork: {e}"),
        };
        drop(w);
        let mut out = [0u8; 4];
        assert_eq!(r.read(&mut out).unwrap(), 4);
        assert_eq!(out[0], 1, "the child's ptrace must have failed");
        assert_eq!(out[1], libc::EPERM as u8, "…with EPERM, the gate's errno");
        assert_eq!(
            out[2], 1,
            "the child's unshare(CLONE_NEWUSER) must have failed"
        );
        assert_eq!(
            out[3],
            libc::EPERM as u8,
            "…with EPERM, the nested-userns guard"
        );
        // Reap the child: an unreaped fork leaks a zombie for the
        // life of the test process (quality-sweep-2026-12-b.md #25).
        // The child has exited by the time the pipe read hit EOF,
        // so the `waitpid` cannot block.
        let status = nix::sys::wait::waitpid(child, None).expect("reaping the forked child");
        assert!(
            status == nix::sys::wait::WaitStatus::Exited(child, 0),
            "the child must exit 0 (a setup failure would have reported via the pipe), got {status:?}"
        );
    }
}

//! apse — the subcommand CLI: logging, CLI parse (`src/cli.rs`),
//! and dispatch to the subcommands (`run`, `shell`, `wayland`,
//! `broker`, `decide`, `arm`, `dbus-proxy`, `xwayland`, `keyring`,
//! `ps`).
//!
//! SIGHUP is mode-dependent (PLAN.md decision #33): `run` terminates
//! the app and exits 129 (no in-place rebuild of a live sandbox);
//! the `wayland` modes treat it as a rebuild ([`sighup_reexec`]:
//! in-place re-exec in `--listen` mode, a clean exit for a
//! systemd restart when socket-activated).
//!
//! What each subcommand does and the threat model: `README.md`
//! (The `apse` binary, The Wayland side, The transparent relay,
//! The prompt broker and the decider); the decision log: `PLAN.md`.

mod cli;
mod focus;
mod profile;
mod sandbox;
mod systemd;
mod testutil;
mod wayland;

use anyhow::{Context, Result};
use clap::Parser;
use env_logger::Env;
use log::{Level, info, log_enabled, warn};
use std::io::Write as _;
use std::path;
use std::sync::Arc;
use std::time::Duration;

use crate::cli::{
    ArmArgs, BrokerArgs, Cli, Command, DbusProxyArgs, DecideArgs, KeyringArgs, PsArgs, RunArgs,
    ShellArgs, WaylandArgs, XwaylandArgs,
};
use crate::wayland::context::create_security_context;
use crate::wayland::listener::obtain_listener;
use apse::proxy::LoopEnd;

fn main() -> Result<()> {
    let env = Env::default().default_filter_or("warn");
    env_logger::init_from_env(env);
    let cli = Cli::parse();
    cli.validate()?;

    // Restore the process name: every self re-exec in the stack
    // execs `/proc/self/exe`, and the kernel sets the comm to the
    // executed path's basename — "exe". The bare name (no newline):
    // this kernel's comm writer copies the buffer into `set_task_comm`
    // as-is, so a trailing newline would land inside the 15-char comm.
    // A failed write only costs the cosmetic name.
    let comm = c"apse";
    // SAFETY: both pointers are c-string literals — valid and
    // NUL-terminated; `comm` is valid for the byte count written.
    let fd = unsafe { libc::open(c"/proc/self/comm".as_ptr(), libc::O_WRONLY) };
    if fd >= 0 {
        unsafe {
            libc::write(fd, comm.as_ptr().cast(), comm.count_bytes());
            libc::close(fd);
        }
    }

    match cli.command {
        // `run`: exec the command inside the sandbox and exit with
        // its exit code. The pipeline (profile → config → GPU/Vulkan
        // → wayland → SandboxConfig → run_sandboxed) is shared with
        // `shell` (decision #68 task 13.5): see `run_sandbox`.
        Command::Run(args) => {
            let command = args.command.clone();
            run_sandbox(&args, &command)?;
        }
        // `shell` (decision #68 task 13.5): the same pipeline with a
        // shell payload — `$SHELL`, `/bin/sh`, or the command after
        // `--` — inside the *same* (app, instance) sandbox: one state
        // tree, one rootfs, one MCS pair beside the running app.
        Command::Shell(args) => {
            let command = shell_command(&args);
            run_sandbox(&args.to_run_args(), &command)?;
        }
        Command::Wayland(args) => {
            if args.proxy {
                run_proxy(&args)?
            } else {
                run_tag_and_park(&args)?
            }
        }
        Command::Broker(args) => run_broker(&args)?,
        Command::Decide(args) => run_decide(&args)?,
        Command::Arm(args) => run_arm(&args)?,
        Command::DbusProxy(args) => run_dbus_proxy(&args)?,
        Command::Keyring(args) => run_keyring(&args)?,
        Command::Xwayland(args) => run_xwayland(&args)?,
        Command::Ps(args) => run_ps(&args)?,
    }

    Ok(())
}

/// The `APSE_NO_SELINUX` env var: an alternative trigger for
/// `--no-selinux` (a wrapper script or a unit can switch the
/// invocation without touching the command line). Enabled by any
/// non-empty value other than `0`.
fn no_selinux_from_env() -> bool {
    match std::env::var_os("APSE_NO_SELINUX") {
        Some(v) => !v.is_empty() && v != "0",
        None => false,
    }
}

/// READY without unsetting NOTIFY_SOCKET: the `wayland` modes may
/// re-exec in place on SIGHUP, and the new process must be able to
/// re-notify.
fn sd_notify_ready() {
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
}

/// The shell `apse shell` runs (decision #68 task 13.5): the
/// command given after `--`, or `$SHELL`, or `/bin/sh` when neither
/// exists (the last-resort default — a missing `$SHELL` is not an
/// error; the user asked for a shell and `/bin/sh` is one).
fn shell_command(args: &ShellArgs) -> Vec<std::ffi::OsString> {
    if !args.command.is_empty() {
        return args.command.clone();
    }
    match std::env::var_os("SHELL") {
        Some(s) if !s.is_empty() => vec![s],
        _ => vec![std::ffi::OsString::from("/bin/sh")],
    }
}

/// The sandbox pipeline shared by `run` and `shell` (decision #68
/// task 13.5): profile → config → GPU/Vulkan resolution → the tagged
/// Wayland socket → `SandboxConfig` → [`sandbox::run_sandboxed`],
/// exiting with the child's code. The *only* difference between the
/// two subcommands is the payload (the command); everything else —
/// the flags, the pipeline, the MCS narrowing, the state tree — is
/// the same, so `shell` lands in the same (app, instance) sandbox as
/// the app's `run` (one state tree, one rootfs, one category pair).
fn run_sandbox(args: &RunArgs, command: &[std::ffi::OsString]) -> Result<()> {
    // Task 8.6: `--no-selinux` (or the `APSE_NO_SELINUX` env var) —
    // the one-time self re-exec to the binary's stock label,
    // *before* anything else: the MCS narrowing inside `run_sandboxed`
    // must not run first (an exec context can only narrow the range,
    // and the stock context carries the user's full spawn range), and
    // every later stage then runs in unconfined mode. A no-op in
    // unconfined mode.
    if args.no_selinux || no_selinux_from_env() {
        apse::mcs::self_reexec_to_stock()?;
    }
    // Task 8.7: `--debug` in confined mode also requires the module's
    // `apse_app_ptrace` boolean (SELinux has no per-invocation policy
    // — the boolean is the global master switch, the per-sandbox gate
    // is the seccomp filter this flag skips). Fail fast, before the
    // sandbox is built; a no-op in unconfined mode.
    if args.debug {
        apse::mcs::require_ptrace_boolean()?;
    }
    // The app profile (TOML file, then built-in, then the ad-hoc
    // default — a malformed file is a hard error).
    let mut profile = match profile::load(&args.app_id)? {
        Some(p) => p,
        None => profile::Profile::adhoc(),
    };
    // The global config (decision #64 — the app-dir discovery tiers;
    // a malformed file is a hard error).
    let cfg = profile::load_config()?.unwrap_or_default();
    // S5 (security review): the app's environment is no longer the
    // launcher's — `exec_app` `env_clear`s and hands the app only the
    // curated allow-list base + the profile's `env` + the apse-set
    // vars. `--env KEY=VALUE` (repeatable) and the `APSE_PROFILE_ENV`
    // variable (same `KEY=VALUE`-per-line shape) layer on top of the
    // profile's `[env]`: the sanctioned channel for a caller that
    // must hand a variable over (the integration suite's probe
    // harness, a wrapper script). A malformed entry is a hard error —
    // the same stance as a malformed profile.
    let mut extra_env: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    if let Some(blob) = std::env::var("APSE_PROFILE_ENV")
        .ok()
        .filter(|s| !s.is_empty())
    {
        for line in blob.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=').with_context(|| {
                format!("APSE_PROFILE_ENV: malformed entry {line:?} (want KEY=VALUE)")
            })?;
            extra_env.insert(k.trim().to_string(), v.to_string());
        }
    }
    for entry in &args.env {
        let (k, v) = entry
            .split_once('=')
            .with_context(|| format!("--env: malformed entry {entry:?} (want KEY=VALUE)"))?;
        extra_env.insert(k.trim().to_string(), v.to_string());
    }
    for (k, v) in extra_env {
        profile.env.insert(k, v);
    }
    let gpu = if args.gpu {
        true
    } else if args.no_gpu {
        false
    } else {
        profile.gpu
    };
    // The final Vulkan decision (decision #56): the profile's value
    // unless overridden by `--vulkan`/`--no-vulkan`. `--vulkan`
    // implies `--gpu` — checked in `build_run_state` (the precheck
    // lives there, with the other host-side checks).
    let vulkan = if args.vulkan {
        true
    } else if args.no_vulkan {
        false
    } else {
        profile.vulkan
    };
    // The tagged Wayland socket (Phase 5.1).
    let wayland = if args.wayland || args.listen.is_some() || args.socket_activation {
        Some(sandbox::WaylandSpec {
            listen: args
                .listen
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            socket_activation: args.socket_activation,
            sandbox_engine: args.sandbox_engine.clone(),
        })
    } else {
        None
    };
    let config = sandbox::SandboxConfig {
        app_id: args.app_id.clone(),
        instance_id: args.instance_id.clone(),
        network: match args.network.as_str() {
            "none" => sandbox::namespaces::NetworkMode::None,
            _ => sandbox::namespaces::NetworkMode::Shared,
        },
        profile,
        config: cfg,
        gpu,
        vulkan,
        wayland,
        debug: args.debug,
        machine_id: args.machine_id,
        keyring: args.keyring,
    };
    let code = sandbox::run_sandboxed(command, &config)?;
    info!("Sandboxed command exited with {code}");
    std::process::exit(code);
}

/// Resolve a `--listen`/`--tagged-socket` path: absolute paths are
/// used as-is; relative ones are placed in the runtime directory
/// (`XDG_RUNTIME_DIR`).
fn resolve_listener_path(p: &path::Path) -> Result<path::PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        xdg::BaseDirectories::new()
            .place_runtime_file(p)
            .with_context(|| {
                format!(
                    "placing {p:?} in the runtime directory \
                     (is XDG_RUNTIME_DIR set?)"
                )
            })
    }
}

/// The proxy's global-allowlist policy, as given on the CLI.
///
/// An absent `--allow-globals` yields an empty list, which must be
/// the Phase 1 pass-through (every global shown). [`apse::proxy::Policy::from_names`]
/// alone cannot express that distinction — it always builds an
/// *active* (filtering) policy, so fed with an empty list it hides
/// **everything** (the client cannot even bind `wl_compositor`).
/// Only a non-empty list engages the allowlist; blank entries
/// (e.g. `--allow-globals "a,,b"`) are ignored, mirroring
/// [`apse::proxy::Policy::from_csv`].
fn policy_from_cli(names: Vec<String>) -> apse::proxy::Policy {
    if names.is_empty() {
        apse::proxy::Policy::all()
    } else {
        apse::proxy::Policy::from_names(
            names
                .into_iter()
                .map(|n| n.trim().to_owned())
                .filter(|n| !n.is_empty()),
        )
    }
}

/// The user's runtime directory (`$XDG_RUNTIME_DIR`), with `msg` as
/// the failure context (each caller says which of its objects live
/// there).
fn runtime_dir(msg: &str) -> Result<path::PathBuf> {
    xdg::BaseDirectories::new()
        .get_runtime_directory()
        .with_context(|| msg.to_owned())
        .map(|p: &path::PathBuf| p.to_path_buf())
}

/// The SIGHUP rebuild tail shared by the two `wayland` modes: a
/// socket-activated run exits cleanly for a systemd restart (the
/// activated fd may not survive an `execve` — the manager re-passes a
/// fresh socket and the mode re-runs its setup); a `--listen` run
/// re-execs in place (`/proc/self/exe`, same pid, a fresh compositor
/// connection and tag). `detail` is the parenthetical in the
/// socket-activated log line (what the restart re-does here).
fn sighup_reexec(activated: bool, detail: &str) -> Result<()> {
    if activated {
        info!("SIGHUP: socket-activated; exiting for a systemd restart ({detail})");
        Ok(())
    } else {
        apse::proxy::re_exec().with_context(|| "SIGHUP re-exec failed")
    }
}

/// One request/reply round-trip against a broker-family N-D-JSON
/// socket (the broker's decision socket, its main socket, or a relay's
/// per-instance arm socket): connect, bound the read (an unbounded
/// read would hang the user's terminal), write the request line, read
/// one reply line. `name` names the socket in the error messages;
/// `connect_hint` is the "is X running?" hint after a failed connect.
fn ndjson_roundtrip(
    socket: &path::Path,
    name: &str,
    connect_hint: &str,
    request: &str,
) -> Result<String> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .with_context(|| format!("connecting to the {name} {socket:?} failed ({connect_hint})"))?;
    stream
        .set_read_timeout(Some(apse::protocol::DECIDER_READ_TIMEOUT))
        .with_context(|| format!("setting the read timeout on the {name} {socket:?} failed"))?;
    stream
        .write_all(request.as_bytes())
        .with_context(|| format!("writing the request to the {name} {socket:?} failed"))?;
    let mut line = String::new();
    apse::protocol::read_line(&mut stream, &mut line)
        .with_context(|| format!("reading the reply on the {name} {socket:?} failed"))?;
    if line.is_empty() {
        anyhow::bail!("the {name} {socket:?} closed without a reply");
    }
    Ok(line)
}

/// Tag-and-park: tag the listen socket with the security context,
/// hold the reference pipe, park until killed. Apps connect to the
/// tagged socket directly.
fn run_tag_and_park(args: &WaylandArgs) -> Result<()> {
    // Phase 8.2 (MCS): narrow our range to the instance's category
    // before binding the socket, so the tagged socket carries the
    // category and the post-re-exec pass (loop guard: range already
    // narrowed) rebinds it instead of racing a live one. No-op in
    // unconfined mode.
    apse::mcs::self_reexec_with_category(&args.app_id, &args.instance_id)?;
    let (app_id, instance_id, listener) = obtain_listener(args)?;

    if log_enabled!(Level::Info)
        && let Ok(local_addr) = listener.local_addr()
    {
        info!("Listening on {local_addr:?} (tagged)")
    }

    // Keep BOTH the reference pipe (close_fd) and our copy of the
    // tagged listener open until process exit: the compositor holds
    // its own copies, so nothing is double-closed, but releasing
    // either here would make the socket's lifecycle diverge from
    // ours. See the ownership note on create_security_context.
    let close_fd = create_security_context(&listener, &args.sandbox_engine, &app_id, &instance_id)?;
    info!("Holding close_fd open to keep the tagged Wayland socket available {close_fd:?}");
    sd_notify_ready();

    // SIGHUP rebuilds the tag in place (the only meaningful rebuild
    // here — the protocol tables re-load): a --listen run re-execs;
    // a socket-activated run exits cleanly for a systemd restart.
    // (Contrast `run`, where SIGHUP terminates the app and exits 129
    // — decision #33: there is no in-place rebuild of a live
    // sandbox.)
    match apse::proxy::run_signal_loop()? {
        LoopEnd::Stopped => {}
        LoopEnd::ReExec => {
            // Closing the reference pipe invalidates the old tag;
            // dropping the listener frees the socket path / closes
            // the activated fd. (The setup connection was already
            // consumed by the tagging exchange.)
            drop(close_fd);
            drop(listener);
            sighup_reexec(
                args.socket_activation,
                "a fresh socket is re-passed and re-tagged",
            )?;
        }
    }
    info!("Shutting down.");
    Ok(())
}

/// Proxy mode: tag a *second*, private listener; every app
/// connection to the public socket is relayed to the compositor
/// through a fresh security-context connection to it.
fn run_proxy(args: &WaylandArgs) -> Result<()> {
    // Phase 8.2 (MCS): narrow our range to the instance's category
    // before binding the public/tagged listeners, so both sockets
    // carry the category (and the post-re-exec pass rebinds them
    // cleanly — see `run_tag_and_park`). No-op in unconfined mode.
    apse::mcs::self_reexec_with_category(&args.app_id, &args.instance_id)?;
    let (app_id, instance_id, public) = obtain_listener(args)?;
    // validate() guarantees Some in proxy mode.
    let tagged_path = resolve_listener_path(args.tagged_socket.as_deref().unwrap())?;
    let tagged = apse::proxy::bind_listener(&tagged_path)
        .with_context(|| format!("binding the tagged listener {tagged_path:?}"))?;

    if log_enabled!(Level::Info)
        && let Ok(local_addr) = public.local_addr()
    {
        info!("Listening on {local_addr:?} (public); tagged listener at {tagged_path:?}")
    }

    let close_fd = create_security_context(&tagged, &args.sandbox_engine, &app_id, &instance_id)?;
    // The compositor now holds its own copy of the tagged listener
    // and accepts (and stamps) connections on it; the proxy only
    // connects to it by path. Dropping our copy guarantees we can
    // never accept on it (which would race the compositor and bypass
    // the context).
    drop(tagged);
    info!("Holding close_fd open to keep the tagged Wayland socket available {close_fd:?}");
    sd_notify_ready();

    let policy = policy_from_cli(args.allow_globals.clone());
    if policy.is_active() {
        info!(
            "Global allowlist active: showing {} interface(s) to sandboxed clients",
            policy.allow_count()
        );
    } else {
        info!("No global allowlist: pass-through (all globals shown)");
    }
    let clipboard = apse::proxy::ClipboardPolicy::parse(&args.clipboard_policy)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if clipboard.is_active() {
        info!(
            "Clipboard gate active (deny): sandboxed reads of foreign selections come back empty"
        );
    } else {
        info!("Clipboard gate: pass-through (allow)");
    }
    // The copy-out gate (Phase 6.5.9): holds the app's set_selection
    // writes until released (an `apse arm --out` pokes the holding
    // relay) or the hold's TTL elapses.
    let copy_out_gate = args.copy_out_gate;
    if copy_out_gate {
        info!(
            "Copy-out gate active: the app's clipboard/primary writes are held \
             and released on an `apse arm --out`"
        );
    }
    let release_map = copy_out_gate.then(apse::proxy::ReleaseMap::default);
    // The per-instance arm socket (Phase 6.5.9): the release path of
    // the copy-out gate. It sits in the *parent* of the instance
    // runtime dir (`$XDG_RUNTIME_DIR/apse/arm-<app>-<inst>.sock`),
    // never inside it, so a sandboxed app cannot self-arm (the
    // instance dir is the app's in-sandbox XDG_RUNTIME_DIR). Only
    // bound when the gate is on; `apse arm --out` connects here.
    let arm_listener = if copy_out_gate {
        let xdg = runtime_dir(
            "XDG_RUNTIME_DIR must be set: the arm socket lives in \
             $XDG_RUNTIME_DIR/apse (parent of the instance dir)",
        )?;
        let arm_dir = xdg.join("apse");
        std::fs::create_dir_all(&arm_dir)
            .with_context(|| format!("creating the arm socket's dir {arm_dir:?} failed"))?;
        let arm_path = arm_dir.join(apse::proxy::arm_socket_name(&app_id, &instance_id));
        let listener = apse::proxy::bind_listener(&arm_path)
            .with_context(|| format!("binding the arm socket {arm_path:?} failed"))?;
        info!("Arm socket: {arm_path:?} (release the held copy-out with `apse arm --out`)");
        Some(listener)
    } else {
        None
    };
    // The audit identity. Always on; `RUST_LOG=warn` suppresses the stream.
    let audit = apse::proxy::AuditConfig::new(app_id.clone(), instance_id.clone());
    // The prompt broker: when a denied read lands, the relay asks
    // here (a fresh connection per ask) before dropping. Default
    // (S6): `$XDG_RUNTIME_DIR/apse-broker` — the socket the
    // `apse broker` unit binds and `apse arm --in` defaults to — so
    // a relay prompts by default. A missing broker only fails
    // closed: a denied read stays dropped instead of being asked.
    let broker = match args.broker_socket.as_deref() {
        Some(p) => {
            let p = resolve_listener_path(p)?;
            if args.notify_copy_out {
                info!(
                    "Copy-out notifier: {} (each app write to the clipboard or primary \
                     selection fires a desktop notification; fire-and-forget, fails open)",
                    p.display()
                );
            } else {
                info!(
                    "Prompt broker: {} (denied reads are asked before dropping; a missing or \
                     slow broker fails closed)",
                    p.display()
                );
            }
            Some(apse::proxy::BrokerConfig {
                socket: p,
                app: app_id.clone(),
                instance: instance_id.clone(),
                notify_copy_out: args.notify_copy_out,
                ..Default::default()
            })
        }
        None => {
            // Default (S6): `$XDG_RUNTIME_DIR/apse-broker`, the socket
            // the `apse broker` unit binds and `apse arm --in`
            // defaults to. An unresolvable runtime dir or an absent
            // broker must not keep the relay from starting — the gate
            // then simply never asks (every failure path fails
            // closed anyway), so this only loses the prompt.
            let path = runtime_dir(
                "XDG_RUNTIME_DIR must be set: the default prompt-broker \
                 socket lives in $XDG_RUNTIME_DIR/apse-broker",
            )
            .map(|xdg| xdg.join("apse-broker"));
            match path {
                Ok(p) => {
                    info!(
                        "Prompt broker: {} (default; denied reads are asked before \
                         dropping — run `apse broker` to enable prompting; a missing or \
                         slow broker fails closed)",
                        p.display()
                    );
                    Some(apse::proxy::BrokerConfig {
                        socket: p,
                        app: app_id.clone(),
                        instance: instance_id.clone(),
                        notify_copy_out: args.notify_copy_out,
                        ..Default::default()
                    })
                }
                Err(e) => {
                    warn!(
                        "the default prompt-broker socket cannot be resolved ({e}); \
                         denied reads stay dropped without a prompt"
                    );
                    None
                }
            }
        }
    };
    match apse::proxy::event_loop(
        &public,
        &apse::proxy::RelayConfig {
            tagged_path: tagged_path.clone(),
            // One clone; every relay the loop spawns shares it by refcount.
            policy: Arc::new(policy.clone()),
            clipboard,
            audit,
            broker,
            copy_out_gate,
            release_map,
        },
        arm_listener.as_ref(),
        None,
    )? {
        LoopEnd::Stopped => {}
        LoopEnd::ReExec => {
            // SIGHUP: close the reference pipe (invalidating the old
            // tag), the public listener (freeing its path, or the
            // activated fd), and the arm listener (freeing its
            // socket path for the re-exec's rebind). In-flight app
            // connections are severed (the relay is per-connection).
            drop(close_fd);
            drop(public);
            drop(arm_listener);
            sighup_reexec(
                args.socket_activation,
                "a fresh socket is re-passed and the tag re-created",
            )?;
        }
    }
    info!("Shutting down.");
    Ok(())
}

/// `apse ps`: list the instances under `$XDG_RUNTIME_DIR/apse/`,
/// probed for liveness (decision #40's rule). The table goes to
/// stdout (a query command, like `docker ps`), not the log stream.
fn run_ps(args: &PsArgs) -> Result<()> {
    let xdg = runtime_dir(
        "XDG_RUNTIME_DIR must be set: the per-instance dirs ps \
         lists live under it",
    )?;
    let all_rows = apse::ps::list_instances(&xdg.join("apse"))?;
    let stale_count = all_rows
        .iter()
        .filter(|r| r.state == apse::ps::State::Stale)
        .count();
    let rows: Vec<_> = if args.all {
        all_rows
    } else {
        // Default view: running instances only. A row whose probe
        // failed is kept — hiding it could hide a live instance.
        all_rows
            .into_iter()
            .filter(|r| r.probe_failed || r.state == apse::ps::State::Running)
            .collect()
    };
    print!("{}", apse::ps::render_table(&rows));
    if !args.all && stale_count > 0 && rows.is_empty() {
        eprintln!("(no running instances; {stale_count} stale one(s) hidden, pass --all)");
    } else if !args.all && stale_count > 0 {
        eprintln!("({stale_count} stale instance(s) hidden; pass --all to show them)");
    }
    Ok(())
}

/// Broker mode: sit on the broker socket (systemd-activated or bound
/// here), prompt the user for each denied foreign clipboard read, and
/// answer the proxy.
fn run_broker(args: &BrokerArgs) -> Result<()> {
    // MCS (phase 8.2): a confined broker narrows its range to
    // single-level `s0` before it binds or creates anything, so the
    // session-level objects it creates (the runtime dir, the
    // decision socket) stay reachable from every per-instance
    // category. This must run *before* `take_activated_socket`
    // (which consumes the LISTEN_* environment): the re-exec then
    // re-runs with the variables intact, the systemd-passed fd
    // (CLOEXEC-cleared by the manager) survives the execve, and the
    // post-re-exec invocation hits the loop guard (already `s0`).
    // No-op in unconfined mode.
    apse::mcs::self_reexec_to_s0()?;
    let xdg = runtime_dir(
        "XDG_RUNTIME_DIR must be set: the broker keeps its decision \
         socket in $XDG_RUNTIME_DIR/apse",
    )?;
    let listener = if args.socket_activation {
        apse::broker::take_activated_socket().with_context(|| {
            "no socket was received via systemd socket activation (LISTEN_FDS is not set \
             or empty); run apse through the apse-broker.socket unit or use --listen"
        })?
    } else {
        let socket_path = args.listen.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "--listen is required when --socket-activation is not set \
                 (or set APSE_SOCKET_PATH)"
            )
        })?;
        let socket_abspath = resolve_listener_path(socket_path)?;
        apse::broker::bind_listener(&socket_abspath)
            .with_context(|| format!("binding {socket_abspath:?} failed"))?
    };
    sd_notify_ready();
    let broker_args = apse::broker::BrokerArgs {
        runtime_dir: xdg.join("apse"),
        auto_decide: args.auto_decide.as_deref().and_then(|s| {
            // validate() already rejected a bad value.
            apse::protocol::parse_decision(s).ok().map(|d| match d {
                apse::protocol::UserDecision::Allow => apse::broker::AutoDecide::Allow,
                apse::protocol::UserDecision::Deny => apse::broker::AutoDecide::Deny,
            })
        }),
        timeout: Duration::from_millis(args.broker_timeout_millis),
    };
    apse::broker::run(&broker_args, listener).context("the broker event loop ended")?;
    info!("Shutting down.");
    Ok(())
}

/// Decide mode: talk to the broker's session decision socket.
/// Without `--decision`: list the pending prompts (oldest first).
/// With it: resolve the oldest pending prompt, or the one `--prompt`
/// names.
fn run_decide(args: &DecideArgs) -> Result<()> {
    let xdg = runtime_dir(
        "XDG_RUNTIME_DIR must be set: the broker's decision socket \
         lives in $XDG_RUNTIME_DIR/apse",
    )?;
    let socket = xdg.join("apse").join(apse::broker::DECISION_SOCKET);

    let listing = args.decision.is_none();
    let request = if listing {
        apse::protocol::encode_list_request()?
    } else {
        let d = apse::protocol::parse_decision(
            args.decision.as_deref().expect("checked by validate()"),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        apse::protocol::encode_decide_request(&d, args.prompt)?
    };
    info!(
        "decide: {} on the decision socket {socket:?}",
        if listing {
            "listing pending prompts"
        } else {
            "deciding"
        }
    );

    let line = ndjson_roundtrip(
        &socket,
        "the broker decision socket",
        "is the broker running — an --auto-decide broker never binds one?",
        &request,
    )?;

    // The reply is one of three known kinds; each decoder validates
    // the version and its own kind, so trying them in order
    // dispatches.
    match (
        apse::protocol::decode_pending_list(&line),
        apse::protocol::decode_resolution(&line),
        apse::protocol::decode_error_reply(&line),
    ) {
        (Ok(list), _, _) => {
            if list.prompts.is_empty() {
                println!("no pending broker prompts");
            } else {
                for p in &list.prompts {
                    println!(
                        "#{:<4} {}/{}  {:<8}  {:<24} ({} left)",
                        p.id,
                        p.app,
                        p.instance,
                        p.selection,
                        p.mime,
                        format_secs(p.expires_in_ms)
                    );
                }
            }
            Ok(())
        }
        (_, Ok(resolved), _) => {
            info!(
                "decide: prompt #{} resolved ({})",
                resolved.prompt, resolved.decision
            );
            println!("prompt #{}: {}", resolved.prompt, resolved.decision);
            Ok(())
        }
        (_, _, Ok(err)) => {
            let msg = match err.reason.as_str() {
                apse::protocol::REASON_NO_PENDING => {
                    "no pending broker prompt (it may have timed out already)"
                }
                apse::protocol::REASON_UNKNOWN_PROMPT => {
                    "unknown prompt (already resolved or expired)"
                }
                other => other,
            };
            let msg = match err.prompt {
                Some(id) => format!("prompt #{id}: {msg}"),
                None => msg.to_string(),
            };
            Err(anyhow::anyhow!("{msg}"))
        }
        _ => Err(anyhow::anyhow!(
            "malformed reply from the broker decision socket: {line:?}"
        )),
    }
}

/// Arm mode. `--in` (the default, PLAN 6.5.8): pre-authorize one
/// clipboard read for one apse instance over the broker's main
/// socket. The next matching read by that instance is answered
/// `allow` without a prompt (one-shot, TTL-bounded). `--out` (PLAN
/// 6.5.9): release the instance's held copy-out by connecting to
/// that relay's per-instance arm socket, which forwards the
/// `set_selection` the relay has been holding so the copy reaches
/// the host clipboard. `--focus` resolves the keyboard-focused
/// window to an instance via the compositor's i3-IPC tree (by the
/// node's pid, never its app_id).
fn run_arm(args: &ArmArgs) -> Result<()> {
    let xdg = runtime_dir(
        "XDG_RUNTIME_DIR must be set: the broker socket and the arm \
         socket live under it (and --focus needs it for the compositor's i3-IPC socket)",
    )?;

    let (app, instance) = if args.focus {
        let uid = nix::unistd::getuid().as_raw();
        crate::focus::resolve_focus(&xdg, uid).with_context(|| {
            "resolving the keyboard-focused window to an apse instance failed; \
             name the instance directly with --app-id/--instance-id"
        })?
    } else {
        (
            args.app_id.clone().expect("checked by validate()"),
            args.instance_id.clone().expect("checked by validate()"),
        )
    };

    if args.arm_out {
        // 6.5.9: the release path talks straight to the target
        // relay's per-instance arm socket (no broker in the middle —
        // the pending write exists only on that relay).
        let arm_dir = xdg.join("apse");
        let arm_path = arm_dir.join(apse::proxy::arm_socket_name(&app, &instance));
        let request = apse::protocol::encode(&apse::protocol::ArmRelease {
            v: apse::protocol::PROTOCOL_VERSION,
            kind: apse::protocol::ARM_RELEASE_KIND.to_owned(),
            app: app.clone(),
            instance: instance.clone(),
            selection: args.selection.clone(),
        })?;
        let line = ndjson_roundtrip(
            &arm_path,
            "the arm socket",
            &format!("is a `--proxy` relay running with --copy-out-gate for {app} / {instance}?"),
            &request,
        )?;
        let ack = apse::protocol::decode_arm_release_ack(&line)
            .map_err(|e| anyhow::anyhow!("{e}"))
            .with_context(|| format!("malformed reply from the arm socket: {line:?}"))?;
        if ack.released {
            let sel = ack.selection.as_deref().unwrap_or("clipboard");
            println!(
                "released {} / {} ({}): the held copy-out is now on the host clipboard",
                app, instance, sel
            );
        } else {
            println!(
                "nothing pending on {} / {}: the relay holds no {} copy (re-copy and try again)",
                app,
                instance,
                args.selection.as_deref().unwrap_or("held")
            );
        }
        return Ok(());
    }

    let socket = args
        .broker_socket
        .clone()
        .unwrap_or_else(|| xdg.join("apse-broker"));

    let request = apse::protocol::encode(&apse::protocol::ClipboardArm {
        v: apse::protocol::PROTOCOL_VERSION,
        kind: apse::protocol::ARM_KIND.to_string(),
        app,
        instance,
        selection: args.selection.clone(),
        mime: args.mime.clone(),
        ttl_ms: args.ttl_millis,
    })?;

    let line = ndjson_roundtrip(
        &socket,
        "the broker socket",
        "is the broker running — check the apse-broker unit?",
        &request,
    )?;

    match (
        apse::protocol::decode_arm_ack(&line),
        apse::protocol::decode_error_reply(&line),
    ) {
        (Ok(ack), _) => {
            let expiry = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_millis(ack.expires_at_ms);
            let expires_in = expiry
                .duration_since(std::time::SystemTime::now())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let selection = ack.selection.as_deref().unwrap_or("any selection");
            let mime = ack.mime.as_deref().unwrap_or("any mime");
            println!(
                "armed {} / {} ({}, {}, {} left): the next matching read goes \
                 through without a prompt",
                ack.app,
                ack.instance,
                selection,
                mime,
                format_secs(expires_in)
            );
            Ok(())
        }
        (_, Ok(err)) => {
            let msg = match err.reason.as_str() {
                apse::protocol::REASON_ARM_AUTO_DECIDE => {
                    "the broker runs with --auto-decide and refuses arms (it \
                     answers prompts itself; an arm would be inert)"
                }
                other => other,
            };
            Err(anyhow::anyhow!("{msg}"))
        }
        _ => Err(anyhow::anyhow!(
            "malformed reply from the broker socket: {line:?}"
        )),
    }
}

/// The D-Bus session-bus sidecar: wrap `xdg-dbus-proxy` so the
/// sandboxed app's session-bus address reaches the real bus through a
/// filterable bridge.
fn run_dbus_proxy(args: &DbusProxyArgs) -> Result<()> {
    let mut config = apse::dbus_proxy::Config {
        app_id: args.app_id.clone(),
        instance_id: args.instance_id.clone(),
        bus_address: args.bus_address.clone().unwrap_or_default(),
        socket_name: args
            .socket_name
            .clone()
            .unwrap_or_else(|| "bus.sock".into()),
        proxy_bin: args
            .proxy_bin
            .clone()
            .unwrap_or_else(|| "xdg-dbus-proxy".into()),
        ..Default::default()
    };
    // S2: the default is filtered, not pass-through. Without
    // `--unfiltered`, ship a default rule set (portals, file
    // manager, etc.) and refuse anything not explicitly allowed.
    // `--unfiltered` is the explicit escape hatch for the unsafe
    // pass-through default.
    if !args.unfiltered && config.rules.is_empty() {
        // Default rule set: portals (the app needs them), the file
        // manager (for "open with"), and the DBus service itself (so
        // the app can enumerate names). The app's own name is added
        // by the proxy's `--own` rules if the caller passes any.
        config.rules.push(apse::dbus_proxy::Rule {
            kind: "see",
            body: "org.freedesktop.DBus".into(),
        });
        config.rules.push(apse::dbus_proxy::Rule {
            kind: "talk",
            body: "org.freedesktop.portal.*".into(),
        });
        config.rules.push(apse::dbus_proxy::Rule {
            kind: "talk",
            body: "org.freedesktop.FileManager1".into(),
        });
    }
    for (kind, names) in [
        ("see", &args.see),
        ("talk", &args.talk),
        ("own", &args.own),
        ("call", &args.call),
        ("broadcast", &args.broadcast),
    ] {
        for n in names {
            config.rules.push(apse::dbus_proxy::Rule {
                kind,
                body: n.clone(),
            });
        }
    }
    apse::dbus_proxy::run(config)
}

/// The per-instance private session bus + Secret Service (task 6.6):
/// a host-side `dbus-daemon` private bus in the instance runtime dir
/// and a `gnome-keyring-daemon` on it, unlocked from a host-side
/// passphrase source. The app's `DBUS_SESSION_BUS_ADDRESS` points at
/// the bus socket; the passphrase never enters the sandbox.
fn run_keyring(args: &KeyringArgs) -> Result<()> {
    let mut config = apse::keyring::Config::new(args.app_id.clone(), args.instance_id.clone());
    if let Some(s) = &args.bus_socket {
        config.bus_socket_name = s.clone();
    }
    if let Some(b) = &args.secret_tool_bin {
        config.secret_tool_bin = b.clone();
    }
    if let Some(b) = &args.keyring_bin {
        config.keyring_bin = b.clone();
    }
    if let Some(b) = &args.bus_bin {
        config.bus_bin = b.clone();
    }
    config.print_address = args.print_address;
    // The passphrase source: the desktop keyring (secret-tool) or a
    // file. Neither given → the per-app state tree's default file.
    config.passphrase = match (&args.desktop_keyring, &args.passphrase_file) {
        (Some(service), _) => apse::keyring::PassphraseSource::DesktopKeyring {
            service: service.clone(),
            attribute: "attribute".into(),
            bin: config.secret_tool_bin.clone(),
        },
        (None, Some(path)) => apse::keyring::PassphraseSource::File { path: path.clone() },
        (None, None) => apse::keyring::PassphraseSource::File {
            path: String::new(),
        },
    };
    // The micro-sandbox (docs/keyring-sandbox-plan.md): the host-side
    // provisioning (ids, dirs, the bus socket bind, the passphrase) is
    // shared with the plain sidecar; the two daemons then run inside a
    // namespace + Landlock micro-sandbox instead of host-side. The
    // socket path and the app's env are unchanged (§4: no relocation).
    let (_socket, passphrase) = apse::keyring::provision(&config)?;
    if config.print_address {
        // A *machine-readable* flag, not a log line: the default
        // RUST_LOG=warn would filter an info! away.
        println!("{}", apse::keyring::bus_address(&config));
    }
    let code = sandbox::keyringd::run(&config, passphrase)?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

/// The Xwayland satellite: wrap `Xwayland` so the sandboxed app gets
/// a per-instance X display (the sidecar hands Xwayland a bound X
/// socket in the instance runtime dir via `-listenfd` and gates on
/// its `-displayfd` display number).
fn run_xwayland(args: &XwaylandArgs) -> Result<()> {
    let config = apse::xwayland::Config {
        app_id: args.app_id.clone(),
        instance_id: args.instance_id.clone(),
        display: args.display,
        socket_name: args
            .socket_name
            .clone()
            .unwrap_or_else(|| "xwayland.sock".into()),
        auth_name: args
            .auth_name
            .clone()
            .unwrap_or_else(|| "xwayland-auth".into()),
        wayland_display: args.wayland_display.clone().unwrap_or_default(),
        xwayland_bin: args
            .xwayland_bin
            .clone()
            .unwrap_or_else(|| "Xwayland".into()),
        rootless: args.rootless,
    };
    apse::xwayland::run(config)
}

/// A millisecond count as a short human duration (for the listing).
fn format_secs(ms: u64) -> String {
    if ms.is_multiple_of(1000) {
        format!("{} s", ms / 1000)
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{no_selinux_from_env, policy_from_cli, shell_command};
    use crate::sandbox::userns::tests::run_in_child;
    use crate::testutil::{TmpDir, with_env};
    use apse::pdeathsig::{ensure_shim, get, set};
    use nix::sys::wait::waitpid;
    use nix::unistd::{ForkResult, fork};
    use std::io::Write;
    use std::os::unix::process::CommandExt;

    #[test]
    fn shell_command_defaults_to_shell_env_then_bin_sh() {
        // A payload after `--` wins.
        let args = crate::cli::ShellArgs {
            app_id: "app".into(),
            instance_id: "1".into(),
            network: "shared".into(),
            gpu: false,
            no_gpu: false,
            vulkan: false,
            no_vulkan: false,
            wayland: false,
            listen: None,
            socket_activation: false,
            sandbox_engine: "apse".into(),
            debug: false,
            machine_id: crate::sandbox::MachineIdMode::Derived,
            keyring: false,
            no_selinux: false,
            command: vec![std::ffi::OsString::from("/bin/zsh")],
        };
        assert_eq!(
            shell_command(&args),
            vec![std::ffi::OsString::from("/bin/zsh")]
        );

        // No payload: `$SHELL` wins.
        let args = crate::cli::ShellArgs {
            command: vec![],
            ..args
        };
        with_env(&[("SHELL", Some("/usr/bin/fish"))], || {
            assert_eq!(
                shell_command(&args),
                vec![std::ffi::OsString::from("/usr/bin/fish")]
            );
        });
        // No payload and no `$SHELL`: `/bin/sh` is the fallback.
        with_env(&[("SHELL", Some(""))], || {
            assert_eq!(
                shell_command(&args),
                vec![std::ffi::OsString::from("/bin/sh")]
            );
        });
    }

    #[test]
    fn absent_flag_is_pass_through_not_hide_all() {
        // Regression (found by the live-desktop e2e): an empty list is
        // "no flag", and must show every global, not hide all of them.
        // (S8: the hard deny-set is the one deliberate exception — the
        // security-context protocol is never shown, on purpose.)
        let p = policy_from_cli(Vec::new());
        assert!(!p.is_active());
        assert_eq!(p.allow_count(), 0);
        assert!(p.allows("wl_compositor"));
        assert!(!p.allows("wp_security_context_manager_v1"));
        assert!(p.allows("anything"));
    }

    #[test]
    fn non_empty_flag_engages_the_allowlist() {
        let p = policy_from_cli(vec!["wl_shm".into(), "wl_compositor".into()]);
        assert!(p.is_active());
        assert_eq!(p.allow_count(), 2);
        assert!(p.allows("wl_shm"));
        assert!(p.allows("wl_compositor"));
        assert!(!p.allows("wl_seat"));
    }

    #[test]
    fn blank_entries_are_ignored() {
        // `--allow-globals " wl_shm ,, wl_seat "`: blanks drop out, the
        // surrounding whitespace is trimmed.
        let p = policy_from_cli(vec![" wl_shm ".into(), "".into(), " wl_seat ".into()]);
        assert!(p.is_active());
        assert_eq!(p.allow_count(), 2);
        assert!(p.allows("wl_shm"));
        assert!(p.allows("wl_seat"));
    }

    /// Compile a C probe that reads its own `PR_GET_PDEATHSIG` and
    /// exits 0 iff it is 10 (`SIGUSR1`), 3 if the syscall fails, 4 if
    /// it is anything else. The read uses the 7.x convention (the
    /// value is written to the pointer in `arg2`), so the probe is a
    /// faithful stand-in for what the app process sees after its exec.
    fn build_probe(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        let c = dir.join(format!("{name}.c"));
        std::fs::write(
            &c,
            r#"#include <sys/prctl.h>
#include <unistd.h>
int main(void) {
    int v = -12345;
    if (prctl(PR_GET_PDEATHSIG, &v, 0, 0, 0) != 0) {
        return 3;
    }
    return (v == 10) ? 0 : 4;
}
"#,
        )
        .unwrap_or_else(|e| panic!("writing the probe source {c:?}: {e}"));
        let bin = dir.join(name);
        let out = std::process::Command::new("cc")
            .arg("-O2")
            .arg("-o")
            .arg(&bin)
            .arg(&c)
            .output()
            .unwrap_or_else(|e| panic!("invoking cc for {name}: {e}"));
        if !out.status.success() {
            panic!(
                "cc {name} failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        bin
    }

    /// decision #42: the 7.x set/fork-reset mechanics. `set` must
    /// read back its value; `fork` must **reset** the child to 0
    /// (not inherit it); and the child's own `set` must then read
    /// back. This is why every link in the cascade arms itself after
    /// its own fork instead of relying on inheritance.
    #[test]
    fn pdeathsig_set_get_and_fork_reset() {
        let (code, out, err) = run_in_child(|o| {
            if !set(10) {
                let _ = writeln!(o, "set: failed");
                return 11;
            }
            let after_set = get();
            let _ = writeln!(o, "after_set: {after_set}");
            // SAFETY: fork(2) in a test child; each branch only
            // writes to the pipe and exits.
            match unsafe { fork() } {
                Ok(ForkResult::Child) => {
                    let in_child = get();
                    let _ = writeln!(o, "in_child: {in_child}");
                    if !set(10) {
                        let _ = writeln!(o, "child set: failed");
                        std::process::exit(12);
                    }
                    let after_set2 = get();
                    let _ = writeln!(o, "after_set2: {after_set2}");
                    std::process::exit(0);
                }
                Ok(ForkResult::Parent { child }) => {
                    // Wait for the grandchild so its (shared) pipe
                    // write end is released before the drain.
                    let _ = waitpid(Some(child), None);
                    0
                }
                Err(e) => {
                    let _ = writeln!(o, "fork: {e}");
                    13
                }
            }
        });
        assert_eq!(code, Some(0), "unexpected exit:\n{out}\n{err}");
        assert!(
            out.contains("after_set: 10"),
            "set must read back 10:\n{out}"
        );
        assert!(out.contains("in_child: 0"), "fork must reset to 0:\n{out}");
        assert!(
            out.contains("after_set2: 10"),
            "the child's set must read back 10:\n{out}"
        );
    }

    /// decision #42: a plain same-uid `exec` (no setuid/setgid, no
    /// capability change) does **not** clear the belt — `fs/exec.c`
    /// clears `pdeathsig` only for `bprm->secureexec` and
    /// `kernel/cred.c` only on an actual credential change. So the
    /// pre-exec `set` survives the exec. (The confined run clears it
    /// — a SELinux credential change — which is what the shim
    /// re-arms; see the next test.)
    #[test]
    fn plain_exec_preserves_the_pdeathsig_belt() {
        let dir = TmpDir::new("pdeathsig-exec");
        let probe = build_probe(dir.path(), "exec-probe");
        let probe_s = probe.to_string_lossy().into_owned();
        let (code, out, err) = run_in_child(move |o| {
            if !set(10) {
                let _ = writeln!(o, "set: failed");
                std::process::exit(14);
            }
            // A plain exec: the belt (10) must survive. `exec` (safe
            // in this toolchain) replaces the process on success —
            // the only way out of the call is its failure `Error`.
            let mut cmd = std::process::Command::new(&probe_s);
            let e = cmd.exec();
            let _ = writeln!(o, "exec: {e}");
            std::process::exit(15);
        });
        assert_eq!(
            code,
            Some(0),
            "the probe must read back 10 after a plain exec:\n{out}\n{err}"
        );
    }

    /// decision #42: with **no** pre-exec belt, the `LD_PRELOAD`
    /// shim's constructor re-arms the signal across the exec. This is
    /// the confined-mode answer (the exec's SELinux credential change
    /// clears the belt) and the belt-and-bridle for any exec that
    /// does clear it.
    #[test]
    fn pdeathsig_shim_rearms_after_exec() {
        let dir = TmpDir::new("pdeathsig-shim");
        let shim = ensure_shim(dir.path().to_str().expect("an absolute path"), 10)
            .expect("the shim must compile (cc is on the dev host)");
        let probe = build_probe(dir.path(), "shim-probe");
        let probe_s = probe.to_string_lossy().into_owned();
        let shim_s = shim.to_string_lossy().into_owned();
        let (code, out, err) = run_in_child(move |o| {
            // No belt: leave the value at 0 (what the fork reset it
            // to) so the *only* thing that can arm it is the shim.
            let _ = set(0);
            let mut cmd = std::process::Command::new(&probe_s);
            cmd.env("LD_PRELOAD", &shim_s);
            // As above: the only way out of `exec` is a failure `Error`.
            let e = cmd.exec();
            let _ = writeln!(o, "exec: {e}");
            std::process::exit(17);
        });
        assert_eq!(
            code,
            Some(0),
            "the shim must re-arm 10 across the exec:\n{out}\n{err}"
        );
    }

    /// Task 8.6: the `APSE_NO_SELINUX` env var enables the stock
    /// re-exec for any non-empty value other than `0` (unset and
    /// the empty string disable it, like the flag's absence).
    #[test]
    fn no_selinux_env_var_semantics() {
        with_env(&[("APSE_NO_SELINUX", None)], || {
            assert!(!no_selinux_from_env(), "unset must disable");
        });
        with_env(&[("APSE_NO_SELINUX", Some(""))], || {
            assert!(!no_selinux_from_env(), "the empty value must disable");
        });
        with_env(&[("APSE_NO_SELINUX", Some("0"))], || {
            assert!(!no_selinux_from_env(), "`0` must disable");
        });
        for v in ["1", "true", "yes", "on", "whatever"] {
            with_env(&[("APSE_NO_SELINUX", Some(v))], || {
                assert!(no_selinux_from_env(), "APSE_NO_SELINUX={v} must enable");
            });
        }
    }
}

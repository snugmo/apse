//! The clap subcommand tree (`run`, `wayland`, `broker`, `decide`,
//! `arm`, `dbus-proxy`, `xwayland`, `keyring`, `ps`) and the cross-field validation
//! clap cannot express ([`Cli::validate`]).
//!
//! The flag reference lives in `README.md` (The `apse` binary) and
//! the design rationale in `PLAN.md` (§5 and the decision log); the
//! per-struct field docs are the flag contract itself, so keep them
//! accurate and complete — and this module doc a map, not a
//! re-statement of them.

use clap::builder::TypedValueParser;
use clap::{Args, Parser, Subcommand};
use std::ffi::{OsStr, OsString};
use std::path;

use anyhow::{Result, bail};

/// apse: run commands inside a namespaced, landlock+seccomp
/// confined sandbox; tag a Wayland socket with a security context so
/// the compositor can identify sandboxed clients (and optionally
/// relay clients through the transparent proxy); run the clipboard
/// prompt broker; or list/resolve the broker's pending prompts.
#[derive(Parser, Debug)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Command {
    /// Run a command inside the apse sandbox
    Run(RunArgs),
    /// Run an interactive shell inside the instance's sandbox — a
    /// second process beside the running app, sharing its state
    /// tree, rootfs, and MCS pair (decision #68 route 2: the run
    /// pipeline with a shell payload, not `setns`-into the live
    /// process). Defaults to `$SHELL`, then `/bin/sh`
    Shell(ShellArgs),
    /// Set up a Wayland socket with an attached security context
    /// (or, with --proxy, relay sandboxed clients through the
    /// transparent proxy)
    ///
    /// See https://wayland.app/protocols/security-context-v1
    Wayland(WaylandArgs),
    /// Run the clipboard prompt broker (a host user service, outside
    /// the sandbox)
    Broker(BrokerArgs),
    /// List the broker's pending prompts, or send a decision to one
    /// of them (the oldest, or the one --prompt names) on the
    /// broker's session decision socket
    Decide(DecideArgs),
    /// (6.5.8) Pre-authorize one clipboard read (a paste) for one apse
    /// instance (--in, the default): the next matching read by that
    /// instance goes through without the broker's consent prompt
    /// (one-shot, TTL-bounded). Or (6.5.9) release the instance's
    /// held copy-out (--out): the relay forwards the set_selection it
    /// has been holding so the copy reaches the host clipboard
    Arm(ArmArgs),
    /// Bridge the session bus to the per-instance D-Bus socket (a host
    /// sidecar wrapping xdg-dbus-proxy; the app's
    /// DBUS_SESSION_BUS_ADDRESS points at the public socket)
    DbusProxy(DbusProxyArgs),
    /// Run the per-instance private session bus + Secret Service (task
    /// 6.6): a host-side `dbus-daemon` private bus in the instance
    /// runtime dir and a `gnome-keyring-daemon` on it, unlocked from a
    /// host-side passphrase source — the app's own keyring, never the
    /// desktop's, and the passphrase never enters the sandbox
    Keyring(KeyringArgs),
    /// Run a per-instance X server for sandboxed X clients (a host
    /// sidecar wrapping Xwayland; the app's DISPLAY/XAUTHORITY point
    /// at the socket and auth file in the instance runtime dir)
    Xwayland(XwaylandArgs),
    /// List the apse instances on this host (like `docker ps` /
    /// `flatpak ps`): one row per per-instance runtime dir under
    /// `$XDG_RUNTIME_DIR/apse/`, probed for liveness
    Ps(PsArgs),
}

#[derive(Args, Debug)]
pub(crate) struct PsArgs {
    /// Show stale instances (dirs whose sockets all refuse
    /// connections — leftovers of dead runs/sidecars) too. Default:
    /// running instances only.
    #[arg(long)]
    pub(crate) all: bool,
}

impl Cli {
    /// Validate the argument combinations clap cannot express:
    /// the proxy-only `wayland` flags (clap can require
    /// `--tagged-socket` *when* `--proxy` is set, but not the
    /// inverse, and neither can test a `--clipboard-policy` value),
    /// and the `allow`/`deny` decision keywords of the broker and
    /// decide subcommands.
    pub(crate) fn validate(&self) -> Result<()> {
        match &self.command {
            Command::Wayland(w) => {
                if !w.proxy && w.tagged_socket.is_some() {
                    bail!(
                        "--tagged-socket ({:?}) is only valid together with --proxy; \
                         in tag-and-park mode the --listen socket itself is the tagged one",
                        w.tagged_socket,
                    );
                }
                if !w.proxy && !w.allow_globals.is_empty() {
                    bail!(
                        "--allow-globals is only valid together with --proxy; \
                         the tag-and-park mode has no relay to filter"
                    );
                }
                if !w.proxy && w.broker_socket.is_some() {
                    bail!(
                        "--broker-socket ({:?}) is only valid together with --proxy; \
                         the broker socket is only used to ask about dropped reads, \
                         which only the relay can have",
                        w.broker_socket,
                    );
                }
                if w.notify_copy_out {
                    if !w.proxy {
                        bail!(
                            "--notify-copy-out is only valid together with --proxy; \
                             only the relay sees the app's set_selection traffic"
                        );
                    }
                    if w.broker_socket.is_none() {
                        bail!(
                            "--notify-copy-out needs --broker-socket: the copy-out \
                             notification is delivered to the host broker over that socket"
                        );
                    }
                }
                if w.copy_out_gate && !w.proxy {
                    bail!(
                        "--copy-out-gate is only valid together with --proxy; \
                         only the relay can hold the app's set_selection"
                    );
                }
                let clipboard = apse::proxy::ClipboardPolicy::parse(&w.clipboard_policy)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                // S6: the CLI default is `deny`, which tag-and-park
                // cannot honour (no relay to filter) — but rejecting
                // the *default* would make plain `apse wayland` fail
                // to parse. Any valid policy is accepted as inert in
                // this mode (the clipboard is ungated either way);
                // an invalid one is still rejected by the parse above.
                if !w.proxy && clipboard == apse::proxy::ClipboardPolicy::Deny {
                    log::warn!(
                        "--clipboard-policy deny has no effect in tag-and-park mode \
                         (there is no relay to gate); the clipboard is ungated either way"
                    );
                }
            }
            Command::Broker(b) => {
                if let Some(s) = &b.auto_decide {
                    apse::protocol::parse_decision(s).map_err(|e| anyhow::anyhow!("{e}"))?;
                }
            }
            Command::Decide(d) => {
                if let Some(s) = &d.decision {
                    apse::protocol::parse_decision(s).map_err(|e| anyhow::anyhow!("{e}"))?;
                    // S16: a decision must name its prompt. Without
                    // this, `decide --decision allow` resolves the
                    // *oldest* pending prompt — a keybinding meant
                    // for app B's prompt would approve app A's stale
                    // one (and open its 1500 ms release window). The
                    // listing path (no `--decision`) stays untargeted;
                    // the id comes from the listing.
                    if d.prompt.is_none() {
                        bail!(
                            "--decision requires --prompt <ID>: an untargeted \
                             decision would resolve the *oldest* pending prompt, \
                             which may be a different app's (S16). Run `apse \
                             decide` (no flags) to list the pending ids."
                        );
                    }
                }
            }
            Command::Arm(a) => {
                if a.arm_in && a.arm_out {
                    bail!(
                        "--in and --out are mutually exclusive: --in arms the read \
                         direction through the broker, --out releases the held \
                         copy-out directly on the target's relay"
                    );
                }
                if a.focus == (a.app_id.is_some() && a.instance_id.is_some()) {
                    bail!(
                        "exactly one of --focus or --app-id <app> --instance-id <inst> \
                         is required: --focus targets the keyboard-focused window, \
                         the explicit pair names an instance directly"
                    );
                }
                // A half pair (only one of the two) would silently
                // target nothing — reject it instead of ignoring it.
                if a.app_id.is_some() != a.instance_id.is_some() {
                    bail!(
                        "--app-id and --instance-id come as a pair: \
                         --app-id needs --instance-id and vice versa"
                    );
                }
                // `--out` releases the held copy-out directly on the
                // target's relay; --mime/--ttl-millis only mean
                // something to the broker's read-direction arm.
                if a.arm_out && (a.mime.is_some() || a.ttl_millis.is_some()) {
                    bail!(
                        "--mime and --ttl-millis are only used with --in (the \
                         broker's read-direction arm); --out releases the held \
                         copy-out directly and takes neither"
                    );
                }
                if let Some(s) = &a.selection {
                    match s.as_str() {
                        "clipboard" | "primary" => {}
                        other => bail!("--selection must be clipboard or primary (got {other:?})"),
                    }
                }
            }
            Command::Run(_) => {}
            // `shell` reuses `run`'s flags verbatim (ShellArgs
            // flattens RunArgs); the payload default ($SHELL) is
            // resolved in the dispatch, not here.
            Command::Shell(_) => {}
            Command::DbusProxy(_) => {}
            Command::Keyring(_) => {}
            Command::Xwayland(_) => {}
            Command::Ps(_) => {}
        }
        Ok(())
    }
}

#[derive(Args, Debug)]
pub(crate) struct RunArgs {
    /// Application ID: part of the instance hostname
    /// (`apse-<app>-<instance>`) and of the per-instance cgroup
    /// name (only [A-Za-z0-9._-])
    #[arg(long, default_value = "app")]
    pub(crate) app_id: String,
    /// Instance ID: part of the hostname and cgroup name
    #[arg(long, default_value = "1")]
    pub(crate) instance_id: String,
    /// Network mode: `shared` (default — the host netns; nono filters
    /// it in a later phase) or `none` (a bare netns with only
    /// loopback, brought up)
    #[arg(
        long,
        value_parser = clap::builder::PossibleValuesParser::new(["shared", "none"]),
        default_value = "shared"
    )]
    pub(crate) network: String,
    /// Force GPU access (`/dev/dri` is built in the sandbox) even if
    /// the app profile disables it
    #[arg(long, overrides_with = "no_gpu")]
    pub(crate) gpu: bool,
    /// Skip the GPU even if the app profile enables it
    #[arg(long, overrides_with = "gpu")]
    pub(crate) no_gpu: bool,
    /// Enable Vulkan rendering: wire the Vulkan loader's ICD/layer
    /// search explicitly (`VK_ICD_FILENAMES` curated from the host's
    /// `/usr/share/vulkan/icd.d`, `VK_LAYER_PATH` at the mirrored
    /// implicit-layer dir) so the app never falls back to the
    /// loader's default discovery — the app's private home is
    /// writable, and `$HOME/.config/vulkan/icd/` would let it inject
    /// its own "driver". Implies `--gpu` (a `--vulkan` run with the
    /// GPU off is a hard error). Default off (decision #56)
    #[arg(long, overrides_with = "no_vulkan")]
    pub(crate) vulkan: bool,
    /// Skip Vulkan even if the app profile enables it
    #[arg(long, overrides_with = "vulkan")]
    pub(crate) no_vulkan: bool,
    /// Create a tagged Wayland socket for the app (default name
    /// `wayland-1` in the per-instance runtime dir; the app's
    /// `WAYLAND_DISPLAY` points at it and it never sees the host's
    /// socket). Needs a running wlroots compositor providing
    /// `wp_security_context_manager_v1`
    #[arg(long)]
    pub(crate) wayland: bool,
    /// Path of the tagged Wayland socket: an absolute path as given,
    /// a relative path in the per-instance runtime dir. Implies
    /// `--wayland`
    #[arg(long, conflicts_with = "socket_activation")]
    pub(crate) listen: Option<path::PathBuf>,
    /// Adopt the tagged Wayland socket from systemd socket activation
    /// (LISTEN_FDS) instead of binding a path. Implies `--wayland`
    #[arg(long, conflicts_with = "listen")]
    pub(crate) socket_activation: bool,
    /// The value the tagged socket is tagged with
    /// (`wp_security_context_v1.set_sandbox_engine`)
    #[arg(long, default_value = "apse")]
    pub(crate) sandbox_engine: String,
    /// Allow in-sandbox debugging: let this run's process tree
    /// call `ptrace(2)` (gdb / strace). Default off — without it
    /// apse installs a second seccomp filter that rejects
    /// `ptrace` for this run only (other runs, and host-side
    /// debuggers, are unaffected). In confined mode this
    /// additionally requires the module's `apse_app_ptrace`
    /// SELinux boolean (root: `setsebool -P apse_app_ptrace on`)
    #[arg(long)]
    pub(crate) debug: bool,
    /// How the sandbox's `/etc/machine-id` is provisioned
    /// (task 8.12). `derived` (default): a per-instance id derived
    /// from the host's machine-id (the host's id never reaches the
    /// app; stable across runs of the same instance). `per-app`:
    /// one derived id per app, stable across its instances — the
    /// mode for machine-id-keyed licensing (multiple instances
    /// would otherwise read as multiple seats to the vendor).
    /// `host`: the host's real machine-id, bound through unchanged —
    /// an explicit exposure for license schemes that cross-check it
    /// against a vendor-issued token.
    #[arg(long, value_enum, default_value = "derived")]
    pub(crate) machine_id: crate::sandbox::MachineIdMode,
    /// Point the app at the instance's **private** session bus (task
    /// 6.6): `DBUS_SESSION_BUS_ADDRESS` becomes the instance's
    /// `bus-priv.sock` (bound by `apse keyring`), so the app's
    /// `org.freedesktop.secrets` is its own keyring — never the
    /// desktop's. Requires the `keyring` sidecar to be running for
    /// that instance; when the socket is absent the env is left
    /// alone. Default off.
    #[arg(long)]
    pub(crate) keyring: bool,
    /// Run this invocation outside the apse SELinux module: a
    /// one-time self re-exec to the binary's stock label
    /// (`unconfined_t`), so the whole pipeline and the app behave
    /// as if the module were not installed (no MCS narrowing, no
    /// exec-context writes). Every other confinement — the
    /// namespaces, the rebuilt rootfs, Landlock, the seccomp filter
    /// — stays, and the system's SELinux enforcement is unaffected.
    /// Also enabled by the `APSE_NO_SELINUX` env var (any non-empty
    /// value other than `0`); a no-op when the module is not active
    /// (the binary not relabeled to `apse_exec_t`)
    #[arg(long)]
    pub(crate) no_selinux: bool,
    /// Extra environment variables for the app, each as `KEY=VALUE`
    /// (repeatable). Layered on top of the profile's `[env]` — the
    /// sanctioned channel for an app's environment now that apse
    /// `env_clear`s before the exec (security review S5): a variable
    /// the launcher exported no longer reaches the app by mere
    /// inheritance, so a caller that needs to hand one over (the
    /// integration suite's probe harness, a wrapper script) names it
    /// here. An `APSE_PROFILE_ENV` environment variable of the same
    /// `KEY=VALUE`-per-line shape is honoured as well.
    #[arg(long = "env", value_name = "KEY=VALUE")]
    pub(crate) env: Vec<String>,
    /// Command and its arguments, run inside the sandbox
    /// (everything after `--`; e.g. `apse run -- /bin/sh -c 'id'`)
    #[arg(trailing_var_arg = true, required = true)]
    pub(crate) command: Vec<OsString>,
}

/// Arguments of `apse shell` (decision #68 route 2): the `run`
/// pipeline with a shell payload instead of the app's command — a
/// second process beside a running app, in the *same* sandbox
/// (namespaces, rootfs, state tree, MCS pair; task 13.5).
///
/// The flags mirror `RunArgs` minus the payload; the one difference
/// is `command`: here it is **optional** and defaults to the user's
/// shell (`$SHELL`, then `/bin/sh`), so `apse shell --app-id x` is
/// a one-liner. If the flags ever drift apart, the `shell_*` parse
/// tests (which assert the same defaults as the `run_*` ones) catch
/// it.
#[derive(Args, Debug)]
pub(crate) struct ShellArgs {
    /// Application ID: part of the instance hostname
    /// (`apse-<app>-<instance>`) and of the per-instance cgroup
    /// name (only [A-Za-z0-9._-])
    #[arg(long, default_value = "app")]
    pub(crate) app_id: String,
    /// Instance ID: part of the hostname and cgroup name
    #[arg(long, default_value = "1")]
    pub(crate) instance_id: String,
    /// Network mode: `shared` (default — the host netns; nono filters
    /// it in a later phase) or `none` (a bare netns with only
    /// loopback, brought up)
    #[arg(
        long,
        value_parser = clap::builder::PossibleValuesParser::new(["shared", "none"]),
        default_value = "shared"
    )]
    pub(crate) network: String,
    /// Force GPU access (`/dev/dri` is built in the sandbox) even if
    /// the app profile disables it
    #[arg(long, overrides_with = "no_gpu")]
    pub(crate) gpu: bool,
    /// Skip the GPU even if the app profile enables it
    #[arg(long, overrides_with = "gpu")]
    pub(crate) no_gpu: bool,
    /// Enable Vulkan rendering (implies `--gpu`; decision #56)
    #[arg(long, overrides_with = "no_vulkan")]
    pub(crate) vulkan: bool,
    /// Skip Vulkan even if the app profile enables it
    #[arg(long, overrides_with = "vulkan")]
    pub(crate) no_vulkan: bool,
    /// Create a tagged Wayland socket for the shell, like the app's
    /// (same rules as `run --wayland`)
    #[arg(long)]
    pub(crate) wayland: bool,
    /// Path of the tagged Wayland socket (same rules as `run
    /// --listen`)
    #[arg(long, conflicts_with = "socket_activation")]
    pub(crate) listen: Option<path::PathBuf>,
    /// Adopt the tagged Wayland socket from systemd socket
    /// activation (same rules as `run --socket-activation`)
    #[arg(long, conflicts_with = "listen")]
    pub(crate) socket_activation: bool,
    /// The value the tagged socket is tagged with
    /// (`wp_security_context_v1.set_sandbox_engine`)
    #[arg(long, default_value = "apse")]
    pub(crate) sandbox_engine: String,
    /// Allow in-sandbox debugging (same rules as `run --debug`)
    #[arg(long)]
    pub(crate) debug: bool,
    /// How the sandbox's `/etc/machine-id` is provisioned (same
    /// modes and default as `run --machine-id`)
    #[arg(long, value_enum, default_value = "derived")]
    pub(crate) machine_id: crate::sandbox::MachineIdMode,
    /// Point the shell at the instance's private session bus (same
    /// rules as `run --keyring`)
    #[arg(long)]
    pub(crate) keyring: bool,
    /// Run this invocation outside the apse SELinux module (same
    /// rules as `run --no-selinux`)
    #[arg(long)]
    pub(crate) no_selinux: bool,
    /// The shell (and its arguments) to run inside the sandbox.
    /// Optional: without it the shell is `$SHELL`, or `/bin/sh` when
    /// `$SHELL` is unset (everything after `--`, like `run`'s
    /// command)
    #[arg(trailing_var_arg = true)]
    pub(crate) command: Vec<OsString>,
}

impl ShellArgs {
    /// The `run`-shaped view of these arguments, so the shared
    /// pipeline ([`crate::run_sandbox`]) takes one argument type.
    /// The payload is *not* carried over — the caller resolves the
    /// shell separately ([`crate::shell_command`]).
    pub(crate) fn to_run_args(&self) -> RunArgs {
        RunArgs {
            app_id: self.app_id.clone(),
            instance_id: self.instance_id.clone(),
            network: self.network.clone(),
            gpu: self.gpu,
            no_gpu: self.no_gpu,
            vulkan: self.vulkan,
            no_vulkan: self.no_vulkan,
            wayland: self.wayland,
            listen: self.listen.clone(),
            socket_activation: self.socket_activation,
            sandbox_engine: self.sandbox_engine.clone(),
            debug: self.debug,
            machine_id: self.machine_id,
            keyring: self.keyring,
            no_selinux: self.no_selinux,
            env: Vec::new(),
            // The payload belongs to `shell_command`, not here.
            command: Vec::new(),
        }
    }
}

/// Arguments of `apse wayland` (the original single-mode CLI,
/// optionally the transparent proxy).
#[derive(Args, Debug)]
pub(crate) struct WaylandArgs {
    /// Application ID in security context (must not be empty)
    #[arg(long, env = "APSE_APP_ID", value_parser = NonEmpty::new("app-id"))]
    pub(crate) app_id: String,
    /// Instance ID in security context (must not be empty)
    #[arg(long, env = "APSE_INSTANCE_ID", value_parser = NonEmpty::new("instance-id"))]
    pub(crate) instance_id: String,
    /// Sandbox engine ID in security context (must not be empty)
    #[arg(
        long,
        env = "APSE_SANDBOX_ENGINE",
        value_parser = NonEmpty::new("sandbox-engine")
    )]
    pub(crate) sandbox_engine: String,
    /// Listen on Unix socket (required unless --socket-activation is
    /// set). In proxy mode this is the *public* socket the apps
    /// connect to; in tag-and-park it is the tagged socket itself
    #[arg(
        long,
        env = "APSE_SOCKET_PATH",
        required_unless_present = "socket_activation"
    )]
    pub(crate) listen: Option<path::PathBuf>,
    /// Receive socket via systemd socket activation (LISTEN_FDS)
    #[arg(long, conflicts_with = "listen")]
    pub(crate) socket_activation: bool,
    /// Run as a transparent Wayland proxy: every connection to the
    /// listen socket is relayed to the compositor through a
    /// security-context connection to --tagged-socket, so the
    /// compositor applies per-context policy to the sandboxed client
    #[arg(long)]
    pub(crate) proxy: bool,
    /// (Proxy mode only) path of the tagged listener: bound here,
    /// passed to the compositor, and the only socket the proxy
    /// connects to upstream. It must be unreachable from the
    /// sandboxed app — so outside its in-sandbox runtime dir, which
    /// holds the *public* socket the app is pointed at.
    #[arg(long, required_if_eq("proxy", "true"))]
    pub(crate) tagged_socket: Option<path::PathBuf>,
    /// (Proxy mode only) comma-separated list of Wayland interface
    /// names the sandboxed app may bind. When set, the proxy hides
    /// every other global from the registry and rejects a bind of any
    /// name the app was never shown (a `wl_display.error`
    /// `invalid_object`); when unset the proxy is a pass-through and
    /// shows all globals (the Phase 1 behaviour)
    #[arg(
        long,
        env = "APSE_ALLOW_GLOBALS",
        value_delimiter = ',',
        num_args = 1..,
        value_name = "INTERFACE"
    )]
    pub(crate) allow_globals: Vec<String>,
    /// (Proxy mode only) clipboard policy for the sandboxed apps:
    /// `deny` (the default, S6) relays a receive only when it reads
    /// data the app itself put on the clipboard — every other read is
    /// dropped silently (the app sees an empty clipboard; its own
    /// copy-and-paste keeps working); `allow` relays
    /// `wl_data_offer.receive` requests unchanged. In both policies a
    /// receive whose fd is not an in-memory channel (memfd/pipe/socket)
    /// is a fatal protocol error: compositors do not inspect the fd
    /// they are handed, so the check is what stops an app from
    /// directing clipboard data into a file
    #[arg(
        long,
        env = "APSE_CLIPBOARD_POLICY",
        default_value = "deny",
        value_name = "POLICY"
    )]
    pub(crate) clipboard_policy: String,
    /// (Proxy mode only) path of the prompt broker's socket: when the
    /// clipboard gate drops a foreign read, the proxy asks the broker
    /// (which prompts the user on the host); an approved read opens
    /// the gate's intent window (1500 ms, scoped to the approved read
    /// — S16b) and goes through. When the broker is missing or times
    /// out, the read is dropped anyway.
    /// Defaults to `$XDG_RUNTIME_DIR/apse-broker` (the socket the
    /// `apse broker` unit binds and `apse arm --in` defaults to), so
    /// a relay prompts by default; pass an explicit path to override
    /// (S6)
    #[arg(long, env = "APSE_BROKER_SOCKET")]
    pub(crate) broker_socket: Option<path::PathBuf>,
    /// (Proxy mode only) notify the host broker — a desktop
    /// notification — each time a sandboxed app writes to the clipboard
    /// or the primary selection (a `set_selection`). This is the
    /// copy-*out* signal: the data the app just placed is now reachable
    /// by every client on the desktop. Fire-and-forget and fail-open:
    /// a missing broker only loses the notice; the write is never
    /// blocked or altered. Requires `--broker-socket` (the notification
    /// travels over that socket); independent of `--clipboard-policy`
    /// (a write is always forwarded)
    #[arg(long, env = "APSE_NOTIFY_COPY_OUT")]
    pub(crate) notify_copy_out: bool,
    /// (Proxy mode only) the copy-out *gate* (Phase 6.5.9): instead of
    /// forwarding a sandboxed app's `set_selection` to the compositor
    /// (today's pass-through), the relay **holds** the publication —
    /// it buffers the request without forwarding it, so the data
    /// never leaves the sandbox until the user releases it. One
    /// pending write is held per selection (a new copy replaces it);
    /// it is released by `apse arm --out`, and expired (never
    /// auto-released) when the app destroys its source or a TTL
    /// (30 s) elapses. Independent of `--clipboard-policy` (that one
    /// is the read side) and of `--notify-copy-out` (the tripwire
    /// still fires on a held write); `start_drag` is out of scope and
    /// stays pass-through
    #[arg(long, env = "APSE_COPY_OUT_GATE")]
    pub(crate) copy_out_gate: bool,
}

#[derive(Args, Debug)]
pub(crate) struct BrokerArgs {
    /// Listen on Unix socket (required unless --socket-activation is
    /// set; the proxy's --broker-socket points here)
    #[arg(long, env = "APSE_SOCKET_PATH")]
    pub(crate) listen: Option<path::PathBuf>,
    /// Receive socket via systemd socket activation (LISTEN_FDS)
    #[arg(long, conflicts_with = "listen")]
    pub(crate) socket_activation: bool,
    /// Decide every request automatically without prompting — a test
    /// hook (an interactive broker never binds the decision socket)
    #[arg(long, value_name = "DECISION")]
    pub(crate) auto_decide: Option<String>,
    /// How long to wait for the user's decision, in milliseconds (a
    /// timeout is a deny)
    #[arg(
        long,
        env = "APSE_BROKER_TIMEOUT_MILLIS",
        default_value_t = 30_000,
        value_name = "MS"
    )]
    pub(crate) broker_timeout_millis: u64,
}

/// Arguments of `apse decide` (a one-shot client of the broker's
/// session decision socket).
#[derive(Args, Debug)]
pub(crate) struct DecideArgs {
    /// The decision to send: allow or deny. Without it, `decide`
    /// lists the pending prompts.
    #[arg(long, value_name = "DECISION")]
    pub(crate) decision: Option<String>,
    /// The id of the pending prompt to decide (from the listing).
    /// **Required** with `--decision` (S16): an untargeted decision
    /// would resolve the *oldest* pending prompt, which may be a
    /// different app's. Omitted: lists the pending prompts.
    #[arg(long, value_name = "ID")]
    pub(crate) prompt: Option<u32>,
}

/// Arguments of `apse arm`: (6.5.8, `--in`, the default when neither
/// direction flag is given) pre-authorize one clipboard read for one
/// apse instance — the arm is sent to the broker over its main socket;
/// the next matching `clipboard-read` from the named instance is
/// answered `allow` without a prompt (one-shot, TTL-bounded — a
/// second read falls back to the interactive prompt). (6.5.9,
/// `--out`) release the instance's held copy-out: the CLI connects to
/// the target relay's per-instance arm socket, which forwards the
/// `set_selection` the relay has been holding so the copy reaches the
/// host clipboard.
#[derive(Args, Debug)]
pub(crate) struct ArmArgs {
    /// Target the keyboard-focused window (resolved through the
    /// compositor's i3-IPC tree, by the node's pid — never its
    /// app_id, which is the app's self-reported Wayland identity).
    /// Mutually exclusive with the explicit `--app`/`--instance`
    #[arg(long)]
    pub(crate) focus: bool,
    /// Application id of the target instance (with --instance)
    #[arg(long, value_name = "APP")]
    pub(crate) app_id: Option<String>,
    /// Instance id of the target instance (with --app)
    #[arg(long, value_name = "INSTANCE")]
    pub(crate) instance_id: Option<String>,
    /// Which selection the arm covers: clipboard or primary.
    /// Omitted: the arm matches either
    #[arg(long, value_name = "SELECTION")]
    pub(crate) selection: Option<String>,
    /// Which mime type the arm covers (for example text/plain).
    /// Omitted: the arm matches any type
    #[arg(long, value_name = "TYPE")]
    pub(crate) mime: Option<String>,
    /// How long the arm stays armed, in milliseconds (default 10000;
    /// a stale arm is dropped, never consumed)
    #[arg(long, value_name = "MS")]
    pub(crate) ttl_millis: Option<u64>,
    /// Path of the broker's socket (default `$XDG_RUNTIME_DIR/apse-broker`);
    /// used by the `--in` direction only — `--out` talks directly to the
    /// target relay's per-instance arm socket
    #[arg(long, env = "APSE_BROKER_SOCKET")]
    pub(crate) broker_socket: Option<path::PathBuf>,
    /// Arm the read direction (6.5.8, via the broker): the default when
    /// neither direction flag is given
    #[arg(long = "in")]
    pub(crate) arm_in: bool,
    /// Release the held copy-out (6.5.9, direct to the target relay's
    /// per-instance arm socket)
    #[arg(long = "out")]
    pub(crate) arm_out: bool,
}

/// Arguments of `apse dbus-proxy`: a host sidecar wrapping
/// `xdg-dbus-proxy` that bridges the session bus to the per-instance
/// public D-Bus socket the sandboxed app points at.
#[derive(Args, Debug)]
pub(crate) struct DbusProxyArgs {
    /// Application id: part of the instance name (`<app>-<instance>`)
    /// that names the per-instance runtime dir holding the public
    /// socket.
    #[arg(long, default_value = "app")]
    pub(crate) app_id: String,
    /// Instance id: part of the instance name.
    #[arg(long, default_value = "1")]
    pub(crate) instance_id: String,
    /// The session bus address (upstream). Defaults to the
    /// `DBUS_SESSION_BUS_ADDRESS` environment variable.
    #[arg(long, value_name = "ADDRESS")]
    pub(crate) bus_address: Option<String>,
    /// The public socket's file name in the instance runtime dir
    /// (default `bus.sock`).
    #[arg(long, value_name = "SOCKET")]
    pub(crate) socket_name: Option<String>,
    /// See-policy rule(s): which bus names the app may *see*
    /// (repeatable).
    #[arg(long = "see", value_name = "NAME")]
    pub(crate) see: Vec<String>,
    /// Talk-policy rule(s): which bus names the app may call (repeatable).
    #[arg(long = "talk", value_name = "NAME")]
    pub(crate) talk: Vec<String>,
    /// Own-policy rule(s): which bus names the app may own (repeatable).
    #[arg(long = "own", value_name = "NAME")]
    pub(crate) own: Vec<String>,
    /// Call-rule(s): `NAME=RULE` (repeatable).
    #[arg(long = "call", value_name = "NAME=RULE")]
    pub(crate) call: Vec<String>,
    /// Broadcast-rule(s): `NAME=RULE` (repeatable).
    #[arg(long = "broadcast", value_name = "NAME=RULE")]
    pub(crate) broadcast: Vec<String>,
    /// The proxy binary (default `xdg-dbus-proxy`, on `PATH`).
    #[arg(long, value_name = "BIN")]
    pub(crate) proxy_bin: Option<String>,
    /// Disable filtering: the app talks to every host service
    /// (the unsafe default S2 warns about). With this flag, the
    /// proxy is a pure pass-through; without it, a default rule set
    /// is shipped (portals, etc.) and anything not explicitly
    /// allowed is refused.
    #[arg(long)]
    pub(crate) unfiltered: bool,
}

/// Arguments of `apse keyring`: the per-instance private session bus +
/// Secret Service (task 6.6). The sidecar owns a `dbus-daemon` private
/// bus in the instance runtime dir and a `gnome-keyring-daemon` on it;
/// the app's `DBUS_SESSION_BUS_ADDRESS` points at the bus socket, and
/// the keyring is unlocked from a host-side passphrase source (the
/// desktop keyring via `secret-tool`, or a `0600` file) — the
/// passphrase never enters the sandbox. A missing **default**
/// passphrase file is created on first run (getrandom, 32 bytes hex,
/// owner-only) — the sidecar provisions itself; an explicit
/// `--passphrase-file` that does not exist stays a hard error.
#[derive(Args, Debug)]
pub(crate) struct KeyringArgs {
    /// Application id: part of the instance name (`<app>-<instance>`)
    /// that names the per-instance runtime dir holding the bus socket.
    #[arg(long, default_value = "app")]
    pub(crate) app_id: String,
    /// Instance id: part of the instance name.
    #[arg(long, default_value = "1")]
    pub(crate) instance_id: String,
    /// The private bus socket's file name in the instance runtime dir
    /// (default `bus-priv.sock`).
    #[arg(long, value_name = "SOCKET")]
    pub(crate) bus_socket: Option<String>,
    /// Unlock the keyring from the **host desktop keyring**:
    /// `secret-tool lookup <attribute> <service>` supplies the
    /// passphrase (works when PAM auto-unlocked the login keyring).
    /// Mutually exclusive with `--passphrase-file`.
    #[arg(long, value_name = "SERVICE", conflicts_with = "passphrase_file")]
    pub(crate) desktop_keyring: Option<String>,
    /// Unlock the keyring from a `0600` **file** (default: the
    /// keyring root's `keyring-passphrase` — created on first run if
    /// absent). Mutually exclusive with `--desktop-keyring`.
    #[arg(long, value_name = "PATH", conflicts_with = "desktop_keyring")]
    pub(crate) passphrase_file: Option<String>,
    /// The `secret-tool` binary (default `secret-tool`, on `PATH`).
    #[arg(long, value_name = "BIN")]
    pub(crate) secret_tool_bin: Option<String>,
    /// The keyring daemon binary (default `gnome-keyring-daemon`, on
    /// `PATH`).
    #[arg(long, value_name = "BIN")]
    pub(crate) keyring_bin: Option<String>,
    /// The private bus broker binary (default `dbus-daemon`, on
    /// `PATH`).
    #[arg(long, value_name = "BIN")]
    pub(crate) bus_bin: Option<String>,
    /// Print the app's `DBUS_SESSION_BUS_ADDRESS` (the profile
    /// `[env]` line to add) instead of only logging it.
    #[arg(long)]
    pub(crate) print_address: bool,
}

/// Arguments of `apse xwayland`: a host sidecar wrapping
/// `Xwayland` that gives the sandboxed app a per-instance X display;
/// the app's `DISPLAY`/`XAUTHORITY` point at the instance runtime
/// dir (the in-sandbox paths).
#[derive(Args, Debug)]
pub(crate) struct XwaylandArgs {
    /// Application id: part of the instance name (`<app>-<instance>`)
    /// that names the per-instance runtime dir holding the X socket.
    #[arg(long, default_value = "app")]
    pub(crate) app_id: String,
    /// Instance id: part of the instance name.
    #[arg(long, default_value = "1")]
    pub(crate) instance_id: String,
    /// The X display number (`:N`). 1..=9999; 0 is the conventional
    /// real display (and what the compositor's own Xwayland takes on
    /// many setups), so it is refused.
    #[arg(long, default_value_t = 97)]
    pub(crate) display: u16,
    /// The X socket's file name in the instance runtime dir's
    /// `x/` subdir (default `xwayland.sock`; the subdir itself is
    /// structural — decision #47).
    #[arg(long, value_name = "SOCKET")]
    pub(crate) socket_name: Option<String>,
    /// The auth file's name in the instance runtime dir's `x/`
    /// subdir (default `xwayland-auth`; the subdir itself is
    /// structural — decision #47).
    #[arg(long, value_name = "AUTH")]
    pub(crate) auth_name: Option<String>,
    /// The host compositor's Wayland display. Defaults to the
    /// `WAYLAND_DISPLAY` environment variable.
    #[arg(long, value_name = "DISPLAY")]
    pub(crate) wayland_display: Option<String>,
    /// The Xwayland binary (default `Xwayland`, on `PATH`).
    #[arg(long, value_name = "BIN")]
    pub(crate) xwayland_bin: Option<String>,
    /// Run rootless (the default: the window integrates with the
    /// desktop). Rootless is the only mode — no flag requests a
    /// framed window.
    #[arg(long, default_value_t = true)]
    pub(crate) rootless: bool,
}

/// A value parser that rejects the empty string for the security-context
/// IDs.
///
/// Clap treats an *empty* environment variable as present-with-a-value
/// (`APSE_APP_ID=` in an environment.d file is a very common typo).
/// An empty ID would tag the socket with a context that matches no
/// compositor policy — the security labeling silently stops working
/// while the process looks healthy. Rejecting it at parse time fails
/// loudly instead.
#[derive(Clone, Copy, Debug)]
struct NonEmpty {
    field: &'static str,
}

impl NonEmpty {
    fn new(field: &'static str) -> Self {
        Self { field }
    }
}

impl TypedValueParser for NonEmpty {
    type Value = String;

    fn parse_ref(
        &self,
        _cmd: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &OsStr,
    ) -> Result<Self::Value, clap::Error> {
        let value = value.to_string_lossy();
        if value.is_empty() {
            let field = self.field;
            return Err(clap::Error::raw(
                clap::error::ErrorKind::InvalidValue,
                format!(
                    "--{field} (or its APSE_* environment variable) must not be empty: \
                     an empty ID would tag the socket with a context that matches no \
                     compositor policy, silently disabling the sandbox; set a non-empty value"
                ),
            ));
        }
        Ok(value.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{ArmArgs, BrokerArgs, Cli, Command, DecideArgs, WaylandArgs};
    use crate::testutil::{with_env, without_apse_env};
    use clap::Parser;
    use clap::error::ErrorKind;

    fn parse_wayland(argv: &[&str]) -> Result<WaylandArgs, clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        Ok(match cli.command {
            Command::Wayland(args) => args,
            _ => unreachable!("parse_wayland must only parse the wayland subcommand"),
        })
    }

    fn parse_broker(argv: &[&str]) -> Result<BrokerArgs, clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        Ok(match cli.command {
            Command::Broker(args) => args,
            _ => unreachable!("parse_broker must only parse the broker subcommand"),
        })
    }

    fn parse_decide(argv: &[&str]) -> Result<DecideArgs, clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        Ok(match cli.command {
            Command::Decide(args) => args,
            _ => unreachable!("parse_decide must only parse the decide subcommand"),
        })
    }

    fn parse_arm(argv: &[&str]) -> Result<ArmArgs, clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        Ok(match cli.command {
            Command::Arm(args) => args,
            _ => unreachable!("parse_arm must only parse the arm subcommand"),
        })
    }

    #[test]
    fn parses_explicit_arguments() {
        without_apse_env(|| {
            let args = parse_wayland(&[
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--app-id",
                "rustrover",
                "--instance-id",
                "work",
                "--sandbox-engine",
                "apse",
            ])
            .expect("explicit arguments must parse");
            assert_eq!(
                args.listen.as_deref(),
                Some(std::path::Path::new("/run/apse/wayland-1"))
            );
            assert_eq!(args.app_id, "rustrover");
            assert_eq!(args.instance_id, "work");
            assert_eq!(args.sandbox_engine, "apse");
            assert!(!args.socket_activation);
            assert!(!args.proxy);
            assert!(args.tagged_socket.is_none());
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--app-id",
                "rustrover",
                "--instance-id",
                "work",
                "--sandbox-engine",
                "apse",
            ])
            .expect("tag-and-park validates");
            cli.validate().expect("tag-and-park validates");
        });
    }

    #[test]
    fn requires_subcommand() {
        without_apse_env(|| {
            let err = Cli::try_parse_from(["apse"]).expect_err("a subcommand is required");
            // Clap answers a missing (required) subcommand by showing
            // the help; the error kind reflects that.
            assert_eq!(
                err.kind(),
                ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            );
        });
    }

    #[test]
    fn unknown_subcommand_is_rejected() {
        without_apse_env(|| {
            let err = Cli::try_parse_from(["apse", "apse"])
                .expect_err("unknown subcommands must be rejected");
            assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
        });
    }

    #[test]
    fn wayland_requires_listen_without_socket_activation() {
        without_apse_env(|| {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("--listen is required unless --socket-activation is set");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        });
    }

    #[test]
    fn wayland_requires_app_id_and_instance_id() {
        without_apse_env(|| {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("app_id/instance_id are always required (no fd-name fallback)");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
            let msg = err.to_string();
            assert!(msg.contains("--app-id"), "{msg}");
            assert!(msg.contains("--instance-id"), "{msg}");
        });
    }

    #[test]
    fn wayland_socket_activation_conflicts_with_listen() {
        without_apse_env(|| {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--socket-activation",
                "--listen",
                "/run/apse/wayland-1",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("--socket-activation and --listen must conflict");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        });
    }

    #[test]
    fn wayland_socket_activation_parsing_needs_no_listen() {
        without_apse_env(|| {
            let args = parse_wayland(&[
                "apse",
                "wayland",
                "--socket-activation",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("socket activation mode needs no --listen");
            assert!(args.socket_activation);
            assert!(args.listen.is_none());
        });
    }

    #[test]
    fn wayland_socket_activation_still_requires_explicit_ids() {
        without_apse_env(|| {
            // The IDs must come from --app-id/--instance-id or their
            // environment variables; nothing is derived from LISTEN_FDNAMES.
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--socket-activation",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("socket-activation mode still requires explicit IDs");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        });
    }

    #[test]
    fn wayland_environment_variables_fill_required_arguments() {
        with_env(
            &[
                ("APSE_APP_ID", Some("envapp")),
                ("APSE_INSTANCE_ID", Some("envinst")),
                ("APSE_SANDBOX_ENGINE", Some("envengine")),
                ("APSE_SOCKET_PATH", Some("/run/apse/wayland-1")),
            ],
            || {
                let args = parse_wayland(&["apse", "wayland"]).expect("env vars satisfy all args");
                assert_eq!(args.app_id, "envapp");
                assert_eq!(args.instance_id, "envinst");
                assert_eq!(args.sandbox_engine, "envengine");
                assert_eq!(
                    args.listen.as_deref(),
                    Some(std::path::Path::new("/run/apse/wayland-1"))
                );
            },
        );
    }

    #[test]
    fn wayland_explicit_arguments_take_precedence_over_env() {
        // The socket-activated deployment relied on exactly this: the
        // unit passes --listen on the command line while the IDs come
        // from the APSE_* environment, and the two sources may
        // disagree.
        with_env(
            &[
                ("APSE_APP_ID", Some("envapp")),
                ("APSE_INSTANCE_ID", Some("envinst")),
                ("APSE_SANDBOX_ENGINE", Some("envengine")),
                ("APSE_SOCKET_PATH", Some("/env/socket")),
            ],
            || {
                let args = parse_wayland(&[
                    "apse",
                    "wayland",
                    "--listen",
                    "/run/apse/wayland-1",
                    "--app-id",
                    "flagapp",
                ])
                .expect("flag + env mix must parse");
                // CLI wins for the flag that was given explicitly…
                assert_eq!(
                    args.listen.as_deref(),
                    Some(std::path::Path::new("/run/apse/wayland-1"))
                );
                assert_eq!(args.app_id, "flagapp");
                // …and env still fills the arguments that were not given.
                assert_eq!(args.instance_id, "envinst");
                assert_eq!(args.sandbox_engine, "envengine");
                assert!(!args.socket_activation);
            },
        );
    }

    #[test]
    fn wayland_requires_sandbox_engine() {
        without_apse_env(|| {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--app-id",
                "a",
                "--instance-id",
                "i",
            ])
            .expect_err("sandbox_engine is always required (no default)");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
            assert!(err.to_string().contains("--sandbox-engine"));
        });
    }

    #[test]
    fn wayland_listen_given_twice_is_rejected() {
        // clap models a repeated single-value flag as the argument
        // conflicting with itself (ArgAction::Set does not override
        // itself unless `args_override_self` is set): the second
        // --listen is an error, it never silently wins.
        without_apse_env(|| {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--listen",
                "/other/socket",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("--listen must not be repeatable");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        });
    }

    #[test]
    fn wayland_socket_activation_conflicts_with_socket_path_env() {
        // APSE_SOCKET_PATH in the environment counts as --listen being
        // present for clap's conflict check, so a stray env var (e.g. left
        // over from a shell) makes a `--socket-activation` run refuse to
        // start instead of silently ignoring the path.
        with_env(&[("APSE_SOCKET_PATH", Some("/run/apse/wayland-1"))], || {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--socket-activation",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("--socket-activation must conflict with an env-provided --listen");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        });
    }

    #[test]
    fn wayland_empty_env_values_are_rejected() {
        // An *empty* APSE_* variable is a value for clap, not "unset"
        // (a common environment.d typo): each ID is rejected at parse
        // time rather than tagging the socket with an empty ID that
        // matches no compositor policy and silently disables the sandbox.
        let valid: [(&str, &str); 3] = [
            ("APSE_APP_ID", "a"),
            ("APSE_INSTANCE_ID", "i"),
            ("APSE_SANDBOX_ENGINE", "apse"),
        ];
        for (target, field) in [
            ("APSE_APP_ID", "--app-id"),
            ("APSE_INSTANCE_ID", "--instance-id"),
            ("APSE_SANDBOX_ENGINE", "--sandbox-engine"),
        ] {
            let pairs: Vec<(&str, Option<&str>)> = valid
                .iter()
                .map(|(name, value)| (*name, Some(if *name == target { "" } else { *value })))
                .chain(std::iter::once((
                    "APSE_SOCKET_PATH",
                    Some("/run/apse/wayland-1"),
                )))
                .collect();
            with_env(&pairs, || {
                let err = parse_wayland(&["apse", "wayland"])
                    .expect_err("an empty APSE_* value must be rejected at parse time");
                assert_eq!(ErrorKind::InvalidValue, err.kind(), "{target}");
                let msg = err.to_string();
                assert!(msg.contains(field), "{target}: {msg}");
                assert!(msg.contains("not be empty"), "{target}: {msg}");
            });
        }
    }

    #[test]
    fn wayland_empty_flag_values_are_rejected() {
        // The same guard applies to explicit flags (`--app-id ""`).
        without_apse_env(|| {
            let fields: [(&str, &str); 3] = [
                ("--app-id", "a"),
                ("--instance-id", "i"),
                ("--sandbox-engine", "apse"),
            ];
            for (flag, _valid) in fields {
                let mut argv: Vec<&str> =
                    vec!["apse", "wayland", "--listen", "/run/apse/wayland-1"];
                for (f, v) in fields {
                    argv.push(f);
                    argv.push(if f == flag { "" } else { v });
                }
                let err = parse_wayland(&argv).expect_err("an empty flag value must be rejected");
                assert_eq!(ErrorKind::InvalidValue, err.kind(), "{flag}");
                let msg = err.to_string();
                assert!(msg.contains(flag), "{msg}");
                assert!(msg.contains("not be empty"), "{msg}");
            }
        });
    }

    #[test]
    fn run_requires_a_command() {
        without_apse_env(|| {
            let err = Cli::try_parse_from(["apse", "run"]).expect_err(
                "`run` without a command must be rejected (a trailing arg is required)",
            );
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        });
    }

    #[test]
    fn run_parses_the_command_after_dashes() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "run", "--", "/bin/sh", "-c", "id"])
                .expect("ad-hoc run with `--` must parse");
            let Command::Run(args) = cli.command else {
                unreachable!();
            };
            assert_eq!(
                args.command,
                vec![
                    std::ffi::OsString::from("/bin/sh"),
                    std::ffi::OsString::from("-c"),
                    std::ffi::OsString::from("id"),
                ]
            );
        });
    }

    #[test]
    fn run_parses_a_command_without_explicit_dashes() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "run", "/usr/bin/id", "-u"])
                .expect("ad-hoc run without `--` must parse when all trailing values");
            let Command::Run(args) = cli.command else {
                unreachable!();
            };
            assert_eq!(
                args.command,
                vec![
                    std::ffi::OsString::from("/usr/bin/id"),
                    std::ffi::OsString::from("-u"),
                ]
            );
        });
    }

    #[test]
    fn run_flags_after_the_command_are_values_not_flags() {
        without_apse_env(|| {
            // After the command starts, `--listen` belongs to the
            // command, not to apse: the command runs with it intact.
            let cli = Cli::try_parse_from(["apse", "run", "--", "/usr/bin/sleep", "--listen"])
                .expect("a flag-like token after `--` is part of the command");
            let Command::Run(args) = cli.command else {
                unreachable!();
            };
            assert_eq!(
                args.command,
                vec![
                    std::ffi::OsString::from("/usr/bin/sleep"),
                    std::ffi::OsString::from("--listen"),
                ]
            );
        });
    }

    #[test]
    fn run_defaults_for_identity_and_network() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "run", "--", "/bin/sh", "-c", "id"])
                .expect("ad-hoc run must parse with the default identity");
            let Command::Run(args) = cli.command else {
                unreachable!();
            };
            assert_eq!(args.app_id, "app");
            assert_eq!(args.instance_id, "1");
            assert_eq!(args.network, "shared");
            assert_eq!(
                args.machine_id,
                crate::sandbox::MachineIdMode::Derived,
                "the machine-id mode must default to derived"
            );
            assert!(!args.keyring, "the private-bus keyring must default to off");
        });
    }

    #[test]
    fn run_keyring_flag_parses() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "run", "--keyring", "--", "/bin/sh"])
                .expect("--keyring must parse");
            let Command::Run(args) = cli.command else {
                unreachable!();
            };
            assert!(args.keyring);
        });
    }

    #[test]
    fn run_network_rejects_unknown_modes() {
        without_apse_env(|| {
            let err = Cli::try_parse_from(["apse", "run", "--network", "veth", "--", "/bin/sh"])
                .expect_err("an unknown network mode must be rejected at parse time");
            assert_eq!(err.kind(), ErrorKind::InvalidValue);
        });
    }

    #[test]
    fn run_machine_id_mode_parses_and_rejects_unknown() {
        without_apse_env(|| {
            let cli =
                Cli::try_parse_from(["apse", "run", "--machine-id", "per-app", "--", "/bin/sh"])
                    .expect("per-app must parse");
            let Command::Run(args) = cli.command else {
                unreachable!();
            };
            assert_eq!(args.machine_id, crate::sandbox::MachineIdMode::PerApp);
            let err =
                Cli::try_parse_from(["apse", "run", "--machine-id", "random", "--", "/bin/sh"])
                    .expect_err("an unknown machine-id mode must be rejected at parse time");
            assert_eq!(err.kind(), ErrorKind::InvalidValue);
        });
    }

    #[test]
    fn run_rejects_apse_flags_before_the_command() {
        without_apse_env(|| {
            // A flag *before* the command (no `--` separator) that
            // `run` does not know must be rejected, not silently
            // routed into the command.
            let err = Cli::try_parse_from(["apse", "run", "--no-such-flag", "/bin/sh"])
                .expect_err("an unknown flag before the command must be rejected");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument);
        });
    }

    // -----------------------------------------------------------------
    // `shell` (decision #68 task 13.5): the same flags as `run` with
    // an optional payload. The tests below assert the *same*
    // defaults as the `run_*` ones — if the flag sets drift apart,
    // one of these fails.
    // -----------------------------------------------------------------

    #[test]
    fn shell_parses_with_defaults_and_no_command() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "shell"]).expect("bare shell must parse");
            cli.validate().expect("bare shell validates");
            let Command::Shell(args) = cli.command else {
                unreachable!();
            };
            // The same identity/network defaults as `run`.
            assert_eq!(args.app_id, "app");
            assert_eq!(args.instance_id, "1");
            assert_eq!(args.network, "shared");
            assert_eq!(
                args.machine_id,
                crate::sandbox::MachineIdMode::Derived,
                "the machine-id mode must default to derived"
            );
            assert!(!args.keyring);
            assert!(args.command.is_empty(), "no payload given");
            // The run-shaped view agrees on every shared field.
            let r = args.to_run_args();
            assert_eq!(r.app_id, args.app_id);
            assert_eq!(r.instance_id, args.instance_id);
            assert_eq!(r.network, args.network);
            assert_eq!(r.machine_id, args.machine_id);
            assert_eq!(r.keyring, args.keyring);
        });
    }

    #[test]
    fn shell_command_after_dashes_is_the_payload() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "shell", "--", "/bin/bash", "-l"])
                .expect("shell with a payload must parse");
            let Command::Shell(args) = cli.command else {
                unreachable!();
            };
            assert_eq!(
                args.command,
                vec![
                    std::ffi::OsString::from("/bin/bash"),
                    std::ffi::OsString::from("-l"),
                ]
            );
            // to_run_args must NOT carry the payload (the caller
            // resolves it via shell_command).
            assert!(args.to_run_args().command.is_empty());
        });
    }

    #[test]
    fn shell_flags_match_run_defaults() {
        without_apse_env(|| {
            // The flag set that `shell` mirrors must produce the same
            // parsed values as `run` for the same input (minus the
            // payload, which `shell` makes optional).
            let run = Cli::try_parse_from([
                "apse",
                "run",
                "--app-id",
                "ff",
                "--instance-id",
                "2",
                "--network",
                "none",
                "--machine-id",
                "per-app",
                "--keyring",
                "--",
                "/bin/sh",
            ])
            .expect("run parses");
            let shell = Cli::try_parse_from([
                "apse",
                "shell",
                "--app-id",
                "ff",
                "--instance-id",
                "2",
                "--network",
                "none",
                "--machine-id",
                "per-app",
                "--keyring",
            ])
            .expect("shell parses");
            let Command::Run(r) = run.command else {
                unreachable!();
            };
            let Command::Shell(s) = shell.command else {
                unreachable!();
            };
            let rt = s.to_run_args();
            assert_eq!(rt.app_id, r.app_id);
            assert_eq!(rt.instance_id, r.instance_id);
            assert_eq!(rt.network, r.network);
            assert_eq!(rt.machine_id, r.machine_id);
            assert_eq!(rt.keyring, r.keyring);
            assert_eq!(rt.gpu, r.gpu);
            assert_eq!(rt.no_gpu, r.no_gpu);
            assert_eq!(rt.vulkan, r.vulkan);
            assert_eq!(rt.no_vulkan, r.no_vulkan);
            assert_eq!(rt.wayland, r.wayland);
            assert_eq!(rt.listen, r.listen);
            assert_eq!(rt.socket_activation, r.socket_activation);
            assert_eq!(rt.sandbox_engine, r.sandbox_engine);
            assert_eq!(rt.debug, r.debug);
            assert_eq!(rt.no_selinux, r.no_selinux);
        });
    }

    #[test]
    fn shell_rejects_unknown_flags() {
        without_apse_env(|| {
            let err = Cli::try_parse_from(["apse", "shell", "--no-such-flag"])
                .expect_err("an unknown flag must be rejected");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument);
        });
    }

    // -----------------------------------------------------------------
    // Proxy mode (wayland --proxy): ported from the flat-CLI tests of
    // the clipboard branch, adapted to the subcommand structure.
    // -----------------------------------------------------------------

    #[test]
    fn wayland_proxy_requires_tagged_socket() {
        without_apse_env(|| {
            let err = parse_wayland(&[
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect_err("--proxy requires --tagged-socket");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
            assert!(err.to_string().contains("--tagged-socket"), "{err}");
        });
    }

    #[test]
    fn wayland_proxy_parses_with_tagged_socket() {
        without_apse_env(|| {
            let args = parse_wayland(&[
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/run/user/1000/apse-tagged",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("proxy mode with a tagged socket must parse");
            assert!(args.proxy);
            assert_eq!(
                args.tagged_socket.as_deref(),
                Some(std::path::Path::new("/run/user/1000/apse-tagged"))
            );
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/run/user/1000/apse-tagged",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("proxy mode validates");
            cli.validate().expect("proxy mode validates");
        });
    }

    #[test]
    fn wayland_notify_copy_out_requires_proxy_and_broker_socket() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--notify-copy-out",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("clap cannot express 'only with --proxy'; validate() catches it");
            let err = cli
                .validate()
                .expect_err("--notify-copy-out without --proxy must be rejected");
            assert!(err.to_string().contains("--proxy"), "{err}");

            // With --proxy but no --broker-socket: the notification
            // has nowhere to travel.
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/tmp/t",
                "--notify-copy-out",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("clap cannot express 'needs --broker-socket'; validate() catches it");
            let err = cli
                .validate()
                .expect_err("--notify-copy-out without --broker-socket must be rejected");
            assert!(err.to_string().contains("--broker-socket"), "{err}");

            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/tmp/t",
                "--broker-socket",
                "/tmp/broker.sock",
                "--notify-copy-out",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("notify-copy-out with --proxy and --broker-socket must parse");
            cli.validate()
                .expect("notify-copy-out with both flags validates");
        });
    }

    #[test]
    fn wayland_copy_out_gate_requires_proxy() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--copy-out-gate",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("clap cannot express 'only with --proxy'; validate() catches it");
            let err = cli
                .validate()
                .expect_err("--copy-out-gate without --proxy must be rejected");
            assert!(err.to_string().contains("--proxy"), "{err}");

            // Unlike --notify-copy-out, the gate needs no broker socket:
            // it holds the write inside the relay, the release is a
            // direct `apse arm --out` on the relay's own arm socket.
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/tmp/t",
                "--copy-out-gate",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("copy-out-gate with --proxy and no broker must parse");
            cli.validate()
                .expect("copy-out-gate without --broker-socket validates");
        });
    }

    #[test]
    fn wayland_clipboard_policy_defaults_to_deny_and_accepts_allow() {
        without_apse_env(|| {
            let base = [
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/tmp/t",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ];
            // S6: the default is the gate (deny).
            let args = parse_wayland(&base).expect("the default policy must parse");
            assert_eq!(args.clipboard_policy, "deny");
            let cli = Cli::try_parse_from(base).expect("the default policy validates");
            cli.validate().expect("the default policy validates");
            // The pass-through remains an explicit opt-out.
            let mut argv: Vec<&str> = base.to_vec();
            argv.extend(["--clipboard-policy", "allow"]);
            let args = parse_wayland(&argv).expect("an explicit allow must parse");
            assert_eq!(args.clipboard_policy, "allow");
            let cli = Cli::try_parse_from(argv).expect("an explicit allow validates");
            cli.validate().expect("an explicit allow validates");
        });
    }

    #[test]
    fn wayland_clipboard_policy_deny_is_inert_without_proxy() {
        without_apse_env(|| {
            // S6 flipped the default to `deny`, so tag-and-park must
            // not reject it (the default would otherwise fail to
            // parse) — a valid policy value is accepted as inert in
            // this mode, and an invalid one is still rejected.
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--clipboard-policy",
                "deny",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("the default policy value must parse");
            cli.validate()
                .expect("--clipboard-policy deny without --proxy is inert, not an error");

            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--clipboard-policy",
                "sometimes",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("clap cannot test a flag's value; validate() does");
            let err = cli
                .validate()
                .expect_err("an invalid policy value is rejected in any mode");
            assert!(err.to_string().contains("sometimes"), "{err}");
        });
    }

    #[test]
    fn wayland_invalid_clipboard_policy_is_rejected() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--proxy",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/tmp/t",
                "--clipboard-policy",
                "sometimes",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("the value is free text at parse time; validate() checks it");
            let err = cli
                .validate()
                .expect_err("an unknown policy value must be rejected");
            assert!(err.to_string().contains("sometimes"), "{err}");
        });
    }

    #[test]
    fn wayland_tagged_socket_without_proxy_is_rejected() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from([
                "apse",
                "wayland",
                "--listen",
                "/run/apse/wayland-1",
                "--tagged-socket",
                "/somewhere",
                "--app-id",
                "a",
                "--instance-id",
                "i",
                "--sandbox-engine",
                "apse",
            ])
            .expect("clap cannot express 'only with --proxy'; validate() catches it");
            let err = cli
                .validate()
                .expect_err("--tagged-socket without --proxy must be rejected");
            assert!(err.to_string().contains("--proxy"), "{err}");
        });
    }

    // -----------------------------------------------------------------
    // Broker and decide subcommands (ported from the flat-CLI tests).
    // -----------------------------------------------------------------

    #[test]
    fn decide_parses_without_listen() {
        // The decider is a one-shot client of the broker's decision
        // socket: it never binds one, so nothing is required at all.
        without_apse_env(|| {
            let args = parse_decide(&["apse", "decide"]).expect("decide needs no listen socket");
            assert!(args.decision.is_none());
            assert!(args.prompt.is_none());
            let cli = Cli::try_parse_from(["apse", "decide"])
                .expect("decide mode parses without a listen socket");
            cli.validate()
                .expect("decide mode validates without a listen socket");
        });
    }

    #[test]
    fn decide_decision_requires_a_valid_keyword() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "decide", "--decision", "sometimes"])
                .expect("the keyword is free text at parse time; validate() checks it");
            let err = cli
                .validate()
                .expect_err("an unknown decision keyword must be rejected");
            assert!(err.to_string().contains("sometimes"), "{err}");

            for d in ["allow", "deny"] {
                let args = parse_decide(&["apse", "decide", "--decision", d, "--prompt", "1"])
                    .expect("a valid keyword must parse");
                assert_eq!(args.decision.as_deref(), Some(d));
                let cli = Cli::try_parse_from(["apse", "decide", "--decision", d, "--prompt", "1"])
                    .expect("a valid keyword must validate");
                cli.validate().expect("a valid keyword must validate");
            }
        });
    }

    /// S16: `--decision` without `--prompt` is rejected — an
    /// untargeted decision would resolve the *oldest* pending prompt,
    /// which may be a different app's (the keybinding-meant-for-B
    /// approves-A's scenario).
    #[test]
    fn decide_decision_requires_a_prompt_id() {
        without_apse_env(|| {
            for d in ["allow", "deny"] {
                let cli = Cli::try_parse_from(["apse", "decide", "--decision", d])
                    .expect("parses at parse time; validate() enforces --prompt");
                let err = cli
                    .validate()
                    .expect_err("--decision without --prompt must be rejected");
                assert!(err.to_string().contains("--prompt"), "{err}");
            }
            // With --prompt it validates.
            let cli =
                Cli::try_parse_from(["apse", "decide", "--decision", "allow", "--prompt", "7"])
                    .expect("parses");
            cli.validate().expect("--prompt satisfies the requirement");
            // The listing path (no --decision) stays untargeted.
            let cli = Cli::try_parse_from(["apse", "decide"]).expect("parses");
            cli.validate().expect("listing needs no --prompt");
        });
    }

    #[test]
    fn decide_prompt_is_an_optional_id() {
        without_apse_env(|| {
            let args =
                parse_decide(&["apse", "decide", "--prompt", "3"]).expect("--prompt must parse");
            assert_eq!(args.prompt, Some(3));
        });
    }

    // -----------------------------------------------------------------

    #[test]
    fn arm_targets_focus_xor_explicit_pair() {
        without_apse_env(|| {
            // Neither: the target is unknown, refuse.
            let cli = Cli::try_parse_from(["apse", "arm"]).expect("parses at parse time");
            let err = cli.validate().expect_err("no target must be rejected");
            assert!(err.to_string().contains("--focus"), "{err}");

            // --app without --instance: incomplete pair.
            let cli = Cli::try_parse_from(["apse", "arm", "--app-id", "foot"]).expect("parses");
            let err = cli
                .validate()
                .expect_err("--instance is required with --app");
            assert!(err.to_string().contains("--instance"), "{err}");

            // Both: the explicit pair and the focus flag conflict.
            let cli = Cli::try_parse_from([
                "apse",
                "arm",
                "--focus",
                "--app-id",
                "foot",
                "--instance-id",
                "1",
            ])
            .expect("parses");
            let err = cli
                .validate()
                .expect_err("focus and the explicit pair conflict");
            assert!(err.to_string().contains("--focus"), "{err}");

            // Each valid on its own.
            for argv in [
                &["apse", "arm", "--focus"] as &[&str],
                &["apse", "arm", "--app-id", "foot", "--instance-id", "1"] as &[&str],
            ] {
                let cli = Cli::try_parse_from(argv).expect("a valid target parses");
                cli.validate().expect("a valid target validates");
            }
            let args = parse_arm(&["apse", "arm", "--app-id", "foot", "--instance-id", "1"])
                .expect("the explicit pair must parse");
            assert_eq!(args.app_id.as_deref(), Some("foot"));
            assert_eq!(args.instance_id.as_deref(), Some("1"));
            assert!(!args.focus);
            assert!(!args.arm_in);
            assert!(!args.arm_out);
        });
    }

    #[test]
    fn arm_out_rejects_the_read_arm_only_flags() {
        without_apse_env(|| {
            // --mime/--ttl-millis mean something to the broker's
            // read-direction arm, not to the direct --out release.
            for flag in ["--mime", "--ttl-millis"] {
                let argv = [
                    "apse",
                    "arm",
                    "--focus",
                    "--out",
                    flag,
                    if flag == "--mime" {
                        "text/plain"
                    } else {
                        "1000"
                    },
                ];
                let cli = Cli::try_parse_from(argv).expect("parses at parse time");
                let err = cli
                    .validate()
                    .expect_err("--out with a read-arm-only flag must be rejected");
                assert!(err.to_string().contains("--out"), "{err}");
            }
            // The same flags are fine with the default --in direction.
            let cli = Cli::try_parse_from([
                "apse",
                "arm",
                "--focus",
                "--mime",
                "text/plain",
                "--ttl-millis",
                "1000",
            ])
            .expect("parses");
            cli.validate().expect("valid with --in");
        });
    }

    #[test]
    fn arm_direction_in_out_are_mutually_exclusive() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from(["apse", "arm", "--focus", "--in", "--out"])
                .expect("clap cannot express the conflict; validate() catches it");
            let err = cli
                .validate()
                .expect_err("--in and --out together must be rejected");
            assert!(err.to_string().contains("--in and --out"), "{err}");

            for dir in ["--in", "--out"] {
                let args = parse_arm(&["apse", "arm", "--focus", dir])
                    .expect("a single direction must parse");
                assert_eq!(args.arm_in, dir == "--in");
                assert_eq!(args.arm_out, dir == "--out");
                let cli = Cli::try_parse_from(["apse", "arm", "--focus", dir])
                    .expect("a single direction must validate");
                cli.validate().expect("a single direction must validate");
            }

            // Neither flag: the 6.5.8 read direction is the default,
            // so an existing `apse arm --focus` keeps its behaviour.
            let args = parse_arm(&["apse", "arm", "--focus"]).expect("parses");
            assert!(!args.arm_in && !args.arm_out);
        });
    }

    #[test]
    fn arm_selection_is_clipboard_or_primary() {
        without_apse_env(|| {
            for s in ["clipboard", "primary"] {
                let args = parse_arm(&[
                    "apse",
                    "arm",
                    "--app-id",
                    "foot",
                    "--instance-id",
                    "1",
                    "--selection",
                    s,
                ])
                .expect("a valid selection must parse");
                assert_eq!(args.selection.as_deref(), Some(s));
                let cli = Cli::try_parse_from([
                    "apse",
                    "arm",
                    "--app-id",
                    "foot",
                    "--instance-id",
                    "1",
                    "--selection",
                    s,
                ])
                .expect("a valid selection must validate");
                cli.validate().expect("a valid selection must validate");
            }
            let cli = Cli::try_parse_from([
                "apse",
                "arm",
                "--app-id",
                "foot",
                "--instance-id",
                "1",
                "--selection",
                "other",
            ])
            .expect("the value is free text at parse time; validate() checks it");
            let err = cli
                .validate()
                .expect_err("an unknown selection must be rejected");
            assert!(err.to_string().contains("other"), "{err}");
        });
    }

    #[test]
    fn broker_requires_listen_without_socket_activation() {
        // --listen is optional at parse time (the runtime check in
        // run_broker is the one that fails), but the conflict with
        // --socket-activation is enforced by clap.
        without_apse_env(|| {
            let err = parse_broker(&[
                "apse",
                "broker",
                "--socket-activation",
                "--listen",
                "/run/user/1000/apse-broker.sock",
            ])
            .expect_err("--socket-activation and --listen must conflict");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        });
    }

    #[test]
    fn broker_auto_decide_requires_a_valid_keyword() {
        without_apse_env(|| {
            let cli = Cli::try_parse_from([
                "apse",
                "broker",
                "--listen",
                "/run/user/1000/apse-broker.sock",
                "--auto-decide",
                "sometimes",
            ])
            .expect("the keyword is free text at parse time; validate() checks it");
            let err = cli
                .validate()
                .expect_err("an unknown auto-decide keyword must be rejected");
            assert!(err.to_string().contains("sometimes"), "{err}");

            let args = parse_broker(&[
                "apse",
                "broker",
                "--listen",
                "/run/user/1000/apse-broker.sock",
                "--auto-decide",
                "allow",
                "--broker-timeout-millis",
                "1000",
            ])
            .expect("a valid auto-decide must parse");
            assert_eq!(args.auto_decide.as_deref(), Some("allow"));
            assert_eq!(args.broker_timeout_millis, 1000);
            let cli = Cli::try_parse_from([
                "apse",
                "broker",
                "--listen",
                "/run/user/1000/apse-broker.sock",
                "--auto-decide",
                "allow",
            ])
            .expect("a valid auto-decide must validate");
            cli.validate().expect("a valid auto-decide must validate");
        });
    }

    #[test]
    fn broker_timeout_defaults_to_thirty_seconds() {
        without_apse_env(|| {
            let args = parse_broker(&[
                "apse",
                "broker",
                "--listen",
                "/run/user/1000/apse-broker.sock",
            ])
            .expect("the default timeout must parse");
            assert_eq!(args.broker_timeout_millis, 30_000);
        });
    }
}

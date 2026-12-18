//! apse: an in-process sandbox for GUI apps on a Wayland desktop
//! (one that advertises `wp_security_context_manager_v1`), plus the
//! tagged-socket, relay, and broker that enforce per-security-context
//! policy around it.
//!
//! The binary (`src/main.rs`) is a thin CLI wrapper around the library
//! modules below (plus binary-only modules for the in-process sandbox
//! and the tagged-socket machinery that live next to `main.rs`):
//!
//! * [`proxy`] — the transparent Wayland relay (`wayland --proxy`):
//!   forwards a sandboxed app's connection to the compositor, applies
//!   the global allowlist, the clipboard/selection gate, and the copy-out
//!   notification;
//! * [`broker`] — the host-side consent broker (`broker` / `decide`):
//!   answers the relay's `clipboard-read` prompts and fires the
//!   `clipboard-write` notifications;
//! * [`mcs`] — per-instance MCS categories: each app instance runs in
//!   its own SELinux category (confined mode only; what the category
//!   actually isolates: `selinux/README.md`, PLAN.md decision #38).

pub mod broker;
pub mod dbus_proxy;
pub mod fds;
pub mod keyring;
pub mod mcs;
pub mod pdeathsig;
pub mod protocol;
pub mod proxy;
pub mod ps;
pub mod sidecar;
pub mod sockets;
pub mod xwayland;

// The shared test utilities (env locks, temp dirs, the supervision
// loops' mask/watchdog guards) — compiled into the library only for
// `cargo test` (the binary keeps its own copy in `src/main.rs`).
#[cfg(test)]
pub mod testutil;

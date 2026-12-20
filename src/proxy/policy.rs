//! The proxy's global-allowlist policy (Phase 2).
//!
//! The compositor announces every global it has as `wl_registry.global`
//! events, and a client can `bind` any global *by name* — the compositor
//! creates the object regardless of whether the client ever saw the
//! announcement. Filtering the registry events alone therefore does not
//! hide a global from a determined client that can enumerate or guess
//! names. The proxy enforces the allowlist at both edges: it drops
//! `global`/`global_remove` events for interfaces that are not
//! allowlisted (so the client never learns of them) and rejects any
//! `bind` of a name it did not show, with a `wl_display.error`
//! (`invalid_object`) that fails the client closed.
//!
//! An *inactive* policy (the default, and what Phase 1 used) allows
//! every interface: the proxy is then a pure pass-through and behaves
//! exactly as the transparent relay.
//!
//! The allowlist is a set of *interface names* (e.g. `wl_compositor`,
//! `zwp_tablet_v1`), matched against the interface field of a `global`
//! event. Version and the numeric global name are not part of the match.
//!
//! ## The hard deny-set (S8)
//!
//! On top of the allowlist, [`is_hard_denied`] checks a built-in set
//! of privileged interfaces (screen capture, data control, virtual
//! input, input method, foreign toplevels/workspace management,
//! layer-shell, session lock, shortcuts inhibit, output management,
//! DRM lease, transient seat, the security-context protocol). An
//! interface in it is never shown to a sandboxed client, whatever the
//! allowlist says: the allowlist is a single layer that rests on the
//! *compositor's* privileged-globals check, which fails open for any
//! privileged protocol the compositor adds later; the deny-set is
//! apse's own second layer. [`Policy::allows`] checks it first.

use std::collections::HashSet;
use std::fmt;

#[derive(Clone)]
pub struct Policy {
    /// `None`: allow everything (the pass-through default).
    /// `Some(set)`: only interfaces in `set` are shown to clients.
    allowlist: Option<HashSet<String>>,
}

/// The built-in hard deny-set (S8): interfaces a sandboxed client
/// must never bind, regardless of the allowlist. The categories:
/// screen/output capture, data control (the clipboard bypass), virtual
/// input injection, input method / text input (keylogging), foreign
/// toplevel / workspace management (fake lock screens, window
/// steering), layer-shell (overlay/fake-surface), session lock,
/// shortcuts inhibit, output management (mode/power/gamma — the
/// display itself), DRM lease (hardware hand-off), transient seat,
/// and the security-context protocol (a tagged client must not stamp
/// another socket — the nesting guard).
pub(crate) const HARD_DENY: &[&str] = &[
    // Capture (screen, output, window images, cursor).
    "zwlr_screencopy_manager_v1",
    "zwlr_screencopy_frame_v1",
    "ext_image_copy_capture_manager_v1",
    "ext_image_copy_capture_session_v1",
    "ext_image_copy_capture_frame_v1",
    "ext_image_copy_capture_cursor_session_v1",
    "ext_image_capture_source_v1",
    "ext_output_image_capture_source_manager_v1",
    "ext_foreign_toplevel_image_capture_source_manager_v1",
    "zwlr_export_dmabuf_manager_v1",
    "zwlr_export_dmabuf_frame_v1",
    // Data control (the clipboard bypass: read/write the selection
    // outside the wl_data_* family the receive-gate covers).
    "zwlr_data_control_manager_v1",
    "zwlr_data_control_device_v1",
    "zwlr_data_control_source_v1",
    "zwlr_data_control_offer_v1",
    "ext_data_control_manager_v1",
    "ext_data_control_device_v1",
    "ext_data_control_source_v1",
    "ext_data_control_offer_v1",
    // Virtual input injection (keystrokes/clicks the app did not
    // receive).
    "zwp_virtual_keyboard_manager_v1",
    "zwp_virtual_keyboard_v1",
    "zwlr_virtual_pointer_manager_v1",
    "zwlr_virtual_pointer_v1",
    // Input method / text input (the IME sees every key).
    "zwp_input_method_manager_v2",
    "zwp_input_method_v1",
    "zwp_input_method_v2",
    "zwp_input_method_context_v1",
    "zwp_input_method_keyboard_grab_v2",
    "zwp_input_panel_v1",
    "zwp_input_panel_surface_v1",
    "zwp_input_popup_surface_v2",
    "zwp_text_input_manager_v1",
    "zwp_text_input_manager_v3",
    "zwp_text_input_v1",
    "zwp_text_input_v3",
    // Foreign toplevel / workspace management (window steering, fake
    // lock/password screens).
    "zwlr_foreign_toplevel_manager_v1",
    "zwlr_foreign_toplevel_handle_v1",
    "ext_foreign_toplevel_list_v1",
    "ext_foreign_toplevel_handle_v1",
    "ext_workspace_manager_v1",
    "ext_workspace_group_handle_v1",
    "ext_workspace_handle_v1",
    // Layer-shell (overlay surfaces above everything).
    "zwlr_layer_shell_v1",
    "zwlr_layer_surface_v1",
    // Session lock (fake lock screens).
    "ext_session_lock_manager_v1",
    "ext_session_lock_v1",
    "ext_session_lock_surface_v1",
    // Shortcuts inhibit (the app could suppress the compositor's
    // keybindings — e.g. the arm/decide hotkeys).
    "zwp_keyboard_shortcuts_inhibit_manager_v1",
    "zwp_keyboard_shortcuts_inhibitor_v1",
    // Output management (mode/power/gamma — the display itself).
    "zwlr_output_manager_v1",
    "zwlr_output_head_v1",
    "zwlr_output_mode_v1",
    "zwlr_output_configuration_v1",
    "zwlr_output_configuration_head_v1",
    "zwlr_output_power_manager_v1",
    "zwlr_output_power_v1",
    "zwlr_gamma_control_manager_v1",
    "zwlr_gamma_control_v1",
    // DRM lease (handing a physical output to another device).
    "wp_drm_lease_device_v1",
    "wp_drm_lease_connector_v1",
    "wp_drm_lease_request_v1",
    "wp_drm_lease_v1",
    // Transient seat (a seat that is not the real one).
    "ext_transient_seat_manager_v1",
    "ext_transient_seat_v1",
    // The security-context protocol: a tagged client must never stamp
    // another socket (the nesting guard).
    "wp_security_context_manager_v1",
    "wp_security_context_v1",
];

/// Whether `iface` is in the built-in hard deny-set (S8).
pub(crate) fn is_hard_denied(iface: &str) -> bool {
    HARD_DENY.contains(&iface)
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.allowlist {
            None => f.debug_struct("Policy").field("mode", &"all").finish(),
            Some(set) => f
                .debug_struct("Policy")
                .field("mode", &"allowlist")
                .field("count", &set.len())
                .finish(),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::all()
    }
}

impl Policy {
    pub fn all() -> Self {
        Self { allowlist: None }
    }

    pub fn from_names(names: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowlist: Some(HashSet::from_iter(names)),
        }
    }

    /// Parse a comma-separated list of interface names (empty/blank
    /// entries are ignored) into a `from_names` policy.
    pub fn from_csv(csv: &str) -> Self {
        Self::from_names(
            csv.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
        )
    }

    pub fn is_active(&self) -> bool {
        self.allowlist.is_some()
    }

    /// Whether a global implementing `iface` should be shown to the
    /// client. The built-in hard deny-set (S8) is checked first: an
    /// interface in it is never shown, whatever the allowlist says —
    /// the deny-set is apse's own second layer over the compositor's
    /// privileged-globals check, which fails open for any privileged
    /// protocol the compositor adds later.
    pub fn allows(&self, iface: &str) -> bool {
        if is_hard_denied(iface) {
            return false;
        }
        match &self.allowlist {
            None => true,
            Some(set) => set.contains(iface),
        }
    }

    /// The number of allowlisted interfaces (0 for an inactive
    /// pass-through policy). For logging.
    pub fn allow_count(&self) -> usize {
        self.allowlist.as_ref().map_or(0, HashSet::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_policy_passes_everything() {
        let p = Policy::all();
        assert!(!p.is_active());
        assert!(p.allows("wl_compositor"));
        assert!(p.allows("zwp_totally_bogus_v99"));
    }

    /// S8: the built-in hard deny-set is apse's own second layer over
    /// the compositor's privileged-globals check — an interface in it
    /// is never shown, whatever the allowlist says (even an explicit
    /// `--allow-globals` listing it).
    #[test]
    fn the_hard_deny_set_overrides_every_policy() {
        let pass = Policy::all();
        // An active allowlist that names a denied interface *and* an
        // ordinary one: the denied one must stay hidden.
        let allow = Policy::from_csv("zwlr_screencopy_manager_v1, wl_compositor");
        for iface in [
            "zwlr_screencopy_manager_v1",
            "zwlr_data_control_manager_v1",
            "ext_data_control_manager_v1",
            "zwp_virtual_keyboard_manager_v1",
            "zwlr_virtual_pointer_manager_v1",
            "zwp_input_method_manager_v2",
            "zwp_input_method_v1",
            "zwlr_foreign_toplevel_manager_v1",
            "ext_foreign_toplevel_list_v1",
            "ext_workspace_manager_v1",
            "zwlr_layer_shell_v1",
            "ext_session_lock_manager_v1",
            "zwp_keyboard_shortcuts_inhibit_manager_v1",
            "zwlr_output_manager_v1",
            "zwlr_gamma_control_manager_v1",
            "wp_drm_lease_device_v1",
            "ext_transient_seat_manager_v1",
            "wp_security_context_manager_v1",
            "wp_security_context_v1",
        ] {
            assert!(
                !pass.allows(iface),
                "the pass-through must not show {iface}"
            );
            assert!(
                !allow.allows(iface),
                "an explicit allowlist must not show {iface}"
            );
        }
        // The ordinary surface is untouched.
        assert!(pass.allows("wl_compositor"));
        assert!(allow.allows("wl_compositor"));
    }

    #[test]
    fn every_deny_set_entry_is_a_known_interface() {
        // Every name in the deny-set must be an interface the relay
        // can parse (a typo'd name would silently deny nothing).
        for iface in HARD_DENY {
            assert!(
                crate::proxy::interfaces::lookup(iface).is_some(),
                "{iface} is in the deny-set but not in the interface table"
            );
        }
    }

    #[test]
    fn allowlist_filters_by_interface_name() {
        let p = Policy::from_csv("wl_compositor, wl_shm ,zwp_tablet_v1,");
        assert!(p.is_active());
        assert!(p.allows("wl_compositor"));
        assert!(p.allows("wl_shm"));
        assert!(p.allows("zwp_tablet_v1"));
        assert!(!p.allows("wp_security_context_manager_v1"));
        assert!(!p.allows("wl_data_source"));
    }

    #[test]
    fn empty_csv_is_an_empty_allowlist_not_all() {
        // An explicitly empty allowlist hides everything; it is distinct
        // from the (no-flag) pass-through default.
        let p = Policy::from_csv("");
        assert!(p.is_active());
        assert!(!p.allows("wl_compositor"));
    }

    #[test]
    fn default_is_all() {
        let p = Policy::default();
        assert!(!p.is_active());
        assert!(p.allows("anything"));
    }
}

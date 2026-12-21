//! Per-app sandbox profiles (PLAN.md §5): TOML files under
//! `~/.config/apse/apps/<app-id>.toml` describing ro/rw binds,
//! environment variables and GPU access for the in-process sandbox.
//!
//! The file is optional: [builtin] covers the known apps, and a
//! profile-less `run` (ad-hoc command) falls back to
//! [Profile::adhoc]. A malformed file is a hard error — it never
//! silently degrades the sandbox.
//!
//! Also here (decision #64): the optional **global** config file
//! (`~/.config/apse/config.toml`) and the standalone-app-dir
//! discovery tiers it configures ([Config], [resolve_app_dir]).

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use serde::Deserialize;

/// One app's sandbox profile (the data section of
/// `~/.config/apse/apps/<app-id>.toml`).
///
/// All path fields are absolute; `~` is not expanded (the kernel
/// does not expand it, and profiles are data, not shell).
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Profile {
    /// GPU access: build `/dev/dri` in the sandbox (`true`) or skip
    /// it entirely (`false`; the CLI's `--no-gpu` overrides this).
    pub gpu: bool,
    /// Vulkan support: wire the Vulkan loader's ICD/layer search
    /// explicitly (`true`) or leave it alone (`false`; the CLI's
    /// `--vulkan`/`--no-vulkan` override this). Implies `gpu` — a
    /// `--vulkan` run with the GPU off is a hard error (decision
    /// #56). Default `false`: explicit opt-in for a new surface.
    pub vulkan: bool,
    /// Size of the fresh `/tmp` in MiB (`0` = the kernel default).
    pub tmp_size_mib: u64,
    /// Read-only paths the app may read: explicit binds into the
    /// whitelist root (decision #54), e.g. the app's install dir
    /// (`/opt/<app>`, or an app extracted under `~/apps/`). Each
    /// becomes a real entry of the new root at the same absolute
    /// path. A bind under the app's home shadows the private-home
    /// bind for that subpath (the private tree stays reachable at
    /// its own path).
    pub ro_binds: Vec<String>,
    /// Extra writable binds, on top of the app's private per-app
    /// home/XDG tree (decision #43).
    pub rw_binds: Vec<String>,
    /// A **standalone app dir** (downloaded and extracted, not
    /// installed): a host directory bound read-only at the
    /// conventional in-sandbox path `/opt/apse/<app-id>` — the
    /// flatpak `/app` idea, apse-shaped. The app is then launched
    /// from that conventional path regardless of where it lives on
    /// the host, so a profile is portable (no personal paths) and
    /// the app's world has one predictable home for user-installed
    /// binaries. `None` (the default): no app dir. The bind is
    /// read-only (an app dir is the app's *code*, never its data —
    /// data lives in the private per-app tree or an explicit
    /// `rw_binds`).
    pub app_dir: Option<String>,
    /// Environment variables the app gets — the app's **whole**
    /// environment (security review S5): apse starts from a curated
    /// base (the allow-list in `sandbox::app_env` — `PATH`, the
    /// locale vars, `TERM`, `HOME`, the XDG/display vars) and layers
    /// this map on top, then `env_clear`s before the exec, so nothing
    /// the launcher exported (tokens, `SSH_AUTH_SOCK`,
    /// `KRB5CCNAME`, …) reaches the app unless it is listed here.
    pub env: BTreeMap<String, String>,
    /// Whether the curated base env is carried at all. `true` (the
    /// default): the app gets the allow-list base plus `env` and the
    /// apse-set vars (wayland, Vulkan, keyring). `false` (opt-out,
    /// security review S5): the app's env is **only** `env` plus the
    /// apse-set vars — for an app that declares every variable it
    /// needs (the profile is then the complete environment). The
    /// escape hatch for apps whose env must not even carry `PATH`
    /// from the host.
    pub inherit_env: bool,
    /// AF_UNIX socket paths the app may use, on top of the
    /// per-instance dir (the tagged wayland socket — Phase 5).
    pub unix_sockets: Vec<String>,
    /// IPC mode: `"shm"` (POSIX shared memory only; the default) or
    /// `"full"` (also semaphores).
    pub ipc: String,
    /// Signal mode: `"isolated"` (the default — the app may only
    /// signal itself and its descendants; Landlock V6) or `"all"`.
    pub signals: String,
    /// User fonts: expose the host's `~/.local/share/fonts` (and
    /// `~/.fonts`) to the app at `/run/host/user-fonts` (+
    /// `-legacy`), as a **write-immune overlay** (the app's writes
    /// are captured in the scratch upperdir and discarded — the
    /// host's fonts dir is never touched; decision #60), plus the
    /// generated `$XDG_CONFIG_HOME/fontconfig/fonts.conf` that
    /// points fontconfig at them. Default `true`: fonts are the most benign bind there
    /// is, and an app that renders text without the user's fonts
    /// looks broken. The app's fontconfig *cache* is **not**
    /// shared — it lands in the app's private `$XDG_CACHE_HOME`
    /// automatically (a shared writable cache would be a
    /// cross-boundary write: cache poisoning injects content into
    /// every host app that reads it).
    pub fonts: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            gpu: true,
            vulkan: false,
            tmp_size_mib: 2048,
            ro_binds: Vec::new(),
            rw_binds: Vec::new(),
            app_dir: None,
            env: BTreeMap::new(),
            inherit_env: true,
            unix_sockets: Vec::new(),
            ipc: "shm".to_string(),
            signals: "isolated".to_string(),
            fonts: true,
        }
    }
}

impl Profile {
    /// The profile of an ad-hoc `run` (no app profile): no GPU by
    /// default, the standard XDG rw-set.
    pub(crate) fn adhoc() -> Self {
        Self {
            gpu: false,
            vulkan: false,
            ..Self::default()
        }
    }
}

pub(crate) fn builtin(app_id: &str) -> Option<Profile> {
    let mut p = Profile::default();
    match app_id {
        "rustrover" => {
            p.ro_binds = vec!["/opt/rustrover".to_string()];
        }
        "librewolf" => {
            p.ro_binds = vec!["/usr/lib64/librewolf".to_string()];
        }
        _ => return None,
    }
    Some(p)
}

/// Load the profile for `app_id`: the TOML file under the user
/// config dir (if present — parse errors propagate), else the
/// built-in default, else `None` (ad-hoc `run` without a profile).
pub(crate) fn load(app_id: &str) -> Result<Option<Profile>> {
    let home = std::env::var("HOME").context("HOME is required to locate the profile dir")?;
    let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{home}/.config"));
    let path = format!("{base}/apse/apps/{app_id}.toml");
    if std::path::Path::new(&path).is_file() {
        let s = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        let p: Profile = toml::from_str(&s).with_context(|| format!("parsing {path}"))?;
        Ok(Some(p))
    } else {
        Ok(builtin(app_id))
    }
}

/// The optional **global** config file (`~/.config/apse/config.toml`,
/// decision #64) — distinct from the per-app profiles under
/// `apps/`. A malformed file is a hard error (the same stance as a
/// profile): discovery must never silently change shape.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    /// The standalone-app-dir discovery tiers (decision #64):
    /// directories searched, **in order**, for `<tier>/<app-id>` —
    /// the first tier that contains the app-id as a dir wins.
    /// `None` = the built-in defaults ([default_app_dir_tiers]).
    ///
    /// A leading `~` **is expanded** here — the one deliberate
    /// exception to the "absolute paths only" stance the per-app
    /// profiles keep: this is apse's own config, read by apse
    /// itself, and the user tier must stay portable across machines.
    pub app_dir_tiers: Option<Vec<String>>,
}

/// The built-in discovery tiers (decision #64), in order: the user
/// tier (`$XDG_DATA_HOME/apse/apps`, the XDG data home) first, then
/// the system tier (`/usr/local/share/apse/apps` — the FHS
/// local-admin location; the XDG Base Directory spec has no
/// system-wide data variable, so this is the honest analog). The
/// user tier is expanded against `$HOME`/`$XDG_DATA_HOME` at
/// resolution time, not baked in here.
pub(crate) fn default_app_dir_tiers() -> Vec<String> {
    vec![
        "~/.local/share/apse/apps".to_string(),
        "/usr/local/share/apse/apps".to_string(),
    ]
}

/// Load the global config (if present — parse errors propagate);
/// `None` when the file is absent.
pub(crate) fn load_config() -> Result<Option<Config>> {
    let home = std::env::var("HOME").context("HOME is required to locate the config dir")?;
    let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{home}/.config"));
    let path = format!("{base}/apse/config.toml");
    if std::path::Path::new(&path).is_file() {
        let s = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        let c: Config = toml::from_str(&s).with_context(|| format!("parsing {path}"))?;
        Ok(Some(c))
    } else {
        Ok(None)
    }
}

/// Expand a leading `~` to `$HOME` (decision #64's one exception to
/// the absolute-paths-only stance). `~` alone is `$HOME`; anything
/// else is returned unchanged (a `~user` form is not supported —
/// the config is data, not shell).
fn expand_tilde(p: &str) -> String {
    if p == "~" {
        std::env::var("HOME").unwrap_or_else(|_| "~".to_string())
    } else if let Some(rest) = p.strip_prefix("~/") {
        match std::env::var("HOME") {
            Ok(home) => format!("{home}/{rest}"),
            Err(_) => p.to_string(),
        }
    } else {
        p.to_string()
    }
}

/// Resolve the standalone app dir for `app_id` (decision #64):
///
/// 1. the profile's explicit `app_dir` wins (the escape hatch —
///    decision #63's behavior, unchanged),
/// 2. else the discovery tiers in order (`config.app_dir_tiers`, or
///    the built-in defaults): the first `<tier>/<app-id>` that is a
///    directory wins,
/// 3. else `None` (no app dir).
///
/// The `app_id` is validated with [crate::sidecar::validate_id]
/// before any path join — the dir name carries no traversal. A
/// missing *tier* dir is skipped silently; a missing *explicit*
/// `app_dir` is the caller's hard error (decision #63's stance,
/// kept in [crate::sandbox::mounts::bind_app_dir]).
pub(crate) fn resolve_app_dir(
    app_id: &str,
    profile: &Profile,
    config: &Config,
) -> Result<Option<String>> {
    apse::sidecar::validate_id(app_id, "app-id")?;
    if let Some(src) = &profile.app_dir {
        return Ok(Some(src.clone()));
    }
    let tiers = config
        .app_dir_tiers
        .clone()
        .unwrap_or_else(default_app_dir_tiers);
    for tier in tiers {
        let tier = expand_tilde(&tier);
        let cand = format!("{tier}/{app_id}");
        if std::path::Path::new(&cand).is_dir() {
            return Ok(Some(cand));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TmpDir, with_env};

    #[test]
    fn builtin_defaults_cover_the_known_apps() {
        let p = builtin("rustrover").expect("rustrover has a builtin");
        assert!(p.gpu);
        assert_eq!(p.ro_binds, vec!["/opt/rustrover".to_string()]);
        let p = builtin("librewolf").expect("librewolf has a builtin");
        assert!(p.gpu);
        assert!(!p.ro_binds.is_empty());
        assert!(builtin("no-such-app").is_none());
    }

    #[test]
    fn adhoc_is_the_same_as_default_without_gpu() {
        let a = Profile::adhoc();
        let d = Profile::default();
        assert!(!a.gpu && d.gpu);
        assert_eq!(a.tmp_size_mib, d.tmp_size_mib);
        // Fonts are default-on in both (decision #60).
        assert!(d.fonts);
        assert!(a.fonts);
    }

    #[test]
    fn the_example_profiles_parse() {
        // The shipped examples are user-facing templates: a field the
        // schema rejects (deny_unknown_fields) or a typo'd key would
        // turn the copy-paste workflow into a hard error on first use.
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/apps");
        let mut checked = 0;
        let entries = std::fs::read_dir(dir).expect("reading examples/apps");
        let mut paths: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        paths.sort();
        assert!(!paths.is_empty(), "examples/apps holds no TOML");
        for path in paths {
            let s = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
            let p: Profile =
                toml::from_str(&s).unwrap_or_else(|e| panic!("parsing {}: {e}", path.display()));
            // The examples are meant to be runnable as-is.
            assert!(p.gpu, "{} must set gpu = true", path.display());
            checked += 1;
        }
        assert!(checked >= 3, "expected the chrome/firefox/discord examples");
    }

    #[test]
    fn the_home_field_is_rejected() {
        // Decision #44: the private home is the only mode (task 8.9),
        // so the removed `home` field is a hard parse error — the
        // migration signal for a user TOML that still sets it.
        let err = toml::from_str::<Profile>("home = \"host\"").unwrap_err();
        assert!(
            err.to_string().contains("home"),
            "the error must name the unknown field: {err:?}"
        );
        let err = toml::from_str::<Profile>("home = \"private\"").unwrap_err();
        assert!(err.to_string().contains("home"));
    }

    #[test]
    fn the_mask_field_is_rejected() {
        // Decision #54: the whitelist root has no masks — a user
        // TOML that still sets the removed `mask` field is a hard
        // parse error (the migration signal, like `home`).
        let err = toml::from_str::<Profile>("mask = [\"/private\"]").unwrap_err();
        assert!(
            err.to_string().contains("mask"),
            "the error must name the unknown field: {err:?}"
        );
    }

    #[test]
    fn load_reads_the_toml_file_when_present() {
        let tmp = TmpDir::new("config");
        std::fs::create_dir_all(tmp.path().join("apse/apps")).unwrap();
        std::fs::write(
            tmp.path().join("apse/apps/demo.toml"),
            "gpu = false\ntmp_size_mib = 512\nro_binds = [\"/opt/demo\"]\n\
             rw_binds = [\"/home/demo/docs\"]\n\
             [env]\nDEMO = \"1\"\n",
        )
        .unwrap();
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                let p = load("demo")
                    .expect("a present TOML must load")
                    .expect("Some");
                assert!(!p.gpu);
                assert_eq!(p.tmp_size_mib, 512);
                assert_eq!(p.ro_binds, vec!["/opt/demo".to_string()]);
                assert_eq!(p.rw_binds, vec!["/home/demo/docs".to_string()]);
                assert_eq!(p.env.get("DEMO").map(String::as_str), Some("1"));
                // The field is optional: absent → the default (on).
                assert!(p.fonts);
            },
        );
    }

    #[test]
    fn load_falls_back_to_builtin_then_none() {
        let tmp = TmpDir::new("config-empty");
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                assert!(
                    load("rustrover").unwrap().is_some(),
                    "no file → the builtin default"
                );
                assert!(
                    load("mystery-app").unwrap().is_none(),
                    "no file and no builtin → None (ad-hoc)"
                );
            },
        );
    }

    #[test]
    fn a_malformed_toml_is_a_hard_error() {
        let tmp = TmpDir::new("config-bad");
        std::fs::create_dir_all(tmp.path().join("apse/apps")).unwrap();
        std::fs::write(tmp.path().join("apse/apps/bad.toml"), "gpu = not-a-bool\n").unwrap();
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                let e = load("bad").expect_err("a malformed TOML must not fall back");
                let msg = e.to_string();
                assert!(msg.contains("bad.toml"), "{msg}");
            },
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let tmp = TmpDir::new("config-unknown");
        std::fs::create_dir_all(tmp.path().join("apse/apps")).unwrap();
        std::fs::write(tmp.path().join("apse/apps/unk.toml"), "typos = true\n").unwrap();
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                let e = load("unk").expect_err("unknown fields must be rejected");
                // The field name lives in the inner TOML error; walk
                // the whole anyhow chain, not just the outer context.
                let chain: Vec<String> = e.chain().map(|e| e.to_string()).collect();
                assert!(chain.iter().any(|s| s.contains("typos")), "{chain:?}");
            },
        );
    }

    // ---- decision #64: the global config + the app-dir discovery ----

    #[test]
    fn the_default_tiers_are_user_then_system() {
        let t = default_app_dir_tiers();
        assert_eq!(t[0], "~/.local/share/apse/apps");
        assert_eq!(t[1], "/usr/local/share/apse/apps");
    }

    #[test]
    fn tilde_expansion_covers_bare_and_prefixed() {
        with_env(&[("HOME", Some("/home/demo"))], || {
            assert_eq!(expand_tilde("~"), "/home/demo");
            assert_eq!(expand_tilde("~/x"), "/home/demo/x");
            // A `~user` form (and anything else) is left alone —
            // the config is data, not shell.
            assert_eq!(expand_tilde("~other/x"), "~other/x");
            assert_eq!(expand_tilde("/abs/path"), "/abs/path");
        });
    }

    #[test]
    fn resolve_prefers_the_explicit_app_dir() {
        let tmp = TmpDir::new("resolve-explicit");
        let p = Profile {
            app_dir: Some("/explicit/dir".to_string()),
            ..Default::default()
        };
        let cfg = Config::default();
        with_env(&[("HOME", Some(tmp.path().to_str().unwrap()))], || {
            let r = resolve_app_dir("demo", &p, &cfg).expect("resolve");
            assert_eq!(r.as_deref(), Some("/explicit/dir"));
        });
    }

    #[test]
    fn resolve_walks_the_tiers_in_order() {
        let tmp = TmpDir::new("resolve-tiers");
        // Two tiers: the first (user) has the app, the second does not.
        let user = tmp.path().join("user");
        let sys = tmp.path().join("sys");
        std::fs::create_dir_all(user.join("demo")).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let cfg = Config {
            app_dir_tiers: Some(vec![
                user.to_str().unwrap().to_string(),
                sys.to_str().unwrap().to_string(),
            ]),
        };
        let p = Profile::default();
        let r = resolve_app_dir("demo", &p, &cfg)
            .expect("resolve")
            .expect("Some");
        assert_eq!(r, format!("{}/demo", user.display()));

        // The first tier missing the app → the second wins.
        let r = resolve_app_dir("other", &p, &cfg).expect("resolve");
        assert_eq!(r, None, "no tier has `other`");
    }

    #[test]
    fn resolve_falls_back_to_the_defaults_when_unset() {
        // No tiers configured and neither default tier has the app →
        // None (the defaults expand against $HOME, which points at an
        // empty tmp here, and /usr/local/share is not writable/testable).
        let tmp = TmpDir::new("resolve-defaults");
        let cfg = Config::default();
        let p = Profile::default();
        with_env(&[("HOME", Some(tmp.path().to_str().unwrap()))], || {
            let r = resolve_app_dir("no-such-app", &p, &cfg).expect("resolve");
            assert_eq!(r, None);
        });
    }

    #[test]
    fn resolve_rejects_a_bad_app_id() {
        let tmp = TmpDir::new("resolve-badid");
        let cfg = Config::default();
        let p = Profile::default();
        with_env(&[("HOME", Some(tmp.path().to_str().unwrap()))], || {
            let e = resolve_app_dir("../etc", &p, &cfg).expect_err("traversal must be rejected");
            assert!(e.to_string().contains("app-id"), "{e}");
        });
    }

    #[test]
    fn load_config_reads_the_file_and_rejects_malformed() {
        let tmp = TmpDir::new("cfg");
        std::fs::create_dir_all(tmp.path().join("apse")).unwrap();
        std::fs::write(
            tmp.path().join("apse/config.toml"),
            "app_dir_tiers = [\"/opt/apse-apps\"]\n",
        )
        .unwrap();
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                let c = load_config().expect("load").expect("Some");
                assert_eq!(c.app_dir_tiers, Some(vec!["/opt/apse-apps".to_string()]));
            },
        );
        // Absent file → None.
        let tmp2 = TmpDir::new("cfg-empty");
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp2.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                assert!(load_config().expect("load").is_none());
            },
        );
        // Malformed → hard error (never a silent default).
        let tmp3 = TmpDir::new("cfg-bad");
        std::fs::create_dir_all(tmp3.path().join("apse")).unwrap();
        std::fs::write(tmp3.path().join("apse/config.toml"), "app_dir_tiers = 5\n").unwrap();
        with_env(
            &[(
                "XDG_CONFIG_HOME",
                Some(tmp3.path().to_str().unwrap_or_else(|| panic!("not utf-8"))),
            )],
            || {
                assert!(
                    load_config().is_err(),
                    "a malformed config must not fall back"
                );
            },
        );
    }

    #[test]
    fn a_malformed_config_is_a_hard_error_not_a_silent_default() {
        // The stance: discovery must never silently change shape.
        let err = toml::from_str::<Config>("app_dir_tiers = 5").unwrap_err();
        assert!(err.to_string().contains("app_dir_tiers"), "{err:?}");
    }
}

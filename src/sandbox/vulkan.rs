//! Vulkan wiring for the sandbox (decision #56, task 10.1): the
//! host-side ICD/layer scan that produces the app's explicit
//! `VK_ICD_FILENAMES`/`VK_LAYER_PATH`, and the precheck that gates
//! `--vulkan`.
//!
//! Why explicit wiring and not the loader's default discovery: the
//! app's private home is *writable*, and the Vulkan loader's
//! default search includes `$HOME/.config/vulkan/icd/` — a
//! sandboxed app could drop a JSON there and have the loader load
//! its own "driver". So `--vulkan` pins the search to an apse-
//! curated list of the host's `/usr/share/vulkan/icd.d/*.json`,
//! each validated to point at a library inside the mirrored `/usr`
//! (the whitelist root carries the whole `/usr` tree — decision
//! #54 — so the loader, the JSONs and the Mesa drivers are already
//! in the sandbox; only the *configuration* was missing).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use log::debug;
use serde::Deserialize;

/// The host dir the ICD JSONs are curated from (the same path the
/// loader reads inside the sandbox — the `/usr` mirror carries it).
pub(crate) const ICD_DIR: &str = "/usr/share/vulkan/icd.d";
/// The implicit-layer dir `VK_LAYER_PATH` is pinned to (may be
/// absent on the host — that is fine, the loader tolerates a
/// missing layer dir).
pub(crate) const LAYER_DIR: &str = "/usr/share/vulkan/implicit_layer.d";

/// One ICD JSON's shape, as far as apse cares: the `library_path`
/// the loader will `dlopen` when the JSON is read. The manifest
/// nests it under an `ICD` key (the Vulkan loader's own format);
/// the rest (api_version, icd_info) is the loader's business.
#[derive(Deserialize)]
struct IcdManifest {
    #[serde(rename = "ICD")]
    icd: Icd,
}

#[derive(Deserialize)]
struct Icd {
    library_path: String,
}

/// The curated ICD list for one run: the in-sandbox paths of every
/// host ICD JSON in `dir` whose `library_path` resolves inside the
/// mirrored `/usr`, in a stable (sorted) order.
///
/// A JSON whose `library_path` points *outside* `/usr` is a hard
/// error naming the offending path — out-of-tree libraries are not
/// bound (NVIDIA's split layouts); the error tells the user exactly
/// what to look at. A JSON that cannot be read or
/// parsed is skipped with a warning (a third-party manifest apse
/// does not understand must not kill the run — the loader would
/// skip it too, but silently; apse says so).
pub(crate) fn collect_icds() -> Result<Vec<String>> {
    collect_icds_in(PathBuf::from(ICD_DIR))
}

/// The scan, dir-parameterized (the tests point it at a fixture).
fn collect_icds_in(dir: PathBuf) -> Result<Vec<String>> {
    if !dir.is_dir() {
        bail!(
            "Vulkan requested but the host has no {} — \
             install the Vulkan loader / Mesa (or pass --no-vulkan)",
            dir.display()
        );
    }
    let mut out = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    entries.sort();
    for path in entries {
        let Ok(text) = std::fs::read_to_string(&path) else {
            log::warn!("skipping unreadable ICD manifest {}", path.display());
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<IcdManifest>(&text) else {
            log::warn!("skipping unparseable ICD manifest {}", path.display());
            continue;
        };
        let lib = Path::new(&manifest.icd.library_path);
        if !inside_usr(lib, &dir) {
            bail!(
                "ICD {} points at {} which is outside /usr — \
                 --vulkan supports only libraries inside the mirrored /usr \
                 (bind or move it, or pass --no-vulkan)",
                path.display(),
                manifest.icd.library_path
            );
        }
        // The in-sandbox path: the JSON is inside the /usr mirror,
        // so its sandbox path is the same absolute string.
        out.push(path.to_string_lossy().into_owned());
    }
    if out.is_empty() {
        bail!(
            "Vulkan requested but {} holds no usable ICD manifest \
             (every JSON was skipped or unparseable) — the sandbox would \
             have no Vulkan driver",
            dir.display()
        );
    }
    Ok(out)
}

/// Whether `path` resolves inside `/usr` (canonicalized; a
/// relative `library_path` resolves against the JSON's dir `manifest_dir`,
/// as the loader does). The check is the *host* view — the mirror
/// carries the same tree, so a host-inside-`/usr` path is inside
/// the sandbox's `/usr` too.
fn inside_usr(path: &Path, manifest_dir: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        manifest_dir.join(path)
    };
    match std::fs::canonicalize(&abs) {
        Ok(canon) => canon.starts_with("/usr"),
        Err(_) => {
            // A missing library still resolves lexically: the check
            // that matters is the *path*, and a missing file fails
            // loudly at dlopen anyway. Fall back to the lexical
            // prefix (canonicalize is the honest check when it can).
            abs.starts_with("/usr")
        }
    }
}

/// The Vulkan precheck, run in the supervisor **before** the fork
/// (host-side properties, like `precheck_gpu`): the curated ICD
/// list must be non-empty (a hard error above), and at least one
/// `/dev/dri` node must be openable by the current uid — a card
/// node for the loader's enumeration, or a render node for
/// compute. The node probe is a *warning*-level check, not a hard
/// gate: a headless machine legitimately has no card nodes, and
/// render-node compute still works there. Returns the collected ICD
/// list (the caller carries it into the app's env — no second scan).
pub(crate) fn precheck_vulkan() -> Result<Vec<String>> {
    let icds = collect_icds()?;
    debug!("vulkan: {} curated ICD(s)", icds.len());
    if !any_dri_node_openable() {
        log::warn!(
            "no /dev/dri node is openable by the current uid — Vulkan \
             device enumeration will fail (the loader needs a card node; \
             render-node-only compute may still work)"
        );
    }
    Ok(icds)
}

/// Whether any `/dev/dri` node (card or render) opens rw by the
/// current uid. The ACL/label ride along with the bind, so this
/// mirrors what the app will see (decision #56's field probe).
fn any_dri_node_openable() -> bool {
    let Ok(entries) = std::fs::read_dir("/dev/dri") else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        (name.starts_with("card") || name.starts_with("renderD"))
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(e.path())
                .is_ok()
    })
}

/// The app's Vulkan environment (decision #56): the explicit ICD
/// list and the pinned layer dir. `VK_ICD_FILENAMES` *replaces*
/// the loader's discovery (the JSON list is exhaustive);
/// `VK_LAYER_PATH` pins the implicit layers to the mirrored dir.
/// The profile's `env` map layers on top (the user's override wins
/// — documented precedence, same as every other env var).
pub(crate) fn vulkan_env(icds: &[String]) -> Vec<(String, String)> {
    let mut env = vec![
        ("VK_ICD_FILENAMES".to_string(), icds.join(":")),
        ("VK_LAYER_PATH".to_string(), LAYER_DIR.to_string()),
    ];
    env.sort();
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    fn fixture(manifests: &[(&str, &str)]) -> TmpDir {
        let tmp = TmpDir::new("icd");
        std::fs::create_dir_all(tmp.path().join("icd.d")).unwrap();
        for (name, body) in manifests {
            std::fs::write(tmp.path().join("icd.d").join(name), body).unwrap();
        }
        tmp
    }

    const GOOD: &str = r#"{"file_format_version":"1.0.0","ICD":{"api_version":"1.0.3","library_path":"/usr/lib64/libvulkan_radeon.so"}}"#;

    #[test]
    fn a_good_manifest_is_curated() {
        let tmp = fixture(&[("radeon.json", GOOD), ("zlib.json", GOOD)]);
        let icds = collect_icds_in(tmp.path().join("icd.d")).unwrap();
        assert_eq!(icds.len(), 2);
        assert!(icds[0].ends_with("radeon.json"));
        assert!(icds[1].ends_with("zlib.json"));
    }

    #[test]
    fn a_relative_library_path_resolves_against_the_json_dir() {
        // The loader resolves a relative library_path against the
        // manifest's dir; a `../` escape must be caught by the
        // canonical check, not slip through.
        let tmp = fixture(&[("escape.json", r#"{"ICD":{"library_path":"../etc/passwd"}}"#)]);
        let err = collect_icds_in(tmp.path().join("icd.d")).unwrap_err();
        assert!(
            err.to_string().contains("outside /usr"),
            "the escape must be refused: {err:?}"
        );
    }

    #[test]
    fn an_out_of_tree_library_is_an_error() {
        let tmp = fixture(&[(
            "nvidia.json",
            r#"{"ICD":{"library_path":"/opt/nvidia/libvulkan_nvidia.so"}}"#,
        )]);
        let err = collect_icds_in(tmp.path().join("icd.d")).unwrap_err();
        assert!(
            err.to_string().contains("/opt/nvidia"),
            "the error must name the offending path: {err:?}"
        );
    }

    #[test]
    fn an_unparseable_manifest_is_skipped_not_fatal() {
        let tmp = fixture(&[("broken.json", "not json"), ("good.json", GOOD)]);
        let icds = collect_icds_in(tmp.path().join("icd.d")).unwrap();
        assert_eq!(icds.len(), 1, "only the good manifest survives");
        assert!(icds[0].ends_with("good.json"));
    }

    #[test]
    fn an_empty_dir_is_an_error() {
        let tmp = fixture(&[]);
        let err = collect_icds_in(tmp.path().join("icd.d")).unwrap_err();
        assert!(
            err.to_string().contains("no usable ICD"),
            "the error must say the dir holds nothing usable: {err:?}"
        );
    }

    #[test]
    fn a_missing_dir_is_an_error() {
        let tmp = TmpDir::new("icd");
        let err = collect_icds_in(tmp.path().join("nope")).unwrap_err();
        assert!(
            err.to_string().contains("no /"),
            "the error must name the missing dir: {err:?}"
        );
    }

    #[test]
    fn the_env_is_pinned_and_sorted() {
        let icds = vec!["/usr/share/vulkan/icd.d/a.json".to_string()];
        let env = vulkan_env(&icds);
        let map: std::collections::BTreeMap<_, _> = env.into_iter().collect();
        assert_eq!(
            map.get("VK_ICD_FILENAMES").map(|s| s.as_str()),
            Some("/usr/share/vulkan/icd.d/a.json")
        );
        assert_eq!(
            map.get("VK_LAYER_PATH").map(|s| s.as_str()),
            Some(LAYER_DIR)
        );
    }

    #[test]
    fn the_join_is_colon_separated() {
        let icds = vec![
            "/usr/share/vulkan/icd.d/a.json".to_string(),
            "/usr/share/vulkan/icd.d/b.json".to_string(),
        ];
        let env = vulkan_env(&icds);
        let map: std::collections::BTreeMap<_, _> = env.into_iter().collect();
        assert_eq!(
            map.get("VK_ICD_FILENAMES").map(|s| s.as_str()),
            Some("/usr/share/vulkan/icd.d/a.json:/usr/share/vulkan/icd.d/b.json")
        );
    }
}

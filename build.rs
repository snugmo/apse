//! Build-time compilation of the `pdeathsig` restore shim
//! (decision #69).
//!
//! The shim is a five-line C source compiled to a tiny `LD_PRELOAD`
//! `.so` whose ELF constructor calls `prctl(PR_SET_PDEATHSIG, sig)`,
//! re-arming the parent-death signal inside the post-exec process
//! image (the kernel clears it on any SID-changing exec — every
//! confined exec is one). It is compiled **here**, at apse's build
//! time, and the bytes are embedded with `include_bytes!` by
//! `src/pdeathsig.rs` — so a run never invokes a compiler, and a
//! host without one (a stock Fedora Sway Atomic desktop) still gets
//! the post-exec belt.
//!
//! One `.so` per signal (SIGUSR1 for the run pipeline, SIGTERM for
//! the xwayland satellite): the two consumers want different signals,
//! and a single both-signals shim would arm the wrong one for each.
//!
//! The artifacts land in `OUT_DIR` as `shim-<sig>.so`. If the build
//! host has no C compiler, the build **succeeds** with empty stub
//! files and `src/pdeathsig.rs` degrades to the pre-exec belt alone
//! (the documented fallback — an app's launch must never depend on
//! the shim existing).

use std::path::Path;
use std::process::Command;

/// The signal numbers the shim is built for (must match the
/// constants `src/pdeathsig.rs` passes to `ensure_shim`).
const SIGNALS: [i32; 2] = [10, 15]; // SIGUSR1, SIGTERM

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=shim/pdeathsig-restore.c");

    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let src = Path::new("shim/pdeathsig-restore.c");
    let src_text = match std::fs::read_to_string(src) {
        Ok(t) => t,
        Err(e) => {
            // The source is part of the repo; a missing one is a
            // build-host error, but degrade rather than fail the
            // whole build (the belt is optional by design).
            eprintln!(
                "cargo:warning=the pdeathsig shim source {} is missing: {e}",
                src.display()
            );
            for sig in SIGNALS {
                let _ = std::fs::write(out.join(format!("shim-{sig}.so")), []);
            }
            return;
        }
    };

    for sig in SIGNALS {
        let so = out.join(format!("shim-{sig}.so"));
        // The source is a template: `@SIGNAL@` is the only
        // substitution (the signal number is the one build-time
        // constant — decision #69's portability note).
        let rendered = src_text.replace("@SIGNAL@", &sig.to_string());
        let tmp = std::env::temp_dir().join(format!("apse-shim-{sig}-{}.c", std::process::id()));
        if let Err(e) = std::fs::write(&tmp, &rendered) {
            eprintln!(
                "cargo:warning=writing the shim source {}: {e}",
                tmp.display()
            );
            let _ = std::fs::write(&so, []);
            continue;
        }
        match compile(&tmp, &so) {
            Ok(()) => println!("cargo:warning=built the pdeathsig shim for signal {sig}"),
            Err(e) => {
                // No compiler (or a failed compile): an empty stub so
                // `include_bytes!` still resolves; the runtime
                // degrades to the pre-exec belt alone.
                eprintln!(
                    "cargo:warning=the pdeathsig shim for signal {sig} was NOT built ({e}); \
                     runs degrade to the pre-exec belt alone"
                );
                let _ = std::fs::write(&so, []);
            }
        }
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Compile `src` into the shared object `so`. Uses the C compiler
/// `cc` finds on `PATH` (the same probe the `cc` crate performs); a
/// missing compiler is an `Err`, which the caller degrades on.
fn compile(src: &Path, so: &Path) -> Result<(), String> {
    let status = Command::new("cc")
        .arg("-shared")
        .arg("-fPIC")
        .arg("-O2")
        .arg("-o")
        .arg(so)
        .arg(src)
        .status()
        .map_err(|e| format!("invoking cc: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("cc exited with {status}"))
    }
}

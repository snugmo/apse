/* The pdeathsig restore shim (decision #69).
 *
 * A five-line C source compiled to a tiny `LD_PRELOAD` `.so` at
 * apse's *build* time (see `build.rs`); the bytes are embedded and
 * written into `$XDG_RUNTIME_DIR/apse/` at run time, never reused.
 *
 * Its only job: re-arm the parent-death signal inside the post-exec
 * process image. The kernel unconditionally clears `PR_SET_PDEATHSIG`
 * on any SID-changing exec (`selinux_bprm_committing_creds`), and
 * every confined exec (`apse_t` -> `apse_app_t` / `xserver_t`) is
 * one, so the belt armed pre-exec is wiped by the very exec that
 * starts the app or X server. There is no syscall to set another
 * process's pdeathsig, so the re-arm must run in the new image; the
 * dynamic loader runs a preloaded library's ELF constructors
 * (`.init_array`) before `main`, which is exactly that hook.
 *
 * `@SIGNAL@` is the one build-time substitution (the signal number —
 * SIGUSR1 for the run pipeline, SIGTERM for the xwayland satellite).
 * Nothing else is system-specific: the `.so` is a glibc-dynamic PIE
 * with a single `.init_array` entry and one imported symbol
 * (`prctl`, a raw syscall wrapper, uapi-stable since 2.4), so it
 * loads on any glibc host regardless of distro or release
 * (decision #69's portability note).
 */
#define _GNU_SOURCE
#include <signal.h>
#include <sys/prctl.h>

__attribute__((constructor)) static void apse_restore_pdeathsig(void) {
    prctl(PR_SET_PDEATHSIG, @SIGNAL@);
}
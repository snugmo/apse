# Keyring UX proposals (task 6.6 follow-ups)

Written 2026-12-17 after the enforcing-mode zero-AVC verification of the
keyring micro-sandbox (`4f20dc4`), in the context of running a real app
that needs a Secret Service — **Buzz** — through `apse run --keyring`.
This is a proposal doc, not a plan: the items below are *not* committed
work. If one gets picked up, promote it into PLAN.md (a 6.6 extension
item or a new phase) and delete it here.

## The current UX, honestly

```sh
terminal 1:  apse keyring --app-id buzz --instance-id 1 &   # must be up first
terminal 2:  apse run --keyring --app-id buzz --instance-id 1 -- buzz
```

Failure modes that make this rough:

1. **Two-command dance with an ordering dependency.** If the app starts
   before the sidecar binds the socket, `run --keyring` silently leaves
   `DBUS_SESSION_BUS_ADDRESS` alone (the deliberate absent-socket
   fallback in `sandbox/mod.rs`) and the app falls back to "no Secret
   Service" — or whatever the profile gave it. Buzz then misbehaves
   with no explanation from apse.
2. **First-run passphrase friction.** The 0600 passphrase file is
   auto-created on first run (`<keyring-root>/keyring-passphrase`), but
   the user doesn't know it exists or that its contents unlock the
   keyring. Losing it on a fresh tree = silently empty keyring (the old
   tree becomes unreachable data, by design — the tree is per-app and
   not migrated).
3. **Lifecycle mismatch.** The sidecar lives forever until killed, but
   the app run is ephemeral. No automatic pairing, no visibility — an
   orphaned sidecar is invisible to the user (and mostly to `apse ps`,
   which lists per-instance runtime dirs, not the `keyringd-*` scratch
   dirs).

## The proposals

Roughly in order of value/effort.

### 1. Auto-start the keyring sidecar from `run --keyring` (biggest win)

When `--keyring` is set and the instance's `bus-priv.sock` does not
exist (decision #40's liveness probe: accepted → live, `ECONNREFUSED` →
stale), `run` forks the keyring sidecar itself and reaps it on app
exit.

- The micro-sandbox machinery is already in-process (`src/sandbox/keyringd.rs`)
  and the `run` pipeline already owns sidecar-shaped children
  (`dbus-proxy`/`xwayland` precedents) — follow that pattern rather
  than inventing a new one.
- Teardown rides the existing cascade: the `AppKillGuard`/pdeathsig
  shape (decision #42) — SIGKILL of `run` must not orphan the daemons.
- One command: `apse run --keyring -- buzz`.
- Reuse rule: if a sidecar is already live for the instance, leave it
  alone (the probe already distinguishes live from stale). That keeps
  the two-process mode working as a long-lived cache across multiple
  runs.
- Escape hatch: a `--no-keyring-auto` flag (or equivalent) for users who
  want the sidecar's lifecycle fully under their own control.

### 2. Profile-level `keyring = true`

One line in the app's TOML profile (`src/profile/`). Buzz then gets its
keyring by name — no flag memorization, and the README story becomes
"run Buzz in apse" instead of a flag tutorial. The profile system
already gates env/binds/sockets; a `keyring` boolean fits naturally and
`--keyring`/`--no-keyring` on the CLI can override it (the same
shape as `gpu`/`vulkan` + `--no-gpu`/`--no-vulkan`).

### 3. Fail loud instead of silent fallback

Today `--keyring` with no sidecar → env untouched, app fails
mysteriously. At minimum: a `warn!` when `--keyring` is set but the
socket is not live at exec time (with item 1 this mostly disappears —
but the probe's outcome should always be logged: `keyring: sidecar
started` / `keyring: reusing live sidecar` / `keyring: FAILED`).

### 4. Passphrase UX (polish)

Keep the auto-created file; improve how it's surfaced:

- `--desktop-keyring <SERVICE>` already exists — document and surface
  it as the recommended path on a desktop where PAM unlocked the login
  keyring (zero user input; the passphrase never touches disk in that
  mode).
- A one-time clear note on file creation: "created `<path>`; its
  contents unlock your app keyring; back it up or it is gone with the
  tree."
- Out of scope: a `secret-service`-style unlock prompt. The
  file + desktop-keyring pair is the right scope.

### 5. Visibility: `apse ps` + keyring sidecars

`apse ps` (decision #58) lists per-instance runtime dirs; the
`keyringd-*` scratch dirs and their liveness are not in that table.
Add a keyring role/row (live sidecar per instance, killable) so
orphaned sidecars are discoverable — cheap, and pairs with item 1's
auto-start to answer "why is my daemon still running?".

### 6. The bridge half (PLAN.md 6.6 item 6) — stay deferred

The bridge (app-visible host bus surface) changes the security
posture and is not a UX blocker: Buzz talks to its *own* keyring fine
over the private bus. Leave deferred until a concrete use case forces
it.

## Recommendation

Implement **1 + 2 + 3** as one change: profile flag + auto-start-with-
reuse + loud logging. That collapses the Buzz workflow to a single
command with no ordering hazard, and the sidecar lifecycle stops being
the user's problem. **5** is a natural small follow-up; **4** is
docs/polish only. **6** stays parked.

## Related reading

- `docs/keyring-sandbox-plan.md` — the micro-sandbox design (§3 the
  two-domain split, §4 the revised dir-bind decision) and the
  zero-AVC verification record.
- `README.md` §9 (`keyring` subcommand) and the `run --keyring`
  description — the current contract these proposals would change.
- PLAN.md task 6.6 — "Still open" items; item 6 is the deferred bridge.

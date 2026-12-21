# Example app profiles

A starter set of `~/.config/apse/apps/<app-id>.toml` profiles for the
apps people actually run. Each entry: what the app needs, the profile,
and the run command (including any sidecars). Profiles are **examples** —
paths assume the common install layouts (rpm-ostree/Fedora `/opt` or
`/usr/lib64`, flatpak-extracted, or `~/.local`); adjust to the local
install before copying. The format reference is README.md's
"Adding an app" section; every field here is the real
`src/profile/mod.rs` `Profile` (unknown fields are a hard parse error).

Conventions used throughout:

- `gpu = true` + `vulkan = true` for anything that renders (browsers,
  editors, Electron apps); both off only for headless/CLI tools.
- `fonts = true` (the default) everywhere — a text app without the
  user's fonts looks broken (decision #60).
- The app's **home/state/config/cache are the private per-app tree**
  automatically (decisions #43/#44) — profiles never bind them.
  `rw_binds` is only for *extra* writable paths (e.g. a project dir
  an editor must reach).
- `--wayland` on the run command is what gives the app the tagged
  socket; profiles don't carry it (it's per-run, and the relay/
  clipboard policies live on the `apse wayland --proxy` side).
- The app's **environment is its whole environment** (security review
  S5): apse no longer hands the app the launcher's exported variables
  — it builds a curated allow-list base (PATH, the locale vars, TERM,
  HOME, the XDG/display set), layers the profile's `[env]` on top, and
  adds its own (XDG_RUNTIME_DIR, WAYLAND_DISPLAY, …). A variable the
  app needs that the allow-list does not carry — an agent socket, a
  token — is listed **by name** in `[env]` (or handed over per-run with
  `--env KEY=VALUE`). `inherit_env = false` drops the base entirely
  for an app that declares everything it needs.

---

## Web browser — Firefox

Install: `/usr/lib64/firefox` (Fedora rpm). Browsers want the full
GPU stack (WebRender) and a big `/tmp` for the shader/profiler cache.
Firefox's own content sandbox (namespace-based) works inside apse's —
no `--no-sandbox` needed (unlike Chromium/Electron, below).

```toml
# ~/.config/apse/apps/firefox.toml
gpu = true
vulkan = true
tmp_size_mib = 4096
ro_binds = ["/usr/lib64/firefox"]
```

```sh
apse run --app-id firefox --instance-id 1 --wayland -- \
  /usr/lib64/firefox/firefox
```

Notes:

- The private home means **a fresh profile every instance** unless you
  bind one: for a persistent browser profile add
  `rw_binds = ["/home/you/.mozilla"]` (paths are absolute — `~` is
  not expanded, profiles are data). The browser then keeps its
  history/logins in the host tree, writable; that's the trade — a
  browser profile holds session data, so it's the one app where
  binding the real profile dir is usually what people want.
- Network: a browser with `--network none` is a nice demo, but real
  use needs the shared netns (the default).

## Web browser — LibreWolf

Same shape as Firefox; the builtin already knows the layout
(`librewolf` → `/usr/lib64/librewolf`), so the profile only adds the
GPU/tmp tuning:

```toml
# ~/.config/apse/apps/librewolf.toml
gpu = true
vulkan = true
tmp_size_mib = 4096
ro_binds = ["/usr/lib64/librewolf"]
```

```sh
apse run --app-id librewolf --instance-id 1 --wayland -- \
  /usr/lib64/librewolf/librewolf
```

(Not installed on the dev VM — verify the binary path against the
local install before copying.)

## Signal messenger

Signal is an Electron app; it needs its own keyring for the
registration/session secrets (the `--keyring` sidecar, task 6.6) and
Chromium's own sandbox needs the `--no-sandbox` workaround (the
setuid `chrome-sandbox` helper can't exist in a whitelist rootfs —
the standard Flatpak-style workaround, same as Goose/Chromium).

```toml
# ~/.config/apse/apps/signal.toml
gpu = true
vulkan = false            # Electron renders via GL; Vulkan unused
tmp_size_mib = 2048
ro_binds = ["/usr/lib/signal-desktop"]   # or the .deb install path
```

```sh
# one-time: the private keyring sidecar (see docs/keyring-ux-proposals.md
# for the auto-start proposal that would remove this step)
apse keyring --app-id signal --instance-id 1 &

apse run --app-id signal --instance-id 1 --wayland --keyring -- \
  /usr/lib/signal-desktop/signal-desktop --no-sandbox
```

Notes:

- `--keyring` points the app at its **own** Secret Service (the
  private bus in the instance dir); Signal's encrypted-store
  passphrase lands in the per-app keyring tree, never the desktop's.
- Without `--keyring`, Signal falls back to whatever bus the session
  provides — on apse's default-unreachable-bus stance that means it
  cannot store its secrets; expect a broken login, not an error.

## IntelliJ IDEA / RustRover (JetBrains)

The JVM IDEs: heavy GPU (the renderer), big heap, and the project
tree is the one thing that must be writable from outside the private
home. The builtin covers `rustrover` → `/opt/rustrover`; the profile
adds the JVM tuning the README example already hints at.

```toml
# ~/.config/apse/apps/rustrover.toml
gpu = true
vulkan = false            # the IDE renders via AWT/Skia GL, not Vulkan
tmp_size_mib = 4096       # the IDE's caching/indexing is /tmp-hungry
ro_binds = ["/opt/rustrover"]
# The project dir must be reachable read-write — bind it explicitly:
rw_binds = ["/home/you/projects"]
[env]
JAVA_TOOL_OPTIONS = "-Dawt.toolkit.name=WLToolkit"
```

```sh
apse run --app-id rustrover --instance-id 1 --wayland -- \
  /opt/rustrover/bin/rover
```

Notes:

- `WLToolkit` (the wlroots toolkit) is the env the README example
  carries; verify against the IDE version — newer JetBrains builds
  auto-detect Wayland.
- The IDE's config/plugins land in the **private** per-app tree —
  settings do not persist across instances unless you bind them
  (`rw_binds = ["/home/you/.config/JetBrains"]`, same trade as the
  browser profile).
- `idea` (IntelliJ proper) is the same shape with
  `ro_binds = ["/opt/idea"]` and `/opt/idea/bin/idea`.

## Goose desktop app (Electron)

Field-verified shape (PLAN.md decision #59a's field run): Electron/
Chromium inside the sandbox needs `--no-sandbox` (the setuid helper
problem), and the SingletonSocket bind+connect chain works through
the fs-grant fallback. Goose also wants its own keyring.

```toml
# ~/.config/apse/apps/goose.toml
gpu = true
vulkan = true             # Electron's GPU path; harmless if unused
tmp_size_mib = 2048
ro_binds = ["/usr/lib/Goose"]
```

```sh
apse keyring --app-id goose --instance-id 1 &
apse run --app-id goose --instance-id 1 --wayland --keyring -- \
  /usr/bin/Goose --no-sandbox
```

Notes:

- `/usr/bin/Goose` is a symlink to `/usr/lib/Goose/Goose`; binding
  `/usr/lib/Goose` (the real tree) is what makes the exec resolve —
  the symlink target must be inside a carried/ro-bound tree.
- Goose's LLM API access needs the shared network (default);
  `--network none` blocks it (fine for a demo, useless for real use).

## Buzz (the transcription app)

The app that motivated the keyring UX work (`docs/keyring-ux-proposals.md`).
Buzz is an Electron app too — same `--no-sandbox` story — and it
stores its model/config in its own keyring-adjacent state (private
home covers it) but uses Secret Service for some session secrets.

```toml
# ~/.config/apse/apps/buzz.toml
gpu = true
vulkan = false
tmp_size_mib = 4096       # the whisper models are big; /tmp holds them
ro_binds = ["/usr/lib/buzz"]   # adjust to the local install path
```

```sh
apse keyring --app-id buzz --instance-id 1 &
apse run --app-id buzz --instance-id 1 --wayland --keyring -- \
  /usr/lib/buzz/buzz --no-sandbox
```

Notes:

- The whisper models land in the private per-app tree (fine — they
  persist for the instance's home tree; a *fresh* instance re-downloads
  them, which is the isolation working as designed).
- If Buzz's model dir should be shared across instances, bind it:
  `rw_binds = ["/home/you/.cache/whisper"]`-style (absolute path).

## Zed editor

Zed is a native (Rust) app — no Chromium sandbox problem, so **no
`--no-sandbox`**. It wants GPU (the renderer is GPU-driven), Vulkan
(its Blade/Cuda path), and the project tree rw. It uses Secret
Service for some credentials → `--keyring`.

```toml
# ~/.config/apse/apps/zed.toml
gpu = true
vulkan = true
tmp_size_mib = 2048
ro_binds = ["/usr/lib/zed", "/usr/share/zed"]   # adjust to install
rw_binds = ["/home/you/projects"]
```

```sh
apse keyring --app-id zed --instance-id 1 &
apse run --app-id zed --instance-id 1 --wayland --keyring --gpu --vulkan -- \
  /usr/bin/zed --add /home/you/projects
```

Notes:

- Zed's extensions/config live in the private tree (`~/.config/zed`,
  `~/.local/share/zed` inside the sandbox) — bind them if you want
  them to persist across instances.
- Zed's terminal feature spawns shells inside the sandbox — they
  inherit the whitelist rootfs, so `PATH` tools outside the binds
  won't be found; that's expected, not a bug.

## VSCode

Electron again — `--no-sandbox`, own keyring, project tree rw. The
extension host and the integrated terminal both run inside the
sandbox (same PATH caveat as Zed).

```toml
# ~/.config/apse/apps/code.toml
gpu = true
vulkan = false
tmp_size_mib = 2048
ro_binds = ["/usr/share/code", "/usr/lib/code"]   # adjust to install
rw_binds = ["/home/you/projects"]
```

```sh
apse keyring --app-id code --instance-id 1 &
apse run --app-id code --instance-id 1 --wayland --keyring -- \
  /usr/bin/code --no-sandbox --user-data-dir /home/user/.config/Code
```

Notes:

- VSCode's `--user-data-dir` lets you point it at a **bound** dir so
  settings/extensions persist; without it everything lands in the
  private tree (fresh per instance).
- The `code` CLI helper (the `code` command that opens files from
  another shell) needs the server-client socket pair — that's the
  abstract-socket IPC gap PLAN.md decision #25 flags as possibly
  needing a per-profile relaxation; expect the helper to fail inside
  the sandbox until that's addressed.

## Standalone binary app (downloaded, not installed)

The shape for apps you **download and extract** rather than install —
the tarball/zip desktop apps with no package: Discord, BitWarden, and
the many Electron apps that ship a single unpacked directory. Extract
the app to a **discovery tier** (decision #64) and the profile carries
**no path at all** — apse finds it by app-id and binds it read-only at
the conventional in-sandbox path `/opt/apse/<app-id>` (the flatpak
`/app` idea, apse-shaped), launching the app from there.

The default tiers, searched in order: `~/.local/share/apse/apps/<app-id>`
(your extractions), then `/usr/local/share/apse/apps/<app-id>` (shared
installs). Configurable via `app_dir_tiers` in
`~/.config/apse/config.toml`.

```sh
# Extract to the user tier, then run — no app_dir, no personal paths:
mkdir -p ~/.local/share/apse/apps/discord
# ... unpack Discord into ~/.local/share/apse/apps/discord ...
apse run --app-id discord --instance-id 1 --wayland -- \
  /opt/apse/discord/Discord --no-sandbox
```

```toml
# ~/.config/apse/apps/discord.toml — note: NO app_dir
gpu = true
vulkan = true
tmp_size_mib = 2048
```

Notes:

- The bind is a **rename** bind: the source is the discovered host
  dir, the target is the conventional `/opt/apse/<app-id>` — so the
  profile is portable (no personal paths inside the sandbox) and every
  host agrees on where the app lives. The bind is read-only (an app
  dir is the app's *code*, never its data).
- With an app dir the host's `/opt` is *not* bound into the sandbox
  (the target needs a writable dir to live in) — the host's `/opt`
  content is invisible to that app. Fine for a standalone app's own
  dir; if you need both, use `ro_binds` instead.
- An app outside the convention (or a one-off) can still be declared
  with **`app_dir`** in the profile (decision #63) — it wins over
  discovery. Use that escape hatch when the tier convention doesn't
  fit.
- Discord/BitWarden are Electron/Chromium: `--no-sandbox` inside apse
  (the setuid-helper problem — the standard Chromium-in-a-sandbox
  workaround), full GPU stack, big `/tmp`. The same applies to a
  downloaded Chrome build (`examples/apps/chrome.toml` — field-verified
  2026-12-18: headless render, a live sway GUI window, zero AVCs).
- The private home means a **fresh config per instance** by default.
  For a persistent login, bind the real config dir — a deliberate
  exposure (it holds session data):
  `rw_binds = ["/home/you/.config/discord"]`.
- BitWarden is the same shape: extract to
  `~/.local/share/apse/apps/bitwarden`, run from
  `/opt/apse/bitwarden/...`.

---

## Cross-cutting notes

1. **The `--no-sandbox` family** (Firefox-free): every Chromium/Electron
   app (Goose, Buzz, Signal, VSCode, Zed's non-native parts) needs it,
   because Chromium's setuid `chrome-sandbox` helper cannot exist in a
   whitelist rootfs (decision #19: `mknod` is `EPERM`). This is the
   same workaround Flatpak documents; it does not weaken apse's
   confinement — apse's namespaces/Landlock/seccomp/SELinux are the
   actual wall, Chromium's sandbox is a *second* layer apse replaces.
2. **Keyring apps** (Signal, Goose, Buzz, Zed, VSCode) all follow the
   two-command pattern until `docs/keyring-ux-proposals.md` item 1
   (auto-start) lands. The passphrase file is auto-created per app on
   first run — each app's keyring is independent.
3. **Persistence trade**: the private per-app home (decisions #43/#44)
   means *fresh state per instance* by default. Every profile above
   notes where binding the real dir would persist state — and why
   that's a deliberate exposure, not the default.
4. **Verify paths before copying**: the install layouts above are the
   common ones (rpm-ostree `/usr/lib64`, `/opt`, `/usr/lib/<app>`);
   the dev VM has Firefox and Goose installed, the rest are
   best-effort shapes. A wrong `ro_binds` path is a hard error at
   build time (the bind source must exist) — fail-fast, not silent.

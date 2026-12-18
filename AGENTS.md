# Project Overview

`gopass-gui` is the official desktop GUI for [gopass](https://github.com/gopasspw/gopass), targeting Linux (Wayland & X11), macOS, and Windows. It is built in 100% Go using [Fyne](https://fyne.io/) (`fyne.io/fyne/v2`, BSD-3-Clause) and depends **strictly one-way** on `github.com/gopasspw/gopass/pkg/...`.

Unlike the core `gopass` CLI (which remains `CGO_ENABLED=0`), `gopass-gui` requires `CGO_ENABLED=1` for Fyne's native OpenGL/windowing drivers. Never add GUI dependencies back into `gopasspw/gopass`.

## Folder Structure

- `/cmd/gopass-gui`: Main executable entrypoint (`--quick`, `--unclip`, `--timeout`, `--force`, `--version`).
- `/internal/sanitize`: Untrusted string & URL sanitization helpers (mirroring `gopass/internal/out` semantics: strips C0/C1 control chars and Unicode Bidi controls; enforces `http://`/`https://`-only URLs).
- `/internal/controller`: Pure-Go headless UI state machines (vault tree, fuzzy search, lock/auto-lock coordinator, clipboard orchestration, sync/conflict state) written against the narrow `StoreClient` interface. **Must have zero Fyne imports** so every controller runs cleanly under `go test -race`.
- `/internal/core`: Live `StoreClient` adapter wrapping `github.com/gopasspw/gopass/pkg/gopass/api` and bridging fail-closed `HostCallbacks` to UI modals.
- `/internal/views`: Fyne UI views (main vault window, tree, secret detail, TOTP, editor, password generator, quick-search picker, conflict resolver, management panels, `gopass pair` QR wizard).
- `/internal/modals`: Fail-closed security confirmation dialogs (unlock passphrase, `recipients.check` v2 TOFU diff/ack, GPG `.public-keys/` import review, `age` keyring review, SSH host-key TOFU, overwrite/delete confirmation).
- `/internal/lock`: OS screen-lock and sleep listeners (Linux D-Bus `login1`/`ScreenSaver`, macOS `NSWorkspace`, Windows `WTS_SESSION_LOCK`/`PBT_APMSUSPEND`).
- `/internal/tray`: Opt-in system tray integration (`gui.tray` user-only config).
- `/packaging`: Platform packaging metadata (`.desktop`, AppStream, Flatpak, `.deb`/`.rpm`, macOS `Info.plist`/Homebrew Cask, Windows WiX/winget).

## Conventions

Follow the `gopasspw` conventions documented in `gopass/docs/conventions.md`:

- **Conventional Commits (closed type list):** `feat`, `fix`, `security`, `perf`, `refactor`, `revert`, `deps`, `docs`, `test`, `build`, `ci`, `chore`.
- Limit the subject line to 72 characters, lowercase imperative mood, no trailing period.
- **Scopes:** `cmd`, `controller`, `core`, `sanitize`, `views`, `modals`, `lock`, `tray`, `clipboard`, `pair`, `packaging`, `deps`, `docs`, `ci`, `build`. Omit the scope when spanning multiple areas.
- **DCO Sign-off:** Every commit MUST include a `Signed-off-by:` trailer (`git commit --signoff`).
- **Agent attribution:** Agents SHOULD include an `Assisted-by: <Harness> (<Model Name>)` trailer in every commit message.
- **File naming:** Lowercase Go filenames without underscores except reserved suffixes (`_test.go`, `_linux.go`, `_darwin.go`, `_windows.go`, `_unix.go`, `_other.go`, `_fuzz_test.go`). Split files exceeding ~600 lines along feature seams.

## Libraries, Dependencies & Local Development

- **No WebView / JS / npm:** Never introduce browser engines, WebViews, HTML/JS rendering, or Node/npm toolchains.
- **One-way dependency:** Only import `github.com/gopasspw/gopass/pkg/...` — never create cyclic dependencies.
- **Local `go.work`:** Use an untracked `go.work` (`go work init ../gopass .`) when developing against sibling `../gopass`. Never commit `go.work`, `go.work.sum`, or `replace` directives in `go.mod`.
- **License compliance:** The project is MIT-licensed. Every direct and transitive dependency must pass `license-lint --config .license-lint.yml` (MIT, BSD, Apache-2.0, ISC, MPL-2.0; zero GPL/LGPL/AGPL).

## Security & Hardening Practices (TB-1, TB-2, TB-3, TB-4, TB-5)

Apply these invariants across all new and modified code:

### Treat Repository Content as Untrusted (TB-1)

- **Sanitize every untrusted string before display:** Secret paths, mount aliases, recipient IDs/UIDs/comments, Git commit subjects/authors, conflict filenames, and error messages MUST pass through `internal/sanitize` (`Untrusted` for single-line labels/titles, `UntrustedText` for multi-line notes, `Truncated` for bounded display) to strip C0/C1 control characters and Unicode Bidi overrides.
- **Validate URLs strictly:** Any clickable link derived from secret metadata MUST be validated with `url.Parse` against an explicit `http` / `https` allowlist with a non-empty host. Reject `javascript:`, `file:`, `data:`, etc.
- **Fail-closed security modals:** `recipients.check` v2 hash mismatch diff/ack, `.public-keys/` GPG key import review, `age` keyring recipient review, SSH host-key TOFU, and destructive overwrite/delete confirmations MUST be explicit modal dialogs. Closing, canceling, or encountering a `nil` callback MUST return false/error. Never add an auto-approve (`--yes`) shortcut.
- **Honor monotonic per-store policies:** Always enforce `EffectivePolicy`: hard-disable all write/edit/delete/rename/push/recipient controls when `core.readonly` is true, mask passwords and additive `show.hidden-keys` under `show.safecontent` until explicit user reveal, and reset reveal state on selection change or lock.

### Local Host & Desktop GUI Hygiene (TB-2 / TB-5)

- **Clipboard protection:** NEVER call Fyne's `Clipboard.SetContent()` for passwords, OTP codes, or secret fields. Route all secret copies exclusively through `github.com/gopasspw/gopass/pkg/clipboard` (concealed/transient pasteboard hints + Argon2id-verified auto-clear + detached `gopass-gui --unclip`).
- **Detached `--unclip` hygiene:** `gopass-gui --unclip` MUST exit without initializing Fyne/GUI toolkits and MUST immediately unset `GOPASS_UNCLIP_NAME`, `GOPASS_UNCLIP_CHECKSUM`, and `GOPASS_UNCLIP_TOKEN` after reading them.
- **Auto-lock & buffer clearing:** Manual lock (`Ctrl+L`/`Cmd+L`), idle timeout, and OS screen-lock/sleep signals MUST call `StoreClient.Lock()`, wipe active decrypted secret structs and Fyne input/label text buffers, dismiss reveal/editor dialogs, and display the locked overlay.
- **No secrets in Fyne `Preferences()` or logs:** Store only non-secret UI layout settings (window size, theme, tray opt-in, idle minutes) in Fyne `Preferences()`. Never log secret values, OTP seeds, or clipboard checksums in `pkg/debug` or errors; implement `SafeStr() string` on secret-holding structs.
- **No OS keystroke auto-type:** Do not integrate `uinput`, macOS Accessibility keystroke injection, or Windows `SendInput`.
- **No unsolicited network calls:** No favicon fetching, telemetry, crash reporting, or background update checks.

## Testing Instructions

- **Always run before committing:**
  - `make fmt` (`gofumpt` + `gofmt`)
  - `make test` (`go test -race ./...`)
  - `make codequality` (`license-lint`, `golangci-lint`, `govulncheck`)
- **Pure-Go controller tests:** Keep `internal/controller` and `internal/sanitize` free of Fyne imports and test them thoroughly with `-race`, including concurrency and adversarial security cases.
- **Fyne headless UI tests:** Test Fyne widgets, views, and modals using `fyne.io/fyne/v2/test` (`test.NewTempApp(t)`, `test.Tap`, `test.Type`) so tests execute without X11/Wayland in CI. Do not call `t.Parallel()` in tests that mutate Fyne's global `fyne.CurrentApp()`.
- **Cross-platform hygiene:** Guard OS-specific code with build tags (`_linux.go`, `_darwin.go`, `_windows.go`, `_other.go`), avoid narrowing integer casts on unsigned values, and register `t.Cleanup` in LIFO order so file handles close before `t.TempDir()` cleanup on Windows.

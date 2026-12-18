# Changelog

All notable changes to `gopass-gui` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-22

> **Experimental release — not security reviewed.** This initial release is experimental, may change in any way, and does not accept separate vulnerability reports at this time. Report all issues as regular GitHub issues.

### Added
- Initial cross-platform desktop GUI for `gopass` built in 100% Go with Fyne (`Linux` Wayland & X11, `macOS` universal `arm64` + `amd64`, and `Windows` `amd64` + `arm64`), built against `github.com/gopasspw/gopass v1.18.2`.
- Multi-mount vault navigation with instant fuzzy search (`Ctrl+K` / `Cmd+K`), mount filtering, revision history viewer, binary attachment download, `gopass://` reference navigation, selectable secret notes with concealed copy, and live TOTP codes with countdown ring.
- Structured and raw YAML secret editor with inline password generator (`pkg/pwgen`: classic random and memorable/xkcd), dirty-state guards, and strict `core.readonly` policy enforcement.
- Concealed clipboard copying via `github.com/gopasspw/gopass/pkg/clipboard` with Argon2id-verified auto-clear and detached `gopass-gui --unclip` handoff.
- Keyboard-first quick-search picker (`gopass-gui --quick`), opt-in system tray (`gui.tray`), backend-aware lock screen, idle auto-lock, and OS screen-lock/sleep listeners (Linux D-Bus `login1`/`ScreenSaver`, macOS `NSWorkspace`, Windows `WTS_SESSION_LOCK`/`PBT_APMSUSPEND`).
- Fail-closed security confirmation modals for `recipients.check` v2 hash pinning (`AckRecipients`), GPG `.public-keys/` and `age` keyring reviews, SSH host-key TOFU, destructive actions, and side-by-side Git `<name>.conflict-<shortsha>` resolution.
- Management panels for Mounts (with pre-populated mount path and backend selection), Recipients (with ADR A-13 diagnostics), Passkeys (CXF import/export), Audit / explicit opt-in HIBP checks, and the offline `gopass pair` Mode A & Mode B QR wizard (using post-quantum hybrid `age` keys with legacy store fallback).
- First-run GUI setup wizard for initializing `age`/`gpg` stores or cloning existing remote stores.
- Branded light/dark/system theme with customizable typography and HiDPI scaling polish.
- Native desktop packaging and signed release pipeline (`.tar.gz`, `.deb`, `.rpm`, Flatpak manifest, macOS universal `.dmg`/`.zip` with optional Developer ID signing/notarization, Homebrew Cask template, Windows `.msi`/`.zip` with optional Authenticode signing, WinGet template, GPG + keyless Sigstore Cosign signatures, and Syft SPDX/CycloneDX SBOMs).

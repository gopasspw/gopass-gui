# gopass-gui

The official cross-platform desktop GUI for [gopass](https://github.com/gopasspw/gopass), built in **100% Go** with [Fyne](https://fyne.io/).

> [!WARNING]
> **Experimental software — not security reviewed.**
> `gopass-gui` is currently experimental, has **not** undergone a security review, and may change in any way (including breaking changes to the UI, configuration, or CLI flags). Use it at your own risk.
>
> **We do not accept vulnerability reports at this point.** Please do **not** submit private vulnerability reports or GitHub Security Advisories for `gopass-gui`. Report **every** issue — including suspected security issues — as a regular [GitHub issue](https://github.com/gopasspw/gopass-gui/issues) (never paste real passwords, private keys, or TOTP seeds).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vault-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/vault-light.png">
    <img alt="gopass-gui main vault window" src="docs/screenshots/vault-light.png" width="900">
  </picture>
</p>

## Highlights

- **Zero WebView / JavaScript / npm attack surface:** Pure Go and Fyne native widgets only — no Electron, Chromium, WebView, or HTML rendering of untrusted store content.
- **Strictly one-way dependency on `gopass`:** Imports `github.com/gopasspw/gopass/pkg/...` in-process and reuses existing `gpg-agent` and hardened `age-agent` sessions with zero new local network listeners or IPC daemons.
- **Concealed clipboard auto-clear:** Copies secrets exclusively through `github.com/gopasspw/gopass/pkg/clipboard` (concealed/transient OS pasteboard hints + Argon2id-verified auto-clear backed by `gopass-gui --unclip`), never Fyne's raw clipboard API.
- **Auto-lock & buffer clearing:** Manual lock (`Ctrl+L` / `Cmd+L`), configurable idle timeout, and OS screen-lock/sleep listeners lock the store and wipe active decrypted UI buffers.
- **No OS keystroke auto-type:** Browser autofill remains in `gopassbridge` / `gopass-jsonapi` to avoid OS accessibility and keystroke-injection privileges.
- **Explicit security confirmations:** Recipient hash pinning (`recipients.check`), public key imports, SSH host-key verification, and Git `<name>.conflict-*` resolution fail closed and require explicit user review.
- **Multi-mount teams & offline mobile pairing:** Full support for GPG and `age` mounts, live TOTP codes, inline password generation, revision history, passkeys (CXF), opt-in audit/HIBP checks, and the offline `gopass pair` QR wizard.

<details>
<summary>More screenshots (Quick Search &amp; Offline QR Pairing)</summary>

<p align="center">
  <img alt="gopass-gui quick-search picker" src="docs/screenshots/quick-search.png" width="600">
</p>
<p align="center">
  <img alt="gopass-gui offline gopass pair QR wizard" src="docs/screenshots/pair-wizard.png" width="840">
</p>

</details>

## Installation

Pre-built binaries and native installers are published on [GitHub Releases](https://github.com/gopasspw/gopass-gui/releases) with SHA-256 checksums signed via GPG and keyless Sigstore Cosign, plus SPDX/CycloneDX SBOMs:

- **Linux (`amd64` / `arm64`):** `.deb`, `.rpm`, and `.tar.gz` archives (plus Flatpak manifest in `packaging/linux/pw.gopass.GopassGUI.yml`)
- **macOS (universal `arm64` + `amd64`):** `.dmg` and `.zip` bundles *(initially ad-hoc signed, not Apple-notarized; verify via GPG/Cosign checksums)* (Homebrew Cask template in `packaging/macos/gopass-gui.rb`)
- **Windows (`amd64` / `arm64`):** Per-user `.msi` installers and `.zip` archives *(initially not Authenticode-signed; verify via GPG/Cosign checksums)* (WinGet template in `packaging/windows/winget.yaml`)

See [docs/packaging.md](docs/packaging.md#verifying-checksums-signatures--sboms) for checksum, Cosign, GPG, and SBOM verification commands.

## CLI Flags & Shortcuts

```text
gopass-gui [--quick] [--unclip [--timeout <seconds>] [--force]] [--version]
```

| Flag | Description |
|---|---|
| `--quick` | Launch the keyboard-first quick-search picker. |
| `--unclip` | Detached clipboard auto-clear helper mode (skips GUI initialization). |
| `--timeout <sec>` | Delay in seconds before clearing the clipboard in `--unclip` mode (default: `45`, max: `86400`). |
| `--force` | Clear the clipboard unconditionally in `--unclip` mode without verifying checksum. |
| `--version` | Print build version information and exit. |

| Shortcut | Action |
|---|---|
| `Ctrl+K` / `Cmd+K` | Focus instant fuzzy search |
| `Ctrl+L` / `Cmd+L` | Lock vault immediately & clear decrypted buffers |
| `Enter` *(in `--quick`)* | Copy selected password via `pkg/clipboard` and close |
| `Shift+Enter` *(in `--quick`)* | Copy selected TOTP code via `pkg/clipboard` and close |
| `Ctrl+Enter` *(in `--quick`)* | Open the full vault window on the selected entry |
| `Esc` *(in `--quick`)* | Dismiss quick-search picker without copying |

## Building from Source

Fyne requires a C compiler and platform graphics libraries (`CGO_ENABLED=1`):

- **Linux (Debian/Ubuntu):** `sudo apt-get install gcc libgl1-mesa-dev xorg-dev libxkbcommon-dev`
- **macOS:** Xcode Command Line Tools (`xcode-select --install`)
- **Windows:** MinGW-w64 / MSYS2 GCC toolchain

```bash
make build          # Build ./gopass-gui
make test           # Run unit & headless Fyne tests with -race
make fmt            # Format Go sources (gofumpt) and tidy modules
make codequality    # Run license-lint, golangci-lint, and govulncheck
```

### Local Co-Development with `../gopass`

When developing against unreleased changes in a sibling `../gopass` checkout, use a local Go workspace instead of adding `replace` directives to `go.mod`:

```bash
go work init ../gopass .
```

> **Important:** `go.work` and `go.work.sum` are listed in `.gitignore` and must **never** be committed. CI always builds against the pinned `github.com/gopasspw/gopass` version in `go.mod`.

## Security, Contributing & Changelog

- **Security status & policy:** [SECURITY.md](SECURITY.md)
- **Contributing guide:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Packaging & release pipeline:** [docs/packaging.md](docs/packaging.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).

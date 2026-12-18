# Packaging & Release Guide

This guide documents how `gopass-gui` is packaged, signed, notarized, published,
and verified across Linux (Wayland & X11), macOS (universal `arm64` + `amd64`),
and Windows (`amd64` + `arm64`).

## Design & Security Invariants

Every desktop package and release workflow preserves the core `gopass-gui`
security boundaries:

- **Pure Go + Fyne (`CGO_ENABLED=1`):** Zero WebView, browser engine, HTML/JS
  renderer, or npm toolchain.
- **No unsolicited network calls:** Packages do not declare background update
  checkers, telemetry endpoints, or favicon fetchers. The Flatpak manifest
  omits `--share=network` by default.
- **No OS keystroke auto-type permissions:** macOS `Info.plist` never requests
  Accessibility, Camera, Microphone, or AppleEvents entitlements; Linux
  manifests never request `uinput` or keystroke-injection interfaces.
- **Reproducible build flags:** All release binaries use `-trimpath`,
  `-ldflags="-s -w ..."`, and commit timestamps via `SOURCE_DATE_EPOCH`.
- **Fail-closed release signing:** Tag-triggered releases (`v*`) require both
  GPG (`.sig`) and keyless Sigstore Cosign (`.sigstore.json`) signatures over
  `SHA256SUMS` and refuse to publish if `GPG_PRIVATE_KEY` is missing. macOS
  Developer ID signing/notarization and Windows Authenticode signing are
  optional until certificates are configured (partial secret configuration fails
  closed).

## Packaging File Layout

| Path | Target | Purpose |
|---|---|---|
| `packaging/linux/pw.gopass.GopassGUI.desktop` | Linux | Freedesktop `.desktop` launcher (`StartupWMClass=pw.gopass.GopassGUI` + `Quick Search` action). |
| `packaging/linux/pw.gopass.GopassGUI.metainfo.xml` | Linux | AppStream 1.0 MetaInfo for software centers and Flathub. |
| `packaging/linux/pw.gopass.GopassGUI.svg` | Linux | Square scalable hicolor app icon (`pw.gopass.GopassGUI`). |
| `packaging/linux/pw.gopass.GopassGUI.png` | Linux / macOS | 512x512 RGBA PNG icon (hicolor + macOS `.icns` source). |
| `packaging/linux/pw.gopass.GopassGUI.yml` | Linux (Flatpak) | Flathub-compatible Flatpak manifest (Wayland-first + X11 fallback, scoped `gpg-agent`/`age-agent` sockets). |
| `packaging/linux/nfpm.yaml` | Linux (`.deb`/`.rpm`) | nFPM v2 spec for Debian/Ubuntu and Fedora/RHEL/SUSE packages. |
| `packaging/macos/Info.plist` | macOS | `.app` bundle metadata (`CFBundleIdentifier` `pw.gopass.GopassGUI`, strict ATS). |
| `packaging/macos/gopass-gui.rb` | macOS (Homebrew) | Homebrew Cask template for universal `.dmg`. |
| `packaging/windows/gopass-gui.ico` | Windows | Multi-resolution icon (`16`–`256` px) for MSI & shortcuts. |
| `packaging/windows/gopass-gui.wxs` | Windows (`.msi`) | WiX Toolset v4/v5 per-user installer spec (`x64` & `arm64`). |
| `packaging/windows/winget.yaml` | Windows (WinGet) | WinGet 1.10.0 multi-document manifest template (`Gopass.GopassGUI`). |
| `.github/workflows/release.yml` | CI / Release | Native multi-OS build, signing, notarization, SBOM, and GitHub Release pipeline. |

---

## Automated Release Pipeline (`.github/workflows/release.yml`)

The release workflow runs on native GitHub-hosted runners:

- **`validate` (`ubuntu-latest`):** Validates `.desktop`, AppStream XML, SVG,
  `Info.plist`, WiX `.wxs`, and YAML packaging specs; runs `license-lint`,
  `go test -race ./...`, `golangci-lint`, and `govulncheck`.
- **`build-linux` (`ubuntu-latest` `amd64`, `ubuntu-24.04-arm` `arm64`):**
  Runs headless `-race` tests, builds native binaries, and packages `.tar.gz`,
  `.deb`, and `.rpm` via `nfpm`.
- **`build-macos` (`macos-15`):** Runs headless `-race` tests, compiles both
  `arm64` and `amd64` with `MACOSX_DEPLOYMENT_TARGET=13.0`, combines into a
  universal binary via `lipo`, generates `gopass-gui.icns`, optionally signs
  `gopass.app` with Hardened Runtime and notarizes/staples via
  `xcrun notarytool` (falling back to ad-hoc codesign when no Apple secrets are
  configured), and packages `.dmg` + `.zip`.
- **`build-windows` (`windows-latest` `amd64`, `windows-11-arm` `arm64`):**
  Runs headless tests, builds with `-ldflags="-H windowsgui ..."`, optionally
  Authenticode-signs `.exe` and `.msi`, and packages `.msi` (WiX v5) + `.zip`.
- **`release` (`ubuntu-latest`):** Creates the reproducible source tarball,
  generates Syft SPDX + CycloneDX SBOMs, writes `gopass-gui_<ver>_SHA256SUMS`,
  signs and verifies checksums with both GPG (`.sig`) and keyless Sigstore
  Cosign (`.sigstore.json`), renders Homebrew/WinGet manifests, and publishes
  the GitHub Release.

### Required Repository Secrets

Configure the GPG secrets before cutting a public `v*` tag. macOS and Windows
OS code-signing secrets are initially optional; omit all secrets in a group to
skip OS-level signing, or set the entire group (partial configuration fails
closed):

| Secret | Required For | Notes |
|---|---|---|
| `GPG_PRIVATE_KEY` | Checksum signing (required on `v*` tags) | ASCII-armored release GPG private key. |
| `GPG_PASSPHRASE` | Checksum signing | Passphrase for `GPG_PRIVATE_KEY`. |
| `MACOS_CERT_P12_BASE64` | macOS signing (optional until Developer ID configured) | Base64-encoded Developer ID Application `.p12` certificate. |
| `MACOS_CERT_PASSWORD` | macOS signing (optional) | Export password for the `.p12` file. |
| `MACOS_SIGN_IDENTITY` | macOS signing (optional) | Exact Developer ID identity, e.g. `Developer ID Application: ... (TEAMID)`. |
| `APPLE_ID` | macOS notarization (optional) | Apple Developer account email. |
| `APPLE_APP_PASSWORD` | macOS notarization (optional) | App-specific password for `notarytool`. |
| `APPLE_TEAM_ID` | macOS notarization (optional) | 10-character Apple Developer Team ID. |
| `WINDOWS_CERT_PFX_BASE64` | Windows Authenticode (optional until cert/SignPath configured) | Base64-encoded Authenticode `.pfx` certificate. |
| `WINDOWS_CERT_PASSWORD` | Windows Authenticode (optional) | Password for the `.pfx` file. |

> **Initial release posture:** Until Apple Developer ID and Windows
> Authenticode certificates are configured, macOS bundles are ad-hoc signed
> (not Apple-notarized) and Windows binaries/installers are unsigned. All
> release artifacts are still covered by GPG- and Cosign-signed `SHA256SUMS`.

> **Dry-run verification:** Trigger `.github/workflows/release.yml` manually via
> **Actions → Release → Run workflow** with `dry_run=true` to test all native
> builds, packaging, and SBOM generation without publishing a release or
> requiring signing secrets.

### Cutting a Release

1. Ensure `go.mod` pins a released `github.com/gopasspw/gopass` tag (never a
   local `replace` directive or committed `go.work`).
2. Add a `<release version="X.Y.Z" date="YYYY-MM-DD">` entry to
   `packaging/linux/pw.gopass.GopassGUI.metainfo.xml`.
3. Run the full local verification gate:

   ```bash
   make fmt
   make test
   make codequality
   ```

4. Create and push a signed tag (prereleases like `v0.1.0-rc.1` are
   automatically marked as GitHub prereleases):

   ```bash
   git tag -s v0.1.0 -m "Release v0.1.0"
   git push origin v0.1.0
   ```

---

## Local Packaging & Validation

### Linux: `.desktop`, AppStream, `.deb` & `.rpm`

Validate Freedesktop metadata locally:

```bash
desktop-file-validate --warn-kde packaging/linux/pw.gopass.GopassGUI.desktop
appstreamcli validate --no-net --strict packaging/linux/pw.gopass.GopassGUI.metainfo.xml
xmllint --noout packaging/linux/pw.gopass.GopassGUI.svg packaging/linux/pw.gopass.GopassGUI.metainfo.xml
```

Build `.deb` and `.rpm` packages locally using `nfpm`:

```bash
VERSION=0.1.0
ARCH=amd64
make build GOPASS_GUI_VERSION="${VERSION}"
mkdir -p dist

VERSION="${VERSION}" ARCH="${ARCH}" \
  nfpm package --config packaging/linux/nfpm.yaml --packager deb \
  --target "dist/gopass-gui-${VERSION}-linux-${ARCH}.deb"

VERSION="${VERSION}" ARCH="${ARCH}" \
  nfpm package --config packaging/linux/nfpm.yaml --packager rpm \
  --target "dist/gopass-gui-${VERSION}-linux-${ARCH}.rpm"
```

### Linux: Flatpak & Flathub Publishing

The Flatpak manifest (`packaging/linux/pw.gopass.GopassGUI.yml`) uses a minimal
sandbox:

- **Display:** `--socket=wayland`, `--socket=fallback-x11`, `--share=ipc`,
  `--device=dri`.
- **Agents:** `--filesystem=xdg-run/gnupg:ro` (`gpg-agent` socket) and
  `--filesystem=xdg-run/gopass` (`gopass-age-agent` socket + `--unclip`
  coordination).
- **Store paths:** `--filesystem=xdg-config/gopass`,
  `--filesystem=xdg-data/gopass`, and `--filesystem=~/.gnupg:ro`.
- **Auto-lock & opt-in tray D-Bus:** `org.freedesktop.login1` (system bus),
  `org.freedesktop.ScreenSaver`, `org.gnome.ScreenSaver`, and
  `org.kde.StatusNotifierWatcher`.
- **Offline by default:** `--share=network` is intentionally omitted. Users who
  want in-app Git remote sync or explicit HIBP audits can opt in per user:

  ```bash
  flatpak override --user --share=network pw.gopass.GopassGUI
  ```

To build locally with `flatpak-builder` (with vendored Go dependencies for
Flathub's offline build environment):

```bash
go mod vendor
flatpak-builder --user --install --force-clean build-dir packaging/linux/pw.gopass.GopassGUI.yml
flatpak run pw.gopass.GopassGUI --version
```

For Flathub submissions:

1. Pin the release `tag` and exact `commit` SHA in
   `packaging/linux/pw.gopass.GopassGUI.yml`.
2. Generate offline Go module sources (`go-mod-sources.json`) using
   `flatpak-go-mod` (or ship a vendored release archive) and validate with
   `flatpak-builder-lint`:

   ```bash
   flatpak run --command=flatpak-builder-lint org.flatpak.Builder manifest packaging/linux/pw.gopass.GopassGUI.yml
   ```

### macOS: Universal `.app`, Signing, Notarization & Homebrew Cask

Build a universal (`arm64` + `amd64`) binary and `.app` bundle locally on macOS:

```bash
VERSION=0.1.0
COMMIT="$(git rev-parse --short=8 HEAD)"
DATE="$(date -u '+%FT%T%z')"
LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}"

mkdir -p dist/macos
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 MACOSX_DEPLOYMENT_TARGET=13.0 \
  CGO_CFLAGS="-arch arm64 -mmacosx-version-min=13.0" \
  CGO_LDFLAGS="-arch arm64 -mmacosx-version-min=13.0" \
  go build -trimpath -ldflags="${LDFLAGS}" -o dist/macos/gopass-gui-arm64 ./cmd/gopass-gui

CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 MACOSX_DEPLOYMENT_TARGET=13.0 \
  CGO_CFLAGS="-arch x86_64 -mmacosx-version-min=13.0" \
  CGO_LDFLAGS="-arch x86_64 -mmacosx-version-min=13.0" \
  go build -trimpath -ldflags="${LDFLAGS}" -o dist/macos/gopass-gui-amd64 ./cmd/gopass-gui

lipo -create dist/macos/gopass-gui-arm64 dist/macos/gopass-gui-amd64 -output dist/macos/gopass-gui
lipo -info dist/macos/gopass-gui
```

Sign with Hardened Runtime (no loosened entitlements), create a `.dmg`, and
notarize:

```bash
codesign --force --deep --options runtime --timestamp --strict \
  --sign "Developer ID Application: Gopass Authors (TEAMID)" dist/macos/gopass.app
codesign --verify --deep --strict --verbose=2 dist/macos/gopass.app

hdiutil create -volname "gopass ${VERSION}" -srcfolder dist/macos/dmg-stage \
  -ov -format UDZO "dist/gopass-gui-${VERSION}-darwin-universal.dmg"
codesign --force --timestamp \
  --sign "Developer ID Application: Gopass Authors (TEAMID)" \
  "dist/gopass-gui-${VERSION}-darwin-universal.dmg"

xcrun notarytool submit "dist/gopass-gui-${VERSION}-darwin-universal.dmg" \
  --apple-id "$APPLE_ID" --password "$APPLE_APP_PASSWORD" --team-id "$APPLE_TEAM_ID" --wait
xcrun stapler staple "dist/gopass-gui-${VERSION}-darwin-universal.dmg"
xcrun stapler validate "dist/gopass-gui-${VERSION}-darwin-universal.dmg"
spctl -a -t open --context context:primary-signature -vv "dist/gopass-gui-${VERSION}-darwin-universal.dmg"
```

#### Publishing to Homebrew Cask

> **Note:** Until Apple Developer ID signing and notarization are configured,
> macOS releases are ad-hoc signed and trigger Gatekeeper warnings on first
> launch. Verify the download with GPG/Cosign checksums first; upstream
> `Homebrew/homebrew-cask` requires notarized apps once Developer ID signing is
> enabled.

1. Download the rendered `gopass-gui.rb` from the `package-manager-manifests`
   workflow artifact (or substitute `__VERSION__` and `__SHA256__` in
   `packaging/macos/gopass-gui.rb`).
2. Audit locally before opening a PR to `Homebrew/homebrew-cask` (or
   `gopasspw/homebrew-tap`):

   ```bash
   brew audit --cask --strict --online ./gopass-gui.rb
   brew style ./gopass-gui.rb
   ```

### Windows: `-H windowsgui`, WiX v5 `.msi` & WinGet

Build the Windows GUI binary locally (MSYS2 `MINGW64` for `amd64`, or
`CLANGARM64` for `arm64`):

```powershell
$env:CGO_ENABLED = '1'
go build -trimpath `
  -ldflags="-H windowsgui -s -w -X main.version=0.1.0 -X main.commit=dev -X main.date=2026-12-19T00:00:00+0000" `
  -o dist\windows-amd64\gopass-gui.exe .\cmd\gopass-gui
```

Build the per-user MSI installer using WiX Toolset v5:

```powershell
dotnet tool install --global wix --version 5.0.2
wix build packaging\windows\gopass-gui.wxs `
  -arch x64 `
  -d Version=0.1.0 `
  -d BinaryPath=dist\windows-amd64\gopass-gui.exe `
  -d IconPath=packaging\windows\gopass-gui.ico `
  -d LicensePath=LICENSE `
  -out dist\gopass-gui-0.1.0-windows-amd64.msi
```

#### Publishing to WinGet (`microsoft/winget-pkgs`)

> **Note:** Until Windows Authenticode signing (or SignPath) is configured,
> `.exe` and `.msi` releases are unsigned and may trigger SmartScreen warnings.
> Verify the download with GPG/Cosign checksums first.

For the initial submission, split `packaging/windows/winget.yaml` into the
three files listed in its header comments (`Gopass.GopassGUI.yaml`,
`Gopass.GopassGUI.installer.yaml`, `Gopass.GopassGUI.locale.en-US.yaml`). For
subsequent releases, use `wingetcreate` to populate both `InstallerSha256` and
MSI `ProductCode` automatically:

```powershell
wingetcreate update Gopass.GopassGUI `
  --version 0.1.0 `
  --urls "https://github.com/gopasspw/gopass-gui/releases/download/v0.1.0/gopass-gui-0.1.0-windows-amd64.msi" `
         "https://github.com/gopasspw/gopass-gui/releases/download/v0.1.0/gopass-gui-0.1.0-windows-arm64.msi" `
  --submit
```

Validate manifests locally with:

```powershell
winget validate --manifest manifests\g\Gopass\GopassGUI\0.1.0
```

---

## Verifying Checksums, Signatures & SBOMs

Every GitHub Release publishes:

- `gopass-gui_<version>_SHA256SUMS` — SHA-256 checksums for all release assets
  and SBOMs.
- `gopass-gui_<version>_SHA256SUMS.sig` — Detached ASCII-armored GPG signature.
- `gopass-gui_<version>_SHA256SUMS.sigstore.json` — Keyless Sigstore Cosign
  bundle signed via GitHub Actions OIDC.
- `gopass-gui-<version>-source.spdx.json`,
  `gopass-gui-<version>-source.cdx.json`, and per-package `*.spdx.json` SBOMs
  generated by Syft.

### 1. Verify Keyless Sigstore Cosign Signature

```bash
VERSION=0.1.0
cosign verify-blob \
  --bundle "gopass-gui_${VERSION}_SHA256SUMS.sigstore.json" \
  --certificate-identity-regexp '^https://github\.com/gopasspw/gopass-gui/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "gopass-gui_${VERSION}_SHA256SUMS"
```

### 2. Verify GPG Signature

```bash
gpg --verify "gopass-gui_${VERSION}_SHA256SUMS.sig" "gopass-gui_${VERSION}_SHA256SUMS"
```

### 3. Verify Downloaded Artifact Checksum

```bash
sha256sum --ignore-missing -c "gopass-gui_${VERSION}_SHA256SUMS"
```

### 4. Inspect Syft SBOMs

```bash
jq '.packages[] | "\(.name)@\(.versionInfo) (\(.licenseConcluded // .licenseDeclared // "unknown"))"' \
  "gopass-gui-${VERSION}-source.spdx.json"
```

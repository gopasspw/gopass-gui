# Contributing

Thank you for your interest in contributing to `gopass-gui`!

- If you have a small fix or improvement, feel free to open a pull request directly.
- For larger features or architectural changes, please open an issue first to discuss the design and avoid duplicated effort.
- Follow the organization conventions in [`gopass/docs/conventions.md`](https://github.com/gopasspw/gopass/blob/master/docs/conventions.md) and the project-specific architecture/security rules in [AGENTS.md](AGENTS.md).

## Prerequisites

Unlike the core `gopass` CLI (`CGO_ENABLED=0`), `gopass-gui` uses [Fyne](https://fyne.io/) and requires `CGO_ENABLED=1` with a C compiler and platform graphics libraries:

- **Linux (Debian/Ubuntu):** `sudo apt-get install gcc libgl1-mesa-dev xorg-dev libxkbcommon-dev`
- **macOS:** Xcode Command Line Tools (`xcode-select --install`)
- **Windows:** MinGW-w64 / MSYS2 GCC toolchain

## Pull Request Checklist

- Branch from `master` and rebase onto the latest `master` before opening a PR.
- Keep commits focused and self-contained.
- Add or update tests for every bug fix or feature:
  - Keep `internal/controller` and `internal/sanitize` free of Fyne imports and tested with `go test -race`.
  - Test Fyne widgets, views, and modals headlessly using `fyne.io/fyne/v2/test` so tests run in CI without X11/Wayland.
- Preserve all security invariants documented in [SECURITY.md](SECURITY.md) and [AGENTS.md](AGENTS.md) (no WebView/JS/npm, no raw Fyne clipboard for secrets, no OS keystroke auto-type, no unsolicited network calls, and strict sanitization of untrusted store data).
- Every commit **must** include a [Developer Certificate of Origin](https://developercertificate.org/) (`Signed-off-by:`) trailer (`git commit --signoff`).
- Write every commit subject and PR title as a valid [Conventional Commit](https://www.conventionalcommits.org/en/v1.0.0/) (<=72 chars, lowercase imperative mood, no trailing period):
  - **Types:** `feat`, `fix`, `security`, `perf`, `refactor`, `revert`, `deps`, `docs`, `test`, `build`, `ci`, `chore`
  - **Scopes:** `cmd`, `controller`, `core`, `sanitize`, `views`, `modals`, `lock`, `tray`, `clipboard`, `pair`, `packaging`, `deps`, `docs`, `ci`, `build`
- Every new direct or transitive dependency must pass `license-lint --config .license-lint.yml` (MIT, BSD, Apache-2.0, ISC, MPL-2.0; zero GPL/LGPL/AGPL).
- Never commit `go.work`, `go.work.sum`, or local `replace` directives in `go.mod`.

## Local Verification Gate

Run the full check suite before opening or updating a pull request:

```bash
make fmt          # Format Go files (gofumpt) and tidy modules
make test         # Run unit & headless Fyne tests with -race
make codequality  # Run license-lint, golangci-lint, and govulncheck
```

## Co-Developing with `../gopass`

When developing against unreleased changes in a sibling `../gopass` checkout, create a local untracked Go workspace:

```bash
go work init ../gopass .
```

Before opening a PR in `gopass-gui`, wait for the required `gopass` tag to be released, remove `go.work` / `go.work.sum`, pin the released version in `go.mod`, and verify `make test && make codequality`.

## Releasing & Packaging

See [docs/packaging.md](docs/packaging.md) for local packaging, code signing, notarization, and release instructions.

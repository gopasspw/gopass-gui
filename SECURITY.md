# Security Policy

> [!WARNING]
> **Experimental software — not security reviewed.**
> `gopass-gui` is currently experimental, has **not** undergone a security review, and may change in any way. Use it at your own risk.

## Supported Versions

`gopass-gui` is currently in an experimental phase with no security-supported release branches or backports. Fixes are provided on a best-effort basis on `master` and the latest release only.

| Version | Supported |
|---|---|
| `0.1.x` (latest) | Experimental (best-effort only) |
| Older releases | No |

## Reporting Issues

**We do not accept vulnerability reports for `gopass-gui` at this point.** Please do **not** submit private vulnerability reports or GitHub Security Advisories for `gopass-gui`.

**Every issue — including suspected security issues — should be reported as a regular public GitHub issue:**

- <https://github.com/gopasspw/gopass-gui/issues>

**Never paste real passwords, private keys, or TOTP seeds into an issue.**

When reporting an issue, please include:

- A clear description of the issue and its impact.
- Step-by-step reproduction instructions or a minimal proof of concept.
- Your OS, display server (Wayland/X11/macOS/Windows), `gopass-gui --version` output, and crypto/storage backend.

If an issue lies in the core `github.com/gopasspw/gopass` library, cryptography, store format, or CLI itself (independent of `gopass-gui`), follow the core repository's security policy instead:

- <https://github.com/gopasspw/gopass/security/advisories/new>

## Threat Model & Security Guarantees

`gopass-gui` aims to inherit the threat model documented in [`gopass/docs/security.md`](https://github.com/gopasspw/gopass/blob/master/docs/security.md) and enforce the following desktop GUI invariants (note that the implementation has **not yet been security reviewed**):

- **Zero WebView / JavaScript / npm surface:** Pure Go and native Fyne widgets only.
- **Untrusted store content hygiene:** Every untrusted string from password stores, recipients, Git commits, and errors is sanitized (C0/C1 control characters and Unicode Bidi overrides stripped) before rendering; clickable URLs strictly allow `http://` and `https://` with a non-empty host.
- **Fail-closed security modals:** Recipient hash pinning (`recipients.check`), public-key imports, SSH host-key verification, and destructive confirmations fail closed on cancel or close with zero auto-approve shortcuts.
- **Concealed clipboard & detached `--unclip`:** Secret copies route exclusively through `github.com/gopasspw/gopass/pkg/clipboard` (concealed/transient OS pasteboard hints + Argon2id-verified auto-clear).
- **Auto-lock & buffer clearing:** Manual lock, idle timeout, and OS screen-lock/sleep signals lock the store and clear active decrypted UI buffers.
- **No OS keystroke auto-type & no unsolicited network calls:** Zero accessibility/keystroke-injection permissions, telemetry, crash reporting, or background update checks.

## Verifying Releases

Every official GitHub Release includes SHA-256 checksums signed with both GPG (`.sig`) and keyless Sigstore Cosign (`.sigstore.json`), plus SPDX and CycloneDX SBOMs. See [docs/packaging.md](docs/packaging.md#verifying-checksums-signatures--sboms) for verification commands.

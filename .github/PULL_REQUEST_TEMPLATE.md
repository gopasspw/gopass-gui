## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Fixes #... -->

## Checklist

- [ ] PR title and commit subjects follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) (`type(scope): lowercase imperative`).
- [ ] Every commit includes a `Signed-off-by:` DCO trailer (`git commit --signoff`).
- [ ] `make fmt`, `make test` (`-race`), and `make codequality` (`license-lint`, `golangci-lint`, `govulncheck`) pass locally.
- [ ] Pure-Go packages (`internal/controller`, `internal/sanitize`) remain free of Fyne imports; Fyne UI changes include headless tests (`fyne.io/fyne/v2/test`).
- [ ] Security invariants preserved (TB-1 untrusted text sanitization, `http(s)`-only URLs, fail-closed modals, `pkg/clipboard` only for secrets, no secrets in `Preferences()` or logs, no unsolicited network calls).
- [ ] No `go.work`, `go.work.sum`, or `replace` directives committed.

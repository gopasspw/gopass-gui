// Package sanitize provides TB-1 untrusted text and URL sanitization helpers
// for gopass-gui, mirroring gopass/internal/out/display.go semantics.
package sanitize

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Untrusted sanitizes a single-line string from an untrusted origin (such as
// secret paths, mount aliases, recipient IDs, Git commit subjects, or error
// messages) by stripping all C0/C1 control characters (including ESC, OSC
// introducers, CR, LF, TAB, NUL, DEL) and Unicode Bidi_Control formatting
// characters that could spoof displayed text order.
func Untrusted(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}

		return r
	}, s)
}

// UntrustedText sanitizes multi-line text (such as secret notes or diffs):
// it preserves newlines ('\n') and horizontal tabs ('\t') while stripping all
// other C0/C1 control characters (including '\r', ESC, NUL, DEL) and Unicode
// Bidi_Control formatting characters.
func UntrustedText(s string) string {
	return strings.Map(func(r rune) rune {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}

		return r
	}, s)
}

// Truncated sanitizes s with Untrusted and then bounds its rendered byte length
// at the last complete UTF-8 rune boundary at or before maxBytes, appending
// "..." when truncation occurs. A non-positive maxBytes disables truncation
// while still sanitizing s.
func Truncated(s string, maxBytes int) string {
	clean := Untrusted(s)
	if maxBytes <= 0 || len(clean) <= maxBytes {
		return clean
	}

	var b strings.Builder
	b.Grow(maxBytes + 3)

	for _, r := range clean {
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}

		b.WriteRune(r)
	}

	b.WriteString("...")

	return b.String()
}

// SafeHTTPURL parses and validates raw against a strict http/https allowlist.
// It rejects empty inputs, inputs containing control or Bidi_Control runes,
// opaque URLs, missing/empty hostnames, and any non-http/https scheme
// (such as javascript:, file:, data:, smb:, cmd:, or ftp:).
func SafeHTTPURL(raw string) (*url.URL, bool) {
	trimmed := strings.Trim(raw, " ")
	if trimmed == "" {
		return nil, false
	}

	if hasUnsafeRune(trimmed) {
		return nil, false
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, false
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}

	if u.Opaque != "" || !u.IsAbs() {
		return nil, false
	}

	if u.Host == "" || u.Hostname() == "" {
		return nil, false
	}

	u.Scheme = scheme

	return u, true
}

func hasUnsafeRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return true
		}
	}

	return false
}

package sanitize

import (
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUntrusted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty string",
			in:   "",
			want: "",
		},
		{
			name: "printable ascii and multibyte unicode preserved",
			in:   "work/github.com/alice αβγ 🔑",
			want: "work/github.com/alice αβγ 🔑",
		},
		{
			name: "strips ANSI CSI color and clear screen escapes",
			in:   "\x1b[31mpwned\x1b[0m\x1b[2J",
			want: "[31mpwned[0m[2J",
		},
		{
			name: "strips OSC title and clipboard escapes",
			in:   "\x1b]0;pwned\x07gopass\x1b]52;c;eA==\x07",
			want: "]0;pwnedgopass]52;c;eA==",
		},
		{
			name: "strips NUL and C0 controls including whitespace controls",
			in:   "a\x00b\x01c\x08d\ne\rf\tg\x1fh",
			want: "abcdefgh",
		},
		{
			name: "strips DEL and C1 controls including CSI and OSC",
			in:   "a\x7fb\u0080c\u009bd\u009de\u009ff",
			want: "abcdef",
		},
		{
			name: "strips Bidi RLO LRO PDF LRE RLE spoofing",
			in:   "invoice_\u202egnp.exe\u202c_\u202dsafe\u202a\u202b",
			want: "invoice_gnp.exe_safe",
		},
		{
			name: "strips Bidi isolates FSI LRI RLI PDI and marks LRM RLM ALM",
			in:   "abc\u2066def\u2067ghi\u2068jkl\u2069mno\u200ep\u200fq\u061cr",
			want: "abcdefghijklmno" + "pqr",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := Untrusted(tc.in)
			assert.Equal(t, tc.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}
}

func TestUntrustedText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "preserves newlines and tabs",
			in:   "line1\tcol2\nline2\n",
			want: "line1\tcol2\nline2\n",
		},
		{
			name: "strips carriage return to prevent line overwrite spoofing",
			in:   "visible\r\nnext\rhidden",
			want: "visible\nnext" + "hidden",
		},
		{
			name: "strips NUL ESC DEL and C1 while keeping newlines",
			in:   "\x00\x1b[2Jhello\x7f\u009b\nworld\x1b]52;c;eA==\x07",
			want: "[2Jhello\nworld]52;c;eA==",
		},
		{
			name: "strips all Bidi controls across lines",
			in:   "key: \u202evalue\u2069\n\u2068note\u202d\t\u200fend",
			want: "key: value\nnote\tend",
		},
		{
			name: "preserves multibyte runes",
			in:   "αβγ ✔\nüöä 🔑",
			want: "αβγ ✔\nüöä 🔑",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := UntrustedText(tc.in)
			assert.Equal(t, tc.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}
}

func TestTruncated(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		in       string
		maxBytes int
		want     string
	}{
		{
			name:     "short string passes through unchanged",
			in:       "abc",
			maxBytes: 10,
			want:     "abc",
		},
		{
			name:     "exact fit has no ellipsis",
			in:       "abcde",
			maxBytes: 5,
			want:     "abcde",
		},
		{
			name:     "ascii truncation adds ellipsis",
			in:       "abcdefgh",
			maxBytes: 5,
			want:     "abcde...",
		},
		{
			name:     "two-byte UTF-8 respects rune boundary",
			in:       "αβγδε",
			maxBytes: 5,
			want:     "αβ...",
		},
		{
			name:     "four-byte emoji respects rune boundary",
			in:       "🔑🔐🔒",
			maxBytes: 6,
			want:     "🔑...",
		},
		{
			name:     "maxBytes smaller than first multibyte rune returns ellipsis",
			in:       "🔑abc",
			maxBytes: 2,
			want:     "...",
		},
		{
			name:     "zero maxBytes disables truncation but still sanitizes",
			in:       "\x1b\u202eabc",
			maxBytes: 0,
			want:     "abc",
		},
		{
			name:     "negative maxBytes disables truncation but still sanitizes",
			in:       "a\x00b\nb",
			maxBytes: -5,
			want:     "abb",
		},
		{
			name:     "sanitizes before measuring byte limit",
			in:       "\x1b\u202egopass/1.2.3-long",
			maxBytes: 8,
			want:     "gopass/1...",
		},
		{
			name:     "control chars stripped so remaining text fits without ellipsis",
			in:       "\x00\u202eabc\x07",
			maxBytes: 3,
			want:     "abc",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := Truncated(tc.in, tc.maxBytes)
			assert.Equal(t, tc.want, got)
			assert.True(t, utf8.ValidString(got))
		})
	}
}

func TestSafeHTTPURL(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name       string
		raw        string
		wantScheme string
		wantHost   string
	}{
		{
			name:       "standard https URL",
			raw:        "https://example.com/login?next=/vault",
			wantScheme: "https",
			wantHost:   "example.com",
		},
		{
			name:       "standard http URL with port",
			raw:        "http://localhost:8080/admin",
			wantScheme: "http",
			wantHost:   "localhost:8080",
		},
		{
			name:       "uppercase scheme normalized",
			raw:        "HTTPS://GitHub.com/gopasspw/gopass",
			wantScheme: "https",
			wantHost:   "GitHub.com",
		},
		{
			name:       "surrounding ASCII spaces trimmed",
			raw:        "  https://example.org/path  ",
			wantScheme: "https",
			wantHost:   "example.org",
		},
		{
			name:       "IPv6 host",
			raw:        "https://[2001:db8::1]:8443/",
			wantScheme: "https",
			wantHost:   "[2001:db8::1]:8443",
		},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			t.Parallel()

			u, ok := SafeHTTPURL(tc.raw)
			require.True(t, ok)
			require.NotNil(t, u)
			assert.Equal(t, tc.wantScheme, u.Scheme)
			assert.Equal(t, tc.wantHost, u.Host)
		})
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "whitespace only", raw: "   "},
		{name: "javascript scheme", raw: "javascript:alert(1)"},
		{name: "uppercase javascript scheme", raw: "JAVASCRIPT:alert(1)"},
		{name: "javascript with embedded tab", raw: "java\tscript:alert(1)"},
		{name: "file scheme", raw: "file:///etc/passwd"},
		{name: "file scheme with host", raw: "file://localhost/etc/passwd"},
		{name: "data scheme", raw: "data:text/html,<script>alert(1)</script>"},
		{name: "smb scheme", raw: "smb://attacker.example/share"},
		{name: "cmd scheme", raw: "cmd://calc.exe"},
		{name: "ftp scheme", raw: "ftp://example.com/file"},
		{name: "gopass ref scheme", raw: "gopass://websites/example.com"},
		{name: "vbscript scheme", raw: "vbscript:msgbox(1)"},
		{name: "scheme-relative URL", raw: "//example.com/path"},
		{name: "relative path", raw: "/login"},
		{name: "bare domain without scheme", raw: "example.com"},
		{name: "missing host", raw: "https:///path"},
		{name: "port without hostname", raw: "https://:443/path"},
		{name: "opaque https URL without slashes", raw: "https:example.com/path"},
		{name: "embedded newline", raw: "https://example.com/\nfoo"},
		{name: "embedded NUL", raw: "https://example.com/\x00"},
		{name: "embedded ESC", raw: "https://example.com/\x1b[31m"},
		{name: "embedded Bidi RLO", raw: "https://example.com/\u202eevil"},
		{name: "embedded Bidi FSI", raw: "https://\u2068example.com"},
		{name: "leading tab control", raw: "\thttps://example.com"},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()

			u, ok := SafeHTTPURL(tc.raw)
			assert.False(t, ok, "expected URL %q to be rejected", tc.raw)
			assert.Nil(t, u)
		})
	}
}

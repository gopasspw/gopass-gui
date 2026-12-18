package views

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/gopasspw/gopass/pkg/gopass/secrets/secparse"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	editorKVSeparator = ": "
	yamlDocSeparator  = "---"
)

// StructuredSecret represents the structured fields edited in SecretEditor.
type StructuredSecret struct {
	Password string
	Keys     []controller.KVEntry
	Notes    string
	UseYAML  bool
}

// Wipe clears all sensitive string fields in StructuredSecret.
func (s *StructuredSecret) Wipe() {
	if s == nil {
		return
	}

	s.Password = ""
	s.Notes = ""
	for i := range s.Keys {
		s.Keys[i].Key = ""
		for j := range s.Keys[i].Values {
			s.Keys[i].Values[j] = ""
		}

		s.Keys[i].Values = nil
	}

	s.Keys = nil
}

// ValidateSecretPath checks that path is a safe, well-formed gopass secret path.
// It rejects empty paths, leading/trailing whitespace or slashes, backslashes,
// control or Bidi characters, path traversal segments, and reserved store metadata names.
func ValidateSecretPath(path string) error {
	if path == "" {
		return errors.New("secret path must not be empty")
	}

	if strings.TrimSpace(path) != path {
		return errors.New("secret path must not have leading or trailing whitespace")
	}

	if strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return errors.New("secret path must not start or end with '/'")
	}

	if strings.ContainsRune(path, '\\') {
		return errors.New("secret path must not contain backslashes")
	}

	if sanitize.Untrusted(path) != path {
		return errors.New("secret path contains forbidden control or bidirectional characters")
	}

	for seg := range strings.SplitSeq(path, "/") {
		if seg == "" {
			return errors.New("secret path must not contain empty path segments")
		}

		switch seg {
		case ".", "..", ".git", ".gpg-id", ".age-recipients", ".public-keys":
			return fmt.Errorf("secret path segment %q is reserved", sanitize.Untrusted(seg))
		}
	}

	return nil
}

// SerializeStructuredSecret encodes a StructuredSecret into raw gopass secret
// bytes (AKV format by default, or YAML format with a --- separator when
// sec.UseYAML is set or notes contain AKV-ambiguous lines).
func SerializeStructuredSecret(sec StructuredSecret) ([]byte, error) {
	if strings.ContainsAny(sec.Password, "\r\n") {
		return nil, errors.New("password must not contain newline characters")
	}

	cleanKVs, err := normalizeAndValidateKVs(sec.Keys)
	if err != nil {
		return nil, err
	}

	notes := normalizeLineEndings(sec.Notes)
	useYAML := sec.UseYAML || (notesNeedYAMLSeparator(notes) && !hasDuplicateKVKeys(cleanKVs))

	if useYAML {
		return serializeAsYAML(sec.Password, cleanKVs, notes)
	}

	return serializeAsAKV(sec.Password, cleanKVs, notes)
}

// ParseRawSecret parses raw secret bytes (AKV, YAML with ---, or legacy MIME)
// into a StructuredSecret. When raw contains a standalone "---" separator line,
// it parses strictly via secrets.ParseYAML so malformed YAML is reported rather
// than silently reinterpreted.
func ParseRawSecret(raw []byte) (StructuredSecret, error) {
	if len(raw) == 0 {
		return StructuredSecret{}, nil
	}

	if hasStandaloneYAMLMarker(raw) {
		y, err := secrets.ParseYAML(raw)
		if err != nil {
			return StructuredSecret{}, fmt.Errorf("invalid YAML secret: %w", err)
		}

		return extractStructured(y, true), nil
	}

	sec, err := secparse.Parse(raw)
	if err != nil {
		return StructuredSecret{}, fmt.Errorf("parse secret: %w", err)
	}

	return extractStructured(sec, false), nil
}

type parsedSecretReader interface {
	Password() string
	Keys() []string
	Values(key string) ([]string, bool)
	Body() string
}

func extractStructured(sec parsedSecretReader, isYAML bool) StructuredSecret {
	keys := sec.Keys()
	kvs := make([]controller.KVEntry, 0, len(keys))
	for _, k := range keys {
		vals, _ := sec.Values(k)
		kvs = append(kvs, controller.KVEntry{
			Key:    k,
			Values: slices.Clone(vals),
		})
	}

	body := strings.TrimSuffix(normalizeLineEndings(sec.Body()), "\n")

	return StructuredSecret{
		Password: sec.Password(),
		Keys:     kvs,
		Notes:    body,
		UseYAML:  isYAML,
	}
}

func normalizeAndValidateKVs(entries []controller.KVEntry) ([]controller.KVEntry, error) {
	out := make([]controller.KVEntry, 0, len(entries))
	for _, kv := range entries {
		key := strings.TrimSpace(kv.Key)
		vals := kv.Values
		if len(vals) == 0 {
			vals = []string{""}
		}

		for _, v := range vals {
			if key == "" && v == "" {
				continue
			}

			if key == "" {
				return nil, errors.New("field key must not be empty")
			}

			if strings.ContainsAny(key, "\r\n") || strings.Contains(key, editorKVSeparator) {
				return nil, fmt.Errorf("invalid field key %q: must not contain newlines or ': '", sanitize.Untrusted(key))
			}

			if strings.ContainsAny(v, "\r\n") {
				return nil, fmt.Errorf("invalid value for field %q: must not contain newlines", sanitize.Untrusted(key))
			}

			out = append(out, controller.KVEntry{
				Key:    key,
				Values: []string{v},
			})
		}
	}

	return out, nil
}

func serializeAsAKV(password string, kvs []controller.KVEntry, notes string) ([]byte, error) {
	a := secrets.NewAKV()
	a.SetPassword(password)

	for _, kv := range kvs {
		for _, v := range kv.Values {
			if err := a.Add(kv.Key, v); err != nil {
				return nil, fmt.Errorf("add field %q: %w", sanitize.Untrusted(kv.Key), err)
			}
		}
	}

	if notes != "" {
		if !strings.HasSuffix(notes, "\n") {
			notes += "\n"
		}

		if _, err := a.Write([]byte(notes)); err != nil {
			return nil, fmt.Errorf("write notes: %w", err)
		}
	}

	return slices.Clone(a.Bytes()), nil
}

func serializeAsYAML(password string, kvs []controller.KVEntry, notes string) ([]byte, error) {
	if len(kvs) == 0 {
		var buf bytes.Buffer
		buf.WriteString(password)
		buf.WriteByte('\n')
		if notes != "" {
			buf.WriteString(notes)
			if !strings.HasSuffix(notes, "\n") {
				buf.WriteByte('\n')
			}
		}

		buf.WriteString(yamlDocSeparator + "\n")

		return slices.Clone(buf.Bytes()), nil
	}

	y, err := secrets.ParseYAML([]byte("\n" + yamlDocSeparator + "\n"))
	if err != nil {
		return nil, fmt.Errorf("initialize YAML secret: %w", err)
	}

	y.SetPassword(password)

	if notes != "" {
		body := notes
		if !strings.HasSuffix(body, "\n") {
			body += "\n"
		}

		if _, err := y.Write([]byte(body)); err != nil {
			return nil, fmt.Errorf("write YAML notes: %w", err)
		}
	}

	for _, kv := range kvs {
		if len(kv.Values) == 1 {
			if err := y.Set(kv.Key, kv.Values[0]); err != nil {
				return nil, fmt.Errorf("set YAML field %q: %w", sanitize.Untrusted(kv.Key), err)
			}

			continue
		}

		if err := y.Set(kv.Key, kv.Values); err != nil {
			return nil, fmt.Errorf("set YAML field %q: %w", sanitize.Untrusted(kv.Key), err)
		}
	}

	raw, err := y.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("encode YAML secret: %w", err)
	}

	return slices.Clone(raw), nil
}

func hasStandaloneYAMLMarker(raw []byte) bool {
	norm := normalizeLineEndings(string(raw))
	for line := range strings.SplitSeq(norm, "\n") {
		if line == yamlDocSeparator {
			return true
		}
	}

	return false
}

func notesNeedYAMLSeparator(notes string) bool {
	if notes == "" {
		return false
	}

	for line := range strings.SplitSeq(notes, "\n") {
		if strings.Contains(line, editorKVSeparator) || line == yamlDocSeparator {
			return true
		}
	}

	return false
}

func hasDuplicateKVKeys(kvs []controller.KVEntry) bool {
	seen := make(map[string]bool, len(kvs))
	for _, kv := range kvs {
		if seen[kv.Key] {
			return true
		}

		seen[kv.Key] = true
	}

	return false
}

func normalizeLineEndings(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

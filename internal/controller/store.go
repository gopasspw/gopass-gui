// Package controller implements pure-Go headless UI state machines for
// gopass-gui against the narrow StoreClient boundary. It intentionally has
// zero Fyne imports so every controller runs cleanly under go test -race.
package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// RootMountFilter selects only secrets stored in the root store (excluding
// all mounted leaf stores) in tree builders and search queries.
const RootMountFilter = "<root>"

var (
	// ErrReadOnly is returned when a mutation is attempted against a store
	// whose EffectivePolicy.ReadOnly is true.
	ErrReadOnly = errors.New("store is read-only")

	// ErrLocked is returned when a vault operation is attempted while the
	// vault is locked.
	ErrLocked = errors.New("vault is locked")

	// ErrDeclined is returned when an explicit security confirmation modal
	// is canceled, closed, or unavailable (fail-closed).
	ErrDeclined = errors.New("operation declined by user")

	// ErrRecipientPinMismatch is returned when recipients.check v2 detects
	// a hash mismatch requiring explicit user review and acknowledgement.
	ErrRecipientPinMismatch = errors.New("recipient pin mismatch requires acknowledgement")
)

// RecipientPinMismatchError wraps ErrRecipientPinMismatch with structured pin
// status details so SyncController can route them to the TOFU review modal.
type RecipientPinMismatchError struct {
	Mount    string
	Statuses []RecipientPinStatus
	Cause    error
}

// Error implements the error interface using sanitized untrusted fields.
func (e *RecipientPinMismatchError) Error() string {
	mount := sanitize.Untrusted(e.Mount)
	if mount == "" {
		mount = RootMountFilter
	}

	if e.Cause != nil {
		return fmt.Sprintf("recipient pin mismatch on %s: %s", mount, sanitize.Untrusted(e.Cause.Error()))
	}

	return fmt.Sprintf("recipient pin mismatch on %s (%d file(s))", mount, len(e.Statuses))
}

// Unwrap returns ErrRecipientPinMismatch so errors.Is works reliably.
func (e *RecipientPinMismatchError) Unwrap() error {
	return ErrRecipientPinMismatch
}

// EffectivePolicy mirrors monotonic per-store protective settings from gopass
// (core.readonly, show.safecontent, additive show.hidden-keys, core.cliptimeout,
// generate.length/symbols/strict, pwgen.xkcd-len, and user-only
// gui.autolock-minutes / gui.tray).
type EffectivePolicy struct {
	ReadOnly        bool
	SafeContent     bool
	HiddenKeys      []string
	ClipTimeoutSec  int
	AutoLockMin     int
	TrayEnabled     bool
	GenerateLength  int
	GenerateSymbols bool
	GenerateStrict  bool
	XKCDLength      int
}

// Clone returns a defensive copy of the policy.
func (p EffectivePolicy) Clone() EffectivePolicy {
	out := p
	if len(p.HiddenKeys) > 0 {
		out.HiddenKeys = slices.Clone(p.HiddenKeys)
	}

	return out
}

// IsKeyHidden reports whether key matches any configured additive hidden key
// (case-insensitive).
func (p EffectivePolicy) IsKeyHidden(key string) bool {
	for _, hk := range p.HiddenKeys {
		if strings.EqualFold(hk, key) {
			return true
		}
	}

	return false
}

// MountInfo describes a configured root or mounted leaf store.
type MountInfo struct {
	Alias         string // "" for root store.
	Path          string
	CryptoBackend string // "gpg", "openpgp", "age".
	Storage       string // "gitfs", "gogit", "fs".
	ReadOnly      bool
}

// SecretView is a decrypted, structured representation of a secret.
// Callers MUST avoid logging raw fields and MUST clear buffers via Wipe().
type SecretView struct {
	Path     string
	Mount    string
	Revision string
	Password string
	Keys     []KVEntry
	Body     string
	Raw      []byte
	Ref      string // Non-empty if gopass:// reference.
	HasOTP   bool
	IsBinary bool
	MimeType string
}

// Wipe clears all decrypted secret fields and zeroes the Raw byte slice.
func (s *SecretView) Wipe() {
	if s == nil {
		return
	}

	clear(s.Raw)
	s.Raw = nil
	s.Password = ""
	s.Body = ""
	s.Ref = ""

	for i := range s.Keys {
		s.Keys[i].Key = ""
		for j := range s.Keys[i].Values {
			s.Keys[i].Values[j] = ""
		}

		s.Keys[i].Values = nil
	}

	s.Keys = nil
}

// SafeStr returns a sanitized, non-secret summary suitable for logs or errors.
// It never includes Password, Body, Raw, Ref, or KV values.
func (s *SecretView) SafeStr() string {
	if s == nil {
		return "SecretView<nil>"
	}

	return fmt.Sprintf(
		"SecretView{path=%q, mount=%q, rev=%q, keys=%d, hasOTP=%t, binary=%t}",
		sanitize.Untrusted(s.Path),
		sanitize.Untrusted(s.Mount),
		sanitize.Untrusted(s.Revision),
		len(s.Keys),
		s.HasOTP,
		s.IsBinary,
	)
}

// String implements fmt.Stringer using SafeStr so accidental formatting never
// leaks secret material.
func (s *SecretView) String() string {
	return s.SafeStr()
}

// Clone returns a deep copy of the SecretView so callers cannot mutate or
// alias internal controller buffers.
func (s *SecretView) Clone() *SecretView {
	if s == nil {
		return nil
	}

	cp := *s

	if s.Raw != nil {
		cp.Raw = slices.Clone(s.Raw)
	}

	if s.Keys != nil {
		cp.Keys = make([]KVEntry, len(s.Keys))
		for i, kv := range s.Keys {
			cp.Keys[i] = KVEntry{
				Key:    kv.Key,
				Values: slices.Clone(kv.Values),
			}
		}
	}

	return &cp
}

// KVEntry represents a single structured YAML/KV field in a secret.
type KVEntry struct {
	Key    string
	Values []string
}

// RevisionInfo describes a single VCS revision of a secret.
type RevisionInfo struct {
	Hash    string
	Author  string
	Date    time.Time
	Subject string
}

// OTPCode holds a computed time-based or counter-based OTP token.
type OTPCode struct {
	Code      string
	ExpiresAt time.Time
	Period    int
}

// Wipe clears the OTP code from the struct.
func (o *OTPCode) Wipe() {
	if o == nil {
		return
	}

	o.Code = ""
}

// SafeStr returns a non-secret representation of OTPCode without the token.
func (o *OTPCode) SafeStr() string {
	if o == nil {
		return "OTPCode<nil>"
	}

	return fmt.Sprintf("OTPCode{expiresAt=%s, period=%d}", o.ExpiresAt.UTC().Format(time.RFC3339), o.Period)
}

// String implements fmt.Stringer without leaking the OTP code.
func (o *OTPCode) String() string {
	return o.SafeStr()
}

// ConflictInfo describes an unresolved Git merge conflict file.
type ConflictInfo struct {
	BasePath     string
	ConflictPath string
	Mount        string
	ShortSHA     string
}

// RecipientPinStatus describes a recipients.check v2 pin verification result.
type RecipientPinStatus struct {
	Mount       string
	RelPath     string
	Backend     string
	ExpectedPin string
	ActualPin   string
	Added       []string
	Removed     []string
	NeedsAck    bool
}

// Clone returns a deep copy of RecipientPinStatus.
func (r RecipientPinStatus) Clone() RecipientPinStatus {
	out := r
	if r.Added != nil {
		out.Added = slices.Clone(r.Added)
	}

	if r.Removed != nil {
		out.Removed = slices.Clone(r.Removed)
	}

	return out
}

// RecipientInfo describes a recipient key and its ADR A-13 diagnostic state.
type RecipientInfo struct {
	ID          string
	DisplayName string
	Status      string // "valid", "expired", "revoked", "missing", "unusable".
	Diagnostic  string
}

// PasskeyInfo describes a stored WebAuthn/FIDO2 passkey metadata entry.
type PasskeyInfo struct {
	SecretPath string
	RPID       string
	UserName   string
	CredID     string
	CreatedAt  time.Time
}

// AuditFinding describes a single finding returned by vault auditing.
type AuditFinding struct {
	SecretPath string
	Severity   string
	Reason     string
}

// PasswordGenMode selects the password generation algorithm for GeneratePasswordOpts.
type PasswordGenMode string

const (
	// PasswordGenModeStandard generates a random cryptic password.
	PasswordGenModeStandard PasswordGenMode = "standard"

	// PasswordGenModeMemorable generates a memorable word-based password.
	PasswordGenModeMemorable PasswordGenMode = "memorable"

	// PasswordGenModeXKCD generates a multi-word XKCD passphrase.
	PasswordGenModeXKCD PasswordGenMode = "xkcd"
)

// GeneratePasswordOpts configures password generation via pkg/pwgen.
type GeneratePasswordOpts struct {
	Mount     string
	Mode      PasswordGenMode
	Length    int
	Symbols   bool
	Strict    bool
	Memorable bool
	Words     int
	Separator string
}

// StoreClient is the pure-Go interface mocked in D1-1 and implemented by
// internal/core over *api.Gopass in D1-2 (after Gate 0 / G0-11).
type StoreClient interface {
	// Lifecycle & Policy.
	EffectivePolicy(ctx context.Context, pathOrMount string) (EffectivePolicy, error)
	Lock() error
	Close(ctx context.Context) error

	// Navigation & Read.
	Mounts(ctx context.Context) ([]MountInfo, error)
	List(ctx context.Context) ([]string, error)
	Exists(ctx context.Context, name string) bool
	Get(ctx context.Context, name, revision string) (*SecretView, error)
	RawGet(ctx context.Context, name string) ([]byte, error)
	ListRevisions(ctx context.Context, name string) ([]RevisionInfo, error)
	OTPCode(ctx context.Context, name string) (*OTPCode, error)

	// Mutations (must refuse when EffectivePolicy.ReadOnly is true).
	Set(ctx context.Context, name string, raw []byte) error
	Remove(ctx context.Context, name string) error
	Rename(ctx context.Context, src, dst string) error
	Copy(ctx context.Context, src, dst string) error
	GeneratePassword(ctx context.Context, opts GeneratePasswordOpts) (string, error)

	// Sync, Conflicts & Recipients TOFU.
	Sync(ctx context.Context) error
	SyncMount(ctx context.Context, mount string) error
	ListConflicts(ctx context.Context) ([]ConflictInfo, error)
	ResolveConflict(ctx context.Context, basePath, conflictPath, choice string) error
	Recipients(ctx context.Context, mount string) ([]RecipientInfo, error)
	AddRecipient(ctx context.Context, mount, id string) error
	RemoveRecipient(ctx context.Context, mount, id string) error
	RecipientPinStatuses(ctx context.Context, mount string) ([]RecipientPinStatus, error)
	AckRecipients(ctx context.Context, mount string, expected []RecipientPinStatus) error

	// Mounts, Passkeys & Audit.
	AddMount(ctx context.Context, alias, path string) error
	RemoveMount(ctx context.Context, alias string) error
	CloneMount(ctx context.Context, remoteURL, alias string) error
	ListPasskeys(ctx context.Context) ([]PasskeyInfo, error)
	Audit(ctx context.Context, checkHIBP bool) ([]AuditFinding, error)
}

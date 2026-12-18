package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

var (
	// ErrNotInitialized is returned when no gopass password store has been
	// initialized yet on this machine.
	ErrNotInitialized = errors.New("password store is not initialized")

	// ErrAlreadyInitialized is returned when setup is attempted against a root
	// password store that is already initialized.
	ErrAlreadyInitialized = errors.New("password store is already initialized")
)

// SetupMode selects the onboarding workflow in the first-run GUI setup wizard.
type SetupMode string

const (
	// SetupModeNew initializes a fresh local root password store with an optional
	// empty Git remote.
	SetupModeNew SetupMode = "new"
	// SetupModeClone clones an existing remote Git password store as the root store.
	SetupModeClone SetupMode = "clone"
	// SetupModeCreateTeam initializes a personal root store and creates a new
	// shared team submount (optionally pushed to an empty Git remote).
	SetupModeCreateTeam SetupMode = "create-team"
	// SetupModeJoinTeam initializes a personal root store and clones an existing
	// shared team repository as a submount.
	SetupModeJoinTeam SetupMode = "join-team"
)

// SetupBackendInfo describes a crypto or storage backend offered in setup.
type SetupBackendInfo struct {
	Name        string
	Available   bool
	Default     bool
	Description string
	Reason      string
}

// SetupIdentity describes an existing usable private key identity discovered
// for a crypto backend.
type SetupIdentity struct {
	ID        string
	Formatted string
}

// SetupEnvironment summarizes the non-interactive pre-setup host environment.
type SetupEnvironment struct {
	Initialized     bool
	DefaultPath     string
	DefaultName     string
	DefaultEmail    string
	CryptoBackends  []SetupBackendInfo
	StorageBackends []SetupBackendInfo
	KeyringExists   map[string]bool
	KeyringLocked   map[string]bool
}

// DefaultCryptoBackend returns the default available crypto backend name
// (preferring "age").
func (e SetupEnvironment) DefaultCryptoBackend() string {
	for _, b := range e.CryptoBackends {
		if b.Available && b.Default {
			return b.Name
		}
	}

	for _, b := range e.CryptoBackends {
		if b.Available && b.Name == "age" {
			return b.Name
		}
	}

	for _, b := range e.CryptoBackends {
		if b.Available {
			return b.Name
		}
	}

	return "age"
}

// DefaultStorageBackend returns the default available storage backend name.
// When requireGit is true, filesystem-only "fs" is excluded.
func (e SetupEnvironment) DefaultStorageBackend(requireGit bool) string {
	for _, b := range e.StorageBackends {
		if b.Available && b.Default && (!requireGit || b.Name != "fs") {
			return b.Name
		}
	}

	for _, b := range e.StorageBackends {
		if b.Available && (!requireGit || b.Name != "fs") {
			return b.Name
		}
	}

	return "gogit"
}

// CryptoAvailable reports whether the named crypto backend is available.
func (e SetupEnvironment) CryptoAvailable(name string) bool {
	for _, b := range e.CryptoBackends {
		if strings.EqualFold(b.Name, name) {
			return b.Available
		}
	}

	return false
}

// StorageAvailable reports whether the named storage backend is available.
func (e SetupEnvironment) StorageAvailable(name string) bool {
	for _, b := range e.StorageBackends {
		if strings.EqualFold(b.Name, name) {
			return b.Available
		}
	}

	return false
}

// SetupRequest carries user inputs for first-run vault initialization.
// Callers MUST call Zero() after use to clear Passphrase from memory.
type SetupRequest struct {
	Mode           SetupMode
	CryptoBackend  string
	StorageBackend string
	Path           string
	ExistingKeyID  string
	GenerateKey    bool
	Name           string
	Email          string
	Passphrase     []byte
	RemoteURL      string
	TeamAlias      string
	TeamPath       string
	CheckKeys      bool
}

// Zero clears sensitive byte buffers in SetupRequest.
func (r *SetupRequest) Zero() {
	if r == nil {
		return
	}

	clear(r.Passphrase)
	r.Passphrase = nil
}

// SafeStr returns a sanitized, non-secret summary suitable for logs and errors.
// It never includes Passphrase material.
func (r SetupRequest) SafeStr() string {
	return fmt.Sprintf(
		"SetupRequest{mode=%q, crypto=%q, storage=%q, generateKey=%t, hasExistingKey=%t, hasPassphrase=%t, hasRemote=%t, team=%q}",
		sanitize.Untrusted(string(r.Mode)),
		sanitize.Untrusted(r.CryptoBackend),
		sanitize.Untrusted(r.StorageBackend),
		r.GenerateKey,
		strings.TrimSpace(r.ExistingKeyID) != "",
		len(r.Passphrase) > 0,
		strings.TrimSpace(r.RemoteURL) != "",
		sanitize.Untrusted(r.TeamAlias),
	)
}

// String implements fmt.Stringer without leaking passphrase material.
func (r SetupRequest) String() string {
	return r.SafeStr()
}

// SetupResult holds non-secret metadata produced by a completed setup run.
type SetupResult struct {
	StorePath       string
	CryptoBackend   string
	StorageBackend  string
	Recipients      []string
	GeneratedKeyID  string
	TeamAlias       string
	TeamPath        string
	TeamKeyExported bool
	TeamCanDecrypt  bool
	Warnings        []string
}

// SetupService abstracts live gopass setup operations behind a pure-Go seam
// implemented by internal/core and mocked cleanly in controller/view tests.
type SetupService interface {
	InspectSetup(ctx context.Context) (SetupEnvironment, error)
	ListIdentities(ctx context.Context, cryptoBackend string, passphrase []byte) ([]SetupIdentity, error)
	GeneratePassphrase(ctx context.Context) (string, error)
	Setup(ctx context.Context, req SetupRequest) (StoreClient, SetupResult, error)
}

// SetupController coordinates pre-setup inspection, validation, identity
// discovery, and vault initialization without any Fyne dependency.
type SetupController struct {
	svc SetupService
}

// NewSetupController creates a pure-Go SetupController bound to svc.
func NewSetupController(svc SetupService) *SetupController {
	return &SetupController{svc: svc}
}

// Inspect inspects the host environment without prompting or mutating disk.
func (c *SetupController) Inspect(ctx context.Context) (SetupEnvironment, error) {
	if c == nil || c.svc == nil {
		return SetupEnvironment{}, errors.New("setup service not configured")
	}

	return c.svc.InspectSetup(ctx)
}

// ListIdentities lists existing usable private key identities for cryptoBackend.
func (c *SetupController) ListIdentities(ctx context.Context, cryptoBackend string, passphrase []byte) ([]SetupIdentity, error) {
	if c == nil || c.svc == nil {
		return nil, errors.New("setup service not configured")
	}

	norm := strings.ToLower(strings.TrimSpace(cryptoBackend))
	if norm == "" {
		norm = "age"
	}

	if norm == "plain" || (norm != "age" && norm != "openpgp" && norm != "gpgcli") {
		return nil, fmt.Errorf("unsupported crypto backend %q", sanitize.Untrusted(cryptoBackend))
	}

	buf := slices.Clone(passphrase)
	defer clear(buf)

	return c.svc.ListIdentities(ctx, norm, buf)
}

// GeneratePassphrase produces a strong memorable passphrase for new keypairs.
func (c *SetupController) GeneratePassphrase(ctx context.Context) (string, error) {
	if c == nil || c.svc == nil {
		return "", errors.New("setup service not configured")
	}

	return c.svc.GeneratePassphrase(ctx)
}

// ValidateSetupRequest checks form inputs before running Setup so errors are
// caught immediately in the UI without touching disk or network.
func ValidateSetupRequest(req SetupRequest, confirmPassphrase []byte, generatedPassphrase, confirmedSaved bool) error {
	mode := req.Mode
	if mode == "" {
		mode = SetupModeNew
	}

	switch mode {
	case SetupModeNew, SetupModeClone, SetupModeCreateTeam, SetupModeJoinTeam:
	default:
		return fmt.Errorf("unsupported setup mode %q", sanitize.Untrusted(string(mode)))
	}

	remoteURL := strings.TrimSpace(req.RemoteURL)
	if err := validateSetupRemoteURL(remoteURL, mode == SetupModeClone || mode == SetupModeJoinTeam); err != nil {
		return err
	}

	storage := strings.ToLower(strings.TrimSpace(req.StorageBackend))
	if storage != "" && storage != "gitfs" && storage != "gogit" && storage != "fs" {
		return fmt.Errorf("unsupported storage backend %q", sanitize.Untrusted(req.StorageBackend))
	}

	if storage == "fs" && (mode == SetupModeClone || mode == SetupModeJoinTeam || remoteURL != "") {
		return errors.New("local filesystem storage ('fs') cannot be used with Git cloning or a Git remote")
	}

	if err := validateSetupControlChars("store path", req.Path); err != nil {
		return err
	}

	if err := validateSetupControlChars("name", req.Name); err != nil {
		return err
	}

	if err := validateSetupControlChars("email", req.Email); err != nil {
		return err
	}

	if mode != SetupModeClone {
		if err := validateSetupCryptoAndKey(req, confirmPassphrase, generatedPassphrase, confirmedSaved); err != nil {
			return err
		}
	}

	if mode == SetupModeCreateTeam || mode == SetupModeJoinTeam {
		if err := ValidateTeamMountAlias(req.TeamAlias); err != nil {
			return err
		}

		if err := validateSetupControlChars("team store path", req.TeamPath); err != nil {
			return err
		}
	}

	return nil
}

// Execute validates req and invokes SetupService.Setup, zeroing its cloned
// passphrase buffer before returning.
func (c *SetupController) Execute(ctx context.Context, req SetupRequest) (StoreClient, SetupResult, error) {
	if c == nil || c.svc == nil {
		return nil, SetupResult{}, errors.New("setup service not configured")
	}

	cloned := req
	cloned.Passphrase = slices.Clone(req.Passphrase)
	defer cloned.Zero()

	if err := ValidateSetupRequest(cloned, cloned.Passphrase, false, true); err != nil {
		return nil, SetupResult{}, err
	}

	return c.svc.Setup(ctx, cloned)
}

func validateSetupCryptoAndKey(req SetupRequest, confirmPassphrase []byte, generatedPassphrase, confirmedSaved bool) error {
	crypto := strings.ToLower(strings.TrimSpace(req.CryptoBackend))
	if crypto == "" {
		crypto = "age"
	}

	switch crypto {
	case "age", "openpgp", "gpgcli":
	case "plain":
		return errors.New("unencrypted 'plain' backend is not supported")
	default:
		return fmt.Errorf("unsupported crypto backend %q", sanitize.Untrusted(req.CryptoBackend))
	}

	existing := strings.TrimSpace(req.ExistingKeyID)
	if existing == "" && !req.GenerateKey {
		return errors.New("select an existing key or choose to generate a new key pair")
	}

	if existing != "" && req.GenerateKey {
		return errors.New("cannot use both an existing key and generate a new key pair")
	}

	if existing != "" {
		return validateSetupControlChars("key ID", existing)
	}

	name := strings.TrimSpace(req.Name)
	email := strings.TrimSpace(req.Email)
	switch crypto {
	case "openpgp":
		if strings.ContainsAny(name, "()<>") || strings.ContainsAny(email, "()<>") {
			return errors.New("OpenPGP name and email must not contain '(', ')', '<', or '>'")
		}

		if name == "" || email == "" {
			return errors.New("name and email are required to generate an OpenPGP key")
		}
	case "gpgcli":
		if name == "" || email == "" {
			return errors.New("name and email are required to generate a GPG key")
		}
	}

	if len(req.Passphrase) == 0 {
		return errors.New("enter a passphrase to protect your new key pair")
	}

	if crypto == "gpgcli" && bytes.ContainsAny(req.Passphrase, "\r\n\x00") {
		return errors.New("GPG passphrase must not contain newline or NUL characters")
	}

	if !bytes.Equal(req.Passphrase, confirmPassphrase) {
		return errors.New("passphrases do not match")
	}

	if generatedPassphrase && !confirmedSaved {
		return errors.New("please confirm that you have safely saved the generated passphrase")
	}

	return nil
}

func validateSetupRemoteURL(remoteURL string, required bool) error {
	if remoteURL == "" {
		if required {
			return errors.New("enter a Git remote URL")
		}

		return nil
	}

	if err := validateSetupControlChars("Git remote URL", remoteURL); err != nil {
		return err
	}

	if strings.HasPrefix(remoteURL, "-") {
		return errors.New("git remote URL must not start with '-'")
	}

	if strings.ContainsAny(remoteURL, " \t") {
		return errors.New("git remote URL must not contain whitespace")
	}

	return nil
}

// ValidateTeamMountAlias validates a team mount alias using the same safety
// rules enforced by gopass root.ValidateMountAlias (TB-1).
func ValidateTeamMountAlias(raw string) error {
	alias := strings.TrimSpace(raw)
	if alias == "" {
		return errors.New("team mount name must not be empty")
	}

	if strings.HasPrefix(alias, "/") || strings.HasSuffix(alias, "/") {
		return errors.New("team mount name must not start or end with '/'")
	}

	if strings.ContainsRune(alias, '\\') {
		return errors.New("team mount name must not contain '\\'")
	}

	if strings.EqualFold(alias, RootMountFilter) {
		return errors.New("team mount name must not be '<root>'")
	}

	for _, r := range alias {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("team mount name must not contain whitespace or control characters")
		}

		switch r {
		case '"', '[', ']', '#', ';':
			return fmt.Errorf("team mount name must not contain %q", r)
		}
	}

	for seg := range strings.SplitSeq(alias, "/") {
		if seg == "" {
			return errors.New("team mount name must not contain empty path segments")
		}

		if seg == "." || seg == ".." {
			return fmt.Errorf("team mount name must not contain %q segments", seg)
		}

		if strings.HasPrefix(seg, "-") {
			return errors.New("team mount name segment must not start with '-'")
		}
	}

	return nil
}

func validateSetupControlChars(field, val string) error {
	for _, r := range val {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}

	return nil
}

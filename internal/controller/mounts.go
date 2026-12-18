package controller

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// AddMountOptions configures mounting an existing local password store or
// creating and initializing a new local password store at Alias.
type AddMountOptions struct {
	Alias          string
	Path           string
	Create         bool
	CryptoBackend  string // "", "age", "openpgp", "gpgcli".
	StorageBackend string // "", "gitfs", "gogit", "fs".
	Keys           []string
}

// SafeStr returns a sanitized, non-secret summary suitable for logs and errors.
func (o AddMountOptions) SafeStr() string {
	return fmt.Sprintf(
		"AddMountOptions{alias=%q, create=%t, crypto=%q, storage=%q, keys=%d}",
		sanitize.Untrusted(o.Alias),
		o.Create,
		sanitize.Untrusted(o.CryptoBackend),
		sanitize.Untrusted(o.StorageBackend),
		len(o.Keys),
	)
}

// String implements fmt.Stringer using SafeStr.
func (o AddMountOptions) String() string {
	return o.SafeStr()
}

// MountConfigurator is an optional extension implemented by StoreClient adapters
// that support default mount path resolution, backend availability inspection,
// identity listing, and creating/mounting stores with explicit backend options.
type MountConfigurator interface {
	DefaultMountPath(alias string) string
	InspectMountBackends(ctx context.Context) (SetupEnvironment, error)
	ListMountIdentities(ctx context.Context, cryptoBackend string) ([]SetupIdentity, error)
	AddMountWithOptions(ctx context.Context, opts AddMountOptions) error
}

// BuildDefaultMountPath computes the standard gopass submount directory under
// storesDir (e.g. <XDG_DATA_HOME>/gopass/stores/<alias>, with nested '/'
// separators normalized to '-'). Returns "" when storesDir or alias is empty
// or invalid.
func BuildDefaultMountPath(storesDir, alias string) string {
	cleanBase := filepath.Clean(strings.TrimSpace(storesDir))
	if cleanBase == "" || cleanBase == "." {
		return ""
	}

	cleanAlias := strings.TrimSpace(alias)
	if err := ValidateSubmountAlias(cleanAlias); err != nil {
		return ""
	}

	parts := strings.FieldsFunc(cleanAlias, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	if len(parts) == 0 {
		return ""
	}

	for _, p := range parts {
		if p == "." || p == ".." {
			return ""
		}
	}

	cleanName := strings.Join(parts, "-")
	candidate := filepath.Clean(filepath.Join(cleanBase, cleanName))
	rel, err := filepath.Rel(cleanBase, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return ""
	}

	return candidate
}

// ValidateSubmountAlias validates a submount alias against path traversal,
// gitconfig injection, reserved VCS/device names, and TB-1 control/Bidi chars.
func ValidateSubmountAlias(alias string) error {
	if alias == "" {
		return errors.New("mount alias must not be empty")
	}

	if sanitize.Untrusted(alias) != alias {
		return errors.New("mount alias contains forbidden control or bidirectional characters")
	}

	if strings.EqualFold(alias, RootMountFilter) {
		return errors.New("mount alias must not be <root>")
	}

	if strings.HasPrefix(alias, "/") || strings.HasSuffix(alias, "/") || strings.ContainsRune(alias, '\\') {
		return errors.New("mount alias must not start/end with '/' or contain backslashes")
	}

	for _, r := range alias {
		if unicode.IsSpace(r) {
			return errors.New("mount alias must not contain whitespace")
		}

		switch r {
		case '"', '[', ']', '#', ';':
			return fmt.Errorf("mount alias contains forbidden character %q", r)
		}
	}

	for seg := range strings.SplitSeq(alias, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, "-") {
			return fmt.Errorf("mount alias contains invalid path segment %q", sanitize.Untrusted(seg))
		}

		switch strings.ToLower(seg) {
		case ".git", ".jj", ".fslckout", "_fossil_":
			return fmt.Errorf("mount alias contains reserved segment %q", sanitize.Untrusted(seg))
		}

		base, _, _ := strings.Cut(strings.ToLower(seg), ".")
		switch base {
		case "con", "prn", "aux", "nul",
			"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
			"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
			return fmt.Errorf("mount alias contains reserved device name %q", sanitize.Untrusted(seg))
		}
	}

	return nil
}

// ValidateLocalMountPath validates a local mount directory path for emptiness
// and forbidden control or Unicode Bidi characters (TB-1).
func ValidateLocalMountPath(p string) error {
	if p == "" {
		return errors.New("mount directory path must not be empty")
	}

	if sanitize.Untrusted(p) != p {
		return errors.New("mount directory path contains forbidden control or bidirectional characters")
	}

	return nil
}

// ValidateAddMountOptions validates all user-supplied fields for adding or
// creating a local submount before invoking StoreClient.
func ValidateAddMountOptions(opts AddMountOptions) error {
	cleanAlias := strings.TrimSpace(opts.Alias)
	if err := ValidateSubmountAlias(cleanAlias); err != nil {
		return err
	}

	cleanPath := strings.TrimSpace(opts.Path)
	if err := ValidateLocalMountPath(cleanPath); err != nil {
		return err
	}

	storage := strings.ToLower(strings.TrimSpace(opts.StorageBackend))
	if storage != "" && storage != "gitfs" && storage != "gogit" && storage != "fs" {
		return fmt.Errorf("unsupported storage backend %q", sanitize.Untrusted(opts.StorageBackend))
	}

	crypto := strings.ToLower(strings.TrimSpace(opts.CryptoBackend))
	switch crypto {
	case "", "age", "openpgp", "gpgcli":
	case "plain":
		return errors.New("unencrypted 'plain' backend is not supported")
	default:
		return fmt.Errorf("unsupported crypto backend %q", sanitize.Untrusted(opts.CryptoBackend))
	}

	if opts.Create {
		validKeys := 0
		for _, k := range opts.Keys {
			trimmed := strings.TrimSpace(k)
			if trimmed == "" {
				continue
			}

			if sanitize.Untrusted(trimmed) != trimmed {
				return errors.New("key ID contains forbidden control or bidirectional characters")
			}

			validKeys++
		}

		if validKeys == 0 {
			return errors.New("select an existing private key to initialize the new mount")
		}
	}

	return nil
}

// DefaultMountBackends selects sensible default crypto and storage backends for
// creating a new mount based on host availability and the root store's backends.
func DefaultMountBackends(env SetupEnvironment, mounts []MountInfo) (string, string) {
	var rootMount *MountInfo
	for i := range mounts {
		if mounts[i].Alias == "" {
			rootMount = &mounts[i]

			break
		}
	}

	crypto := env.DefaultCryptoBackend()
	if rootMount != nil {
		switch strings.ToLower(strings.TrimSpace(rootMount.CryptoBackend)) {
		case "age":
			if env.CryptoAvailable("age") {
				crypto = "age"
			}
		case "openpgp":
			if env.CryptoAvailable("openpgp") {
				crypto = "openpgp"
			}
		case "gpgcli":
			if env.CryptoAvailable("gpgcli") {
				crypto = "gpgcli"
			}
		case "gpg":
			switch {
			case env.KeyringExists["openpgp"] && env.CryptoAvailable("openpgp"):
				crypto = "openpgp"
			case env.CryptoAvailable("gpgcli"):
				crypto = "gpgcli"
			case env.CryptoAvailable("openpgp"):
				crypto = "openpgp"
			}
		}
	}

	storage := env.DefaultStorageBackend(false)
	if rootMount != nil {
		rootStorage := strings.ToLower(strings.TrimSpace(rootMount.Storage))
		if (rootStorage == "gitfs" || rootStorage == "gogit" || rootStorage == "fs") && env.StorageAvailable(rootStorage) {
			storage = rootStorage
		}
	}

	return crypto, storage
}

// FallbackMountEnvironment returns default backend metadata used when a store
// client does not implement MountConfigurator.
func FallbackMountEnvironment() SetupEnvironment {
	return SetupEnvironment{
		CryptoBackends: []SetupBackendInfo{
			{Name: "age", Available: true, Default: true, Description: "Modern pure-Go encryption"},
			{Name: "openpgp", Available: true, Description: "Pure-Go OpenPGP (.gpg compatible)"},
			{Name: "gpgcli", Available: true, Description: "System GnuPG CLI"},
		},
		StorageBackends: []SetupBackendInfo{
			{Name: "gitfs", Available: true, Default: true, Description: "Git CLI"},
			{Name: "gogit", Available: true, Description: "Pure-Go Git (built-in)"},
			{Name: "fs", Available: true, Description: "Local filesystem only (no Git)"},
		},
	}
}

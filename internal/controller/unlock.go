package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// ErrInvalidPassphrase indicates that an inline unlock attempt supplied a
// passphrase that failed to decrypt or unlock the underlying keyring.
var ErrInvalidPassphrase = errors.New("invalid passphrase")

// LockOnStartupMode configures whether gopass-gui displays the locked welcome
// screen at startup.
type LockOnStartupMode string

const (
	// LockOnStartupAuto locks on startup when a passphrase-protected backend
	// (such as age or openpgp) requires unlock, and opens directly for
	// agent-managed GPG-only or already-unlocked stores.
	LockOnStartupAuto LockOnStartupMode = "auto"

	// LockOnStartupAlways always displays the branded lock screen on launch.
	LockOnStartupAlways LockOnStartupMode = "always"

	// LockOnStartupNever opens directly to the vault on launch.
	LockOnStartupNever LockOnStartupMode = "never"
)

const (
	lockStartupLabelAuto   = "Auto (Lock for age / Passphrase Keyrings)"
	lockStartupLabelAlways = "Always Start Locked"
	lockStartupLabelNever  = "Never Start Locked"
)

// ParseLockOnStartupMode normalizes a stored preference value to a valid
// LockOnStartupMode, defaulting to LockOnStartupAuto.
func ParseLockOnStartupMode(raw string) LockOnStartupMode {
	switch LockOnStartupMode(strings.ToLower(strings.TrimSpace(raw))) {
	case LockOnStartupAlways:
		return LockOnStartupAlways
	case LockOnStartupNever:
		return LockOnStartupNever
	case LockOnStartupAuto:
		return LockOnStartupAuto
	default:
		return LockOnStartupAuto
	}
}

// LockOnStartupOptions returns display labels for the Settings startup-lock dropdown.
func LockOnStartupOptions() []string {
	return []string{
		lockStartupLabelAuto,
		lockStartupLabelAlways,
		lockStartupLabelNever,
	}
}

// LockOnStartupLabel returns the human-readable Settings label for mode.
func LockOnStartupLabel(mode LockOnStartupMode) string {
	switch mode {
	case LockOnStartupAlways:
		return lockStartupLabelAlways
	case LockOnStartupNever:
		return lockStartupLabelNever
	case LockOnStartupAuto:
		return lockStartupLabelAuto
	default:
		return lockStartupLabelAuto
	}
}

// LockOnStartupFromLabel maps a Settings dropdown label back to LockOnStartupMode.
func LockOnStartupFromLabel(label string) LockOnStartupMode {
	switch label {
	case lockStartupLabelAlways:
		return LockOnStartupAlways
	case lockStartupLabelNever:
		return LockOnStartupNever
	case lockStartupLabelAuto:
		return LockOnStartupAuto
	default:
		return LockOnStartupAuto
	}
}

// UnlockState describes whether the active password store requires an inline
// passphrase on the lock screen (e.g. age/openpgp) or relies on an external
// agent (e.g. gpg-agent).
type UnlockState struct {
	NeedsPassphrase bool
	AlreadyUnlocked bool
	Backends        []string
	PromptReason    string
}

// SafeStr returns a non-secret summary suitable for logs and diagnostics.
func (u UnlockState) SafeStr() string {
	return fmt.Sprintf(
		"UnlockState{needsPassphrase=%t, alreadyUnlocked=%t, backends=%v}",
		u.NeedsPassphrase,
		u.AlreadyUnlocked,
		u.Backends,
	)
}

// String implements fmt.Stringer without exposing any sensitive material.
func (u UnlockState) String() string {
	return u.SafeStr()
}

// StoreUnlocker is an optional extension implemented by StoreClient adapters
// that support non-interactive unlock status inspection and explicit inline
// passphrase unlocking (such as age keyrings).
type StoreUnlocker interface {
	UnlockStatus(ctx context.Context) (UnlockState, error)
	Unlock(ctx context.Context, passphrase []byte) error
}

// InspectUnlockState queries store for its backend unlock status without
// prompting the user interactively.
func InspectUnlockState(ctx context.Context, store StoreClient) UnlockState {
	if store == nil {
		return UnlockState{}
	}

	if unlocker, ok := store.(StoreUnlocker); ok {
		st, err := unlocker.UnlockStatus(ctx)
		if err == nil {
			st.Backends = sanitizeBackends(st.Backends)
			st.PromptReason = sanitize.Truncated(strings.TrimSpace(st.PromptReason), 200)

			return st
		}
	}

	mounts, err := store.Mounts(ctx)
	if err != nil {
		return UnlockState{}
	}

	backends := collectMountBackends(mounts)

	return UnlockState{
		NeedsPassphrase: false,
		AlreadyUnlocked: false,
		Backends:        backends,
	}
}

// ResolveStartupLock evaluates mode against the store's current UnlockState and
// reports whether the GUI should start on the locked welcome screen.
func ResolveStartupLock(ctx context.Context, store StoreClient, mode LockOnStartupMode) (bool, UnlockState) {
	state := InspectUnlockState(ctx, store)

	switch ParseLockOnStartupMode(string(mode)) {
	case LockOnStartupNever:
		return false, state
	case LockOnStartupAlways:
		return true, state
	case LockOnStartupAuto:
		return state.NeedsPassphrase && !state.AlreadyUnlocked, state
	default:
		return state.NeedsPassphrase && !state.AlreadyUnlocked, state
	}
}

// UnlockStore submits passphrase to store when it implements StoreUnlocker,
// zeroing its defensive copy immediately upon return.
func UnlockStore(ctx context.Context, store StoreClient, passphrase []byte) error {
	if store == nil {
		return nil
	}

	unlocker, ok := store.(StoreUnlocker)
	if !ok {
		return nil
	}

	buf := slices.Clone(passphrase)
	defer clear(buf)

	return unlocker.Unlock(ctx, buf)
}

// BackendsRequirePassphrase reports whether any normalized backend name uses a
// local passphrase-protected keyring (age or openpgp) rather than gpg-agent.
func BackendsRequirePassphrase(backends []string) bool {
	for _, b := range backends {
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "age", "openpgp":
			return true
		}
	}

	return false
}

func collectMountBackends(mounts []MountInfo) []string {
	seen := make(map[string]struct{}, len(mounts))
	out := make([]string, 0, len(mounts))
	for _, m := range mounts {
		b := strings.ToLower(strings.TrimSpace(sanitize.Untrusted(m.CryptoBackend)))
		if b == "" {
			continue
		}

		if _, exists := seen[b]; exists {
			continue
		}

		seen[b] = struct{}{}
		out = append(out, b)
	}

	slices.Sort(out)

	return out
}

func sanitizeBackends(backends []string) []string {
	seen := make(map[string]struct{}, len(backends))
	out := make([]string, 0, len(backends))
	for _, raw := range backends {
		b := strings.ToLower(strings.TrimSpace(sanitize.Untrusted(raw)))
		if b == "" {
			continue
		}

		if _, exists := seen[b]; exists {
			continue
		}

		seen[b] = struct{}{}
		out = append(out, b)
	}

	slices.Sort(out)

	return out
}

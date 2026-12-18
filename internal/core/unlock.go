package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gopasspw/gopass/pkg/gopass/api"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// Compile-time check that *Client satisfies controller.StoreUnlocker.
var _ controller.StoreUnlocker = (*Client)(nil)

// gopassNativeUnlocker matches the additive Unlock method added to
// github.com/gopasspw/gopass/pkg/gopass/api.Gopass so inline lock-screen
// unlock activates automatically once the upstream API is present.
type gopassNativeUnlocker interface {
	Unlock(ctx context.Context, passphrase []byte) error
}

// UnlockStatus inspects mounted crypto backends without triggering any
// interactive passphrase prompt or hardware key touch.
func (c *Client) UnlockStatus(ctx context.Context) (controller.UnlockState, error) {
	status, err := c.gp.UnlockStatus(ctx)
	if err != nil {
		return controller.UnlockState{}, fmt.Errorf("inspect unlock status: %w", err)
	}

	seen := make(map[string]struct{}, len(status.Backends))
	backends := make([]string, 0, len(status.Backends))
	for _, raw := range status.Backends {
		b := strings.ToLower(strings.TrimSpace(sanitize.Untrusted(raw)))
		if b == "" {
			continue
		}

		if _, exists := seen[b]; exists {
			continue
		}

		seen[b] = struct{}{}
		backends = append(backends, b)
	}

	slices.Sort(backends)

	reason := sanitize.Truncated(strings.TrimSpace(status.PromptReason), 200)
	if reason == "" {
		reason = formatUnlockPromptReason(backends, status.NeedsPassphrase)
	}

	return controller.UnlockState{
		NeedsPassphrase: status.NeedsPassphrase,
		AlreadyUnlocked: status.Unlocked,
		Backends:        backends,
		PromptReason:    reason,
	}, nil
}

// Unlock validates and applies passphrase against the underlying store when a
// passphrase-protected backend (such as age or openpgp) is configured.
//
// When *api.Gopass provides native Unlock(ctx, passphrase), it is invoked
// directly so invalid passphrases fail immediately on the lock screen and
// valid passphrases warm the active backend session/agent. Otherwise, the
// passphrase is staged one-shot in the CallbackDispatcher (zeroed on first
// consumption, Lock, or Close) so the first secret decryption avoids a
// duplicate modal prompt.
func (c *Client) Unlock(ctx context.Context, passphrase []byte) error {
	status, err := c.UnlockStatus(ctx)
	if err != nil {
		return err
	}

	if !status.NeedsPassphrase {
		return nil
	}

	if len(passphrase) == 0 {
		return controller.ErrInvalidPassphrase
	}

	buf := slices.Clone(passphrase)
	defer clear(buf)

	if native, ok := any(c.gp).(gopassNativeUnlocker); ok {
		if unlockErr := native.Unlock(ctx, buf); unlockErr != nil {
			if errors.Is(unlockErr, api.ErrInvalidPassphrase) {
				return fmt.Errorf("%w: %w", controller.ErrInvalidPassphrase, unlockErr)
			}

			return fmt.Errorf("unlock store: %w", unlockErr)
		}

		return nil
	}

	if c.stager != nil {
		c.stager.StagePassphrase(buf)
	}

	return nil
}

func formatUnlockPromptReason(backends []string, needsPassphrase bool) string {
	if !needsPassphrase {
		if slices.Contains(backends, "gpg") {
			return "Protected by your GPG agent."
		}

		return ""
	}

	hasAge := slices.Contains(backends, "age")
	hasOpenPGP := slices.Contains(backends, "openpgp")

	switch {
	case hasAge && hasOpenPGP:
		return "Enter your age / OpenPGP keyring passphrase to unlock."
	case hasAge:
		return "Enter your age keyring passphrase to unlock."
	case hasOpenPGP:
		return "Enter your OpenPGP keyring passphrase to unlock."
	default:
		return "Enter your keyring passphrase to unlock."
	}
}

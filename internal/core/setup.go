package core

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/gopasspw/gopass/pkg/pwgen/xkcdgen"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// Compile-time check that *SetupAdapter satisfies controller.SetupService.
var _ controller.SetupService = (*SetupAdapter)(nil)

// IsNotInitialized reports whether err indicates that no gopass password store
// has been initialized yet on this machine.
func IsNotInitialized(err error) bool {
	return errors.Is(err, controller.ErrNotInitialized) || errors.Is(err, api.ErrNotInitialized)
}

// SetupAdapter implements controller.SetupService on top of
// github.com/gopasspw/gopass/pkg/gopass/api.
type SetupAdapter struct {
	opts []Option
}

// NewSetupAdapter creates a SetupAdapter configured with the same core Options
// used by NewClient (HostCallbacks, PassphraseStager, AutoLockMinutes, etc.).
func NewSetupAdapter(opts ...Option) *SetupAdapter {
	return &SetupAdapter{
		opts: slices.Clone(opts),
	}
}

func (a *SetupAdapter) buildAPIOptions() []api.Option {
	cfg := clientConfig{
		autoLockMin: controller.DefaultAutoLockMin,
	}

	if a != nil {
		for _, opt := range a.opts {
			if opt != nil {
				opt(&cfg)
			}
		}
	}

	apiOpts := []api.Option{
		api.WithHostCallbacks(cfg.callbacks),
	}

	if cfg.requireKeyProviders {
		apiOpts = append(apiOpts, api.WithRequireKeyProviders(true))
	}

	if cfg.cloneDepth > 0 {
		apiOpts = append(apiOpts, api.WithCloneDepth(cfg.cloneDepth))
	}

	return apiOpts
}

// InspectSetup inspects the host environment without prompting or mutating disk.
func (a *SetupAdapter) InspectSetup(ctx context.Context) (controller.SetupEnvironment, error) {
	env, err := api.InspectSetup(ctx)
	if err != nil {
		return controller.SetupEnvironment{}, fmt.Errorf("inspect setup environment: %w", err)
	}

	return mapSetupEnvironment(env), nil
}

// ListIdentities lists existing usable private key identities for cryptoBackend.
func (a *SetupAdapter) ListIdentities(ctx context.Context, cryptoBackend string, passphrase []byte) ([]controller.SetupIdentity, error) {
	pw := slices.Clone(passphrase)
	defer clear(pw)

	ids, err := api.ListSetupIdentities(ctx, cryptoBackend, pw, a.buildAPIOptions()...)
	if err != nil {
		if errors.Is(err, api.ErrInvalidPassphrase) {
			return nil, fmt.Errorf("%w: %w", controller.ErrInvalidPassphrase, err)
		}

		return nil, fmt.Errorf("list setup identities: %w", err)
	}

	out := make([]controller.SetupIdentity, 0, len(ids))
	for _, id := range ids {
		out = append(out, controller.SetupIdentity{
			ID:        id.ID,
			Formatted: sanitize.Untrusted(id.Formatted),
		})
	}

	return out, nil
}

// GeneratePassphrase generates a strong random multi-word passphrase suitable
// for protecting a new keyring (matching gopass setup).
func (a *SetupAdapter) GeneratePassphrase(_ context.Context) (string, error) {
	pw, err := xkcdgen.RandomLengthDelim(4, "-", "en", false, false)
	if err != nil {
		return "", fmt.Errorf("generate passphrase: %w", err)
	}

	return pw, nil
}

// Setup runs first-time vault initialization via api.Setup and returns a live
// controller.StoreClient wrapping the newly initialized *api.Gopass instance.
func (a *SetupAdapter) Setup(ctx context.Context, req controller.SetupRequest) (controller.StoreClient, controller.SetupResult, error) {
	apiReq := api.SetupOptions{
		Mode:           mapSetupModeToAPI(req.Mode),
		CryptoBackend:  req.CryptoBackend,
		StorageBackend: req.StorageBackend,
		Path:           req.Path,
		ExistingKeyID:  req.ExistingKeyID,
		GenerateKey:    req.GenerateKey,
		Name:           req.Name,
		Email:          req.Email,
		Passphrase:     slices.Clone(req.Passphrase),
		RemoteURL:      req.RemoteURL,
		TeamAlias:      req.TeamAlias,
		TeamPath:       req.TeamPath,
		CheckKeys:      req.CheckKeys,
	}
	defer apiReq.Zero()

	gp, res, err := api.Setup(ctx, apiReq, a.buildAPIOptions()...)
	if err != nil {
		if errors.Is(err, api.ErrAlreadyInitialized) {
			return nil, controller.SetupResult{}, fmt.Errorf("%w: %w", controller.ErrAlreadyInitialized, err)
		}

		if errors.Is(err, api.ErrInvalidPassphrase) {
			return nil, controller.SetupResult{}, fmt.Errorf("%w: %w", controller.ErrInvalidPassphrase, err)
		}

		return nil, controller.SetupResult{}, fmt.Errorf("setup vault: %w", err)
	}

	client, err := NewClientFromGopass(gp, a.opts...)
	if err != nil {
		_ = gp.Close(ctx)

		return nil, controller.SetupResult{}, fmt.Errorf("wrap initialized store: %w", err)
	}

	warnings := make([]string, 0, len(res.Warnings))
	for _, w := range res.Warnings {
		warnings = append(warnings, sanitize.Untrusted(w))
	}

	return client, controller.SetupResult{
		StorePath:       res.StorePath,
		CryptoBackend:   sanitize.Untrusted(res.CryptoBackend),
		StorageBackend:  sanitize.Untrusted(res.StorageBackend),
		Recipients:      slices.Clone(res.Recipients),
		GeneratedKeyID:  sanitize.Untrusted(res.GeneratedKeyID),
		TeamAlias:       sanitize.Untrusted(res.TeamAlias),
		TeamPath:        res.TeamPath,
		TeamKeyExported: res.TeamKeyExported,
		TeamCanDecrypt:  res.TeamCanDecrypt,
		Warnings:        warnings,
	}, nil
}

func mapSetupModeToAPI(mode controller.SetupMode) api.SetupMode {
	switch mode {
	case controller.SetupModeClone:
		return api.SetupModeClone
	case controller.SetupModeCreateTeam:
		return api.SetupModeCreateTeam
	case controller.SetupModeJoinTeam:
		return api.SetupModeJoinTeam
	case controller.SetupModeNew:
		return api.SetupModeNew
	default:
		return api.SetupMode(mode)
	}
}

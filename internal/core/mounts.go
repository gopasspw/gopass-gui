package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/gopasspw/gopass/pkg/gopass/api"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// Compile-time check that *Client satisfies controller.MountConfigurator.
var _ controller.MountConfigurator = (*Client)(nil)

// DefaultMountPath returns the default local store directory for alias
// (<XDG_DATA_HOME>/gopass/stores/<alias>, normalizing nested '/' to '-').
func (c *Client) DefaultMountPath(alias string) string {
	return api.DefaultMountPath(alias)
}

// InspectMountBackends inspects available storage and crypto backends on this
// host without prompting or mutating disk.
func (c *Client) InspectMountBackends(ctx context.Context) (controller.SetupEnvironment, error) {
	env, err := api.InspectSetup(ctx)
	if err != nil {
		return controller.SetupEnvironment{}, fmt.Errorf("inspect mount backends: %w", err)
	}

	return mapSetupEnvironment(env), nil
}

// ListMountIdentities lists usable private key identities for cryptoBackend,
// reusing an already-loaded backend on c.gp when available so unlocked keyrings
// do not prompt again.
func (c *Client) ListMountIdentities(ctx context.Context, cryptoBackend string) ([]controller.SetupIdentity, error) {
	ids, err := c.gp.ListIdentities(ctx, cryptoBackend)
	if err != nil {
		if errors.Is(err, api.ErrInvalidPassphrase) {
			return nil, fmt.Errorf("%w: %w", controller.ErrInvalidPassphrase, err)
		}

		return nil, fmt.Errorf("list mount identities: %w", err)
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

// AddMountWithOptions mounts an existing local store or initializes and mounts
// a new local store with explicit storage and crypto backend options.
func (c *Client) AddMountWithOptions(ctx context.Context, opts controller.AddMountOptions) error {
	apiOpts := api.AddMountOptions{
		Alias:          opts.Alias,
		Path:           opts.Path,
		Create:         opts.Create,
		CryptoBackend:  opts.CryptoBackend,
		StorageBackend: opts.StorageBackend,
		Keys:           slices.Clone(opts.Keys),
	}

	if err := c.gp.AddMountWithOptions(ctx, apiOpts); err != nil {
		return fmt.Errorf("add mount: %w", err)
	}

	return nil
}

func mapSetupEnvironment(env api.SetupEnvironment) controller.SetupEnvironment {
	crypto := make([]controller.SetupBackendInfo, 0, len(env.CryptoBackends))
	for _, b := range env.CryptoBackends {
		crypto = append(crypto, controller.SetupBackendInfo{
			Name:        sanitize.Untrusted(b.Name),
			Available:   b.Available,
			Default:     b.Default,
			Description: sanitize.Untrusted(b.Description),
			Reason:      sanitize.Untrusted(b.Reason),
		})
	}

	storage := make([]controller.SetupBackendInfo, 0, len(env.StorageBackends))
	for _, b := range env.StorageBackends {
		storage = append(storage, controller.SetupBackendInfo{
			Name:        sanitize.Untrusted(b.Name),
			Available:   b.Available,
			Default:     b.Default,
			Description: sanitize.Untrusted(b.Description),
			Reason:      sanitize.Untrusted(b.Reason),
		})
	}

	return controller.SetupEnvironment{
		Initialized:     env.Initialized,
		DefaultPath:     env.DefaultPath,
		DefaultName:     sanitize.Untrusted(env.DefaultName),
		DefaultEmail:    sanitize.Untrusted(env.DefaultEmail),
		CryptoBackends:  crypto,
		StorageBackends: storage,
		KeyringExists:   maps.Clone(env.KeyringExists),
		KeyringLocked:   maps.Clone(env.KeyringLocked),
	}
}

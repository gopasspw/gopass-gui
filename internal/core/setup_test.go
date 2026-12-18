package core_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/core"
)

func isolateCoreSetupEnv(t *testing.T) {
	t.Helper()

	home := t.TempDir()
	t.Setenv("GOPASS_HOMEDIR", home)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	t.Setenv("GOPASS_CONFIG", "")
	t.Setenv("PASSWORD_STORE_DIR", "")
	t.Setenv("GOPASS_NO_NOTIFY", "true")
	t.Setenv("GOPASS_AGE_PASSWORD", "")
}

func TestSetupAdapterInspectAndOpenPGPRoundTrip(t *testing.T) {
	isolateCoreSetupEnv(t)

	ctx := t.Context()

	// Fresh environment must return ErrNotInitialized from NewClient.
	_, err := core.NewClient(ctx)
	require.Error(t, err)
	assert.True(t, core.IsNotInitialized(err))
	require.ErrorIs(t, err, controller.ErrNotInitialized)

	adapter := core.NewSetupAdapter(
		core.WithHostCallbacks(api.HostCallbacks{
			PromptPassphrase: func(_ context.Context, _ string, _ bool) ([]byte, error) {
				return nil, controller.ErrDeclined
			},
		}),
		core.WithAutoLockMinutes(7),
	)

	env, err := adapter.InspectSetup(ctx)
	require.NoError(t, err)
	assert.False(t, env.Initialized)
	assert.Equal(t, "age", env.DefaultCryptoBackend())
	assert.NotEmpty(t, env.DefaultPath)

	genPW, err := adapter.GeneratePassphrase(ctx)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(strings.Split(genPW, "-")), 4)

	// Initialize an OpenPGP store (fast Curve25519 keygen) and verify live StoreClient.
	client, res, err := adapter.Setup(ctx, controller.SetupRequest{
		Mode:           controller.SetupModeNew,
		CryptoBackend:  "openpgp",
		StorageBackend: "gogit",
		GenerateKey:    true,
		Name:           "GUI Setup User",
		Email:          "gui@example.com",
		Passphrase:     []byte(genPW),
	})
	require.NoError(t, err)
	defer func() { _ = client.Close(ctx) }()

	assert.Equal(t, "openpgp", res.CryptoBackend)
	assert.Equal(t, "gogit", res.StorageBackend)
	assert.NotEmpty(t, res.GeneratedKeyID)

	// Verify list identities finds the generated OpenPGP key without prompting.
	ids, err := adapter.ListIdentities(ctx, "openpgp", nil)
	require.NoError(t, err)
	require.Len(t, ids, 1)
	assert.Contains(t, ids[0].Formatted, "GUI Setup User")

	// Store should be unlocked and writable immediately.
	require.NoError(t, client.Set(ctx, "personal/test", []byte("initial-secret\n")))
	got, err := client.Get(ctx, "personal/test", "")
	require.NoError(t, err)
	assert.Equal(t, "initial-secret", got.Password)

	// Policy reflects core options passed to NewSetupAdapter.
	pol, err := client.EffectivePolicy(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, 7, pol.AutoLockMin)

	// Re-running Setup must map ErrAlreadyInitialized cleanly.
	_, _, err = adapter.Setup(ctx, controller.SetupRequest{
		Mode:          controller.SetupModeNew,
		CryptoBackend: "openpgp",
		GenerateKey:   true,
		Name:          "Again",
		Email:         "again@example.com",
		Passphrase:    []byte("pw"),
	})
	require.ErrorIs(t, err, controller.ErrAlreadyInitialized)
}

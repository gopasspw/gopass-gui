package core

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/gopasspw/gopass/pkg/appdir"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestClientMountConfigurator(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GOPASS_HOMEDIR", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	t.Setenv("GOPASS_CONFIG", filepath.Join(home, ".config", "gopass", "config"))
	t.Setenv("GOPASS_NO_REMINDER", "true")

	ctx := context.Background()
	passphrase := []byte("core-mounts-test-pass")
	adapter := NewSetupAdapter(WithHostCallbacks(api.HostCallbacks{
		PromptPassphrase: func(_ context.Context, _ string, _ bool) ([]byte, error) {
			return append([]byte(nil), passphrase...), nil
		},
	}))

	storeClient, _, err := adapter.Setup(ctx, controller.SetupRequest{
		Mode:           controller.SetupModeNew,
		CryptoBackend:  "age",
		StorageBackend: "gogit",
		GenerateKey:    true,
		Name:           "Core Mounts",
		Email:          "core@example.com",
		Passphrase:     append([]byte(nil), passphrase...),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = storeClient.Close(context.Background())
	})

	mc, ok := storeClient.(controller.MountConfigurator)
	require.True(t, ok, "*core.Client must implement controller.MountConfigurator")

	// 1. DefaultMountPath follows <XDG_DATA_HOME>/gopass/stores/<alias>.
	expectedFoo := filepath.Join(appdir.UserData(), "stores", "foo")
	assert.Equal(t, expectedFoo, mc.DefaultMountPath("foo"))
	assert.Equal(t, filepath.Join(appdir.UserData(), "stores", "team-prod"), mc.DefaultMountPath("team/prod"))
	assert.Empty(t, mc.DefaultMountPath("../escape"))

	// 2. InspectMountBackends returns available crypto and storage backends.
	env, err := mc.InspectMountBackends(ctx)
	require.NoError(t, err)
	assert.True(t, env.CryptoAvailable("age"))
	assert.True(t, env.CryptoAvailable("openpgp"))
	assert.True(t, env.StorageAvailable("gogit"))
	assert.True(t, env.StorageAvailable("fs"))

	// 3. ListMountIdentities returns our age key without failing.
	ids, err := mc.ListMountIdentities(ctx, "age")
	require.NoError(t, err)
	require.NotEmpty(t, ids)

	// 4. AddMountWithOptions creates a new mount with selected backends.
	require.NoError(t, mc.AddMountWithOptions(ctx, controller.AddMountOptions{
		Alias:          "foo",
		Path:           expectedFoo,
		Create:         true,
		CryptoBackend:  "age",
		StorageBackend: "fs",
		Keys:           []string{ids[0].ID},
	}))

	mounts, err := storeClient.Mounts(ctx)
	require.NoError(t, err)
	var foundFoo bool
	for _, m := range mounts {
		if m.Alias == "foo" {
			foundFoo = true
			assert.Equal(t, expectedFoo, m.Path)
			assert.Equal(t, "age", m.CryptoBackend)
			assert.Equal(t, "fs", m.Storage)
		}
	}
	assert.True(t, foundFoo)

	// 5. Remove and re-mount as an existing directory with explicit backend options.
	require.NoError(t, storeClient.RemoveMount(ctx, "foo"))
	require.NoError(t, mc.AddMountWithOptions(ctx, controller.AddMountOptions{
		Alias:          "foo",
		Path:           expectedFoo,
		Create:         false,
		CryptoBackend:  "age",
		StorageBackend: "fs",
	}))
}

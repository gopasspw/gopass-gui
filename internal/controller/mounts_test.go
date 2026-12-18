package controller

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildDefaultMountPath(t *testing.T) {
	t.Parallel()

	storesDir := filepath.Join(string(filepath.Separator), "home", "user", ".local", "share", "gopass", "stores")

	assert.Equal(t, filepath.Join(storesDir, "foo"), BuildDefaultMountPath(storesDir, "foo"))
	assert.Equal(t, filepath.Join(storesDir, "team-prod"), BuildDefaultMountPath(storesDir, "team/prod"))
	assert.Equal(t, filepath.Join(storesDir, "a-b-c"), BuildDefaultMountPath(storesDir, "a/b/c"))

	assert.Empty(t, BuildDefaultMountPath(storesDir, ""))
	assert.Empty(t, BuildDefaultMountPath(storesDir, "   "))
	assert.Empty(t, BuildDefaultMountPath(storesDir, "<root>"))
	assert.Empty(t, BuildDefaultMountPath(storesDir, "../escape"))
	assert.Empty(t, BuildDefaultMountPath(storesDir, "a/../b"))
	assert.Empty(t, BuildDefaultMountPath(storesDir, "/abs"))
	assert.Empty(t, BuildDefaultMountPath(storesDir, "trailing/"))
	assert.Empty(t, BuildDefaultMountPath("", "foo"))
}

func TestValidateAddMountOptions(t *testing.T) {
	t.Parallel()

	t.Run("valid create options", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateAddMountOptions(AddMountOptions{
			Alias:          "work/prod",
			Path:           "/home/user/.local/share/gopass/stores/work-prod",
			Create:         true,
			CryptoBackend:  "age",
			StorageBackend: "gitfs",
			Keys:           []string{"age1examplekey"},
		}))
	})

	t.Run("valid existing options with auto-detect", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateAddMountOptions(AddMountOptions{
			Alias:  "work",
			Path:   "/srv/work",
			Create: false,
		}))
	})

	t.Run("valid existing options with explicit backends", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateAddMountOptions(AddMountOptions{
			Alias:          "work",
			Path:           "/srv/work",
			Create:         false,
			CryptoBackend:  "openpgp",
			StorageBackend: "gogit",
		}))
	})

	t.Run("invalid cases", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			opts AddMountOptions
		}{
			{
				name: "empty alias",
				opts: AddMountOptions{Path: "/tmp/x", Create: false},
			},
			{
				name: "traversal alias",
				opts: AddMountOptions{Alias: "../escape", Path: "/tmp/x"},
			},
			{
				name: "bidi alias",
				opts: AddMountOptions{Alias: "bad\u202ename", Path: "/tmp/x"},
			},
			{
				name: "root alias",
				opts: AddMountOptions{Alias: "<root>", Path: "/tmp/x"},
			},
			{
				name: "empty path",
				opts: AddMountOptions{Alias: "work", Path: ""},
			},
			{
				name: "control char path",
				opts: AddMountOptions{Alias: "work", Path: "/tmp/bad\x00path"},
			},
			{
				name: "plain crypto refused",
				opts: AddMountOptions{Alias: "work", Path: "/tmp/w", Create: true, CryptoBackend: "plain", Keys: []string{"k1"}},
			},
			{
				name: "unknown crypto refused",
				opts: AddMountOptions{Alias: "work", Path: "/tmp/w", Create: true, CryptoBackend: "rot13", Keys: []string{"k1"}},
			},
			{
				name: "unknown storage refused",
				opts: AddMountOptions{Alias: "work", Path: "/tmp/w", Create: true, StorageBackend: "cryptfs", Keys: []string{"k1"}},
			},
			{
				name: "create without keys refused",
				opts: AddMountOptions{Alias: "work", Path: "/tmp/w", Create: true, CryptoBackend: "age", StorageBackend: "gogit"},
			},
			{
				name: "create with bidi key refused",
				opts: AddMountOptions{Alias: "work", Path: "/tmp/w", Create: true, CryptoBackend: "age", Keys: []string{"age1\u202ebad"}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				require.Error(t, ValidateAddMountOptions(tc.opts))
			})
		}
	})
}

func TestDefaultMountBackends(t *testing.T) {
	t.Parallel()

	env := SetupEnvironment{
		CryptoBackends: []SetupBackendInfo{
			{Name: "age", Available: true, Default: true},
			{Name: "openpgp", Available: true},
			{Name: "gpgcli", Available: true},
		},
		StorageBackends: []SetupBackendInfo{
			{Name: "gitfs", Available: true, Default: true},
			{Name: "gogit", Available: true},
			{Name: "fs", Available: true},
		},
		KeyringExists: map[string]bool{"openpgp": true},
	}

	c, s := DefaultMountBackends(env, []MountInfo{{Alias: "", CryptoBackend: "age", Storage: "gogit"}})
	assert.Equal(t, "age", c)
	assert.Equal(t, "gogit", s)

	c, s = DefaultMountBackends(env, []MountInfo{{Alias: "", CryptoBackend: "gpg", Storage: "fs"}})
	assert.Equal(t, "openpgp", c)
	assert.Equal(t, "fs", s)

	envNoOpenPGPKeyring := env
	envNoOpenPGPKeyring.KeyringExists = map[string]bool{}
	c, s = DefaultMountBackends(envNoOpenPGPKeyring, []MountInfo{{Alias: "", CryptoBackend: "gpg", Storage: "gitfs"}})
	assert.Equal(t, "gpgcli", c)
	assert.Equal(t, "gitfs", s)
}

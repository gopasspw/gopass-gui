package controller

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockSetupService struct {
	env           SetupEnvironment
	inspectErr    error
	identities    map[string][]SetupIdentity
	listErr       error
	genPassphrase string
	genErr        error
	setupStore    StoreClient
	setupResult   SetupResult
	setupErr      error

	lastListBackend string
	lastListPass    []byte
	lastReq         SetupRequest
	setupCalls      int
}

func (m *mockSetupService) InspectSetup(_ context.Context) (SetupEnvironment, error) {
	if m.inspectErr != nil {
		return SetupEnvironment{}, m.inspectErr
	}

	return m.env, nil
}

func (m *mockSetupService) ListIdentities(_ context.Context, cryptoBackend string, passphrase []byte) ([]SetupIdentity, error) {
	m.lastListBackend = cryptoBackend
	m.lastListPass = slices.Clone(passphrase)
	if m.listErr != nil {
		return nil, m.listErr
	}

	return slices.Clone(m.identities[cryptoBackend]), nil
}

func (m *mockSetupService) GeneratePassphrase(_ context.Context) (string, error) {
	if m.genErr != nil {
		return "", m.genErr
	}

	return m.genPassphrase, nil
}

func (m *mockSetupService) Setup(_ context.Context, req SetupRequest) (StoreClient, SetupResult, error) {
	m.setupCalls++
	m.lastReq = req
	m.lastReq.Passphrase = slices.Clone(req.Passphrase)
	if m.setupErr != nil {
		return nil, SetupResult{}, m.setupErr
	}

	return m.setupStore, m.setupResult, nil
}

func TestSetupEnvironmentDefaults(t *testing.T) {
	t.Parallel()

	env := SetupEnvironment{
		CryptoBackends: []SetupBackendInfo{
			{Name: "age", Available: true, Default: true},
			{Name: "openpgp", Available: true},
			{Name: "gpgcli", Available: false, Reason: "gpg not installed"},
		},
		StorageBackends: []SetupBackendInfo{
			{Name: "gitfs", Available: false, Reason: "git not installed"},
			{Name: "gogit", Available: true, Default: true},
			{Name: "fs", Available: true},
		},
	}

	assert.Equal(t, "age", env.DefaultCryptoBackend())
	assert.Equal(t, "gogit", env.DefaultStorageBackend(false))
	assert.Equal(t, "gogit", env.DefaultStorageBackend(true))
	assert.True(t, env.CryptoAvailable("age"))
	assert.False(t, env.CryptoAvailable("gpgcli"))
	assert.True(t, env.StorageAvailable("gogit"))
	assert.False(t, env.StorageAvailable("gitfs"))

	// If default is fs, DefaultStorageBackend(true) skips fs.
	fsDefault := SetupEnvironment{
		StorageBackends: []SetupBackendInfo{
			{Name: "fs", Available: true, Default: true},
			{Name: "gogit", Available: true},
		},
	}
	assert.Equal(t, "fs", fsDefault.DefaultStorageBackend(false))
	assert.Equal(t, "gogit", fsDefault.DefaultStorageBackend(true))
}

func TestSetupRequestSafeStrAndZero(t *testing.T) {
	t.Parallel()

	req := SetupRequest{
		Mode:          SetupModeNew,
		CryptoBackend: "age",
		GenerateKey:   true,
		Passphrase:    []byte("super-secret-passphrase"),
		TeamAlias:     "work\u202e/ops",
	}

	assert.NotContains(t, req.SafeStr(), "super-secret-passphrase")
	assert.NotContains(t, req.String(), "super-secret-passphrase")
	assert.NotContains(t, req.SafeStr(), "\u202e")

	raw := req.Passphrase
	req.Zero()
	assert.Nil(t, req.Passphrase)
	for _, b := range raw {
		assert.Zero(t, b)
	}
}

func TestValidateSetupRequest(t *testing.T) {
	t.Parallel()

	t.Run("valid new age vault", func(t *testing.T) {
		t.Parallel()

		req := SetupRequest{
			Mode:           SetupModeNew,
			CryptoBackend:  "age",
			StorageBackend: "gogit",
			GenerateKey:    true,
			Passphrase:     []byte("my-passphrase"),
		}
		require.NoError(t, ValidateSetupRequest(req, []byte("my-passphrase"), false, false))
	})

	t.Run("mismatched passphrase rejected", func(t *testing.T) {
		t.Parallel()

		req := SetupRequest{
			Mode:          SetupModeNew,
			CryptoBackend: "age",
			GenerateKey:   true,
			Passphrase:    []byte("first-pass"),
		}
		err := ValidateSetupRequest(req, []byte("second-pass"), false, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "do not match")
	})

	t.Run("generated passphrase requires saved confirmation", func(t *testing.T) {
		t.Parallel()

		req := SetupRequest{
			Mode:          SetupModeNew,
			CryptoBackend: "age",
			GenerateKey:   true,
			Passphrase:    []byte("alpha-beta-gamma-delta"),
		}
		err := ValidateSetupRequest(req, []byte("alpha-beta-gamma-delta"), true, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "saved")

		require.NoError(t, ValidateSetupRequest(req, []byte("alpha-beta-gamma-delta"), true, true))
	})

	t.Run("openpgp keygen requires name email and forbids angle brackets", func(t *testing.T) {
		t.Parallel()

		req := SetupRequest{
			Mode:          SetupModeNew,
			CryptoBackend: "openpgp",
			GenerateKey:   true,
			Passphrase:    []byte("pw"),
		}
		require.Error(t, ValidateSetupRequest(req, []byte("pw"), false, false))

		req.Name = "Alice <evil>"
		req.Email = "alice@example.com"
		require.Error(t, ValidateSetupRequest(req, []byte("pw"), false, false))

		req.Name = "Alice"
		require.NoError(t, ValidateSetupRequest(req, []byte("pw"), false, false))
	})

	t.Run("plain backend rejected", func(t *testing.T) {
		t.Parallel()

		req := SetupRequest{
			Mode:          SetupModeNew,
			CryptoBackend: "plain",
			GenerateKey:   true,
			Passphrase:    []byte("pw"),
		}
		require.Error(t, ValidateSetupRequest(req, []byte("pw"), false, false))
	})

	t.Run("clone requires remote and forbids fs storage", func(t *testing.T) {
		t.Parallel()

		err := ValidateSetupRequest(SetupRequest{
			Mode:           SetupModeClone,
			StorageBackend: "gogit",
		}, nil, false, false)
		require.Error(t, err)

		err = ValidateSetupRequest(SetupRequest{
			Mode:           SetupModeClone,
			StorageBackend: "fs",
			RemoteURL:      "git@example.com:user/pass.git",
		}, nil, false, false)
		require.Error(t, err)

		err = ValidateSetupRequest(SetupRequest{
			Mode:           SetupModeClone,
			StorageBackend: "gogit",
			RemoteURL:      "--upload-pack=evil",
		}, nil, false, false)
		require.Error(t, err)

		require.NoError(t, ValidateSetupRequest(SetupRequest{
			Mode:           SetupModeClone,
			StorageBackend: "gogit",
			RemoteURL:      "git@example.com:user/pass.git",
		}, nil, false, false))
	})

	t.Run("team alias validation blocks traversal and invalid characters", func(t *testing.T) {
		t.Parallel()

		badAliases := []string{
			"",
			"/work",
			"work/",
			"work//ops",
			"../escape",
			"work/./ops",
			"-leading",
			"<root>",
			"team with space",
			"team[bad]",
			"team\\back",
		}
		for _, bad := range badAliases {
			require.Error(t, ValidateTeamMountAlias(bad), "expected %q to fail", bad)
		}

		assert.NoError(t, ValidateTeamMountAlias("work"))
		assert.NoError(t, ValidateTeamMountAlias("acme/infra"))
	})

	t.Run("join team requires team alias and remote", func(t *testing.T) {
		t.Parallel()

		req := SetupRequest{
			Mode:           SetupModeJoinTeam,
			CryptoBackend:  "age",
			StorageBackend: "gogit",
			GenerateKey:    true,
			Passphrase:     []byte("pw"),
			TeamAlias:      "work",
		}
		require.Error(t, ValidateSetupRequest(req, []byte("pw"), false, false))

		req.RemoteURL = "https://git.example.com/team/pass.git"
		require.NoError(t, ValidateSetupRequest(req, []byte("pw"), false, false))
	})
}

func TestSetupControllerOperations(t *testing.T) {
	t.Parallel()

	mockStore := newMockStore()
	svc := &mockSetupService{
		env: SetupEnvironment{
			DefaultPath:  "/tmp/store",
			DefaultName:  "Alice",
			DefaultEmail: "alice@example.com",
		},
		identities: map[string][]SetupIdentity{
			"age": {{ID: "age1abc", Formatted: "age1abc"}},
		},
		genPassphrase: "correct-horse-battery-staple",
		setupStore:    mockStore,
		setupResult: SetupResult{
			StorePath:      "/tmp/store",
			CryptoBackend:  "age",
			StorageBackend: "gogit",
		},
	}

	ctrl := NewSetupController(svc)

	env, err := ctrl.Inspect(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "/tmp/store", env.DefaultPath)

	ids, err := ctrl.ListIdentities(t.Context(), "age", []byte("pw"))
	require.NoError(t, err)
	require.Len(t, ids, 1)
	assert.Equal(t, "age", svc.lastListBackend)
	assert.Equal(t, []byte("pw"), svc.lastListPass)

	// Reject plain backend in ListIdentities before calling service.
	_, err = ctrl.ListIdentities(t.Context(), "plain", nil)
	require.Error(t, err)

	pw, err := ctrl.GeneratePassphrase(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "correct-horse-battery-staple", pw)

	store, res, err := ctrl.Execute(t.Context(), SetupRequest{
		Mode:           SetupModeNew,
		CryptoBackend:  "age",
		StorageBackend: "gogit",
		GenerateKey:    true,
		Passphrase:     []byte("my-pw"),
	})
	require.NoError(t, err)
	assert.Same(t, mockStore, store)
	assert.Equal(t, "age", res.CryptoBackend)
	assert.Equal(t, 1, svc.setupCalls)

	// Invalid request fails before calling SetupService.
	_, _, err = ctrl.Execute(t.Context(), SetupRequest{
		Mode:          SetupModeNew,
		CryptoBackend: "plain",
		GenerateKey:   true,
	})
	require.Error(t, err)
	assert.Equal(t, 1, svc.setupCalls)

	// Nil controller / service fails cleanly.
	var nilCtrl *SetupController
	_, err = nilCtrl.Inspect(t.Context())
	require.Error(t, err)
	_, _, err = nilCtrl.Execute(t.Context(), SetupRequest{})
	require.Error(t, err)
}

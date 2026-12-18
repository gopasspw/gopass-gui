package views

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

type viewMockSetupService struct {
	mu            sync.Mutex
	env           controller.SetupEnvironment
	inspectErr    error
	identities    map[string][]controller.SetupIdentity
	expectedPW    string
	genPassphrase string
	store         controller.StoreClient
	result        controller.SetupResult
	setupErr      error
	setupHook     func(ctx context.Context, req controller.SetupRequest)

	setupCalls int
	lastReq    controller.SetupRequest
}

func newViewMockSetupService() *viewMockSetupService {
	return &viewMockSetupService{
		env: controller.SetupEnvironment{
			DefaultPath:  "/home/alice/.local/share/gopass/stores/root",
			DefaultName:  "Alice\u202e Example",
			DefaultEmail: "alice@example.com",
			CryptoBackends: []controller.SetupBackendInfo{
				{Name: "age", Available: true, Default: true, Description: "Modern pure-Go encryption"},
				{Name: "openpgp", Available: true, Description: "Pure-Go OpenPGP"},
				{Name: "gpgcli", Available: false, Reason: "gpg not installed"},
			},
			StorageBackends: []controller.SetupBackendInfo{
				{Name: "gitfs", Available: true, Default: true, Description: "Git CLI"},
				{Name: "gogit", Available: true, Description: "Pure-Go Git"},
				{Name: "fs", Available: true, Description: "Local filesystem only"},
			},
			KeyringExists: map[string]bool{},
			KeyringLocked: map[string]bool{},
		},
		identities:    map[string][]controller.SetupIdentity{},
		genPassphrase: "alpha-bravo-charlie-delta",
		store:         newViewMockStore(),
		result: controller.SetupResult{
			StorePath:      "/home/alice/.local/share/gopass/stores/root",
			CryptoBackend:  "age",
			StorageBackend: "gitfs",
			GeneratedKeyID: "age1examplegeneratedkey",
			Recipients:     []string{"age1examplegeneratedkey"},
		},
	}
}

func (m *viewMockSetupService) InspectSetup(_ context.Context) (controller.SetupEnvironment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.inspectErr != nil {
		return controller.SetupEnvironment{}, m.inspectErr
	}

	return m.env, nil
}

func (m *viewMockSetupService) ListIdentities(_ context.Context, cryptoBackend string, passphrase []byte) ([]controller.SetupIdentity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.env.KeyringExists[cryptoBackend] && m.env.KeyringLocked[cryptoBackend] {
		if len(passphrase) == 0 || (m.expectedPW != "" && string(passphrase) != m.expectedPW) {
			return nil, controller.ErrInvalidPassphrase
		}
	}

	return slices.Clone(m.identities[cryptoBackend]), nil
}

func (m *viewMockSetupService) GeneratePassphrase(_ context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.genPassphrase, nil
}

func (m *viewMockSetupService) Setup(ctx context.Context, req controller.SetupRequest) (controller.StoreClient, controller.SetupResult, error) {
	m.mu.Lock()
	hook := m.setupHook
	m.setupCalls++
	m.lastReq = req
	m.lastReq.Passphrase = slices.Clone(req.Passphrase)
	store := m.store
	res := m.result
	err := m.setupErr
	m.mu.Unlock()

	if hook != nil {
		hook(ctx, req)
	}

	if err != nil {
		return nil, controller.SetupResult{}, err
	}

	if ctx.Err() != nil {
		return nil, controller.SetupResult{}, ctx.Err()
	}

	return store, res, nil
}

func (m *viewMockSetupService) Snapshot() (int, controller.SetupRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()

	req := m.lastReq
	req.Passphrase = slices.Clone(m.lastReq.Passphrase)

	return m.setupCalls, req
}

func TestSetupWizardNewVaultFlowAndSecurity(t *testing.T) {
	app := test.NewTempApp(t)
	svc := newViewMockSetupService()

	var (
		completedStore controller.StoreClient
		completedRes   controller.SetupResult
		completedCount int
	)

	w := NewSetupWizard(SetupWizardConfig{
		App:     app,
		Service: svc,
		OnCompleted: func(store controller.StoreClient, res controller.SetupResult) {
			completedStore = store
			completedRes = res
			completedCount++
		},
	})
	defer w.Close()

	// Step 1 defaults to New Personal Vault and sanitizes untrusted detected name.
	assert.Equal(t, SetupStepMode, w.Step())
	assert.Equal(t, controller.SetupModeNew, w.Mode())
	assert.NotContains(t, w.AuthorNameEntry().Text, "\u202e")

	// Advance to Step 2.
	test.Tap(w.NextButton())
	assert.Equal(t, SetupStepConfig, w.Step())
	assert.Equal(t, setupCryptoAgeLabel, w.CryptoSelect().Selected)
	assert.True(t, w.PassphraseEntry().Password, "passphrase entry must be masked by default")
	assert.True(t, w.ConfirmPassphraseEntry().Password)

	// Generated passphrase requires explicit saved confirmation checkbox.
	test.Tap(w.GeneratePassphraseButton())
	assert.Equal(t, "alpha-bravo-charlie-delta", w.PassphraseEntry().Text)
	assert.Equal(t, "alpha-bravo-charlie-delta", w.ConfirmPassphraseEntry().Text)
	assert.True(t, w.SavedPassphraseCheck().Visible())

	test.Tap(w.NextButton())
	assert.Equal(t, SetupStepConfig, w.Step())
	assert.Contains(t, w.ErrorText(), "saved")
	calls, _ := svc.Snapshot()
	assert.Equal(t, 0, calls)

	// Confirm saved and execute setup.
	w.SavedPassphraseCheck().SetChecked(true)
	test.Tap(w.NextButton())

	// Entry buffers must be wiped immediately, SafeStr must not contain passphrase,
	// and wizard advances to Step 3.
	assert.Empty(t, w.PassphraseEntry().Text)
	assert.Empty(t, w.ConfirmPassphraseEntry().Text)
	assert.NotContains(t, w.SafeStr(), "alpha-bravo-charlie-delta")
	assert.Equal(t, SetupStepDone, w.Step())
	assert.Contains(t, w.DoneSummaryText(), "age")

	calls, req := svc.Snapshot()
	assert.Equal(t, 1, calls)
	assert.Equal(t, controller.SetupModeNew, req.Mode)
	assert.Equal(t, "age", req.CryptoBackend)
	assert.True(t, req.GenerateKey)
	assert.Equal(t, []byte("alpha-bravo-charlie-delta"), req.Passphrase)

	// Tapping Open Vault hands off the live store exactly once.
	test.Tap(w.NextButton())
	assert.Equal(t, 1, completedCount)
	assert.Same(t, svc.store, completedStore)
	assert.Equal(t, "age1examplegeneratedkey", completedRes.GeneratedKeyID)
}

func TestSetupWizardExistingLockedAgeKeyring(t *testing.T) {
	app := test.NewTempApp(t)
	svc := newViewMockSetupService()
	svc.env.KeyringExists["age"] = true
	svc.env.KeyringLocked["age"] = true
	svc.expectedPW = "unlock-existing-age"
	svc.identities["age"] = []controller.SetupIdentity{
		{ID: "age1existingkeyid", Formatted: "age1existingkeyid"},
	}

	w := NewSetupWizard(SetupWizardConfig{
		App:     app,
		Service: svc,
	})
	defer w.Close()

	test.Tap(w.NextButton())
	w.KeySourceRadio().SetSelected(setupKeyExistingLabel)

	// Wrong passphrase displays inline error and wipes unlock entry.
	w.KeyringUnlockEntry().SetText("wrong-pw")
	test.Tap(w.KeyringUnlockButton())
	assert.Empty(t, w.KeyringUnlockEntry().Text)
	assert.Contains(t, w.ErrorText(), "Incorrect keyring passphrase")

	// Right passphrase unlocks keyring and populates existing key dropdown.
	w.KeyringUnlockEntry().SetText("unlock-existing-age")
	test.Tap(w.KeyringUnlockButton())
	assert.Empty(t, w.ErrorText())
	require.Contains(t, w.ExistingKeySelect().Options, "age1existingkeyid")

	test.Tap(w.NextButton())
	assert.Equal(t, SetupStepDone, w.Step())

	calls, req := svc.Snapshot()
	assert.Equal(t, 1, calls)
	assert.False(t, req.GenerateKey)
	assert.Equal(t, "age1existingkeyid", req.ExistingKeyID)
	assert.Equal(t, []byte("unlock-existing-age"), req.Passphrase)
}

func TestSetupWizardCloneAndTeamModes(t *testing.T) {
	t.Run("clone existing git vault", func(t *testing.T) {
		app := test.NewTempApp(t)
		svc := newViewMockSetupService()
		svc.result = controller.SetupResult{
			StorePath:      "/tmp/cloned",
			CryptoBackend:  "age",
			StorageBackend: "gitfs",
			TeamCanDecrypt: true,
		}

		w := NewSetupWizard(SetupWizardConfig{
			App:     app,
			Service: svc,
		})
		defer w.Close()

		w.ModeRadio().SetSelected(setupModeCloneLabel)
		test.Tap(w.NextButton())

		// Filesystem-only storage must not be offered in Clone mode.
		assert.NotContains(t, w.StorageSelect().Options, setupStorageFSLabel)

		// Empty remote is rejected with inline error.
		test.Tap(w.NextButton())
		assert.Equal(t, SetupStepConfig, w.Step())
		assert.Contains(t, w.ErrorText(), "Git remote URL")

		w.CloneRemoteEntry().SetText("git@example.com:alice/passwords.git")
		test.Tap(w.NextButton())
		assert.Equal(t, SetupStepDone, w.Step())
		assert.Contains(t, w.DoneTeamText(), "Decryption access verified")

		calls, req := svc.Snapshot()
		assert.Equal(t, 1, calls)
		assert.Equal(t, controller.SetupModeClone, req.Mode)
		assert.Equal(t, "git@example.com:alice/passwords.git", req.RemoteURL)
		assert.True(t, req.CheckKeys)
	})

	t.Run("join team vault with key export guidance", func(t *testing.T) {
		app := test.NewTempApp(t)
		svc := newViewMockSetupService()
		svc.result = controller.SetupResult{
			StorePath:       "/tmp/root",
			CryptoBackend:   "age",
			StorageBackend:  "gitfs",
			GeneratedKeyID:  "age1newteamkey",
			TeamAlias:       "work/ops",
			TeamPath:        "/tmp/work-ops",
			TeamKeyExported: true,
		}

		w := NewSetupWizard(SetupWizardConfig{
			App:     app,
			Service: svc,
		})
		defer w.Close()

		w.ModeRadio().SetSelected(setupModeJoinTeamLabel)
		test.Tap(w.NextButton())

		w.PassphraseEntry().SetText("team-pass")
		w.ConfirmPassphraseEntry().SetText("team-pass")
		w.TeamAliasEntry().SetText("../bad-alias")
		w.TeamRemoteEntry().SetText("git@example.com:org/team.git")
		test.Tap(w.NextButton())
		assert.Equal(t, SetupStepConfig, w.Step())
		assert.Contains(t, w.ErrorText(), "..")

		// Fix alias and re-enter passphrase (it was cleared only on valid submit, so still present after validation error).
		w.TeamAliasEntry().SetText("work/ops")
		test.Tap(w.NextButton())
		assert.Equal(t, SetupStepDone, w.Step())
		assert.Contains(t, w.DoneSummaryText(), "work/ops")
		assert.Contains(t, w.DoneTeamText(), ".public-keys/")

		calls, req := svc.Snapshot()
		assert.Equal(t, 1, calls)
		assert.Equal(t, controller.SetupModeJoinTeam, req.Mode)
		assert.Equal(t, "work/ops", req.TeamAlias)
		assert.Equal(t, "git@example.com:org/team.git", req.RemoteURL)
	})
}

func TestSetupWizardAsyncExecutionAndCancel(t *testing.T) {
	app := test.NewTempApp(t)
	svc := newViewMockSetupService()

	entered := make(chan struct{})
	release := make(chan struct{})
	svc.setupHook = func(ctx context.Context, _ controller.SetupRequest) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}

	canceled := false
	w := NewSetupWizard(SetupWizardConfig{
		App:      app,
		Service:  svc,
		AsyncOps: true,
		OnCancel: func() {
			canceled = true
		},
	})
	defer w.Close()

	test.Tap(w.NextButton())
	w.PassphraseEntry().SetText("async-pass")
	w.ConfirmPassphraseEntry().SetText("async-pass")
	test.Tap(w.NextButton())

	<-entered
	close(release)
	w.WaitPending()

	require.Eventually(t, func() bool {
		return w.Step() == SetupStepDone
	}, 2*time.Second, 10*time.Millisecond)

	// Verify setup error returns cleanly to Step 2 and supports Cancel.
	svc2 := newViewMockSetupService()
	svc2.setupErr = errors.New("network unreachable")
	w2 := NewSetupWizard(SetupWizardConfig{
		App:      app,
		Service:  svc2,
		AsyncOps: true,
		OnCancel: func() {
			canceled = true
		},
	})
	defer w2.Close()

	test.Tap(w2.NextButton())
	w2.PassphraseEntry().SetText("retry-pass")
	w2.ConfirmPassphraseEntry().SetText("retry-pass")
	test.Tap(w2.NextButton())
	w2.WaitPending()

	require.Eventually(t, func() bool {
		return w2.ErrorText() != ""
	}, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, SetupStepConfig, w2.Step())
	assert.Contains(t, w2.ErrorText(), "network unreachable")

	test.Tap(w2.CancelButton())
	assert.True(t, canceled)
}

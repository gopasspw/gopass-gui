package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"slices"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/core"
	"github.com/gopasspw/gopass-gui/internal/lock"
	"github.com/gopasspw/gopass-gui/internal/tray"
)

type mainMockStore struct {
	controller.StoreClient
	mu         sync.RWMutex
	mounts     []controller.MountInfo
	secrets    map[string]*controller.SecretView
	lockCalls  int
	closeCalls int
	syncCalls  int
}

func newMainMockStore() *mainMockStore {
	return &mainMockStore{
		mounts: []controller.MountInfo{
			{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		},
		secrets: map[string]*controller.SecretView{
			"work/github": {
				Path:     "work/github",
				Password: "gh-secret-password",
				Body:     "github notes",
			},
			"personal/mail": {
				Path:     "personal/mail",
				Password: "mail-password",
			},
		},
	}
}

func (m *mainMockStore) EffectivePolicy(_ context.Context, _ string) (controller.EffectivePolicy, error) {
	return controller.EffectivePolicy{ClipTimeoutSec: 30, AutoLockMin: 10}, nil
}

func (m *mainMockStore) Lock() error {
	m.mu.Lock()
	m.lockCalls++
	m.mu.Unlock()

	return nil
}

func (m *mainMockStore) Close(_ context.Context) error {
	m.mu.Lock()
	m.closeCalls++
	m.mu.Unlock()

	return nil
}

func (m *mainMockStore) Mounts(_ context.Context) ([]controller.MountInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.mounts), nil
}

func (m *mainMockStore) List(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]string, 0, len(m.secrets))
	for k := range m.secrets {
		out = append(out, k)
	}
	slices.Sort(out)

	return out, nil
}

func (m *mainMockStore) Exists(_ context.Context, name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	_, ok := m.secrets[name]

	return ok
}

func (m *mainMockStore) Get(_ context.Context, name, _ string) (*controller.SecretView, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sec, ok := m.secrets[name]
	if !ok {
		return nil, errors.New("not found")
	}

	return sec.Clone(), nil
}

func (m *mainMockStore) Sync(_ context.Context) error {
	m.mu.Lock()
	m.syncCalls++
	m.mu.Unlock()

	return nil
}

func (m *mainMockStore) ListConflicts(_ context.Context) ([]controller.ConflictInfo, error) {
	return nil, nil
}

func (m *mainMockStore) Counts() (int, int, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.lockCalls, m.closeCalls, m.syncCalls
}

type mainMockClipboard struct {
	mu           sync.Mutex
	lastName     string
	lastContent  string
	copyCalls    int
	clearCalls   int
	handoffCalls int
}

func (c *mainMockClipboard) CopyTo(_ context.Context, name string, content []byte, _ time.Duration) error {
	c.mu.Lock()
	c.lastName = name
	c.lastContent = string(content)
	c.copyCalls++
	c.mu.Unlock()

	return nil
}

func (c *mainMockClipboard) Clear(_ context.Context, _ string, _ bool) error {
	c.mu.Lock()
	c.clearCalls++
	c.mu.Unlock()

	return nil
}

func (c *mainMockClipboard) HandoffOnExit(_ context.Context) error {
	c.mu.Lock()
	c.handoffCalls++
	c.mu.Unlock()

	return nil
}

func (c *mainMockClipboard) Snapshot() (string, string, int, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.lastName, c.lastContent, c.copyCalls, c.clearCalls, c.handoffCalls
}

type mainMockLockListener struct {
	mu         sync.Mutex
	startCalls int
	stopCalls  int
	onEvent    func(lock.Event)
}

func (l *mainMockLockListener) Start(_ context.Context, onEvent func(lock.Event)) error {
	l.mu.Lock()
	l.startCalls++
	l.onEvent = onEvent
	l.mu.Unlock()

	return nil
}

func (l *mainMockLockListener) Stop() error {
	l.mu.Lock()
	l.stopCalls++
	l.onEvent = nil
	l.mu.Unlock()

	return nil
}

func (l *mainMockLockListener) Emit(ev lock.Event) {
	l.mu.Lock()
	cb := l.onEvent
	l.mu.Unlock()

	if cb != nil {
		cb(ev)
	}
}

func (l *mainMockLockListener) Counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.startCalls, l.stopCalls
}

type mainMockTrayHost struct {
	mu        sync.Mutex
	menuCalls int
	menu      *fyne.Menu
}

func (h *mainMockTrayHost) SetSystemTrayMenu(menu *fyne.Menu) {
	h.mu.Lock()
	h.menuCalls++
	h.menu = menu
	h.mu.Unlock()
}

func (h *mainMockTrayHost) SetSystemTrayIcon(_ fyne.Resource) {}

func (h *mainMockTrayHost) Snapshot() (int, *fyne.Menu) {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.menuCalls, h.menu
}

func findTrayItem(menu *fyne.Menu, label string) *fyne.MenuItem {
	if menu == nil {
		return nil
	}

	for _, item := range menu.Items {
		if item.Label == label {
			return item
		}
	}

	return nil
}

func TestParseFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		want    cliOptions
		wantErr string
	}{
		{
			name: "defaults",
			args: nil,
			want: cliOptions{timeout: defaultClipTimeout},
		},
		{
			name: "quick mode",
			args: []string{"--quick"},
			want: cliOptions{quick: true, timeout: defaultClipTimeout},
		},
		{
			name: "unclip mode with timeout and force",
			args: []string{"--unclip", "--timeout", "15", "--force"},
			want: cliOptions{unclip: true, timeout: 15, force: true},
		},
		{
			name: "version flag",
			args: []string{"--version"},
			want: cliOptions{showVersion: true, timeout: defaultClipTimeout},
		},
		{
			name:    "conflicting quick and unclip",
			args:    []string{"--quick", "--unclip"},
			wantErr: "--quick and --unclip cannot be combined",
		},
		{
			name:    "unexpected positional argument",
			args:    []string{"extra"},
			wantErr: "unexpected positional arguments",
		},
		{
			name:    "unknown flag",
			args:    []string{"--does-not-exist"},
			wantErr: "flag provided but not defined",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var errBuf bytes.Buffer
			got, err := parseFlags(tc.args, &errBuf)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseFlagsHelp(t *testing.T) {
	t.Parallel()

	var errBuf bytes.Buffer
	_, err := parseFlags([]string{"--help"}, &errBuf)
	require.ErrorIs(t, err, flag.ErrHelp)
	assert.Contains(t, errBuf.String(), "-quick")
	assert.Contains(t, errBuf.String(), "-unclip")
	assert.Contains(t, errBuf.String(), "-version")
}

func TestRunDispatch(t *testing.T) {
	t.Parallel()

	t.Run("version skips gui and unclip", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		guiCalled := false
		unclipCalled := false

		err := run(
			t.Context(),
			[]string{"--version"},
			&stdout,
			&stderr,
			func(context.Context, cliOptions) error {
				guiCalled = true

				return nil
			},
			func(context.Context, cliOptions) error {
				unclipCalled = true

				return nil
			},
		)
		require.NoError(t, err)
		assert.False(t, guiCalled)
		assert.False(t, unclipCalled)
		assert.Contains(t, stdout.String(), "gopass-gui ")
	})

	t.Run("unclip skips gui", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		guiCalled := false
		var gotOpts cliOptions

		err := run(
			t.Context(),
			[]string{"--unclip", "--timeout", "10"},
			&stdout,
			&stderr,
			func(context.Context, cliOptions) error {
				guiCalled = true

				return nil
			},
			func(_ context.Context, opts cliOptions) error {
				gotOpts = opts

				return nil
			},
		)
		require.NoError(t, err)
		assert.False(t, guiCalled)
		assert.True(t, gotOpts.unclip)
		assert.Equal(t, 10, gotOpts.timeout)
	})

	t.Run("quick invokes gui runner", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		var gotOpts cliOptions

		err := run(
			t.Context(),
			[]string{"--quick"},
			&stdout,
			&stderr,
			func(_ context.Context, opts cliOptions) error {
				gotOpts = opts

				return nil
			},
			func(context.Context, cliOptions) error {
				t.Fatal("unclip runner must not be called")

				return nil
			},
		)
		require.NoError(t, err)
		assert.True(t, gotOpts.quick)
		assert.False(t, gotOpts.unclip)
	})
}

func TestRunUnclip(t *testing.T) {
	t.Parallel()

	t.Run("unsets env vars, clamps timeout, verifies token, and clears clipboard", func(t *testing.T) {
		t.Parallel()

		env := map[string]string{
			"GOPASS_UNCLIP_NAME":     "work/secret",
			"GOPASS_UNCLIP_CHECKSUM": "$argon2id$stub",
			"GOPASS_UNCLIP_TOKEN":    "tok-123",
		}
		var slept time.Duration
		var removedToken string
		var clearedName, clearedSum string
		var clearedForce bool

		deps := unclipDeps{
			getenv: func(k string) string { return env[k] },
			unsetenv: func(k string) error {
				delete(env, k)

				return nil
			},
			isCurrentToken: func(tok string) bool { return tok == "tok-123" },
			removePIDFile:  func(tok string) { removedToken = tok },
			clearClipboard: func(_ context.Context, name, checksum string, force bool) error {
				clearedName = name
				clearedSum = checksum
				clearedForce = force

				return nil
			},
			sleep: func(_ context.Context, d time.Duration) error {
				slept = d

				return nil
			},
		}

		err := runUnclip(t.Context(), cliOptions{unclip: true, timeout: maxUnclipTimeoutSec + 500}, deps)
		require.NoError(t, err)
		assert.Empty(t, env, "sensitive unclip env vars must be unset immediately")
		assert.Equal(t, time.Duration(maxUnclipTimeoutSec)*time.Second, slept)
		assert.Equal(t, "tok-123", removedToken)
		assert.Equal(t, "work/secret", clearedName)
		assert.Equal(t, "$argon2id$stub", clearedSum)
		assert.False(t, clearedForce)
	})

	t.Run("skips clear when token is superseded", func(t *testing.T) {
		t.Parallel()

		clearCalled := false
		deps := unclipDeps{
			getenv:         func(string) string { return "stale-token" },
			unsetenv:       func(string) error { return nil },
			isCurrentToken: func(string) bool { return false },
			removePIDFile:  func(string) {},
			clearClipboard: func(context.Context, string, string, bool) error {
				clearCalled = true

				return nil
			},
			sleep: func(context.Context, time.Duration) error { return nil },
		}

		err := runUnclip(t.Context(), cliOptions{unclip: true, timeout: 0}, deps)
		require.NoError(t, err)
		assert.False(t, clearCalled)
	})

	t.Run("cancels cleanly on context cancellation without clearing", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		clearCalled := false
		deps := unclipDeps{
			getenv:         func(string) string { return "" },
			unsetenv:       func(string) error { return nil },
			isCurrentToken: func(string) bool { return true },
			removePIDFile:  func(string) {},
			clearClipboard: func(context.Context, string, string, bool) error {
				clearCalled = true

				return nil
			},
			sleep: sleepContext,
		}

		err := runUnclip(ctx, cliOptions{unclip: true, timeout: 5}, deps)
		require.NoError(t, err)
		assert.False(t, clearCalled)
	})

	t.Run("propagates clipboard clear error", func(t *testing.T) {
		t.Parallel()

		deps := unclipDeps{
			getenv:         func(string) string { return "" },
			unsetenv:       func(string) error { return nil },
			isCurrentToken: func(string) bool { return true },
			removePIDFile:  func(string) {},
			clearClipboard: func(context.Context, string, string, bool) error {
				return errors.New("boom")
			},
			sleep: func(context.Context, time.Duration) error { return nil },
		}

		err := runUnclip(t.Context(), cliOptions{unclip: true, timeout: -5, force: true}, deps)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "clear clipboard")
	})
}

func TestHeadlessWindowStubs(t *testing.T) {
	fyneApp := test.NewTempApp(t)

	mainWin := buildMainWindow(fyneApp, nil, nil)
	require.NotNil(t, mainWin)
	assert.Equal(t, "gopass", mainWin.Window().Title())
	assert.NotNil(t, mainWin.Window().Content())
	mainWin.Close()
	mainWin.Window().Close()

	errWin := buildStartupErrorWindow(fyneApp, errors.New("store\u202eerror"))
	require.NotNil(t, errWin)
	assert.Contains(t, errWin.Title(), "Store Unavailable")
	assert.NotNil(t, errWin.Content())
	errWin.Close()
}

func TestGUISessionQuickCopyAndUnclipHandoff(t *testing.T) {
	fyneApp := test.NewTempApp(t)
	store := newMainMockStore()
	clip := &mainMockClipboard{}
	listener := &mainMockLockListener{}
	trayHost := &mainMockTrayHost{}
	dispatcher := core.NewDefaultCallbackDispatcher(nil)

	session := newGUISession(guiSessionConfig{
		app:          fyneApp,
		store:        store,
		clipWriter:   clip,
		dispatcher:   dispatcher,
		lockListener: listener,
		trayHost:     trayHost,
		trayEnabled:  false,
	})

	session.startLockListener(t.Context())
	qp := session.openQuickPicker(t.Context())
	require.NotNil(t, qp)

	// Quick mode must not register a system tray menu.
	trayMenus, _ := trayHost.Snapshot()
	assert.Equal(t, 0, trayMenus)

	test.Type(qp.SearchKeyable(), "github")
	qp.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
	qp.WaitPending()

	require.Eventually(t, qp.IsClosed, 2*time.Second, 10*time.Millisecond)

	// Clean shutdown hands off active clipboard secret to detached --unclip helper.
	session.shutdown()

	name, content, copies, clears, handoffs := clip.Snapshot()
	assert.Equal(t, "work/github", name)
	assert.Equal(t, "gh-secret-password", content)
	assert.Equal(t, 1, copies)
	assert.Equal(t, 0, clears)
	assert.Equal(t, 1, handoffs, "exit after --quick copy must invoke HandoffOnExit for detached --unclip")
	assert.Empty(t, fyneApp.Clipboard().Content(), "Fyne clipboard must never receive secrets")

	starts, stops := listener.Counts()
	assert.Equal(t, 1, starts)
	assert.Equal(t, 1, stops)

	_, closeCalls, _ := store.Counts()
	assert.Equal(t, 1, closeCalls)
}

func TestGUISessionQuickCtrlEnterOpensMainWindow(t *testing.T) {
	fyneApp := test.NewTempApp(t)
	store := newMainMockStore()
	clip := &mainMockClipboard{}
	dispatcher := core.NewDefaultCallbackDispatcher(nil)

	session := newGUISession(guiSessionConfig{
		app:         fyneApp,
		store:       store,
		clipWriter:  clip,
		dispatcher:  dispatcher,
		trayEnabled: false,
	})
	defer session.shutdown()

	qp := session.openQuickPicker(t.Context())
	require.NotNil(t, qp)

	test.Type(qp.SearchKeyable(), "github")
	shortcutable, ok := qp.SearchKeyable().(fyne.Shortcutable)
	require.True(t, ok)
	shortcutable.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyReturn,
		Modifier: fyne.KeyModifierControl,
	})

	assert.True(t, qp.IsClosed())
	mw := session.activeMainWindow()
	require.NotNil(t, mw, "Ctrl+Enter must open full MainWindow")
	assert.Equal(t, "work/github", mw.Detail().TitleText())
}

func TestGUISessionQuickOSAutoLockClosesAndLocksStore(t *testing.T) {
	fyneApp := test.NewTempApp(t)
	store := newMainMockStore()
	clip := &mainMockClipboard{}
	listener := &mainMockLockListener{}
	dispatcher := core.NewDefaultCallbackDispatcher(nil)

	session := newGUISession(guiSessionConfig{
		app:          fyneApp,
		store:        store,
		clipWriter:   clip,
		dispatcher:   dispatcher,
		lockListener: listener,
		trayEnabled:  false,
	})
	defer session.shutdown()

	session.startLockListener(t.Context())
	qp := session.openQuickPicker(t.Context())
	require.NotNil(t, qp)

	listener.Emit(lock.Event{
		Reason:    lock.LockReasonOSScreenLock,
		Source:    "test.screensaver",
		Timestamp: time.Now(),
	})

	require.Eventually(t, func() bool {
		return qp.IsClosed() && session.activeQuickPicker() == nil
	}, 2*time.Second, 10*time.Millisecond)

	lockCalls, _, _ := store.Counts()
	assert.Equal(t, 1, lockCalls, "OS screen lock during --quick must call StoreClient.Lock()")
}

func TestGUISessionOptInTrayAndOSAutoLock(t *testing.T) {
	fyneApp := test.NewTempApp(t)
	store := newMainMockStore()
	clip := &mainMockClipboard{}
	listener := &mainMockLockListener{}
	trayHost := &mainMockTrayHost{}
	dispatcher := core.NewDefaultCallbackDispatcher(nil)

	session := newGUISession(guiSessionConfig{
		app:          fyneApp,
		store:        store,
		clipWriter:   clip,
		dispatcher:   dispatcher,
		lockListener: listener,
		trayHost:     trayHost,
		trayEnabled:  true,
		secretServiceProbe: func(context.Context) tray.SecretServiceStatus {
			return tray.SecretServiceStatus{
				State:  tray.SecretServiceActive,
				Detail: "org.freedesktop.secrets",
			}
		},
	})
	defer session.shutdown()

	session.startLockListener(t.Context())
	mw := session.openMainWindow(t.Context(), "work/github")
	require.NotNil(t, mw)

	// Reveal password to verify OS lock wipes decrypted UI buffers.
	test.Tap(mw.Detail().RevealPasswordButton())
	assert.Equal(t, "gh-secret-password", mw.Detail().PasswordText())

	// Wait for background secret-service indicator probe to register tray menu.
	require.Eventually(t, func() bool {
		_, menu := trayHost.Snapshot()

		return findTrayItem(menu, "Secret Service: Active (org.freedesktop.secrets)") != nil
	}, 2*time.Second, 10*time.Millisecond)

	_, menu := trayHost.Snapshot()
	quickItem := findTrayItem(menu, "Quick Search")
	lockItem := findTrayItem(menu, "Lock Now")
	require.NotNil(t, quickItem)
	require.NotNil(t, lockItem)

	// Tray Quick Search opens a QuickPicker attached to the running session.
	quickItem.Action()
	qp := session.activeQuickPicker()
	require.NotNil(t, qp)
	assert.False(t, qp.IsClosed())

	// OS screen-lock event closes the QuickPicker, wipes MainWindow buffers,
	// calls StoreClient.Lock(), and updates tray lock state.
	listener.Emit(lock.Event{
		Reason:    lock.LockReasonOSScreenLock,
		Source:    "test.login1.lock",
		Timestamp: time.Now(),
	})

	tc := session.activeTray()
	require.NotNil(t, tc)

	require.Eventually(t, func() bool {
		return mw.IsLocked() && mw.IsLockedUI() && session.activeQuickPicker() == nil && tc.IsLocked()
	}, 2*time.Second, 10*time.Millisecond)

	var lockLabel string
	var lockDisabled bool
	fyne.DoAndWait(func() {
		lockLabel = lockItem.Label
		lockDisabled = lockItem.Disabled
	})

	assert.Empty(t, mw.Detail().PasswordText(), "OS screen lock must wipe revealed password label")
	assert.Equal(t, lock.LockReasonOSScreenLock, mw.AutoLock().LastLockReason())

	lockCalls, _, _ := store.Counts()
	assert.Equal(t, 1, lockCalls)
	assert.Equal(t, "Vault Locked", lockLabel)
	assert.True(t, lockDisabled)

	// Unlock and verify OS sleep also locks the vault.
	mw.Unlock()
	assert.False(t, mw.IsLocked())
	assert.False(t, tc.IsLocked())
	assert.Equal(t, "Lock Now", lockItem.Label)
	assert.False(t, lockItem.Disabled)

	listener.Emit(lock.Event{
		Reason:    lock.LockReasonOSSleep,
		Source:    "test.login1.sleep",
		Timestamp: time.Now(),
	})

	require.Eventually(t, func() bool {
		return mw.IsLocked() && mw.IsLockedUI() && tc.IsLocked()
	}, 2*time.Second, 10*time.Millisecond)

	assert.Equal(t, lock.LockReasonOSSleep, mw.AutoLock().LastLockReason())
	lockCalls, _, _ = store.Counts()
	assert.Equal(t, 2, lockCalls)
}

type mainUnlockableMockStore struct {
	*mainMockStore
	status     controller.UnlockState
	expectedPW []byte
}

func (m *mainUnlockableMockStore) UnlockStatus(_ context.Context) (controller.UnlockState, error) {
	return m.status, nil
}

func (m *mainUnlockableMockStore) Unlock(_ context.Context, passphrase []byte) error {
	if !m.status.NeedsPassphrase {
		return nil
	}

	if !bytes.Equal(passphrase, m.expectedPW) {
		return controller.ErrInvalidPassphrase
	}

	m.status.AlreadyUnlocked = true

	return nil
}

func TestGUISessionStartupLockBackendAware(t *testing.T) {
	fyneApp := test.NewTempApp(t)
	store := &mainUnlockableMockStore{
		mainMockStore: newMainMockStore(),
		status: controller.UnlockState{
			NeedsPassphrase: true,
			AlreadyUnlocked: false,
			Backends:        []string{"age"},
			PromptReason:    "Enter your age keyring passphrase to unlock.",
		},
		expectedPW: []byte("session-pass"),
	}
	clip := &mainMockClipboard{}
	dispatcher := core.NewDefaultCallbackDispatcher(nil)

	session := newGUISession(guiSessionConfig{
		app:             fyneApp,
		store:           store,
		clipWriter:      clip,
		dispatcher:      dispatcher,
		startupLockMode: controller.LockOnStartupAuto,
	})
	defer session.shutdown()

	mw := session.openMainWindow(t.Context(), "")
	require.NotNil(t, mw)
	assert.True(t, mw.IsLocked(), "age store in Auto mode must start locked")
	assert.True(t, mw.LockScreen().PassphraseVisible())

	mw.LockScreen().PassphraseEntry().SetText("session-pass")
	test.Tap(mw.UnlockButton())
	assert.False(t, mw.IsLocked())
	assert.Contains(t, mw.Vault().Paths(), "work/github")
}

type mainMockSetupService struct {
	env         controller.SetupEnvironment
	store       controller.StoreClient
	result      controller.SetupResult
	setupCalls  int
	lastMode    controller.SetupMode
	lastBackend string
}

func (m *mainMockSetupService) InspectSetup(_ context.Context) (controller.SetupEnvironment, error) {
	return m.env, nil
}

func (m *mainMockSetupService) ListIdentities(_ context.Context, _ string, _ []byte) ([]controller.SetupIdentity, error) {
	return nil, nil
}

func (m *mainMockSetupService) GeneratePassphrase(_ context.Context) (string, error) {
	return "one-two-three-four", nil
}

func (m *mainMockSetupService) Setup(_ context.Context, req controller.SetupRequest) (controller.StoreClient, controller.SetupResult, error) {
	m.setupCalls++
	m.lastMode = req.Mode
	m.lastBackend = req.CryptoBackend

	return m.store, m.result, nil
}

func newMainMockSetupService(store controller.StoreClient) *mainMockSetupService {
	return &mainMockSetupService{
		env: controller.SetupEnvironment{
			DefaultPath:  "/tmp/fresh-store",
			DefaultName:  "Alice",
			DefaultEmail: "alice@example.com",
			CryptoBackends: []controller.SetupBackendInfo{
				{Name: "age", Available: true, Default: true, Description: "Modern pure-Go encryption"},
				{Name: "openpgp", Available: true, Description: "Pure-Go OpenPGP"},
			},
			StorageBackends: []controller.SetupBackendInfo{
				{Name: "gogit", Available: true, Default: true, Description: "Pure-Go Git"},
				{Name: "fs", Available: true, Description: "Local filesystem only"},
			},
			KeyringExists: map[string]bool{},
			KeyringLocked: map[string]bool{},
		},
		store: store,
		result: controller.SetupResult{
			StorePath:      "/tmp/fresh-store",
			CryptoBackend:  "age",
			StorageBackend: "gogit",
			GeneratedKeyID: "age1freshkey",
		},
	}
}

func TestSetupFlowTransitionsToMainWindowAndQuickPicker(t *testing.T) {
	t.Run("normal launch opens MainWindow after completing wizard", func(t *testing.T) {
		fyneApp := test.NewTempApp(t)
		store := &mainUnlockableMockStore{
			mainMockStore: newMainMockStore(),
			status: controller.UnlockState{
				NeedsPassphrase: true,
				AlreadyUnlocked: true, // Warmed by api.Setup.
				Backends:        []string{"age"},
			},
		}
		clip := &mainMockClipboard{}
		listener := &mainMockLockListener{}
		dispatcher := core.NewDefaultCallbackDispatcher(nil)
		svc := newMainMockSetupService(store)

		flow := newSetupFlow(t.Context(), setupFlowConfig{
			app:             fyneApp,
			dispatcher:      dispatcher,
			service:         svc,
			clipWriter:      clip,
			lockListener:    listener,
			startupLockMode: controller.LockOnStartupAuto,
		})
		defer flow.shutdown()

		assert.Nil(t, flow.activeSession())

		// Step 1 -> Step 2 -> submit -> Step 3 -> Open Vault.
		test.Tap(flow.wizard.NextButton())
		flow.wizard.PassphraseEntry().SetText("fresh-vault-pass")
		flow.wizard.ConfirmPassphraseEntry().SetText("fresh-vault-pass")
		test.Tap(flow.wizard.NextButton())
		test.Tap(flow.wizard.NextButton())

		assert.Equal(t, 1, svc.setupCalls)
		assert.Equal(t, controller.SetupModeNew, svc.lastMode)
		assert.Equal(t, "age", svc.lastBackend)

		sess := flow.activeSession()
		require.NotNil(t, sess)
		mw := sess.activeMainWindow()
		require.NotNil(t, mw)
		assert.False(t, mw.IsLocked(), "freshly set up warmed vault must open unlocked in Auto mode")
		assert.Contains(t, mw.Vault().Paths(), "work/github")

		startCalls, _ := listener.Counts()
		assert.Equal(t, 1, startCalls)

		flow.shutdown()
		_, closeCalls, _ := store.Counts()
		assert.Equal(t, 1, closeCalls)
		_, _, _, _, handoffCalls := clip.Snapshot()
		assert.Equal(t, 1, handoffCalls)
	})

	t.Run("quick flag opens QuickPicker after completing wizard", func(t *testing.T) {
		fyneApp := test.NewTempApp(t)
		store := newMainMockStore()
		clip := &mainMockClipboard{}
		dispatcher := core.NewDefaultCallbackDispatcher(nil)
		svc := newMainMockSetupService(store)

		flow := newSetupFlow(t.Context(), setupFlowConfig{
			app:        fyneApp,
			opts:       cliOptions{quick: true},
			dispatcher: dispatcher,
			service:    svc,
			clipWriter: clip,
		})
		defer flow.shutdown()

		test.Tap(flow.wizard.NextButton())
		flow.wizard.PassphraseEntry().SetText("quick-vault-pass")
		flow.wizard.ConfirmPassphraseEntry().SetText("quick-vault-pass")
		test.Tap(flow.wizard.NextButton())
		test.Tap(flow.wizard.NextButton())

		sess := flow.activeSession()
		require.NotNil(t, sess)
		assert.NotNil(t, sess.activeQuickPicker())
		assert.Nil(t, sess.activeMainWindow())
	})

	t.Run("canceling wizard exits cleanly without opening a session", func(t *testing.T) {
		fyneApp := test.NewTempApp(t)
		store := newMainMockStore()
		dispatcher := core.NewDefaultCallbackDispatcher(nil)
		svc := newMainMockSetupService(store)

		flow := newSetupFlow(t.Context(), setupFlowConfig{
			app:        fyneApp,
			dispatcher: dispatcher,
			service:    svc,
			clipWriter: &mainMockClipboard{},
		})

		test.Tap(flow.wizard.CancelButton())
		flow.shutdown()

		assert.Nil(t, flow.activeSession())
		assert.Equal(t, 0, svc.setupCalls)
	})
}

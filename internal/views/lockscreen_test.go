package views

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

type unlockableViewMockStore struct {
	*viewMockStore

	unlockMu    sync.Mutex
	status      controller.UnlockState
	expectedPW  []byte
	unlockCalls int
	getHook     func(ctx context.Context, name string)
}

func newUnlockableViewMockStore(status controller.UnlockState, expectedPW string) *unlockableViewMockStore {
	return &unlockableViewMockStore{
		viewMockStore: newViewMockStore(),
		status:        status,
		expectedPW:    []byte(expectedPW),
	}
}

func (u *unlockableViewMockStore) UnlockStatus(_ context.Context) (controller.UnlockState, error) {
	u.unlockMu.Lock()
	defer u.unlockMu.Unlock()

	return u.status, nil
}

func (u *unlockableViewMockStore) Unlock(_ context.Context, passphrase []byte) error {
	u.unlockMu.Lock()
	defer u.unlockMu.Unlock()

	u.unlockCalls++
	if !u.status.NeedsPassphrase {
		return nil
	}

	if len(passphrase) == 0 || !bytes.Equal(passphrase, u.expectedPW) {
		return controller.ErrInvalidPassphrase
	}

	u.status.AlreadyUnlocked = true

	return nil
}

func (u *unlockableViewMockStore) Lock() error {
	u.unlockMu.Lock()
	u.status.AlreadyUnlocked = false
	u.unlockMu.Unlock()

	return u.viewMockStore.Lock()
}

func (u *unlockableViewMockStore) Get(ctx context.Context, name, revision string) (*controller.SecretView, error) {
	u.unlockMu.Lock()
	hook := u.getHook
	u.unlockMu.Unlock()
	if hook != nil {
		hook(ctx, name)
	}

	return u.viewMockStore.Get(ctx, name, revision)
}

func TestMainWindowStartupLockInlinePassphraseAndBackendModes(t *testing.T) {
	t.Run("age store starts locked in Auto mode with masked inline passphrase", func(t *testing.T) {
		app := test.NewTempApp(t)
		store := newUnlockableViewMockStore(controller.UnlockState{
			NeedsPassphrase: true,
			AlreadyUnlocked: false,
			Backends:        []string{"age"},
			PromptReason:    "Enter age\u202e passphrase",
		}, "correct-age-pass")
		store.secrets["work/db"] = &controller.SecretView{Path: "work/db", Password: "db-pw"}

		mw := NewMainWindow(MainWindowConfig{
			App:        app,
			Store:      store,
			ClipWriter: &viewMockClipboard{},
			Title:      "gopass",
		})
		defer mw.Close()

		locked := mw.ApplyStartupLock(t.Context(), controller.LockOnStartupAuto)
		require.True(t, locked)
		assert.True(t, mw.IsLocked())
		assert.True(t, mw.IsLockedUI())
		assert.Equal(t, 0, store.LockCalls(), "startup lock must not flush existing agents")

		ls := mw.LockScreen()
		assert.True(t, ls.PassphraseVisible())
		assert.True(t, ls.PassphraseEntry().Password, "inline passphrase input must be masked")
		assert.NotContains(t, ls.ReasonText(), "\u202e")

		// Empty passphrase stays locked with inline validation message.
		test.Tap(ls.UnlockButton())
		assert.True(t, mw.IsLocked())
		assert.Contains(t, ls.ErrorText(), "empty")

		// Wrong passphrase stays locked, wipes entry immediately, shows inline error.
		ls.PassphraseEntry().SetText("wrong-pass")
		test.Tap(ls.UnlockButton())
		assert.True(t, mw.IsLocked())
		assert.Empty(t, ls.PassphraseEntry().Text, "wrong passphrase must be wiped from entry")
		assert.Contains(t, ls.ErrorText(), "Incorrect passphrase")
		assert.NotContains(t, ls.SafeStr(), "wrong-pass")

		// Correct passphrase unlocks vault, wipes entry, and loads secret tree.
		ls.PassphraseEntry().SetText("correct-age-pass")
		test.Tap(ls.UnlockButton())
		assert.False(t, mw.IsLocked())
		assert.False(t, mw.IsLockedUI())
		assert.Empty(t, ls.PassphraseEntry().Text, "accepted passphrase must be wiped from entry")
		assert.Empty(t, ls.ErrorText())
		assert.Contains(t, mw.Vault().Paths(), "work/db")

		// Manual lock re-displays inline passphrase input.
		mw.LockNow(controller.LockReasonManual)
		assert.True(t, mw.IsLocked())
		assert.True(t, ls.PassphraseVisible())
	})

	t.Run("gpg-only store starts unlocked in Auto and locked without passphrase box in Always", func(t *testing.T) {
		app := test.NewTempApp(t)
		store := newUnlockableViewMockStore(controller.UnlockState{
			NeedsPassphrase: false,
			Backends:        []string{"gpg"},
		}, "")
		store.mounts = []controller.MountInfo{
			{Alias: "", Path: "/root", CryptoBackend: "gpg", Storage: "gitfs"},
		}

		mwAuto := NewMainWindow(MainWindowConfig{
			App:        app,
			Store:      store,
			ClipWriter: &viewMockClipboard{},
			Title:      "gopass",
		})
		defer mwAuto.Close()

		assert.False(t, mwAuto.ApplyStartupLock(t.Context(), controller.LockOnStartupAuto))
		assert.False(t, mwAuto.IsLocked())

		mwAlways := NewMainWindow(MainWindowConfig{
			App:        app,
			Store:      store,
			ClipWriter: &viewMockClipboard{},
			Title:      "gopass",
		})
		defer mwAlways.Close()

		assert.True(t, mwAlways.ApplyStartupLock(t.Context(), controller.LockOnStartupAlways))
		assert.True(t, mwAlways.IsLocked())
		assert.False(t, mwAlways.LockScreen().PassphraseVisible(), "GPG-only lock screen must hide passphrase box")
		assert.Contains(t, mwAlways.LockScreen().ReasonText(), "GPG agent")

		test.Tap(mwAlways.UnlockButton())
		assert.False(t, mwAlways.IsLocked())
	})

	t.Run("age store starts unlocked in Never mode or when already unlocked", func(t *testing.T) {
		app := test.NewTempApp(t)
		store := newUnlockableViewMockStore(controller.UnlockState{
			NeedsPassphrase: true,
			AlreadyUnlocked: false,
			Backends:        []string{"age"},
		}, "pw")

		mwNever := NewMainWindow(MainWindowConfig{
			App:        app,
			Store:      store,
			ClipWriter: &viewMockClipboard{},
		})
		defer mwNever.Close()
		assert.False(t, mwNever.ApplyStartupLock(t.Context(), controller.LockOnStartupNever))

		storeUnlocked := newUnlockableViewMockStore(controller.UnlockState{
			NeedsPassphrase: true,
			AlreadyUnlocked: true,
			Backends:        []string{"age"},
		}, "pw")
		mwWarm := NewMainWindow(MainWindowConfig{
			App:        app,
			Store:      storeUnlocked,
			ClipWriter: &viewMockClipboard{},
		})
		defer mwWarm.Close()
		assert.False(t, mwWarm.ApplyStartupLock(t.Context(), controller.LockOnStartupAuto))
	})
}

func TestMainWindowThemeCycleLazyViewsSwapContainerAndAsyncOps(t *testing.T) {
	app := test.NewTempApp(t)
	store := newUnlockableViewMockStore(controller.UnlockState{
		NeedsPassphrase: true,
		Backends:        []string{"age"},
	}, "unlock-pw")
	store.secrets["app/first"] = &controller.SecretView{
		Path:     "app/first",
		Password: "first-secret-password",
	}
	store.secrets["app/second"] = &controller.SecretView{
		Path:     "app/second",
		Password: "second-secret-password",
	}
	store.revisions["app/second"] = []controller.RevisionInfo{
		{
			Hash:    "1234567890abcdef",
			Author:  "Alice",
			Date:    time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC),
			Subject: "Update secret",
		},
	}

	mw := NewMainWindow(MainWindowConfig{
		App:           app,
		Store:         store,
		ClipWriter:    &viewMockClipboard{},
		Title:         "gopass",
		AsyncStoreOps: true,
	})
	defer mw.Close()

	// 1. Default theme is Auto; cycling theme persists Light -> Dark -> Auto cleanly.
	assert.Equal(t, uitheme.ModeAuto, mw.ThemeConfig().Mode)
	assert.Equal(t, "Theme: Auto", mw.ThemeButton().Text)

	test.Tap(mw.ThemeButton())
	assert.Equal(t, uitheme.ModeLight, mw.ThemeConfig().Mode)
	assert.Equal(t, "Theme: Light", mw.ThemeButton().Text)
	assert.Equal(t, uitheme.ModeLight, uitheme.LoadConfig(app.Preferences()).Mode)

	test.Tap(mw.ThemeButton())
	assert.Equal(t, uitheme.ModeDark, mw.ThemeConfig().Mode)
	assert.Equal(t, "Theme: Dark", mw.ThemeButton().Text)

	test.Tap(mw.ThemeButton())
	assert.Equal(t, uitheme.ModeAuto, mw.ThemeConfig().Mode)

	// 2. Management views are lazily created (nil on startup) and SwapContainer holds only 1 active child.
	assert.Nil(t, mw.mountsView)
	assert.Nil(t, mw.recipientsView)
	assert.Nil(t, mw.passkeysView)
	assert.Nil(t, mw.auditView)
	assert.Nil(t, mw.pairView)
	mainBox, ok := mw.mainSwap.CanvasObject().(*fyne.Container)
	require.True(t, ok)
	assert.Len(t, mainBox.Objects, 1, "mainSwap must mount only the active view so hidden views are not resized")

	rightBox, ok := mw.rightSwap.CanvasObject().(*fyne.Container)
	require.True(t, ok)
	assert.Len(t, rightBox.Objects, 1, "rightSwap must mount only the active vault pane")

	// Switching section lazily builds only the requested panel and swaps to 1 active object.
	test.Tap(mw.MountsNavButton())
	assert.NotNil(t, mw.mountsView)
	assert.Nil(t, mw.recipientsView)
	assert.Len(t, mainBox.Objects, 1)

	test.Tap(mw.VaultNavButton())
	assert.Len(t, mainBox.Objects, 1)

	// 3. Async secret selection cancels stale in-flight decrypts and locks safely mid-decrypt under -race.
	require.NoError(t, mw.Refresh(t.Context()))

	blockFirst := make(chan struct{})
	firstEntered := make(chan struct{})
	store.unlockMu.Lock()
	store.getHook = func(ctx context.Context, name string) {
		if name == "app/first" {
			close(firstEntered)
			select {
			case <-blockFirst:
			case <-ctx.Done():
			}
		}
	}
	store.unlockMu.Unlock()

	mw.SelectSecret("app/first")
	<-firstEntered

	// Selecting app/second supersedes app/first while it is still decrypting.
	mw.SelectSecret("app/second")
	close(blockFirst)
	mw.WaitPending()

	require.Eventually(t, func() bool {
		return mw.Detail().TitleText() == "app/second"
	}, 2*time.Second, 10*time.Millisecond)

	// Async revisions drawer loads off the UI thread.
	test.Tap(mw.Detail().RevisionsButton())
	mw.WaitPending()
	require.Eventually(t, func() bool {
		return mw.Detail().RevisionDrawerVisible() && len(mw.Detail().Revisions()) == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Async inline passphrase unlock works end-to-end under -race.
	mw.LockNow(controller.LockReasonManual)
	assert.True(t, mw.IsLocked())
	assert.True(t, mw.LockScreen().PassphraseVisible())

	mw.LockScreen().PassphraseEntry().SetText("unlock-pw")
	test.Tap(mw.UnlockButton())
	mw.WaitPending()

	require.Eventually(t, func() bool {
		return !mw.IsLocked() && !mw.IsLockedUI()
	}, 2*time.Second, 10*time.Millisecond)
}

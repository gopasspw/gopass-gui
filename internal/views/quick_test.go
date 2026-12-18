package views

import (
	"sync/atomic"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestQuickPickerEnterCopiesPasswordSanitizesPathsAndCloses(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	clipCtrl := controller.NewClipboardController(clipWriter, 30*time.Second, nil)
	defer clipCtrl.Stop()

	bidiPath := "work/git\u202ehub\x1b[31m"
	store.secrets[bidiPath] = &controller.SecretView{
		Path:     bidiPath,
		Password: "quick-secret-password",
	}
	store.secrets["personal/email"] = &controller.SecretView{
		Path:     "personal/email",
		Password: "email-password",
	}

	var closedCount atomic.Int32
	qp := NewQuickPicker(QuickPickerConfig{
		App:      app,
		Store:    store,
		Clip:     clipCtrl,
		OnClosed: func() { closedCount.Add(1) },
	})
	defer qp.Close()

	require.NoError(t, qp.Refresh(t.Context()))
	require.Len(t, qp.Results(), 2)

	// Type fuzzy query matching the Bidi-injected path.
	test.Type(qp.SearchKeyable(), "github")
	require.Len(t, qp.Results(), 1)
	assert.Equal(t, bidiPath, qp.SelectedPath())

	display, ok := qp.ResultDisplayText(0)
	require.True(t, ok)
	assert.Equal(t, "work/github[31m", display)
	assert.NotContains(t, display, "\u202e")
	assert.NotContains(t, display, "\x1b")

	// Press Enter -> copies password via ClipboardController (never Fyne clipboard) and closes.
	qp.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
	qp.WaitPending()

	require.Eventually(t, qp.IsClosed, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, int32(1), closedCount.Load())

	snap := clipWriter.Snapshot()
	assert.Equal(t, 1, snap.copies)
	assert.Equal(t, bidiPath, snap.name)
	assert.Equal(t, "quick-secret-password", snap.content)
	assert.Empty(t, app.Clipboard().Content(), "Fyne clipboard must never receive secrets")
	assert.Empty(t, qp.SearchEntry().Text, "closing quick picker must wipe search text")
}

func TestQuickPickerShiftEnterCopiesTOTPAndCloses(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	clipCtrl := controller.NewClipboardController(clipWriter, 30*time.Second, nil)
	defer clipCtrl.Stop()

	store.secrets["work/aws"] = &controller.SecretView{
		Path:     "work/aws",
		Password: "aws-password",
		HasOTP:   true,
	}
	store.otpCodes["work/aws"] = &controller.OTPCode{
		Code:      "987654",
		ExpiresAt: time.Now().Add(20 * time.Second),
		Period:    30,
	}
	store.secrets["work/github"] = &controller.SecretView{
		Path:     "work/github",
		Password: "gh-password",
		HasOTP:   true,
	}
	store.otpCodes["work/github"] = &controller.OTPCode{
		Code:      "123456",
		ExpiresAt: time.Now().Add(20 * time.Second),
		Period:    30,
	}

	qp := NewQuickPicker(QuickPickerConfig{
		App:   app,
		Store: store,
		Clip:  clipCtrl,
	})
	defer qp.Close()

	require.NoError(t, qp.Refresh(t.Context()))
	require.Len(t, qp.Results(), 2)
	assert.Equal(t, 0, qp.SelectedIndex())
	assert.Equal(t, "work/aws", qp.SelectedPath())

	// Navigate down to second entry via arrow key, then back up and down again.
	qp.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyDown})
	assert.Equal(t, 1, qp.SelectedIndex())
	assert.Equal(t, "work/github", qp.SelectedPath())

	qp.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyUp})
	assert.Equal(t, 0, qp.SelectedIndex())

	qp.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyDown})
	assert.Equal(t, 1, qp.SelectedIndex())

	// Shift+Enter (as real desktop GLFW sends KeyDown(ShiftLeft) + TypedKey(Return) + KeyUp).
	keyable, ok := qp.SearchKeyable().(desktop.Keyable)
	require.True(t, ok)
	keyable.KeyDown(&fyne.KeyEvent{Name: desktop.KeyShiftLeft})
	qp.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
	keyable.KeyUp(&fyne.KeyEvent{Name: desktop.KeyShiftLeft})
	qp.WaitPending()

	require.Eventually(t, qp.IsClosed, 2*time.Second, 10*time.Millisecond)

	snap := clipWriter.Snapshot()
	assert.Equal(t, 1, snap.copies)
	assert.Equal(t, "work/github", snap.name)
	assert.Equal(t, "123456", snap.content)
	assert.Empty(t, app.Clipboard().Content(), "Fyne clipboard must never receive TOTP codes")
}

func TestQuickPickerCtrlEnterOpensMainWindowAndEscCloses(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	clipCtrl := controller.NewClipboardController(clipWriter, 30*time.Second, nil)
	defer clipCtrl.Stop()

	store.secrets["finance/bank"] = &controller.SecretView{
		Path:     "finance/bank",
		Password: "bank-password",
	}

	var openedPath string
	var openCalls int
	qp := NewQuickPicker(QuickPickerConfig{
		App:   app,
		Store: store,
		Clip:  clipCtrl,
		OnOpenMain: func(path string) {
			openCalls++
			openedPath = path
		},
	})
	defer qp.Close()

	require.NoError(t, qp.Refresh(t.Context()))

	// Ctrl+Enter opens the full main window with the selected path and closes quick picker.
	shortcutable, ok := qp.SearchKeyable().(fyne.Shortcutable)
	require.True(t, ok)
	shortcutable.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyReturn,
		Modifier: fyne.KeyModifierControl,
	})

	assert.Equal(t, 1, openCalls)
	assert.Equal(t, "finance/bank", openedPath)
	assert.True(t, qp.IsClosed())
	assert.Equal(t, 0, clipWriter.Snapshot().copies, "Ctrl+Enter must not copy secret to clipboard")

	// Second picker verifies Esc closes cleanly without copying or opening main window.
	openCalls = 0
	var escClosed int
	qp2 := NewQuickPicker(QuickPickerConfig{
		App:        app,
		Store:      store,
		Clip:       clipCtrl,
		OnOpenMain: func(string) { openCalls++ },
		OnClosed:   func() { escClosed++ },
	})
	defer qp2.Close()

	require.NoError(t, qp2.Refresh(t.Context()))
	test.Type(qp2.SearchKeyable(), "bank")
	qp2.SearchKeyable().TypedKey(&fyne.KeyEvent{Name: fyne.KeyEscape})

	assert.True(t, qp2.IsClosed())
	assert.Equal(t, 1, escClosed)
	assert.Equal(t, 0, openCalls)
	assert.Equal(t, 0, clipWriter.Snapshot().copies)
	assert.Empty(t, qp2.SearchEntry().Text)
}

func TestQuickPickerRefusesCopyWhenLockedAndKeepsOpenOnMissingTOTP(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	clipCtrl := controller.NewClipboardController(clipWriter, 30*time.Second, nil)
	defer clipCtrl.Stop()

	autoLock := controller.NewAutoLockController(store, 0, nil)
	defer autoLock.Stop()

	store.secrets["no-otp/secret"] = &controller.SecretView{
		Path:     "no-otp/secret",
		Password: "secret-pw",
		HasOTP:   false,
	}

	qp := NewQuickPicker(QuickPickerConfig{
		App:      app,
		Store:    store,
		Clip:     clipCtrl,
		AutoLock: autoLock,
	})
	defer qp.Close()

	require.NoError(t, qp.Refresh(t.Context()))

	// Shift+Enter when secret has no TOTP keeps picker open and shows sanitized status error.
	qp.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyReturn,
		Modifier: fyne.KeyModifierShift,
	})
	qp.WaitPending()

	require.Eventually(t, func() bool {
		return qp.StatusText() != "" && qp.StatusText() != "Copying totp for no-otp/secret..."
	}, 2*time.Second, 10*time.Millisecond)
	assert.False(t, qp.IsClosed(), "missing TOTP should keep quick picker open with feedback")
	assert.Contains(t, qp.StatusText(), "Copy failed:")
	assert.Equal(t, 0, clipWriter.Snapshot().copies)

	// When locked, Refresh and CopySelectedPassword must fail closed without touching clipboard.
	require.NoError(t, autoLock.LockNow(controller.LockReasonOSScreenLock))
	require.ErrorIs(t, qp.Refresh(t.Context()), controller.ErrLocked)

	qp.CopySelectedPassword()
	qp.WaitPending()
	assert.Equal(t, "Vault is locked.", qp.StatusText())
	assert.Equal(t, 0, clipWriter.Snapshot().copies)
}

package views

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const (
	lockCardWidth         float32 = 420
	lockLogoWidth         float32 = 104
	lockLogoHeight        float32 = 160
	inlineUnlockOpTimeout         = 20 * time.Second
)

// LockScreen renders the centered branded gopass lock screen featuring the
// gopass mascot logo, sanitized lock reason / backend status, an optional
// masked inline passphrase input (shown only when the active crypto backend
// requires a passphrase, such as age/openpgp), and an Unlock action.
type LockScreen struct {
	store    controller.StoreClient
	asyncOps bool

	OnUnlocked func()

	root        fyne.CanvasObject
	subtitleLbl *ThemedText
	reasonLabel *widget.Label
	passEntry   *widget.Entry
	errorLabel  *widget.Label
	unlockBtn   *widget.Button

	mu          sync.Mutex
	state       controller.UnlockState
	unlocking   bool
	closed      bool
	unlockGen   uint64
	activeCanFn context.CancelFunc
	opWG        sync.WaitGroup
}

// NewLockScreen builds the centered gopass lock screen bound to store.
func NewLockScreen(store controller.StoreClient, asyncOps bool) *LockScreen {
	ls := &LockScreen{
		store:    store,
		asyncOps: asyncOps,
	}

	logoImg := assets.NewLogoImage(lockLogoWidth, lockLogoHeight)
	brandTitle := NewThemedText(
		"gopass",
		theme.ColorNameForeground,
		theme.SizeNameHeadingText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignCenter,
	)
	ls.subtitleLbl = NewThemedText(
		"Vault Locked",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameSubHeadingText,
		fyne.TextStyle{},
		fyne.TextAlignCenter,
	)

	ls.reasonLabel = widget.NewLabel("")
	ls.reasonLabel.Alignment = fyne.TextAlignCenter
	ls.reasonLabel.Wrapping = fyne.TextWrapWord

	ls.passEntry = widget.NewPasswordEntry()
	ls.passEntry.SetPlaceHolder("Enter keyring passphrase")
	ls.passEntry.OnSubmitted = func(_ string) {
		ls.handleSubmit()
	}
	ls.passEntry.Hide()

	ls.errorLabel = widget.NewLabel("")
	ls.errorLabel.Alignment = fyne.TextAlignCenter
	ls.errorLabel.Wrapping = fyne.TextWrapWord
	ls.errorLabel.Importance = widget.DangerImportance
	ls.errorLabel.Hide()

	ls.unlockBtn = widget.NewButtonWithIcon("Unlock Vault", theme.LoginIcon(), ls.handleSubmit)
	ls.unlockBtn.Importance = widget.HighImportance

	cardBody := container.NewVBox(
		NewVSpacer(4),
		container.NewCenter(logoImg),
		NewVSpacer(4),
		brandTitle,
		ls.subtitleLbl,
		ls.reasonLabel,
		NewVSpacer(6),
		ls.passEntry,
		ls.errorLabel,
		NewVSpacer(2),
		ls.unlockBtn,
		NewVSpacer(4),
	)

	card := NewFixedWidth(lockCardWidth, NewSurfaceCardWithPadding(cardBody, 24))
	ls.root = container.NewCenter(container.NewPadded(card))

	return ls
}

// CanvasObject returns the root canvas object for window presentation.
func (l *LockScreen) CanvasObject() fyne.CanvasObject { return l.root }

// UnlockButton returns the primary unlock button.
func (l *LockScreen) UnlockButton() *widget.Button { return l.unlockBtn }

// PassphraseEntry returns the masked inline passphrase entry widget.
func (l *LockScreen) PassphraseEntry() *widget.Entry { return l.passEntry }

// ErrorText returns the current inline error text (empty when hidden).
func (l *LockScreen) ErrorText() string {
	if !l.errorLabel.Visible() {
		return ""
	}

	return l.errorLabel.Text
}

// ReasonText returns the sanitized lock reason message currently displayed.
func (l *LockScreen) ReasonText() string { return l.reasonLabel.Text }

// PassphraseVisible reports whether the inline passphrase entry is visible.
func (l *LockScreen) PassphraseVisible() bool { return l.passEntry.Visible() }

// SafeStr returns a non-secret description safe for logs and errors.
func (l *LockScreen) SafeStr() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return "LockScreen{state=" + l.state.SafeStr() + "}"
}

// String implements fmt.Stringer without ever exposing passphrase material.
func (l *LockScreen) String() string { return l.SafeStr() }

// Configure updates the lock reason and backend unlock state, showing the
// inline passphrase box only when state.NeedsPassphrase is true. Must be
// called on the Fyne UI thread.
func (l *LockScreen) Configure(reason controller.LockReason, state controller.UnlockState) {
	l.cancelActiveUnlock()

	l.mu.Lock()
	l.state = state
	l.unlocking = false
	l.mu.Unlock()

	l.passEntry.SetText("")
	l.passEntry.Enable()
	l.unlockBtn.SetText("Unlock Vault")
	l.unlockBtn.Enable()
	l.errorLabel.SetText("")
	l.errorLabel.Hide()

	reasonText := formatLockScreenMessage(reason, state)
	l.reasonLabel.SetText(sanitize.Truncated(reasonText, 220))

	if state.NeedsPassphrase {
		l.subtitleLbl.SetText("Unlock Your Vault")
		l.passEntry.Show()
	} else {
		l.subtitleLbl.SetText("Vault Locked")
		l.passEntry.Hide()
	}
}

// FocusInput places keyboard focus on the passphrase entry when visible.
func (l *LockScreen) FocusInput(canvas fyne.Canvas) {
	if canvas == nil {
		return
	}

	if l.passEntry.Visible() {
		canvas.Focus(l.passEntry)
	}
}

// Wipe cancels any in-flight unlock attempt and clears all entry & error buffers.
// Must be called on the Fyne UI thread.
func (l *LockScreen) Wipe() {
	l.cancelActiveUnlock()

	l.mu.Lock()
	l.unlocking = false
	l.mu.Unlock()

	l.passEntry.SetText("")
	l.passEntry.Enable()
	l.errorLabel.SetText("")
	l.errorLabel.Hide()
	l.unlockBtn.SetText("Unlock Vault")
	l.unlockBtn.Enable()
}

// Close cancels in-flight unlocks, waits for completion, and wipes buffers.
func (l *LockScreen) Close() {
	l.mu.Lock()
	l.closed = true
	cancel := l.activeCanFn
	l.activeCanFn = nil
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	l.opWG.Wait()
	l.passEntry.SetText("")
	l.errorLabel.SetText("")
}

// WaitPending waits for any asynchronous unlock attempt to finish (useful in tests).
func (l *LockScreen) WaitPending() {
	l.opWG.Wait()
}

func (l *LockScreen) cancelActiveUnlock() {
	l.mu.Lock()
	l.unlockGen++
	cancel := l.activeCanFn
	l.activeCanFn = nil
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func (l *LockScreen) handleSubmit() {
	l.mu.Lock()
	if l.closed || l.unlocking {
		l.mu.Unlock()

		return
	}

	state := l.state
	l.mu.Unlock()

	if !state.NeedsPassphrase {
		l.completeUnlocked()

		return
	}

	rawText := l.passEntry.Text
	if rawText == "" {
		l.showError("Passphrase must not be empty.")

		return
	}

	pw := []byte(rawText)
	// Wipe the Fyne entry widget immediately so plaintext does not linger in UI memory.
	l.passEntry.SetText("")

	l.errorLabel.SetText("")
	l.errorLabel.Hide()
	l.passEntry.Disable()
	l.unlockBtn.SetText("Unlocking...")
	l.unlockBtn.Disable()

	ctx, cancel := context.WithTimeout(context.Background(), inlineUnlockOpTimeout)

	l.mu.Lock()
	l.unlocking = true
	l.unlockGen++
	gen := l.unlockGen
	l.activeCanFn = cancel
	async := l.asyncOps
	l.mu.Unlock()

	if !async {
		err := controller.UnlockStore(ctx, l.store, pw)
		clear(pw)
		cancel()
		l.finishUnlockUI(gen, err)

		return
	}

	l.opWG.Add(1)
	go func() {
		defer l.opWG.Done()
		defer clear(pw)
		defer cancel()

		err := controller.UnlockStore(ctx, l.store, pw)
		fyne.Do(func() {
			l.finishUnlockUI(gen, err)
		})
	}()
}

func (l *LockScreen) finishUnlockUI(gen uint64, err error) {
	l.mu.Lock()
	if l.closed || l.unlockGen != gen {
		l.mu.Unlock()

		return
	}

	l.unlocking = false
	l.activeCanFn = nil
	l.mu.Unlock()

	l.passEntry.SetText("")
	l.passEntry.Enable()
	l.unlockBtn.SetText("Unlock Vault")
	l.unlockBtn.Enable()

	if err != nil {
		l.showError(formatUnlockError(err))

		return
	}

	l.completeUnlocked()
}

func (l *LockScreen) completeUnlocked() {
	l.passEntry.SetText("")
	l.errorLabel.SetText("")
	l.errorLabel.Hide()

	if l.OnUnlocked != nil {
		l.OnUnlocked()
	}
}

func (l *LockScreen) showError(msg string) {
	l.errorLabel.SetText(sanitize.Truncated(msg, 180))
	l.errorLabel.Show()
}

func formatLockScreenMessage(reason controller.LockReason, state controller.UnlockState) string {
	base := formatLockReason(reason)
	if state.PromptReason != "" {
		if reason == controller.LockReasonStartup {
			return state.PromptReason
		}

		return base + " " + state.PromptReason
	}

	if !state.NeedsPassphrase && len(state.Backends) > 0 {
		for _, b := range state.Backends {
			if strings.EqualFold(b, "gpg") {
				return base + " Protected by your GPG agent."
			}
		}
	}

	return base
}

func formatUnlockError(err error) string {
	if errors.Is(err, controller.ErrInvalidPassphrase) {
		return "Incorrect passphrase. Please try again."
	}

	return "Unlock failed: " + sanitize.Truncated(err.Error(), 120)
}

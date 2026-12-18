package modals

import (
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	unlockDialogWidth          = 460
	unlockDialogHeight         = 220
	unlockDialogConfirmHeight  = 270
	maxUnlockReasonDisplayByte = 240
)

// UnlockModal prompts the user for a passphrase or PIN using masked password
// entry widgets and wipes every entry buffer immediately upon submit, cancel,
// dismiss, or vault lock.
type UnlockModal struct {
	dlg          *dialog.CustomDialog
	titleText    string
	reasonText   string
	confirm      bool
	passEntry    *widget.Entry
	confirmEntry *widget.Entry
	errorLabel   *widget.Label
	unlockBtn    *widget.Button
	cancelBtn    *widget.Button
	onResult     func(passphrase []byte, ok bool)
	once         sync.Once
}

// NewUnlockModal constructs a fail-closed passphrase/PIN prompt dialog. When
// confirm is true, a second masked confirmation entry is required to match
// before approval succeeds.
func NewUnlockModal(
	parent fyne.Window,
	reason string,
	confirm bool,
	onResult func(passphrase []byte, ok bool),
) *UnlockModal {
	title := "Unlock Keyring"
	confirmBtnLabel := "Unlock"
	if confirm {
		title = "Set Passphrase"
		confirmBtnLabel = "Confirm"
	}

	cleanReason := strings.TrimSpace(sanitize.Truncated(reason, maxUnlockReasonDisplayByte))
	if cleanReason == "" {
		cleanReason = "Enter passphrase or PIN to unlock your keyring."
	}

	m := &UnlockModal{
		titleText:  title,
		reasonText: cleanReason,
		confirm:    confirm,
		onResult:   onResult,
	}

	m.passEntry = widget.NewPasswordEntry()
	m.passEntry.SetPlaceHolder("Passphrase or PIN")
	m.passEntry.OnSubmitted = func(_ string) {
		m.handleSubmit()
	}

	if confirm {
		m.confirmEntry = widget.NewPasswordEntry()
		m.confirmEntry.SetPlaceHolder("Confirm passphrase or PIN")
		m.confirmEntry.OnSubmitted = func(_ string) {
			m.handleSubmit()
		}
	}

	m.errorLabel = widget.NewLabel("")
	m.errorLabel.Wrapping = fyne.TextWrapWord
	m.errorLabel.Hide()

	m.cancelBtn = widget.NewButtonWithIcon("Cancel", theme.CancelIcon(), func() {
		m.finish(nil, false)
	})
	m.unlockBtn = widget.NewButtonWithIcon(confirmBtnLabel, theme.ConfirmIcon(), m.handleSubmit)
	m.unlockBtn.Importance = widget.HighImportance

	if !hasValidParent(parent) {
		return m
	}

	reasonLbl := widget.NewLabel(cleanReason)
	reasonLbl.Wrapping = fyne.TextWrapWord

	items := []fyne.CanvasObject{
		reasonLbl,
		m.passEntry,
	}
	if m.confirmEntry != nil {
		items = append(items, m.confirmEntry)
	}

	items = append(items, m.errorLabel)

	dlg := dialog.NewCustomWithoutButtons(title, container.NewVBox(items...), parent)
	dlg.SetButtons([]fyne.CanvasObject{m.cancelBtn, m.unlockBtn})
	dlg.SetOnClosed(func() {
		m.finish(nil, false)
	})

	height := float32(unlockDialogHeight)
	if confirm {
		height = float32(unlockDialogConfirmHeight)
	}

	dlg.Resize(fyne.NewSize(unlockDialogWidth, height))
	m.dlg = dlg

	return m
}

// ShowUnlockModal displays an UnlockModal on parent and returns a dismiss
// handle that wipes buffers and fails closed when invoked.
func ShowUnlockModal(
	parent fyne.Window,
	reason string,
	confirm bool,
	onResult func(passphrase []byte, ok bool),
) func() {
	m := NewUnlockModal(parent, reason, confirm, onResult)
	m.Show()

	return m.Dismiss
}

// Show presents the passphrase prompt or immediately fails closed if parent
// lacks an active canvas.
func (m *UnlockModal) Show() {
	if m == nil {
		return
	}

	if m.dlg == nil {
		m.finish(nil, false)

		return
	}

	m.dlg.Show()
}

// Dismiss wipes passphrase entries and closes the dialog fail-closed.
func (m *UnlockModal) Dismiss() {
	if m == nil {
		return
	}

	m.finish(nil, false)
}

// Wipe clears all masked passphrase entry buffers and error text.
func (m *UnlockModal) Wipe() {
	if m == nil {
		return
	}

	if m.passEntry != nil {
		m.passEntry.SetText("")
	}

	if m.confirmEntry != nil {
		m.confirmEntry.SetText("")
	}

	if m.errorLabel != nil {
		m.errorLabel.SetText("")
		m.errorLabel.Hide()
	}
}

// SafeStr returns a non-secret summary safe for logs and errors.
func (m *UnlockModal) SafeStr() string {
	if m == nil {
		return "UnlockModal<nil>"
	}

	return "UnlockModal{title=" + m.titleText + "}"
}

// String implements fmt.Stringer without ever leaking passphrase text.
func (m *UnlockModal) String() string { return m.SafeStr() }

// Dialog returns the underlying Fyne dialog or nil if no valid parent exists.
func (m *UnlockModal) Dialog() dialog.Dialog {
	if m == nil || m.dlg == nil {
		return nil
	}

	return m.dlg
}

// TitleText returns the dialog title.
func (m *UnlockModal) TitleText() string { return m.titleText }

// ReasonText returns the sanitized prompt reason displayed to the user.
func (m *UnlockModal) ReasonText() string { return m.reasonText }

// PassphraseEntry returns the masked primary passphrase input entry.
func (m *UnlockModal) PassphraseEntry() *widget.Entry { return m.passEntry }

// ConfirmEntry returns the masked confirmation entry (nil unless confirm is true).
func (m *UnlockModal) ConfirmEntry() *widget.Entry { return m.confirmEntry }

// ErrorText returns the current inline validation error text.
func (m *UnlockModal) ErrorText() string { return m.errorLabel.Text }

// UnlockButton returns the submit button.
func (m *UnlockModal) UnlockButton() *widget.Button { return m.unlockBtn }

// CancelButton returns the cancel button.
func (m *UnlockModal) CancelButton() *widget.Button { return m.cancelBtn }

func (m *UnlockModal) handleSubmit() {
	if m.passEntry == nil {
		m.finish(nil, false)

		return
	}

	pwText := m.passEntry.Text
	if pwText == "" {
		m.setError("Passphrase must not be empty.")

		return
	}

	if m.confirm {
		if m.confirmEntry == nil || pwText != m.confirmEntry.Text {
			m.setError("Passphrases do not match.")

			return
		}
	}

	pw := []byte(pwText)
	m.finish(pw, true)
}

func (m *UnlockModal) setError(msg string) {
	if m.errorLabel == nil {
		return
	}

	m.errorLabel.SetText(sanitize.Untrusted(msg))
	m.errorLabel.Show()
}

func (m *UnlockModal) finish(passphrase []byte, ok bool) {
	m.Wipe()

	shouldNotify := false
	m.once.Do(func() {
		shouldNotify = true
	})
	if !shouldNotify {
		clear(passphrase)

		return
	}

	if m.dlg != nil {
		m.dlg.Hide()
	}

	if m.onResult != nil {
		m.onResult(passphrase, ok)
	} else {
		clear(passphrase)
	}
}

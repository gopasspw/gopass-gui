// Package modals implements fail-closed TB-1 and TB-4 security confirmation
// dialogs for gopass-gui. Every modal sanitizes untrusted text before display,
// offers zero auto-approve shortcuts, wipes sensitive inputs on dismiss/cancel/
// lock, and resolves fail-closed whenever canceled, closed, or invoked without
// an active window canvas.
package modals

import (
	"fmt"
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
	defaultConfirmDialogWidth  = 460
	defaultConfirmDialogHeight = 200
)

// ConfirmOptions configures a reusable fail-closed ConfirmModal.
type ConfirmOptions struct {
	Title        string
	Message      string
	Target       string
	ConfirmLabel string
	CancelLabel  string
	Destructive  bool
}

// ConfirmModal presents a fail-closed confirmation dialog for destructive
// operations such as overwrite or delete. Closing, canceling, dismissing, or
// showing without a valid parent canvas always resolves false.
type ConfirmModal struct {
	dlg         *dialog.CustomDialog
	titleText   string
	messageText string
	targetText  string
	confirmBtn  *widget.Button
	cancelBtn   *widget.Button
	onResult    func(confirmed bool)
	once        sync.Once
}

// NewConfirmModal constructs a fail-closed ConfirmModal with all untrusted
// fields sanitized via internal/sanitize.
func NewConfirmModal(parent fyne.Window, opts ConfirmOptions, onResult func(confirmed bool)) *ConfirmModal {
	title := strings.TrimSpace(sanitize.Untrusted(opts.Title))
	if title == "" {
		title = "Confirm Action"
	}

	message := strings.TrimSpace(sanitize.UntrustedText(opts.Message))
	if message == "" {
		message = "Are you sure you want to proceed?"
	}

	target := strings.TrimSpace(sanitize.Untrusted(opts.Target))

	confirmLabel := strings.TrimSpace(sanitize.Untrusted(opts.ConfirmLabel))
	if confirmLabel == "" {
		confirmLabel = "Confirm"
	}

	cancelLabel := strings.TrimSpace(sanitize.Untrusted(opts.CancelLabel))
	if cancelLabel == "" {
		cancelLabel = "Cancel"
	}

	m := &ConfirmModal{
		titleText:   title,
		messageText: message,
		targetText:  target,
		onResult:    onResult,
	}

	m.cancelBtn = widget.NewButtonWithIcon(cancelLabel, theme.CancelIcon(), func() {
		m.finish(false)
	})
	m.confirmBtn = widget.NewButtonWithIcon(confirmLabel, theme.ConfirmIcon(), func() {
		m.finish(true)
	})
	if opts.Destructive {
		m.confirmBtn.Importance = widget.DangerImportance
	} else {
		m.confirmBtn.Importance = widget.HighImportance
	}

	if !hasValidParent(parent) {
		return m
	}

	msgLbl := widget.NewLabel(message)
	msgLbl.Wrapping = fyne.TextWrapWord

	items := []fyne.CanvasObject{msgLbl}
	if target != "" {
		targetLbl := widget.NewLabelWithStyle(target, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
		targetLbl.Wrapping = fyne.TextWrapBreak
		items = append(items, targetLbl)
	}

	dlg := dialog.NewCustomWithoutButtons(title, container.NewVBox(items...), parent)
	dlg.SetButtons([]fyne.CanvasObject{m.cancelBtn, m.confirmBtn})
	dlg.SetOnClosed(func() {
		m.finish(false)
	})
	dlg.Resize(fyne.NewSize(defaultConfirmDialogWidth, defaultConfirmDialogHeight))
	m.dlg = dlg

	return m
}

// NewDeleteConfirmModal builds a destructive delete confirmation modal for
// targetPath with TB-1 sanitization and no auto-approve path.
func NewDeleteConfirmModal(parent fyne.Window, targetPath string, onResult func(confirmed bool)) *ConfirmModal {
	cleanTarget := sanitize.Untrusted(targetPath)

	return NewConfirmModal(parent, ConfirmOptions{
		Title:        "Delete Secret?",
		Message:      "Permanently delete this secret? This action cannot be undone.",
		Target:       cleanTarget,
		ConfirmLabel: "Delete",
		CancelLabel:  "Cancel",
		Destructive:  true,
	}, onResult)
}

// NewOverwriteConfirmModal builds a destructive overwrite confirmation modal
// for targetPath with TB-1 sanitization and no auto-approve path.
func NewOverwriteConfirmModal(parent fyne.Window, targetPath string, onResult func(confirmed bool)) *ConfirmModal {
	cleanTarget := sanitize.Untrusted(targetPath)

	return NewConfirmModal(parent, ConfirmOptions{
		Title:        "Overwrite Existing Secret?",
		Message:      fmt.Sprintf("Secret %q already exists.\n\nDo you want to overwrite it?", cleanTarget),
		Target:       cleanTarget,
		ConfirmLabel: "Overwrite",
		CancelLabel:  "Cancel",
		Destructive:  true,
	}, onResult)
}

// ShowConfirm displays a ConfirmModal and returns a dismiss handle that closes
// the dialog fail-closed if still open.
func ShowConfirm(parent fyne.Window, opts ConfirmOptions, onResult func(confirmed bool)) func() {
	m := NewConfirmModal(parent, opts, onResult)
	m.Show()

	return m.Dismiss
}

// Show presents the dialog on the parent window or fails closed immediately if
// no valid parent window canvas is available.
func (m *ConfirmModal) Show() {
	if m == nil {
		return
	}

	if m.dlg == nil {
		m.finish(false)

		return
	}

	m.dlg.Show()
}

// Dismiss closes the dialog fail-closed (delivering false if not already resolved).
func (m *ConfirmModal) Dismiss() {
	if m == nil {
		return
	}

	m.finish(false)
}

// Dialog returns the underlying Fyne dialog (or nil when constructed without a
// valid parent window).
func (m *ConfirmModal) Dialog() dialog.Dialog {
	if m == nil || m.dlg == nil {
		return nil
	}

	return m.dlg
}

// TitleText returns the sanitized dialog title.
func (m *ConfirmModal) TitleText() string { return m.titleText }

// MessageText returns the sanitized dialog body text.
func (m *ConfirmModal) MessageText() string { return m.messageText }

// TargetText returns the sanitized target identifier displayed in the dialog.
func (m *ConfirmModal) TargetText() string { return m.targetText }

// ConfirmButton returns the explicit confirmation button.
func (m *ConfirmModal) ConfirmButton() *widget.Button { return m.confirmBtn }

// CancelButton returns the fail-closed cancel button.
func (m *ConfirmModal) CancelButton() *widget.Button { return m.cancelBtn }

func (m *ConfirmModal) finish(confirmed bool) {
	shouldNotify := false
	m.once.Do(func() {
		shouldNotify = true
	})
	if !shouldNotify {
		return
	}

	if m.dlg != nil {
		m.dlg.Hide()
	}

	if m.onResult != nil {
		m.onResult(confirmed)
	}
}

func hasValidParent(parent fyne.Window) bool {
	return parent != nil && parent.Canvas() != nil
}

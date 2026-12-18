package modals

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	tofuDialogWidth   = 620
	tofuDialogHeight  = 460
	ackRequestTimeout = 15 * time.Second
)

// RecipientsAcker acknowledges a reviewed recipient pin snapshot with TOCTOU
// verification (implemented by controller.SyncController and controller.StoreClient).
type RecipientsAcker interface {
	AckRecipients(ctx context.Context, mount string, expected []controller.RecipientPinStatus) error
}

// RecipientsTOFUModal displays a sanitized recipients.check v2 hash mismatch
// diff (mount, relative path, expected/actual hash, added/removed IDs) and
// requires explicit user approval before updating local pins. Closing,
// canceling, dismissing, or providing an empty status list always fails closed.
type RecipientsTOFUModal struct {
	dlg             *dialog.CustomDialog
	statuses        []controller.RecipientPinStatus
	renderedSummary string
	approveBtn      *widget.Button
	rejectBtn       *widget.Button
	onResult        func(approved bool)
	once            sync.Once
}

// NewRecipientsTOFUModal constructs a fail-closed recipients.check v2 review
// dialog over a defensive clone of statuses.
func NewRecipientsTOFUModal(
	parent fyne.Window,
	statuses []controller.RecipientPinStatus,
	onResult func(approved bool),
) *RecipientsTOFUModal {
	snapshot := clonePinStatuses(statuses)
	summary := formatPinStatusSummary(snapshot)

	m := &RecipientsTOFUModal{
		statuses:        snapshot,
		renderedSummary: summary,
		onResult:        onResult,
	}

	m.rejectBtn = widget.NewButtonWithIcon("Reject", theme.CancelIcon(), func() {
		m.finish(false)
	})
	m.approveBtn = widget.NewButtonWithIcon("Acknowledge Changes", theme.ConfirmIcon(), func() {
		m.finish(true)
	})
	m.approveBtn.Importance = widget.WarningImportance

	if len(snapshot) == 0 || !hasValidParent(parent) {
		m.approveBtn.Disable()

		return m
	}

	warning := widget.NewLabel(
		"Recipient ID files changed compared to your locally pinned recipients.check v2 hashes. " +
			"Verify every added or removed recipient out-of-band before acknowledging.",
	)
	warning.Wrapping = fyne.TextWrapWord

	diffCards := container.NewVBox()
	for _, st := range snapshot {
		diffCards.Add(buildPinStatusCard(st))
		diffCards.Add(widget.NewSeparator())
	}

	scroll := container.NewVScroll(diffCards)
	scroll.SetMinSize(fyne.NewSize(tofuDialogWidth-40, tofuDialogHeight-160))

	content := container.NewBorder(warning, nil, nil, nil, scroll)

	dlg := dialog.NewCustomWithoutButtons("Recipient Pin Mismatch — Review Required", content, parent)
	dlg.SetButtons([]fyne.CanvasObject{m.rejectBtn, m.approveBtn})
	dlg.SetOnClosed(func() {
		m.finish(false)
	})
	dlg.Resize(fyne.NewSize(tofuDialogWidth, tofuDialogHeight))
	m.dlg = dlg

	return m
}

// ShowRecipientsTOFUModal displays a RecipientsTOFUModal on parent and returns
// a dismiss handle that closes the modal fail-closed.
func ShowRecipientsTOFUModal(
	parent fyne.Window,
	statuses []controller.RecipientPinStatus,
	onResult func(approved bool),
) func() {
	m := NewRecipientsTOFUModal(parent, statuses, onResult)
	m.Show()

	return m.Dismiss
}

// NewRecipientsTOFUModalWithAck wires a RecipientsTOFUModal directly to a
// TOCTOU-safe RecipientsAcker. Only explicit user approval submits the exact
// reviewed snapshot to acker.AckRecipients; cancel, close, empty statuses, or
// a nil acker always fail closed with controller.ErrDeclined.
func NewRecipientsTOFUModalWithAck(
	parent fyne.Window,
	mount string,
	statuses []controller.RecipientPinStatus,
	acker RecipientsAcker,
	onComplete func(acknowledged bool, err error),
) *RecipientsTOFUModal {
	snapshot := clonePinStatuses(statuses)

	var modal *RecipientsTOFUModal
	modal = NewRecipientsTOFUModal(parent, snapshot, func(approved bool) {
		if !approved {
			if onComplete != nil {
				onComplete(false, controller.ErrDeclined)
			}

			return
		}

		reviewed := modal.Statuses()
		if acker == nil || len(reviewed) == 0 {
			if onComplete != nil {
				onComplete(false, controller.ErrDeclined)
			}

			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), ackRequestTimeout)
		defer cancel()

		if err := acker.AckRecipients(ctx, mount, reviewed); err != nil {
			if onComplete != nil {
				onComplete(false, err)
			}

			return
		}

		if onComplete != nil {
			onComplete(true, nil)
		}
	})

	return modal
}

// Show displays the TOFU review dialog or immediately fails closed when no
// pin statuses are provided or parent lacks an active canvas.
func (m *RecipientsTOFUModal) Show() {
	if m == nil {
		return
	}

	if m.dlg == nil || len(m.statuses) == 0 {
		m.finish(false)

		return
	}

	m.dlg.Show()
}

// Dismiss closes the dialog fail-closed (delivering false if still unresolved).
func (m *RecipientsTOFUModal) Dismiss() {
	if m == nil {
		return
	}

	m.finish(false)
}

// Dialog returns the underlying Fyne dialog or nil if unavailable.
func (m *RecipientsTOFUModal) Dialog() dialog.Dialog {
	if m == nil || m.dlg == nil {
		return nil
	}

	return m.dlg
}

// Statuses returns a defensive clone of the exact pin status snapshot displayed
// to the user for TOCTOU-safe acknowledgement.
func (m *RecipientsTOFUModal) Statuses() []controller.RecipientPinStatus {
	if m == nil {
		return nil
	}

	return clonePinStatuses(m.statuses)
}

// RenderedSummary returns the complete sanitized text representation rendered
// in the TOFU diff dialog.
func (m *RecipientsTOFUModal) RenderedSummary() string {
	if m == nil {
		return ""
	}

	return m.renderedSummary
}

// ApproveButton returns the explicit acknowledgement button.
func (m *RecipientsTOFUModal) ApproveButton() *widget.Button { return m.approveBtn }

// RejectButton returns the fail-closed rejection button.
func (m *RecipientsTOFUModal) RejectButton() *widget.Button { return m.rejectBtn }

func (m *RecipientsTOFUModal) finish(approved bool) {
	if len(m.statuses) == 0 {
		approved = false
	}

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
		m.onResult(approved)
	}
}

func buildPinStatusCard(st controller.RecipientPinStatus) fyne.CanvasObject {
	mount := sanitize.Untrusted(st.Mount)
	if mount == "" {
		mount = controller.RootMountFilter
	}

	relPath := sanitize.Untrusted(st.RelPath)
	if relPath == "" {
		relPath = "(unknown file)"
	}

	backend := sanitize.Untrusted(st.Backend)
	headerText := fmt.Sprintf("Mount: %s   File: %s", mount, relPath)
	if backend != "" {
		headerText = fmt.Sprintf("Mount: %s   File: %s   Backend: %s", mount, relPath, backend)
	}

	headerLbl := widget.NewLabelWithStyle(headerText, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	headerLbl.Wrapping = fyne.TextWrapBreak

	expectedPin := sanitize.Untrusted(st.ExpectedPin)
	if expectedPin == "" {
		expectedPin = "(unpinned / new file)"
	}

	actualPin := sanitize.Untrusted(st.ActualPin)
	if actualPin == "" {
		actualPin = "(empty)"
	}

	expectedLbl := widget.NewLabelWithStyle("Expected Pin: "+expectedPin, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	expectedLbl.Wrapping = fyne.TextWrapBreak
	actualLbl := widget.NewLabelWithStyle("Actual Pin:   "+actualPin, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	actualLbl.Wrapping = fyne.TextWrapBreak

	items := []fyne.CanvasObject{headerLbl, expectedLbl, actualLbl}

	if len(st.Added) > 0 {
		addedLines := make([]string, 0, len(st.Added))
		for _, id := range st.Added {
			addedLines = append(addedLines, "+ "+sanitize.Untrusted(id))
		}

		addedLbl := widget.NewLabelWithStyle(
			"Added Recipients:\n"+strings.Join(addedLines, "\n"),
			fyne.TextAlignLeading,
			fyne.TextStyle{Monospace: true},
		)
		addedLbl.Wrapping = fyne.TextWrapBreak
		items = append(items, addedLbl)
	} else {
		items = append(items, widget.NewLabel("Added Recipients: None"))
	}

	if len(st.Removed) > 0 {
		removedLines := make([]string, 0, len(st.Removed))
		for _, id := range st.Removed {
			removedLines = append(removedLines, "- "+sanitize.Untrusted(id))
		}

		removedLbl := widget.NewLabelWithStyle(
			"Removed Recipients:\n"+strings.Join(removedLines, "\n"),
			fyne.TextAlignLeading,
			fyne.TextStyle{Monospace: true},
		)
		removedLbl.Wrapping = fyne.TextWrapBreak
		items = append(items, removedLbl)
	} else {
		items = append(items, widget.NewLabel("Removed Recipients: None"))
	}

	return container.NewVBox(items...)
}

func formatPinStatusSummary(statuses []controller.RecipientPinStatus) string {
	if len(statuses) == 0 {
		return ""
	}

	var b strings.Builder
	for i, st := range statuses {
		if i > 0 {
			b.WriteString("\n---\n")
		}

		mount := sanitize.Untrusted(st.Mount)
		if mount == "" {
			mount = controller.RootMountFilter
		}

		expectedPin := sanitize.Untrusted(st.ExpectedPin)
		if expectedPin == "" {
			expectedPin = "(unpinned / new file)"
		}

		actualPin := sanitize.Untrusted(st.ActualPin)
		if actualPin == "" {
			actualPin = "(empty)"
		}

		fmt.Fprintf(&b, "Mount: %s\nFile: %s\n", mount, sanitize.Untrusted(st.RelPath))
		if backend := sanitize.Untrusted(st.Backend); backend != "" {
			fmt.Fprintf(&b, "Backend: %s\n", backend)
		}

		fmt.Fprintf(&b, "Expected: %s\nActual: %s\n", expectedPin, actualPin)
		for _, id := range st.Added {
			fmt.Fprintf(&b, "+ %s\n", sanitize.Untrusted(id))
		}

		for _, id := range st.Removed {
			fmt.Fprintf(&b, "- %s\n", sanitize.Untrusted(id))
		}
	}

	return b.String()
}

func clonePinStatuses(in []controller.RecipientPinStatus) []controller.RecipientPinStatus {
	if len(in) == 0 {
		return nil
	}

	out := make([]controller.RecipientPinStatus, len(in))
	for i, st := range in {
		out[i] = st.Clone()
	}

	return out
}

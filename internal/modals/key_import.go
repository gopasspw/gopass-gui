package modals

import (
	"fmt"
	"slices"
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
	keyImportDialogWidth      = 560
	keyImportDialogHeight     = 360
	keyringReviewDialogWidth  = 580
	keyringReviewDialogHeight = 420
)

// KeyImportModal presents an explicit fail-closed review dialog before
// importing an untrusted GPG public key from a repository's .public-keys/
// directory into the local keyring.
type KeyImportModal struct {
	dlg             *dialog.CustomDialog
	fingerprintText string
	uidTexts        []string
	approveBtn      *widget.Button
	rejectBtn       *widget.Button
	onResult        func(approved bool)
	once            sync.Once
}

// NewKeyImportModal constructs a fail-closed GPG .public-keys/ import review
// dialog with TB-1 sanitization applied to the fingerprint and every UID.
func NewKeyImportModal(
	parent fyne.Window,
	keyID string,
	names []string,
	onResult func(approved bool),
) *KeyImportModal {
	cleanID := strings.TrimSpace(sanitize.Untrusted(keyID))
	cleanUIDs := make([]string, 0, len(names))
	for _, n := range names {
		if cleaned := strings.TrimSpace(sanitize.Untrusted(n)); cleaned != "" {
			cleanUIDs = append(cleanUIDs, cleaned)
		}
	}

	m := &KeyImportModal{
		fingerprintText: cleanID,
		uidTexts:        cleanUIDs,
		onResult:        onResult,
	}

	m.rejectBtn = widget.NewButtonWithIcon("Reject", theme.CancelIcon(), func() {
		m.finish(false)
	})
	m.approveBtn = widget.NewButtonWithIcon("Import Public Key", theme.ConfirmIcon(), func() {
		m.finish(true)
	})
	m.approveBtn.Importance = widget.WarningImportance

	if cleanID == "" || !hasValidParent(parent) {
		m.approveBtn.Disable()

		return m
	}

	warning := widget.NewLabel(
		"An untrusted public key from the repository's .public-keys/ directory requests import into your local keyring. " +
			"Verify the fingerprint and user IDs out-of-band before approving.",
	)
	warning.Wrapping = fyne.TextWrapWord

	fpHeader := widget.NewLabelWithStyle("Key ID / Fingerprint", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	fpLbl := widget.NewLabelWithStyle(cleanID, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	fpLbl.Wrapping = fyne.TextWrapBreak

	uidHeader := widget.NewLabelWithStyle("User IDs (Untrusted Metadata)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	uidList := container.NewVBox()
	if len(cleanUIDs) == 0 {
		uidList.Add(widget.NewLabel("(no user IDs provided)"))
	} else {
		for _, uid := range cleanUIDs {
			lbl := widget.NewLabel(uid)
			lbl.Wrapping = fyne.TextWrapBreak
			uidList.Add(lbl)
		}
	}

	scroll := container.NewVScroll(container.NewVBox(
		fpHeader,
		fpLbl,
		widget.NewSeparator(),
		uidHeader,
		uidList,
	))
	scroll.SetMinSize(fyne.NewSize(keyImportDialogWidth-40, keyImportDialogHeight-160))

	content := container.NewBorder(warning, nil, nil, nil, scroll)

	dlg := dialog.NewCustomWithoutButtons("Review Public Key Import", content, parent)
	dlg.SetButtons([]fyne.CanvasObject{m.rejectBtn, m.approveBtn})
	dlg.SetOnClosed(func() {
		m.finish(false)
	})
	dlg.Resize(fyne.NewSize(keyImportDialogWidth, keyImportDialogHeight))
	m.dlg = dlg

	return m
}

// ShowKeyImportModal displays a KeyImportModal on parent and returns a dismiss
// handle that closes the modal fail-closed.
func ShowKeyImportModal(
	parent fyne.Window,
	keyID string,
	names []string,
	onResult func(approved bool),
) func() {
	m := NewKeyImportModal(parent, keyID, names, onResult)
	m.Show()

	return m.Dismiss
}

// Show presents the GPG public key import modal or fails closed immediately if
// keyID is empty or parent lacks an active canvas.
func (m *KeyImportModal) Show() {
	if m == nil {
		return
	}

	if m.dlg == nil || m.fingerprintText == "" {
		m.finish(false)

		return
	}

	m.dlg.Show()
}

// Dismiss closes the modal fail-closed (delivering false if still unresolved).
func (m *KeyImportModal) Dismiss() {
	if m == nil {
		return
	}

	m.finish(false)
}

// Dialog returns the underlying Fyne dialog or nil if unavailable.
func (m *KeyImportModal) Dialog() dialog.Dialog {
	if m == nil || m.dlg == nil {
		return nil
	}

	return m.dlg
}

// FingerprintText returns the sanitized key ID / fingerprint displayed.
func (m *KeyImportModal) FingerprintText() string { return m.fingerprintText }

// UIDTexts returns a defensive copy of the sanitized user IDs displayed.
func (m *KeyImportModal) UIDTexts() []string { return slices.Clone(m.uidTexts) }

// ApproveButton returns the explicit import approval button.
func (m *KeyImportModal) ApproveButton() *widget.Button { return m.approveBtn }

// RejectButton returns the fail-closed reject button.
func (m *KeyImportModal) RejectButton() *widget.Button { return m.rejectBtn }

func (m *KeyImportModal) finish(approved bool) {
	if m.fingerprintText == "" {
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

// KeyringReviewModal presents an explicit fail-closed review dialog before
// writing changes to the recipient list protecting the local age identity
// keyring. Untrusted recipient entries and inline comments are sanitized via
// internal/sanitize before display.
type KeyringReviewModal struct {
	dlg             *dialog.CustomDialog
	addedTexts      []string
	removedTexts    []string
	currentTexts    []string
	renderedSummary string
	approveBtn      *widget.Button
	rejectBtn       *widget.Button
	onResult        func(approved bool)
	once            sync.Once
}

// NewKeyringReviewModal constructs a fail-closed age keyring recipient review
// dialog comparing previous and current recipient sets.
func NewKeyringReviewModal(
	parent fyne.Window,
	current, previous []string,
	onResult func(approved bool),
) *KeyringReviewModal {
	cleanCurrent := sanitizeRecipientSlice(current)
	cleanPrevious := sanitizeRecipientSlice(previous)
	added, removed := diffRecipientLines(cleanPrevious, cleanCurrent)

	summary := formatKeyringReviewSummary(added, removed, cleanCurrent)

	m := &KeyringReviewModal{
		addedTexts:      added,
		removedTexts:    removed,
		currentTexts:    cleanCurrent,
		renderedSummary: summary,
		onResult:        onResult,
	}

	m.rejectBtn = widget.NewButtonWithIcon("Reject", theme.CancelIcon(), func() {
		m.finish(false)
	})
	m.approveBtn = widget.NewButtonWithIcon("Approve Keyring Change", theme.ConfirmIcon(), func() {
		m.finish(true)
	})
	m.approveBtn.Importance = widget.WarningImportance

	if len(cleanCurrent) == 0 || !hasValidParent(parent) {
		m.approveBtn.Disable()

		return m
	}

	warning := widget.NewLabel(
		"The recipients encrypting your local age identity keyring are about to change. " +
			"Review all added and removed recipients (including comments) before writing the keyring.",
	)
	warning.Wrapping = fyne.TextWrapWord

	body := container.NewVBox(
		buildRecipientDiffSection("Added Recipients", "+", added),
		widget.NewSeparator(),
		buildRecipientDiffSection("Removed Recipients", "-", removed),
		widget.NewSeparator(),
		buildRecipientDiffSection("Resulting Keyring Recipients", "", cleanCurrent),
	)

	scroll := container.NewVScroll(body)
	scroll.SetMinSize(fyne.NewSize(keyringReviewDialogWidth-40, keyringReviewDialogHeight-160))

	content := container.NewBorder(warning, nil, nil, nil, scroll)

	dlg := dialog.NewCustomWithoutButtons("Review age Keyring Recipients", content, parent)
	dlg.SetButtons([]fyne.CanvasObject{m.rejectBtn, m.approveBtn})
	dlg.SetOnClosed(func() {
		m.finish(false)
	})
	dlg.Resize(fyne.NewSize(keyringReviewDialogWidth, keyringReviewDialogHeight))
	m.dlg = dlg

	return m
}

// ShowKeyringReviewModal displays a KeyringReviewModal on parent and returns a
// dismiss handle that closes the modal fail-closed.
func ShowKeyringReviewModal(
	parent fyne.Window,
	current, previous []string,
	onResult func(approved bool),
) func() {
	m := NewKeyringReviewModal(parent, current, previous, onResult)
	m.Show()

	return m.Dismiss
}

// Show presents the age keyring recipient review modal or fails closed
// immediately if current is empty or parent lacks an active canvas.
func (m *KeyringReviewModal) Show() {
	if m == nil {
		return
	}

	if m.dlg == nil || len(m.currentTexts) == 0 {
		m.finish(false)

		return
	}

	m.dlg.Show()
}

// Dismiss closes the modal fail-closed (delivering false if still unresolved).
func (m *KeyringReviewModal) Dismiss() {
	if m == nil {
		return
	}

	m.finish(false)
}

// Dialog returns the underlying Fyne dialog or nil if unavailable.
func (m *KeyringReviewModal) Dialog() dialog.Dialog {
	if m == nil || m.dlg == nil {
		return nil
	}

	return m.dlg
}

// AddedTexts returns a copy of sanitized added recipient lines.
func (m *KeyringReviewModal) AddedTexts() []string { return slices.Clone(m.addedTexts) }

// RemovedTexts returns a copy of sanitized removed recipient lines.
func (m *KeyringReviewModal) RemovedTexts() []string { return slices.Clone(m.removedTexts) }

// CurrentTexts returns a copy of sanitized resulting recipient lines.
func (m *KeyringReviewModal) CurrentTexts() []string { return slices.Clone(m.currentTexts) }

// RenderedSummary returns the sanitized diff summary rendered in the dialog.
func (m *KeyringReviewModal) RenderedSummary() string { return m.renderedSummary }

// ApproveButton returns the explicit approval button.
func (m *KeyringReviewModal) ApproveButton() *widget.Button { return m.approveBtn }

// RejectButton returns the fail-closed rejection button.
func (m *KeyringReviewModal) RejectButton() *widget.Button { return m.rejectBtn }

func (m *KeyringReviewModal) finish(approved bool) {
	if len(m.currentTexts) == 0 {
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

func sanitizeRecipientSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}

	out := make([]string, 0, len(in))
	for _, entry := range in {
		if clean := strings.TrimSpace(sanitize.Untrusted(entry)); clean != "" {
			out = append(out, clean)
		}
	}

	return out
}

func diffRecipientLines(previous, current []string) ([]string, []string) {
	prevSet := make(map[string]struct{}, len(previous))
	for _, entry := range previous {
		prevSet[entry] = struct{}{}
	}

	currSet := make(map[string]struct{}, len(current))
	for _, entry := range current {
		currSet[entry] = struct{}{}
	}

	var added []string
	for _, entry := range current {
		if _, ok := prevSet[entry]; !ok {
			added = append(added, entry)
		}
	}

	var removed []string
	for _, entry := range previous {
		if _, ok := currSet[entry]; !ok {
			removed = append(removed, entry)
		}
	}

	slices.Sort(added)
	slices.Sort(removed)

	return added, removed
}

func buildRecipientDiffSection(heading, prefix string, entries []string) fyne.CanvasObject {
	title := widget.NewLabelWithStyle(heading, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	if len(entries) == 0 {
		return container.NewVBox(title, widget.NewLabel("None"))
	}

	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		if prefix != "" {
			lines = append(lines, prefix+" "+e)
		} else {
			lines = append(lines, e)
		}
	}

	body := widget.NewLabelWithStyle(strings.Join(lines, "\n"), fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	body.Wrapping = fyne.TextWrapBreak

	return container.NewVBox(title, body)
}

func formatKeyringReviewSummary(added, removed, current []string) string {
	var b strings.Builder
	for _, entry := range added {
		fmt.Fprintf(&b, "+ %s\n", entry)
	}

	for _, entry := range removed {
		fmt.Fprintf(&b, "- %s\n", entry)
	}

	for _, entry := range current {
		fmt.Fprintf(&b, "= %s\n", entry)
	}

	return b.String()
}

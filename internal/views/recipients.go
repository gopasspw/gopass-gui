package views

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	recipientsOpTimeout   = 20 * time.Second
	recipientsSplitOffset = 0.50
)

// RecipientsView displays mount recipients enriched with ADR A-13 diagnostic
// warnings (valid, expired, revoked, missing, unusable), gates Add/Remove
// mutations strictly on core.readonly, requires fail-closed confirmation before
// removal, and provides a manual TOCTOU-safe AckRecipients TOFU review trigger.
type RecipientsView struct {
	store    controller.StoreClient
	syncCtrl *controller.SyncController
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnRecipientsChanged func(mount string)
	OnStatus            func(msg string)
	OnClose             func()
	ConfirmRemoveFunc   func(mount, recipientID string, onResult func(confirmed bool))

	root          *fyne.Container
	mountSelect   *widget.Select
	refreshBtn    *widget.Button
	ackPinsBtn    *widget.Button
	closeBtn      *widget.Button
	roBanner      *widget.Label
	diagBanner    *widget.Label
	pinBanner     *widget.Label
	errorBanner   *widget.Label
	listWidget    *widget.List
	emptyState    *fyne.Container
	detailPane    *fyne.Container
	idLabel       *widget.Label
	nameLabel     *widget.Label
	statusLabel   *widget.Label
	diagLabel     *widget.Label
	guidanceLabel *widget.Label
	removeBtn     *widget.Button
	addEntry      *widget.Entry
	addBtn        *widget.Button

	mounts        []controller.MountInfo
	mountOptions  []string
	mountByOpt    map[string]string
	selectedMount string
	updatingSel   bool

	policy        controller.EffectivePolicy
	recipients    []controller.RecipientInfo
	pendingPins   []controller.RecipientPinStatus
	selectedIdx   int
	hasSelection  bool
	activeConfirm *modals.ConfirmModal
	activeTOFU    *modals.RecipientsTOFUModal
}

// NewRecipientsView constructs a RecipientsView bound to store, syncCtrl,
// autoLock, and window.
func NewRecipientsView(
	store controller.StoreClient,
	syncCtrl *controller.SyncController,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *RecipientsView {
	r := &RecipientsView{
		store:       store,
		syncCtrl:    syncCtrl,
		autoLock:    autoLock,
		window:      window,
		mountByOpt:  make(map[string]string),
		selectedIdx: -1,
	}

	titleLbl := widget.NewLabelWithStyle("Recipients", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	r.mountSelect = widget.NewSelect(nil, r.handleMountSelected)
	r.mountSelect.PlaceHolder = controller.RootMountFilter

	r.refreshBtn = widget.NewButtonWithIcon("Refresh", theme.ViewRefreshIcon(), r.handleRefreshClicked)
	r.ackPinsBtn = widget.NewButtonWithIcon("Review & Ack Pins", theme.ConfirmIcon(), r.handleAckPinsClicked)
	r.closeBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), func() {
		r.touchAutoLock()
		if r.OnClose != nil {
			r.OnClose()
		}
	})

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		container.NewHBox(titleLbl, r.mountSelect),
		container.NewHBox(r.ackPinsBtn, r.refreshBtn, r.closeBtn),
	)

	r.roBanner = widget.NewLabel("")
	r.roBanner.Wrapping = fyne.TextWrapWord
	r.roBanner.Hide()

	r.diagBanner = widget.NewLabel("")
	r.diagBanner.Wrapping = fyne.TextWrapWord
	r.diagBanner.Hide()

	r.pinBanner = widget.NewLabel("")
	r.pinBanner.Wrapping = fyne.TextWrapWord
	r.pinBanner.Hide()

	r.errorBanner = widget.NewLabel("")
	r.errorBanner.Wrapping = fyne.TextWrapWord
	r.errorBanner.Hide()

	r.listWidget = widget.NewList(
		func() int { return len(r.recipients) },
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("placeholder")
			lbl.Truncation = fyne.TextTruncateEllipsis

			return lbl
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			lbl, ok := obj.(*widget.Label)
			if !ok || id < 0 || id >= len(r.recipients) {
				return
			}

			lbl.SetText(formatRecipientRow(r.recipients[id]))
		},
	)
	r.listWidget.OnSelected = func(id widget.ListItemID) {
		r.touchAutoLock()
		r.SelectRecipient(id)
	}

	r.emptyState = container.NewCenter(widget.NewLabel("Select a recipient to inspect diagnostics or manage access."))

	r.nameLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	r.nameLabel.Wrapping = fyne.TextWrapBreak
	r.idLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	r.idLabel.Wrapping = fyne.TextWrapBreak
	r.statusLabel = widget.NewLabel("")
	r.statusLabel.Wrapping = fyne.TextWrapWord
	r.diagLabel = widget.NewLabel("")
	r.diagLabel.Wrapping = fyne.TextWrapWord
	r.guidanceLabel = widget.NewLabel("")
	r.guidanceLabel.Wrapping = fyne.TextWrapWord

	r.removeBtn = widget.NewButtonWithIcon("Remove Recipient", theme.DeleteIcon(), r.handleRemoveClicked)
	r.removeBtn.Importance = widget.DangerImportance
	r.removeBtn.Disable()

	r.detailPane = container.NewVBox(
		r.nameLabel,
		widget.NewLabelWithStyle("Recipient ID", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		r.idLabel,
		r.statusLabel,
		r.diagLabel,
		r.guidanceLabel,
		widget.NewSeparator(),
		container.NewHBox(r.removeBtn),
	)
	r.detailPane.Hide()

	r.addEntry = widget.NewEntry()
	r.addEntry.SetPlaceHolder("Recipient key ID, fingerprint, or age1... public key")
	r.addBtn = widget.NewButtonWithIcon("Add Recipient", theme.ContentAddIcon(), r.handleAddClicked)
	r.addBtn.Importance = widget.HighImportance

	addBar := container.NewBorder(
		widget.NewSeparator(),
		nil,
		nil,
		r.addBtn,
		r.addEntry,
	)

	topBanners := container.NewVBox(
		header,
		r.roBanner,
		r.pinBanner,
		r.diagBanner,
		r.errorBanner,
	)

	split := container.NewHSplit(
		r.listWidget,
		container.NewVScroll(container.NewStack(r.emptyState, r.detailPane)),
	)
	split.Offset = recipientsSplitOffset

	r.root = container.NewPadded(container.NewBorder(topBanners, addBar, nil, nil, split))
	r.applyReadOnlyGating()

	return r
}

// CanvasObject returns the root Fyne widget for embedding inside MainWindow.
func (r *RecipientsView) CanvasObject() fyne.CanvasObject { return r.root }

// Refresh reloads configured mounts and refreshes recipients, policy, and pin
// status for the currently selected mount.
func (r *RecipientsView) Refresh(ctx context.Context) error {
	r.clearError()

	if r.store == nil {
		err := errors.New("store client not configured")
		r.setError(err.Error())

		return err
	}

	mounts, err := r.store.Mounts(ctx)
	if err != nil {
		r.setError("Failed to load mounts: " + err.Error())

		return fmt.Errorf("list mounts: %w", err)
	}

	r.updateMountOptions(mounts)

	return r.LoadMount(ctx, r.selectedMount)
}

// LoadMount switches to mount ("" or "<root>" for the root store) and reloads
// its EffectivePolicy, ADR A-13 recipient diagnostics, and recipients.check v2
// pin statuses.
func (r *RecipientsView) LoadMount(ctx context.Context, mount string) error {
	r.dismissActiveModals()
	r.clearError()

	if mount == controller.RootMountFilter {
		mount = ""
	}

	r.selectedMount = mount
	r.syncMountDropdownSelection()

	if r.store == nil {
		err := errors.New("store client not configured")
		r.setError(err.Error())

		return err
	}

	pol, polErr := r.store.EffectivePolicy(ctx, policyTargetForMount(mount))
	if polErr != nil {
		// Fail closed to read-only when policy cannot be determined.
		pol = controller.EffectivePolicy{ReadOnly: true}
		r.setError("Failed to load store policy: " + polErr.Error())
	}

	r.policy = pol.Clone()
	r.applyReadOnlyGating()

	r.refreshPinBanner(ctx, mount)

	recs, err := r.store.Recipients(ctx, mount)
	if err != nil {
		r.recipients = nil
		r.clearSelection()
		r.listWidget.UnselectAll()
		r.listWidget.Refresh()
		r.diagBanner.Hide()

		if errors.Is(err, controller.ErrRecipientPinMismatch) {
			r.pinBanner.SetText("Recipient pin mismatch detected (recipients.check v2) — click Review & Ack Pins to inspect changes.")
			r.pinBanner.Show()
		}

		r.setError("Failed to load recipients: " + err.Error())

		return fmt.Errorf("list recipients: %w", err)
	}

	r.recipients = slices.Clone(recs)
	r.updateDiagnosticSummary()
	r.listWidget.UnselectAll()
	r.listWidget.Refresh()

	if len(r.recipients) == 0 {
		r.clearSelection()

		return nil
	}

	r.SelectRecipient(0)

	return nil
}

// SelectRecipient displays ADR A-13 diagnostics for recipient index idx.
func (r *RecipientsView) SelectRecipient(idx int) {
	if idx < 0 || idx >= len(r.recipients) {
		r.clearSelection()

		return
	}

	rec := r.recipients[idx]
	r.selectedIdx = idx
	r.hasSelection = true

	cleanName := sanitize.Untrusted(rec.DisplayName)
	cleanID := sanitize.Untrusted(rec.ID)
	if cleanName == "" {
		cleanName = cleanID
	}

	status, badge, guidance := recipientStatusDetails(rec.Status)

	r.nameLabel.SetText(cleanName)
	r.idLabel.SetText(cleanID)
	r.statusLabel.SetText(fmt.Sprintf("Status: %s (%s)", badge, status))

	cleanDiag := sanitize.Untrusted(strings.TrimSpace(rec.Diagnostic))
	if cleanDiag != "" {
		r.diagLabel.SetText("Diagnostic: " + cleanDiag)
		r.diagLabel.Show()
	} else {
		r.diagLabel.SetText("")
		r.diagLabel.Hide()
	}

	r.guidanceLabel.SetText(guidance)
	r.emptyState.Hide()
	r.detailPane.Show()
	r.applyReadOnlyGating()
}

// AddRecipient adds recipientID to the selected mount after strictly enforcing
// EffectivePolicy.ReadOnly.
func (r *RecipientsView) AddRecipient(ctx context.Context, recipientID string) error {
	r.touchAutoLock()
	r.clearError()

	if err := r.requireWritable(ctx, r.selectedMount); err != nil {
		r.setError(err.Error())

		return err
	}

	cleanID := strings.TrimSpace(recipientID)
	if cleanID == "" {
		err := errors.New("recipient ID must not be empty")
		r.setError(err.Error())

		return err
	}

	if sanitize.Untrusted(cleanID) != cleanID {
		err := errors.New("recipient ID contains forbidden control or bidirectional characters")
		r.setError(err.Error())

		return err
	}

	if err := r.store.AddRecipient(ctx, r.selectedMount, cleanID); err != nil {
		r.setError("Failed to add recipient: " + err.Error())

		return fmt.Errorf("add recipient: %w", err)
	}

	r.addEntry.SetText("")
	_ = r.LoadMount(ctx, r.selectedMount)
	r.notifyChanged("Added recipient " + sanitize.Untrusted(cleanID))

	return nil
}

// RemoveRecipient removes recipientID from the selected mount after strictly
// enforcing EffectivePolicy.ReadOnly. UI callers confirm via fail-closed modal
// before invoking RemoveRecipient.
func (r *RecipientsView) RemoveRecipient(ctx context.Context, recipientID string) error {
	r.touchAutoLock()
	r.clearError()

	if err := r.requireWritable(ctx, r.selectedMount); err != nil {
		r.setError(err.Error())

		return err
	}

	cleanID := strings.TrimSpace(recipientID)
	if cleanID == "" {
		err := errors.New("recipient ID must not be empty")
		r.setError(err.Error())

		return err
	}

	if err := r.store.RemoveRecipient(ctx, r.selectedMount, cleanID); err != nil {
		r.setError("Failed to remove recipient: " + err.Error())

		return fmt.Errorf("remove recipient: %w", err)
	}

	_ = r.LoadMount(ctx, r.selectedMount)
	r.notifyChanged("Removed recipient " + sanitize.Untrusted(cleanID))

	return nil
}

// TriggerTOFUReview inspects recipients.check v2 pin statuses for the selected
// mount and opens the fail-closed RecipientsTOFUModal when unacknowledged
// changes exist. It NEVER auto-acknowledges pins without explicit approval.
func (r *RecipientsView) TriggerTOFUReview(ctx context.Context) error {
	r.touchAutoLock()
	r.clearError()
	r.dismissActiveModals()

	if r.store == nil {
		err := errors.New("store client not configured")
		r.setError(err.Error())

		return err
	}

	statuses, err := r.store.RecipientPinStatuses(ctx, r.selectedMount)
	if err != nil {
		r.setError("Failed to inspect recipient pins: " + err.Error())

		return fmt.Errorf("recipient pin statuses: %w", err)
	}

	pending := filterPendingPinStatuses(statuses)
	r.pendingPins = pending

	if len(pending) == 0 {
		r.pinBanner.Hide()
		r.notifyStatus("All recipient pins are up to date (no changes to acknowledge).")

		return nil
	}

	var acker modals.RecipientsAcker = r.store
	if r.syncCtrl != nil {
		acker = r.syncCtrl
	}

	mount := r.selectedMount
	tofu := modals.NewRecipientsTOFUModalWithAck(
		r.window,
		mount,
		pending,
		acker,
		func(acknowledged bool, ackErr error) {
			r.activeTOFU = nil
			if !acknowledged {
				if ackErr != nil && !errors.Is(ackErr, controller.ErrDeclined) {
					r.setError("Recipient pin acknowledgement failed: " + ackErr.Error())
				} else {
					r.notifyStatus("Recipient pin changes were not acknowledged.")
				}

				return
			}

			r.pendingPins = nil
			r.pinBanner.Hide()

			reloadCtx, cancel := context.WithTimeout(context.Background(), recipientsOpTimeout)
			defer cancel()

			_ = r.LoadMount(reloadCtx, mount)
			r.notifyChanged("Acknowledged recipient pins for " + formatMountDisplayName(mount))
		},
	)

	r.activeTOFU = tofu
	tofu.Show()

	return nil
}

// Wipe dismisses active confirmation and TOFU modals fail-closed, clears all
// inputs and cached recipient state, and resets banners. Safe on lock/close.
func (r *RecipientsView) Wipe() {
	r.dismissActiveModals()
	r.mounts = nil
	r.mountOptions = nil
	clear(r.mountByOpt)
	r.selectedMount = ""
	r.policy = controller.EffectivePolicy{ReadOnly: true}
	r.recipients = nil
	r.pendingPins = nil

	r.updatingSel = true
	r.mountSelect.Options = nil
	r.mountSelect.Selected = ""
	r.mountSelect.Refresh()
	r.updatingSel = false

	r.addEntry.SetText("")
	r.roBanner.SetText("")
	r.roBanner.Hide()
	r.diagBanner.SetText("")
	r.diagBanner.Hide()
	r.pinBanner.SetText("")
	r.pinBanner.Hide()
	r.clearError()
	r.clearSelection()
	r.applyReadOnlyGating()
	r.listWidget.UnselectAll()
	r.listWidget.Refresh()
}

// Inspection accessors for headless Fyne tests.

// SelectedMount returns the currently selected mount alias ("" for root).
func (r *RecipientsView) SelectedMount() string { return r.selectedMount }

// RecipientCount returns the number of loaded recipients for the active mount.
func (r *RecipientsView) RecipientCount() int { return len(r.recipients) }

// RecipientDisplayText returns the sanitized list row text for index idx.
func (r *RecipientsView) RecipientDisplayText(idx int) string {
	if idx < 0 || idx >= len(r.recipients) {
		return ""
	}

	return formatRecipientRow(r.recipients[idx])
}

// DiagnosticSummaryText returns the rendered ADR A-13 diagnostics banner text.
func (r *RecipientsView) DiagnosticSummaryText() string { return r.diagBanner.Text }

// PinBannerText returns the rendered TOFU pin status banner text.
func (r *RecipientsView) PinBannerText() string { return r.pinBanner.Text }

// ReadOnlyBannerText returns the rendered read-only banner text.
func (r *RecipientsView) ReadOnlyBannerText() string { return r.roBanner.Text }

// ErrorText returns the sanitized error banner text.
func (r *RecipientsView) ErrorText() string { return r.errorBanner.Text }

// SelectedDetailTexts returns sanitized name, id, status, and diagnostic texts.
func (r *RecipientsView) SelectedDetailTexts() (string, string, string, string) {
	return r.nameLabel.Text, r.idLabel.Text, r.statusLabel.Text, r.diagLabel.Text
}

// IsReadOnly reports whether the selected mount's EffectivePolicy is read-only.
func (r *RecipientsView) IsReadOnly() bool { return r.policy.ReadOnly }

// MountSelect returns the mount selector widget.
func (r *RecipientsView) MountSelect() *widget.Select { return r.mountSelect }

// AddEntry returns the Add Recipient input entry widget.
func (r *RecipientsView) AddEntry() *widget.Entry { return r.addEntry }

// AddButton returns the Add Recipient button.
func (r *RecipientsView) AddButton() *widget.Button { return r.addBtn }

// RemoveButton returns the Remove Recipient button.
func (r *RecipientsView) RemoveButton() *widget.Button { return r.removeBtn }

// AckPinsButton returns the manual Review & Ack Pins button.
func (r *RecipientsView) AckPinsButton() *widget.Button { return r.ackPinsBtn }

// ActiveConfirmModal returns the active destructive confirmation modal, if any.
func (r *RecipientsView) ActiveConfirmModal() *modals.ConfirmModal { return r.activeConfirm }

// ActiveTOFUModal returns the active recipients.check v2 TOFU modal, if any.
func (r *RecipientsView) ActiveTOFUModal() *modals.RecipientsTOFUModal { return r.activeTOFU }

func (r *RecipientsView) handleMountSelected(option string) {
	if r.updatingSel {
		return
	}

	r.touchAutoLock()
	alias := r.mountByOpt[option]

	ctx, cancel := context.WithTimeout(context.Background(), recipientsOpTimeout)
	defer cancel()

	_ = r.LoadMount(ctx, alias)
}

func (r *RecipientsView) handleRefreshClicked() {
	r.touchAutoLock()

	ctx, cancel := context.WithTimeout(context.Background(), recipientsOpTimeout)
	defer cancel()

	_ = r.Refresh(ctx)
}

func (r *RecipientsView) handleAddClicked() {
	ctx, cancel := context.WithTimeout(context.Background(), recipientsOpTimeout)
	defer cancel()

	_ = r.AddRecipient(ctx, r.addEntry.Text)
}

func (r *RecipientsView) handleAckPinsClicked() {
	ctx, cancel := context.WithTimeout(context.Background(), recipientsOpTimeout)
	defer cancel()

	_ = r.TriggerTOFUReview(ctx)
}

func (r *RecipientsView) handleRemoveClicked() {
	if r.policy.ReadOnly || !r.hasSelection || r.selectedIdx < 0 || r.selectedIdx >= len(r.recipients) {
		return
	}

	rec := r.recipients[r.selectedIdx]
	mount := r.selectedMount
	r.touchAutoLock()

	handleDecision := func(confirmed bool) {
		r.activeConfirm = nil
		if !confirmed {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), recipientsOpTimeout)
		defer cancel()

		_ = r.RemoveRecipient(ctx, rec.ID)
	}

	if r.ConfirmRemoveFunc != nil {
		r.ConfirmRemoveFunc(mount, rec.ID, handleDecision)

		return
	}

	cleanID := sanitize.Untrusted(rec.ID)
	cleanMount := formatMountDisplayName(mount)
	msg := fmt.Sprintf(
		"Remove recipient %q from mount %s and re-encrypt affected secrets?",
		cleanID,
		cleanMount,
	)

	confirm := modals.NewConfirmModal(r.window, modals.ConfirmOptions{
		Title:        "Remove Recipient?",
		Message:      msg,
		Target:       cleanID,
		ConfirmLabel: "Remove",
		CancelLabel:  "Cancel",
		Destructive:  true,
	}, handleDecision)
	r.activeConfirm = confirm
	confirm.Show()
}

func (r *RecipientsView) updateMountOptions(mounts []controller.MountInfo) {
	r.mounts = slices.Clone(mounts)
	clear(r.mountByOpt)
	r.mountOptions = make([]string, 0, max(len(mounts), 1))

	if len(mounts) == 0 {
		r.mountOptions = append(r.mountOptions, controller.RootMountFilter)
		r.mountByOpt[controller.RootMountFilter] = ""
	} else {
		for _, mt := range mounts {
			label := formatMountDisplayName(mt.Alias)
			if mt.ReadOnly {
				label += " [RO]"
			}

			r.mountOptions = append(r.mountOptions, label)
			r.mountByOpt[label] = mt.Alias
		}
	}

	// Reset selectedMount to root if previously selected mount disappeared.
	found := false
	for _, alias := range r.mountByOpt {
		if alias == r.selectedMount {
			found = true

			break
		}
	}

	if !found {
		r.selectedMount = ""
	}

	r.updatingSel = true
	r.mountSelect.Options = slices.Clone(r.mountOptions)
	r.updatingSel = false
	r.syncMountDropdownSelection()
}

func (r *RecipientsView) syncMountDropdownSelection() {
	r.updatingSel = true
	defer func() { r.updatingSel = false }()

	for _, opt := range r.mountOptions {
		if r.mountByOpt[opt] == r.selectedMount {
			r.mountSelect.SetSelected(opt)

			return
		}
	}

	if len(r.mountOptions) > 0 {
		r.mountSelect.SetSelected(r.mountOptions[0])
	}
}

func (r *RecipientsView) refreshPinBanner(ctx context.Context, mount string) {
	statuses, err := r.store.RecipientPinStatuses(ctx, mount)
	if err != nil {
		r.pendingPins = nil
		r.pinBanner.Hide()

		return
	}

	pending := filterPendingPinStatuses(statuses)
	r.pendingPins = pending
	if len(pending) > 0 {
		r.pinBanner.SetText(fmt.Sprintf(
			"Warning: %d recipient ID file(s) have unacknowledged pin changes — click Review & Ack Pins to inspect.",
			len(pending),
		))
		r.pinBanner.Show()

		return
	}

	r.pinBanner.SetText("")
	r.pinBanner.Hide()
}

func (r *RecipientsView) updateDiagnosticSummary() {
	if len(r.recipients) == 0 {
		r.diagBanner.SetText("No recipients configured on this mount.")
		r.diagBanner.Show()

		return
	}

	var expired, revoked, missing, unusable int
	for _, rec := range r.recipients {
		switch strings.ToLower(strings.TrimSpace(rec.Status)) {
		case "expired":
			expired++
		case "revoked":
			revoked++
		case "missing":
			missing++
		case "unusable":
			unusable++
		}
	}

	issues := make([]string, 0, 4)
	if expired > 0 {
		issues = append(issues, fmt.Sprintf("%d expired", expired))
	}

	if revoked > 0 {
		issues = append(issues, fmt.Sprintf("%d revoked", revoked))
	}

	if missing > 0 {
		issues = append(issues, fmt.Sprintf("%d missing", missing))
	}

	if unusable > 0 {
		issues = append(issues, fmt.Sprintf("%d unusable", unusable))
	}

	if len(issues) > 0 {
		r.diagBanner.SetText("ADR A-13 Diagnostics Warning: " + strings.Join(issues, ", "))
		r.diagBanner.Show()

		return
	}

	r.diagBanner.SetText(fmt.Sprintf("All %d recipient(s) valid.", len(r.recipients)))
	r.diagBanner.Show()
}

func (r *RecipientsView) requireWritable(ctx context.Context, mount string) error {
	if r.store == nil {
		return errors.New("store client not configured")
	}

	pol, err := r.store.EffectivePolicy(ctx, policyTargetForMount(mount))
	if err != nil {
		r.policy = controller.EffectivePolicy{ReadOnly: true}
		r.applyReadOnlyGating()

		return fmt.Errorf("effective policy: %w", err)
	}

	r.policy = pol.Clone()
	r.applyReadOnlyGating()

	if pol.ReadOnly {
		return fmt.Errorf("%w: %s", controller.ErrReadOnly, formatMountDisplayName(mount))
	}

	return nil
}

func (r *RecipientsView) applyReadOnlyGating() {
	if r.policy.ReadOnly {
		r.roBanner.SetText("Read-only mount (core.readonly): adding or removing recipients is disabled.")
		r.roBanner.Show()
		r.addEntry.Disable()
		r.addBtn.Disable()
		r.removeBtn.Disable()

		return
	}

	r.roBanner.SetText("")
	r.roBanner.Hide()
	r.addEntry.Enable()
	r.addBtn.Enable()

	if r.hasSelection {
		r.removeBtn.Enable()
	} else {
		r.removeBtn.Disable()
	}
}

func (r *RecipientsView) clearSelection() {
	r.selectedIdx = -1
	r.hasSelection = false
	r.nameLabel.SetText("")
	r.idLabel.SetText("")
	r.statusLabel.SetText("")
	r.diagLabel.SetText("")
	r.diagLabel.Hide()
	r.guidanceLabel.SetText("")
	r.removeBtn.Disable()
	r.detailPane.Hide()
	r.emptyState.Show()
}

func (r *RecipientsView) dismissActiveModals() {
	if r.activeConfirm != nil {
		dlg := r.activeConfirm
		r.activeConfirm = nil
		dlg.Dismiss()
	}

	if r.activeTOFU != nil {
		dlg := r.activeTOFU
		r.activeTOFU = nil
		dlg.Dismiss()
	}
}

func (r *RecipientsView) notifyChanged(msg string) {
	r.notifyStatus(msg)
	if r.OnRecipientsChanged != nil {
		r.OnRecipientsChanged(r.selectedMount)
	}
}

func (r *RecipientsView) notifyStatus(msg string) {
	if r.OnStatus != nil {
		r.OnStatus(sanitize.Untrusted(msg))
	}
}

func (r *RecipientsView) setError(msg string) {
	clean := sanitize.Untrusted(msg)
	r.errorBanner.SetText(clean)
	r.errorBanner.Show()
	r.notifyStatus(clean)
}

func (r *RecipientsView) clearError() {
	r.errorBanner.SetText("")
	r.errorBanner.Hide()
}

func (r *RecipientsView) touchAutoLock() {
	if r.autoLock != nil {
		r.autoLock.Touch()
	}
}

func policyTargetForMount(mount string) string {
	if mount == "" {
		return controller.RootMountFilter
	}

	return mount
}

func formatMountDisplayName(mount string) string {
	if mount == "" {
		return controller.RootMountFilter
	}

	return sanitize.Untrusted(mount)
}

func filterPendingPinStatuses(statuses []controller.RecipientPinStatus) []controller.RecipientPinStatus {
	pending := make([]controller.RecipientPinStatus, 0, len(statuses))
	for _, st := range statuses {
		if st.NeedsAck {
			pending = append(pending, st.Clone())
		}
	}

	return pending
}

func formatRecipientRow(rec controller.RecipientInfo) string {
	_, badge, _ := recipientStatusDetails(rec.Status)
	name := sanitize.Untrusted(rec.DisplayName)
	id := sanitize.Untrusted(rec.ID)

	label := name
	switch {
	case label == "":
		label = id
	case id != "" && id != name:
		label = fmt.Sprintf("%s (%s)", name, sanitize.Truncated(id, 24))
	}

	row := fmt.Sprintf("%s %s", badge, label)
	if diag := sanitize.Untrusted(strings.TrimSpace(rec.Diagnostic)); diag != "" {
		row += " — " + sanitize.Truncated(diag, 64)
	}

	return row
}

func recipientStatusDetails(raw string) (string, string, string) {
	norm := strings.ToLower(strings.TrimSpace(sanitize.Untrusted(raw)))
	switch norm {
	case "", "valid", "ok":
		return "valid", "[VALID]", "Key is valid and usable for encrypting secrets."
	case "expired":
		return "expired", "[EXPIRED]", "Warning: recipient key has expired. Renew the key or remove this recipient."
	case "revoked":
		return "revoked", "[REVOKED]", "Warning: recipient key has been revoked. Remove this recipient from the store."
	case "missing":
		return "missing", "[MISSING]", "Warning: recipient key is missing from your local keyring."
	case "unusable":
		return "unusable", "[UNUSABLE]", "Warning: recipient key is unusable, disabled, or lacks encryption capability."
	default:
		return norm, "[" + strings.ToUpper(norm) + "]", "Warning: recipient key reported diagnostic status " + norm + "."
	}
}

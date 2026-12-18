package views

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	conflictOpTimeout    = 15 * time.Second
	conflictSplitOffset  = 0.30
	maxDiffMatrixCells   = 100000
	maskedConflictNotice = "•••••••• (hidden by show.safecontent — click Reveal Diff to inspect)"
	mergeMarkerStart     = "<<<<<<< LOCAL"
	mergeMarkerMid       = "======="
	mergeMarkerEndPrefix = ">>>>>>> REMOTE"
)

// ConflictView presents a side-by-side diff viewer for materialized Git merge
// conflicts (<name>.conflict-<shortsha>) and supports Keep Local, Keep Remote,
// and Merge & Edit resolution while strictly enforcing EffectivePolicy
// (core.readonly and show.safecontent) and TB-1 sanitization.
type ConflictView struct {
	store    controller.StoreClient
	syncCtrl *controller.SyncController
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnResolved         func(basePath string)
	OnClose            func()
	OnStatus           func(msg string)
	ConfirmResolveFunc func(action, basePath, conflictPath string, onResult func(confirmed bool))

	root           *fyne.Container
	countLabel     *widget.Label
	refreshBtn     *widget.Button
	closeBtn       *widget.Button
	listWidget     *widget.List
	emptyState     *fyne.Container
	detailPane     *fyne.Container
	basePathLabel  *widget.Label
	conflictLabel  *widget.Label
	metaLabel      *widget.Label
	roBanner       *widget.Label
	errorBanner    *widget.Label
	localHeader    *widget.Label
	remoteHeader   *widget.Label
	localDiffLbl   *widget.Label
	remoteDiffLbl  *widget.Label
	revealBtn      *widget.Button
	keepLocalBtn   *widget.Button
	keepRemoteBtn  *widget.Button
	mergeEditBtn   *widget.Button
	mergeSection   *fyne.Container
	mergeEntry     *widget.Entry
	saveMergeBtn   *widget.Button
	cancelMergeBtn *widget.Button

	conflicts     []controller.ConflictInfo
	selectedIdx   int
	hasSelection  bool
	policy        controller.EffectivePolicy
	revealed      bool
	isBinary      bool
	mergeOpen     bool
	localRaw      []byte
	remoteRaw     []byte
	activeConfirm *modals.ConfirmModal
}

// NewConflictView constructs a side-by-side Git conflict resolver view.
func NewConflictView(
	store controller.StoreClient,
	syncCtrl *controller.SyncController,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *ConflictView {
	c := &ConflictView{
		store:       store,
		syncCtrl:    syncCtrl,
		autoLock:    autoLock,
		window:      window,
		selectedIdx: -1,
	}

	titleLbl := widget.NewLabelWithStyle("Git Conflict Resolver", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	c.countLabel = widget.NewLabel("0 conflicts")
	c.refreshBtn = widget.NewButtonWithIcon("Refresh", theme.ViewRefreshIcon(), c.handleRefreshClicked)
	c.closeBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), func() {
		c.touchAutoLock()
		c.Wipe()
		if c.OnClose != nil {
			c.OnClose()
		}
	})

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		container.NewHBox(titleLbl, c.countLabel),
		container.NewHBox(c.refreshBtn, c.closeBtn),
	)

	c.listWidget = widget.NewList(
		func() int { return len(c.conflicts) },
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("placeholder")
			lbl.Truncation = fyne.TextTruncateEllipsis

			return lbl
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			lbl, ok := obj.(*widget.Label)
			if !ok || id < 0 || id >= len(c.conflicts) {
				return
			}

			lbl.SetText(formatConflictListItem(c.conflicts[id]))
		},
	)
	c.listWidget.OnSelected = func(id widget.ListItemID) {
		c.touchAutoLock()
		ctx, cancel := context.WithTimeout(context.Background(), conflictOpTimeout)
		defer cancel()

		_ = c.SelectConflict(ctx, id)
	}

	c.emptyState = container.NewCenter(
		widget.NewLabel("No pending Git merge conflicts."),
	)

	c.basePathLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	c.basePathLabel.Wrapping = fyne.TextWrapBreak
	c.conflictLabel = widget.NewLabel("")
	c.conflictLabel.Wrapping = fyne.TextWrapBreak
	c.metaLabel = widget.NewLabel("")
	c.metaLabel.Wrapping = fyne.TextWrapWord

	c.roBanner = widget.NewLabel("")
	c.roBanner.Wrapping = fyne.TextWrapWord
	c.roBanner.Hide()

	c.errorBanner = widget.NewLabel("")
	c.errorBanner.Wrapping = fyne.TextWrapWord
	c.errorBanner.Hide()

	c.localHeader = widget.NewLabelWithStyle("Local", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	c.localHeader.Wrapping = fyne.TextWrapBreak
	c.remoteHeader = widget.NewLabelWithStyle("Remote", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	c.remoteHeader.Wrapping = fyne.TextWrapBreak

	c.localDiffLbl = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	c.localDiffLbl.Wrapping = fyne.TextWrapBreak
	c.remoteDiffLbl = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	c.remoteDiffLbl.Wrapping = fyne.TextWrapBreak

	localPane := container.NewBorder(c.localHeader, nil, nil, nil, container.NewScroll(c.localDiffLbl))
	remotePane := container.NewBorder(c.remoteHeader, nil, nil, nil, container.NewScroll(c.remoteDiffLbl))
	diffGrid := container.NewGridWithColumns(2, localPane, remotePane)

	c.revealBtn = widget.NewButtonWithIcon("Reveal Diff", theme.VisibilityIcon(), c.ToggleReveal)
	c.revealBtn.Hide()

	c.keepLocalBtn = widget.NewButtonWithIcon("Keep Local", theme.ConfirmIcon(), c.handleKeepLocalClicked)
	c.keepRemoteBtn = widget.NewButtonWithIcon("Keep Remote", theme.ConfirmIcon(), c.handleKeepRemoteClicked)
	c.mergeEditBtn = widget.NewButtonWithIcon("Merge & Edit", theme.DocumentCreateIcon(), c.handleOpenMergeClicked)

	actions := container.NewHBox(c.revealBtn, c.keepLocalBtn, c.keepRemoteBtn, c.mergeEditBtn)

	c.mergeEntry = widget.NewMultiLineEntry()
	c.mergeEntry.TextStyle = fyne.TextStyle{Monospace: true}
	c.mergeEntry.SetMinRowsVisible(10)
	c.mergeEntry.SetPlaceHolder("Edit merged secret content, remove conflict markers, then save.")

	c.cancelMergeBtn = widget.NewButtonWithIcon("Cancel Merge", theme.CancelIcon(), c.CancelMerge)
	c.saveMergeBtn = widget.NewButtonWithIcon("Save Merged & Resolve", theme.DocumentSaveIcon(), c.handleSaveMergeClicked)
	c.saveMergeBtn.Importance = widget.HighImportance

	c.mergeSection = container.NewVBox(
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Manual Merge Editor", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		c.mergeEntry,
		container.NewHBox(c.cancelMergeBtn, c.saveMergeBtn),
	)
	c.mergeSection.Hide()

	detailTop := container.NewVBox(
		c.basePathLabel,
		c.conflictLabel,
		c.metaLabel,
		c.roBanner,
		c.errorBanner,
		actions,
		widget.NewSeparator(),
	)

	c.detailPane = container.NewBorder(detailTop, c.mergeSection, nil, nil, diffGrid)
	c.detailPane.Hide()

	rightStack := container.NewStack(c.emptyState, c.detailPane)
	split := container.NewHSplit(c.listWidget, rightStack)
	split.Offset = conflictSplitOffset

	c.root = container.NewPadded(container.NewBorder(header, nil, nil, nil, split))
	c.disableResolutionButtons()

	return c
}

// CanvasObject returns the root Fyne widget for embedding inside MainWindow.
func (c *ConflictView) CanvasObject() fyne.CanvasObject { return c.root }

// Refresh reloads pending conflicts from SyncController (or StoreClient) and
// selects the first conflict if any exist.
func (c *ConflictView) Refresh(ctx context.Context) error {
	c.clearError()

	var (
		conflicts []controller.ConflictInfo
		err       error
	)

	switch {
	case c.syncCtrl != nil:
		conflicts, err = c.syncCtrl.RefreshConflicts(ctx)
	case c.store != nil:
		conflicts, err = c.store.ListConflicts(ctx)
	default:
		err = errors.New("store client not configured")
	}

	if err != nil {
		c.setError("Failed to list conflicts: " + err.Error())

		return err
	}

	c.SetConflicts(conflicts)
	if len(conflicts) > 0 {
		return c.SelectConflict(ctx, 0)
	}

	return nil
}

// SetConflicts updates the displayed conflict list without making store calls.
func (c *ConflictView) SetConflicts(conflicts []controller.ConflictInfo) {
	c.wipeSelectionBuffers()
	c.conflicts = slices.Clone(conflicts)
	c.selectedIdx = -1
	c.hasSelection = false

	c.countLabel.SetText(fmt.Sprintf("%d conflict(s)", len(c.conflicts)))
	c.listWidget.UnselectAll()
	c.listWidget.Refresh()

	if len(c.conflicts) == 0 {
		c.detailPane.Hide()
		c.emptyState.Show()
		c.disableResolutionButtons()
	}
}

// SelectConflict loads local and remote raw payloads and EffectivePolicy for
// conflict index idx and renders the sanitized side-by-side diff.
func (c *ConflictView) SelectConflict(ctx context.Context, idx int) error {
	if idx < 0 || idx >= len(c.conflicts) {
		return fmt.Errorf("conflict index %d out of range", idx)
	}

	c.dismissActiveConfirm()
	c.wipeSelectionBuffers()
	c.clearError()

	cf := c.conflicts[idx]
	c.selectedIdx = idx
	c.hasSelection = true
	c.revealed = false
	c.mergeOpen = false
	c.mergeSection.Hide()

	if c.store == nil {
		c.setError("Store client not configured.")

		return errors.New("store client not configured")
	}

	pol, err := c.store.EffectivePolicy(ctx, cf.BasePath)
	if err != nil {
		// Fail closed into read-only + safe content when policy cannot be read.
		pol = controller.EffectivePolicy{ReadOnly: true, SafeContent: true}
		c.setError("Failed to load policy: " + err.Error())
	}

	c.policy = pol.Clone()

	localRaw, localErr := c.loadRawBytes(ctx, cf.BasePath)
	remoteRaw, remoteErr := c.loadRawBytes(ctx, cf.ConflictPath)

	c.localRaw = localRaw
	c.remoteRaw = remoteRaw
	c.isBinary = isBinaryPayload(localRaw) || isBinaryPayload(remoteRaw)

	if localErr != nil {
		c.setError("Unable to read local secret: " + localErr.Error())
	} else if remoteErr != nil {
		c.setError("Unable to read conflict secret: " + remoteErr.Error())
	}

	c.renderSelectedConflict(cf)
	c.emptyState.Hide()
	c.detailPane.Show()

	return nil
}

// ToggleReveal toggles visibility of side-by-side diff content when
// EffectivePolicy.SafeContent is enabled.
func (c *ConflictView) ToggleReveal() {
	if !c.hasSelection {
		return
	}

	c.touchAutoLock()
	c.revealed = !c.revealed
	c.renderDiffBodies()
	c.updateRevealButton()
}

// OpenMergeEditor opens the manual merge editor pre-populated with sanitized
// merged draft text. Refuses when core.readonly is true or payload is binary.
func (c *ConflictView) OpenMergeEditor() error {
	if !c.hasSelection || c.selectedIdx < 0 || c.selectedIdx >= len(c.conflicts) {
		return errors.New("no conflict selected")
	}

	c.touchAutoLock()

	if c.policy.ReadOnly {
		return fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(c.conflicts[c.selectedIdx].BasePath))
	}

	if c.isBinary {
		c.setError("Binary conflicts cannot be text-merged; choose Keep Local or Keep Remote.")

		return errors.New("binary conflict cannot be merged in text editor")
	}

	if c.policy.SafeContent && !c.revealed {
		c.setError("Reveal the diff before editing merged content under show.safecontent.")

		return errors.New("diff must be revealed before merge-edit")
	}

	cf := c.conflicts[c.selectedIdx]
	draft := buildMergeDraft(string(c.localRaw), string(c.remoteRaw), cf.ShortSHA)
	c.mergeEntry.SetText(draft)
	c.mergeEntry.Enable()
	c.saveMergeBtn.Enable()
	c.mergeOpen = true
	c.mergeSection.Show()
	c.clearError()

	return nil
}

// CancelMerge wipes the merge editor entry and hides the merge panel.
func (c *ConflictView) CancelMerge() {
	c.mergeEntry.SetText("")
	c.mergeOpen = false
	c.mergeSection.Hide()
}

// ResolveKeepLocal resolves the selected conflict by keeping the local entry
// and deleting the .conflict-<shortsha> file, honoring core.readonly.
func (c *ConflictView) ResolveKeepLocal(ctx context.Context) error {
	return c.resolveSimpleChoice(ctx, "keep-local")
}

// ResolveKeepRemote resolves the selected conflict by replacing the local entry
// with the conflict file's bytes and deleting .conflict-<shortsha>, honoring
// core.readonly.
func (c *ConflictView) ResolveKeepRemote(ctx context.Context) error {
	return c.resolveSimpleChoice(ctx, "keep-remote")
}

// ResolveMerge writes mergedText to the base secret path and removes the
// conflict file only after the write succeeds. Honors core.readonly, rejects
// binary conflicts, and rejects unresolved conflict markers.
func (c *ConflictView) ResolveMerge(ctx context.Context, mergedText string) error {
	cf, err := c.currentConflict()
	if err != nil {
		return err
	}

	c.touchAutoLock()
	c.clearError()

	if c.isBinary {
		c.setError("Binary conflicts cannot be text-merged; choose Keep Local or Keep Remote.")

		return errors.New("binary conflict cannot be merged in text editor")
	}

	if err := c.requireWritable(ctx, cf.BasePath); err != nil {
		c.setError(err.Error())

		return err
	}

	if hasUnresolvedConflictMarkers(mergedText) {
		err := errors.New("remove conflict markers before saving merged secret")
		c.setError(err.Error())

		return err
	}

	normalized := normalizeLineEndings(mergedText)
	raw := []byte(normalized)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		raw = append(raw, '\n')
	}
	defer clear(raw)

	if err := c.store.Set(ctx, cf.BasePath, raw); err != nil {
		c.setError("Failed to save merged secret: " + err.Error())

		return fmt.Errorf("save merged secret: %w", err)
	}

	// Only delete the conflict file after the merged secret saved successfully.
	if err := c.callResolveConflict(ctx, cf.BasePath, cf.ConflictPath, "keep-local"); err != nil {
		c.setError("Merged secret saved, but failed to remove conflict file: " + err.Error())

		return err
	}

	c.afterResolved(ctx, cf.BasePath, "Merged and resolved "+sanitize.Untrusted(cf.BasePath))

	return nil
}

// Wipe immediately dismisses active confirmation dialogs, zeroes all decrypted
// local/remote byte buffers, clears all rendered labels and merge entries, and
// resets reveal state. Safe to invoke unconditionally on vault lock or close.
func (c *ConflictView) Wipe() {
	c.dismissActiveConfirm()
	c.wipeSelectionBuffers()

	c.conflicts = nil
	c.selectedIdx = -1
	c.hasSelection = false
	c.policy = controller.EffectivePolicy{}
	c.revealed = false
	c.isBinary = false
	c.mergeOpen = false

	c.countLabel.SetText("0 conflicts")
	c.basePathLabel.SetText("")
	c.conflictLabel.SetText("")
	c.metaLabel.SetText("")
	c.localHeader.SetText("Local")
	c.remoteHeader.SetText("Remote")
	c.localDiffLbl.SetText("")
	c.remoteDiffLbl.SetText("")
	c.mergeEntry.SetText("")
	c.mergeSection.Hide()
	c.roBanner.SetText("")
	c.roBanner.Hide()
	c.clearError()
	c.revealBtn.Hide()
	c.disableResolutionButtons()
	c.detailPane.Hide()
	c.emptyState.Show()
	c.listWidget.UnselectAll()
	c.listWidget.Refresh()
}

// Inspection accessors for headless Fyne tests.

// ConflictCount returns the number of currently listed conflicts.
func (c *ConflictView) ConflictCount() int { return len(c.conflicts) }

// BasePathText returns the sanitized base path label text.
func (c *ConflictView) BasePathText() string { return c.basePathLabel.Text }

// ConflictPathText returns the sanitized conflict path label text.
func (c *ConflictView) ConflictPathText() string { return c.conflictLabel.Text }

// LocalDiffText returns the sanitized text rendered in the Local diff pane.
func (c *ConflictView) LocalDiffText() string { return c.localDiffLbl.Text }

// RemoteDiffText returns the sanitized text rendered in the Remote diff pane.
func (c *ConflictView) RemoteDiffText() string { return c.remoteDiffLbl.Text }

// ErrorText returns the current sanitized error banner text.
func (c *ConflictView) ErrorText() string { return c.errorBanner.Text }

// ReadOnlyBannerText returns the read-only banner text.
func (c *ConflictView) ReadOnlyBannerText() string { return c.roBanner.Text }

// IsReadOnly reports whether the selected conflict's mount policy is read-only.
func (c *ConflictView) IsReadOnly() bool { return c.policy.ReadOnly }

// MergeVisible reports whether the manual merge editor section is open.
func (c *ConflictView) MergeVisible() bool { return c.mergeOpen && c.mergeSection.Visible() }

// MergeEntry returns the manual merge multi-line entry widget.
func (c *ConflictView) MergeEntry() *widget.Entry { return c.mergeEntry }

// RevealButton returns the SafeContent diff reveal button.
func (c *ConflictView) RevealButton() *widget.Button { return c.revealBtn }

// KeepLocalButton returns the Keep Local resolution button.
func (c *ConflictView) KeepLocalButton() *widget.Button { return c.keepLocalBtn }

// KeepRemoteButton returns the Keep Remote resolution button.
func (c *ConflictView) KeepRemoteButton() *widget.Button { return c.keepRemoteBtn }

// MergeEditButton returns the Merge & Edit toggle button.
func (c *ConflictView) MergeEditButton() *widget.Button { return c.mergeEditBtn }

// SaveMergeButton returns the Save Merged & Resolve button.
func (c *ConflictView) SaveMergeButton() *widget.Button { return c.saveMergeBtn }

// CancelMergeButton returns the Cancel Merge button.
func (c *ConflictView) CancelMergeButton() *widget.Button { return c.cancelMergeBtn }

// ActiveConfirmModal returns the currently open confirmation modal, if any.
func (c *ConflictView) ActiveConfirmModal() *modals.ConfirmModal { return c.activeConfirm }

func (c *ConflictView) handleRefreshClicked() {
	c.touchAutoLock()

	ctx, cancel := context.WithTimeout(context.Background(), conflictOpTimeout)
	defer cancel()

	_ = c.Refresh(ctx)
}

func (c *ConflictView) handleKeepLocalClicked() {
	cf, err := c.currentConflict()
	if err != nil || c.policy.ReadOnly {
		return
	}

	c.touchAutoLock()
	c.confirmAction(
		"keep-local",
		"Resolve Conflict — Keep Local?",
		"Keep the local secret and permanently delete the remote conflict copy?",
		cf.BasePath,
		cf.ConflictPath,
		"Keep Local",
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), conflictOpTimeout)
			defer cancel()

			_ = c.ResolveKeepLocal(ctx)
		},
	)
}

func (c *ConflictView) handleKeepRemoteClicked() {
	cf, err := c.currentConflict()
	if err != nil || c.policy.ReadOnly {
		return
	}

	c.touchAutoLock()
	c.confirmAction(
		"keep-remote",
		"Resolve Conflict — Keep Remote?",
		"Overwrite the local secret with the remote conflict copy and delete the conflict file?",
		cf.BasePath,
		cf.ConflictPath,
		"Keep Remote",
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), conflictOpTimeout)
			defer cancel()

			_ = c.ResolveKeepRemote(ctx)
		},
	)
}

func (c *ConflictView) handleOpenMergeClicked() {
	_ = c.OpenMergeEditor()
}

func (c *ConflictView) handleSaveMergeClicked() {
	cf, err := c.currentConflict()
	if err != nil || c.policy.ReadOnly {
		return
	}

	c.touchAutoLock()
	merged := c.mergeEntry.Text
	if hasUnresolvedConflictMarkers(merged) {
		c.setError("Remove conflict markers before saving merged secret.")

		return
	}

	c.confirmAction(
		"merge-edit",
		"Save Merged Secret?",
		"Overwrite the local secret with your merged version and delete the conflict file?",
		cf.BasePath,
		cf.ConflictPath,
		"Save Merged",
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), conflictOpTimeout)
			defer cancel()

			_ = c.ResolveMerge(ctx, merged)
		},
	)
}

func (c *ConflictView) confirmAction(
	action, title, msg, basePath, conflictPath, confirmLabel string,
	onConfirmed func(),
) {
	handleDecision := func(confirmed bool) {
		c.activeConfirm = nil
		if !confirmed {
			return
		}

		if onConfirmed != nil {
			onConfirmed()
		}
	}

	if c.ConfirmResolveFunc != nil {
		c.ConfirmResolveFunc(action, basePath, conflictPath, handleDecision)

		return
	}

	m := modals.NewConfirmModal(c.window, modals.ConfirmOptions{
		Title:        title,
		Message:      msg,
		Target:       sanitize.Untrusted(basePath),
		ConfirmLabel: confirmLabel,
		CancelLabel:  "Cancel",
		Destructive:  true,
	}, handleDecision)
	c.activeConfirm = m
	m.Show()
}

func (c *ConflictView) resolveSimpleChoice(ctx context.Context, choice string) error {
	cf, err := c.currentConflict()
	if err != nil {
		return err
	}

	c.touchAutoLock()
	c.clearError()

	if err := c.requireWritable(ctx, cf.BasePath); err != nil {
		c.setError(err.Error())

		return err
	}

	if err := c.callResolveConflict(ctx, cf.BasePath, cf.ConflictPath, choice); err != nil {
		c.setError("Failed to resolve conflict: " + err.Error())

		return err
	}

	c.afterResolved(ctx, cf.BasePath, fmt.Sprintf("Resolved %s (%s)", sanitize.Untrusted(cf.BasePath), sanitize.Untrusted(choice)))

	return nil
}

func (c *ConflictView) callResolveConflict(ctx context.Context, basePath, conflictPath, choice string) error {
	if c.syncCtrl != nil {
		return c.syncCtrl.ResolveConflict(ctx, basePath, conflictPath, choice)
	}

	if c.store == nil {
		return errors.New("store client not configured")
	}

	return c.store.ResolveConflict(ctx, basePath, conflictPath, choice)
}

func (c *ConflictView) afterResolved(ctx context.Context, basePath, statusMsg string) {
	c.CancelMerge()
	c.wipeSelectionBuffers()

	if c.OnStatus != nil {
		c.OnStatus(statusMsg)
	}

	if c.OnResolved != nil {
		c.OnResolved(basePath)
	}

	_ = c.Refresh(ctx)
}

func (c *ConflictView) currentConflict() (controller.ConflictInfo, error) {
	if !c.hasSelection || c.selectedIdx < 0 || c.selectedIdx >= len(c.conflicts) {
		return controller.ConflictInfo{}, errors.New("no conflict selected")
	}

	return c.conflicts[c.selectedIdx], nil
}

func (c *ConflictView) requireWritable(ctx context.Context, basePath string) error {
	if c.store == nil {
		return errors.New("store client not configured")
	}

	pol, err := c.store.EffectivePolicy(ctx, basePath)
	if err != nil {
		return fmt.Errorf("effective policy: %w", err)
	}

	c.policy = pol.Clone()
	c.applyPolicyGating()

	if pol.ReadOnly {
		return fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(basePath))
	}

	return nil
}

func (c *ConflictView) loadRawBytes(ctx context.Context, path string) ([]byte, error) {
	raw, err := c.store.RawGet(ctx, path)
	if err == nil && len(raw) > 0 {
		return raw, nil
	}

	sec, getErr := c.store.Get(ctx, path, "")
	if getErr != nil {
		if err != nil {
			return nil, err
		}

		return nil, getErr
	}
	defer sec.Wipe()

	if len(sec.Raw) > 0 {
		return slices.Clone(sec.Raw), nil
	}

	ss := StructuredSecret{
		Password: sec.Password,
		Keys:     sec.Keys,
		Notes:    sec.Body,
	}

	ser, serErr := SerializeStructuredSecret(ss)
	if serErr != nil {
		return []byte(sec.Password), nil
	}

	return ser, nil
}

func (c *ConflictView) renderSelectedConflict(cf controller.ConflictInfo) {
	cleanBase := sanitize.Untrusted(cf.BasePath)
	cleanConflict := sanitize.Untrusted(cf.ConflictPath)
	cleanMount := sanitize.Untrusted(cf.Mount)
	if cleanMount == "" {
		cleanMount = controller.RootMountFilter
	}

	cleanSHA := sanitize.Untrusted(cf.ShortSHA)

	c.basePathLabel.SetText(cleanBase)
	c.conflictLabel.SetText("Conflict copy: " + cleanConflict)
	c.metaLabel.SetText(fmt.Sprintf("Mount: %s   Commit: %s", cleanMount, cleanSHA))
	c.localHeader.SetText("Local: " + cleanBase)
	c.remoteHeader.SetText("Remote: " + cleanConflict)

	c.applyPolicyGating()
	c.renderDiffBodies()
	c.updateRevealButton()
}

func (c *ConflictView) applyPolicyGating() {
	if !c.hasSelection {
		c.disableResolutionButtons()

		return
	}

	if c.policy.ReadOnly {
		c.roBanner.SetText("Read-only mount: conflict resolution is disabled by core.readonly.")
		c.roBanner.Show()
		c.disableResolutionButtons()
		c.mergeEntry.Disable()

		return
	}

	c.roBanner.SetText("")
	c.roBanner.Hide()
	c.keepLocalBtn.Enable()
	c.keepRemoteBtn.Enable()
	if c.isBinary {
		c.mergeEditBtn.Disable()
		c.saveMergeBtn.Disable()
	} else {
		c.mergeEditBtn.Enable()
		c.saveMergeBtn.Enable()
		c.mergeEntry.Enable()
	}
}

func (c *ConflictView) disableResolutionButtons() {
	c.keepLocalBtn.Disable()
	c.keepRemoteBtn.Disable()
	c.mergeEditBtn.Disable()
	c.saveMergeBtn.Disable()
}

func (c *ConflictView) updateRevealButton() {
	if !c.hasSelection || !c.policy.SafeContent {
		c.revealBtn.Hide()

		return
	}

	if c.revealed {
		c.revealBtn.SetText("Hide Diff")
		c.revealBtn.SetIcon(theme.VisibilityOffIcon())
	} else {
		c.revealBtn.SetText("Reveal Diff")
		c.revealBtn.SetIcon(theme.VisibilityIcon())
	}

	c.revealBtn.Show()
}

func (c *ConflictView) renderDiffBodies() {
	if !c.hasSelection {
		c.localDiffLbl.SetText("")
		c.remoteDiffLbl.SetText("")

		return
	}

	if c.policy.SafeContent && !c.revealed {
		c.localDiffLbl.SetText(maskedConflictNotice)
		c.remoteDiffLbl.SetText(maskedConflictNotice)

		return
	}

	if c.isBinary {
		c.localDiffLbl.SetText(fmt.Sprintf("[binary secret: %d bytes — text diff unavailable]", len(c.localRaw)))
		c.remoteDiffLbl.SetText(fmt.Sprintf("[binary secret: %d bytes — text diff unavailable]", len(c.remoteRaw)))

		return
	}

	leftDiff, rightDiff := ComputeSideBySideDiff(string(c.localRaw), string(c.remoteRaw))
	c.localDiffLbl.SetText(leftDiff)
	c.remoteDiffLbl.SetText(rightDiff)
}

func (c *ConflictView) wipeSelectionBuffers() {
	if c.localRaw != nil {
		clear(c.localRaw)
		c.localRaw = nil
	}

	if c.remoteRaw != nil {
		clear(c.remoteRaw)
		c.remoteRaw = nil
	}
}

func (c *ConflictView) dismissActiveConfirm() {
	if m := c.activeConfirm; m != nil {
		c.activeConfirm = nil
		m.Dismiss()
	}
}

func (c *ConflictView) setError(msg string) {
	c.errorBanner.SetText(sanitize.Untrusted(msg))
	c.errorBanner.Show()
}

func (c *ConflictView) clearError() {
	c.errorBanner.SetText("")
	c.errorBanner.Hide()
}

func (c *ConflictView) touchAutoLock() {
	if c.autoLock != nil {
		c.autoLock.Touch()
	}
}

// ComputeSideBySideDiff computes a deterministic, TB-1 sanitized side-by-side
// line diff between localText and remoteText. Matching lines are prefixed with
// "  ", local-only lines with "- ", and remote-only lines with "+ ".
func ComputeSideBySideDiff(localText, remoteText string) (string, string) {
	cleanLocal := sanitize.UntrustedText(normalizeLineEndings(localText))
	cleanRemote := sanitize.UntrustedText(normalizeLineEndings(remoteText))

	leftLines := splitDiffLines(cleanLocal)
	rightLines := splitDiffLines(cleanRemote)

	if len(leftLines)*len(rightLines) > maxDiffMatrixCells {
		return linearSideBySideDiff(leftLines, rightLines)
	}

	return lcsSideBySideDiff(leftLines, rightLines)
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}

	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func lcsSideBySideDiff(a, b []string) (string, string) {
	m, n := len(a), len(b)
	dp := make([][]int, m+1)
	for i := range m + 1 {
		dp[i] = make([]int, n+1)
	}

	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	leftOut := make([]string, 0, m+n)
	rightOut := make([]string, 0, m+n)

	i, j := 0, 0
	for i < m && j < n {
		switch {
		case a[i] == b[j]:
			leftOut = append(leftOut, "  "+a[i])
			rightOut = append(rightOut, "  "+b[j])
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			leftOut = append(leftOut, "- "+a[i])
			rightOut = append(rightOut, "")
			i++
		default:
			leftOut = append(leftOut, "")
			rightOut = append(rightOut, "+ "+b[j])
			j++
		}
	}

	for i < m {
		leftOut = append(leftOut, "- "+a[i])
		rightOut = append(rightOut, "")
		i++
	}

	for j < n {
		leftOut = append(leftOut, "")
		rightOut = append(rightOut, "+ "+b[j])
		j++
	}

	return strings.Join(leftOut, "\n"), strings.Join(rightOut, "\n")
}

func linearSideBySideDiff(a, b []string) (string, string) {
	maxLen := max(len(a), len(b))
	leftOut := make([]string, 0, maxLen)
	rightOut := make([]string, 0, maxLen)

	for i := range maxLen {
		var l, r string
		hasL := i < len(a)
		hasR := i < len(b)
		if hasL {
			l = a[i]
		}

		if hasR {
			r = b[i]
		}

		switch {
		case hasL && hasR && l == r:
			leftOut = append(leftOut, "  "+l)
			rightOut = append(rightOut, "  "+r)
		case hasL && hasR:
			leftOut = append(leftOut, "- "+l)
			rightOut = append(rightOut, "+ "+r)
		case hasL:
			leftOut = append(leftOut, "- "+l)
			rightOut = append(rightOut, "")
		default:
			leftOut = append(leftOut, "")
			rightOut = append(rightOut, "+ "+r)
		}
	}

	return strings.Join(leftOut, "\n"), strings.Join(rightOut, "\n")
}

func buildMergeDraft(localText, remoteText, shortSHA string) string {
	cleanLocal := sanitize.UntrustedText(normalizeLineEndings(localText))
	cleanRemote := sanitize.UntrustedText(normalizeLineEndings(remoteText))
	if cleanLocal == cleanRemote {
		return cleanLocal
	}

	cleanSHA := sanitize.Untrusted(shortSHA)
	endMarker := mergeMarkerEndPrefix
	if cleanSHA != "" {
		endMarker = mergeMarkerEndPrefix + " (" + cleanSHA + ")"
	}

	var b strings.Builder
	b.WriteString(mergeMarkerStart + "\n")
	b.WriteString(strings.TrimSuffix(cleanLocal, "\n") + "\n")
	b.WriteString(mergeMarkerMid + "\n")
	b.WriteString(strings.TrimSuffix(cleanRemote, "\n") + "\n")
	b.WriteString(endMarker + "\n")

	return b.String()
}

func hasUnresolvedConflictMarkers(text string) bool {
	for line := range strings.SplitSeq(normalizeLineEndings(text), "\n") {
		if line == mergeMarkerStart || line == mergeMarkerMid || strings.HasPrefix(line, mergeMarkerEndPrefix) {
			return true
		}
	}

	return false
}

func isBinaryPayload(raw []byte) bool {
	return len(raw) > 0 && (bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw))
}

func formatConflictListItem(cf controller.ConflictInfo) string {
	base := sanitize.Untrusted(cf.BasePath)
	sha := sanitize.Untrusted(cf.ShortSHA)
	mount := sanitize.Untrusted(cf.Mount)

	if mount != "" {
		return fmt.Sprintf("[%s] %s (%s)", mount, base, sha)
	}

	if sha != "" {
		return fmt.Sprintf("%s (%s)", base, sha)
	}

	return base
}

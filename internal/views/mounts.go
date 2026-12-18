package views

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	mountsOpTimeout   = 30 * time.Second
	mountsSplitOffset = 0.42
)

// MountsView displays configured root and mounted leaf password stores with
// crypto, storage, and read-only badges, and provides Add Mount (creating new
// stores or mounting existing directories with storage/crypto backend selection
// and automatic default path population), Clone Mount, and fail-closed Remove
// Mount controls with TB-1 sanitization.
type MountsView struct {
	store    controller.StoreClient
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnMountsChanged   func()
	OnStatus          func(msg string)
	OnClose           func()
	ConfirmRemoveFunc func(alias string, onResult func(confirmed bool))

	root           *fyne.Container
	countLabel     *widget.Label
	refreshBtn     *widget.Button
	addToggleBtn   *widget.Button
	cloneToggleBtn *widget.Button
	closeBtn       *widget.Button
	errorBanner    *widget.Label

	listWidget  *widget.List
	emptyState  *fyne.Container
	detailPane  *fyne.Container
	aliasLabel  *widget.Label
	pathLabel   *widget.Label
	badgesLabel *widget.Label
	accessLabel *widget.Label
	removeBtn   *widget.Button

	addSection        *fyne.Container
	addTitleLabel     *widget.Label
	addModeRadio      *widget.RadioGroup
	addAliasEntry     *widget.Entry
	addPathEntry      *widget.Entry
	addStorageSelect  *widget.Select
	addCryptoSelect   *widget.Select
	addKeySection     *fyne.Container
	addKeySelect      *widget.Select
	addKeyRefreshBtn  *widget.Button
	addKeyHintLabel   *widget.Label
	addSubmitBtn      *widget.Button
	addCancelBtn      *widget.Button
	addCreateMode     bool
	addPathCustomized bool
	updatingAutoPath  bool
	updatingBackends  bool
	addSelectedCrypto string
	addSelectedStore  string
	addSelectedKeyID  string
	addIdentities     []controller.SetupIdentity
	addIdentityLabels map[string]string
	mountEnv          controller.SetupEnvironment
	hasMountEnv       bool

	cloneSection    *fyne.Container
	cloneAliasEntry *widget.Entry
	cloneURLEntry   *widget.Entry
	cloneSubmitBtn  *widget.Button
	cloneCancelBtn  *widget.Button

	mounts        []controller.MountInfo
	selectedIdx   int
	hasSelection  bool
	activeConfirm *modals.ConfirmModal

	opMu          sync.Mutex
	opGen         uint64
	idGen         uint64
	activeCancel  context.CancelFunc
	idCancel      context.CancelFunc
	opWG          sync.WaitGroup
	asyncOps      bool
	busy          bool
	loadingKeyIDs bool
}

// NewMountsView constructs a MountsView bound to store, autoLock, and window.
func NewMountsView(
	store controller.StoreClient,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *MountsView {
	m := &MountsView{
		store:             store,
		autoLock:          autoLock,
		window:            window,
		selectedIdx:       -1,
		addCreateMode:     true,
		addIdentityLabels: make(map[string]string),
		mountEnv:          controller.FallbackMountEnvironment(),
		asyncOps:          true,
	}

	titleLbl := widget.NewLabelWithStyle("Mounts", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	m.countLabel = widget.NewLabel("0 mounts")
	m.refreshBtn = widget.NewButtonWithIcon("Refresh", theme.ViewRefreshIcon(), m.handleRefreshClicked)
	m.addToggleBtn = widget.NewButtonWithIcon("Add Mount", theme.FolderNewIcon(), m.handleShowAddForm)
	m.cloneToggleBtn = widget.NewButtonWithIcon("Clone Mount", theme.DownloadIcon(), m.handleShowCloneForm)
	m.closeBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), func() {
		m.touchAutoLock()
		if m.OnClose != nil {
			m.OnClose()
		}
	})

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		container.NewHBox(titleLbl, m.countLabel),
		container.NewHBox(m.addToggleBtn, m.cloneToggleBtn, m.refreshBtn, m.closeBtn),
	)

	m.errorBanner = widget.NewLabel("")
	m.errorBanner.Wrapping = fyne.TextWrapWord
	m.errorBanner.Hide()

	m.listWidget = widget.NewList(
		func() int { return len(m.mounts) },
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("placeholder")
			lbl.Truncation = fyne.TextTruncateEllipsis

			return lbl
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			lbl, ok := obj.(*widget.Label)
			if !ok || id < 0 || id >= len(m.mounts) {
				return
			}

			lbl.SetText(formatMountRow(m.mounts[id]))
		},
	)
	m.listWidget.OnSelected = func(id widget.ListItemID) {
		m.touchAutoLock()
		m.SelectMount(id)
	}

	m.emptyState = container.NewCenter(widget.NewLabel("Select a mount to inspect or manage it."))

	m.aliasLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	m.aliasLabel.Wrapping = fyne.TextWrapBreak
	m.pathLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	m.pathLabel.Wrapping = fyne.TextWrapBreak
	m.badgesLabel = widget.NewLabel("")
	m.badgesLabel.Wrapping = fyne.TextWrapWord
	m.accessLabel = widget.NewLabel("")
	m.accessLabel.Wrapping = fyne.TextWrapWord

	m.removeBtn = widget.NewButtonWithIcon("Remove Mount", theme.DeleteIcon(), m.handleRemoveClicked)
	m.removeBtn.Importance = widget.DangerImportance
	m.removeBtn.Disable()

	m.detailPane = container.NewVBox(
		m.aliasLabel,
		m.badgesLabel,
		m.accessLabel,
		widget.NewLabelWithStyle("Local Path", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		m.pathLabel,
		widget.NewSeparator(),
		container.NewHBox(m.removeBtn),
	)
	m.detailPane.Hide()

	m.buildAddForm()
	m.buildCloneForm()

	rightBody := container.NewVBox(
		m.errorBanner,
		m.addSection,
		m.cloneSection,
		container.NewStack(m.emptyState, m.detailPane),
	)

	split := container.NewHSplit(m.listWidget, container.NewVScroll(rightBody))
	split.Offset = mountsSplitOffset

	m.root = container.NewPadded(container.NewBorder(header, nil, nil, nil, split))

	return m
}

// CanvasObject returns the root Fyne widget for embedding inside MainWindow.
func (m *MountsView) CanvasObject() fyne.CanvasObject { return m.root }

// Refresh reloads configured mounts from StoreClient and updates the UI.
func (m *MountsView) Refresh(ctx context.Context) error {
	m.clearError()

	if m.store == nil {
		err := errors.New("store client not configured")
		m.setError(err.Error())

		return err
	}

	mounts, err := m.store.Mounts(ctx)
	if err != nil {
		m.setError("Failed to list mounts: " + err.Error())

		return fmt.Errorf("list mounts: %w", err)
	}

	m.applyMounts(mounts)

	return nil
}

func (m *MountsView) applyMounts(mounts []controller.MountInfo) {
	m.mounts = slices.Clone(mounts)
	m.countLabel.SetText(fmt.Sprintf("%d mount(s)", len(m.mounts)))
	m.listWidget.UnselectAll()
	m.listWidget.Refresh()

	if len(m.mounts) == 0 {
		m.clearSelection()

		return
	}

	nextIdx := m.selectedIdx
	if nextIdx < 0 || nextIdx >= len(m.mounts) {
		nextIdx = 0
	}

	m.SelectMount(nextIdx)
}

// SelectMount highlights and displays mount metadata at idx.
func (m *MountsView) SelectMount(idx int) {
	if idx < 0 || idx >= len(m.mounts) {
		m.clearSelection()

		return
	}

	m.dismissActiveConfirm()
	mt := m.mounts[idx]
	m.selectedIdx = idx
	m.hasSelection = true

	aliasText := controller.RootMountFilter
	if mt.Alias != "" {
		aliasText = sanitize.Untrusted(mt.Alias)
	}

	m.aliasLabel.SetText(aliasText)
	m.pathLabel.SetText(sanitize.Untrusted(mt.Path))
	m.badgesLabel.SetText(formatMountBadges(mt))

	if mt.ReadOnly {
		m.accessLabel.SetText("Access: Read-Only [RO] (core.readonly)")
	} else {
		m.accessLabel.SetText("Access: Read-Write")
	}

	if mt.Alias == "" {
		// The root store cannot be unmounted.
		m.removeBtn.Disable()
	} else {
		m.removeBtn.Enable()
	}

	m.emptyState.Hide()
	m.detailPane.Show()
}

// AddMount validates inputs, mounts an existing local store directory at alias,
// and refreshes the mounts list.
func (m *MountsView) AddMount(ctx context.Context, alias, path string) error {
	return m.AddMountWithOptions(ctx, controller.AddMountOptions{
		Alias:  alias,
		Path:   path,
		Create: false,
	})
}

// AddMountWithOptions validates inputs, creates or mounts a local password
// store with explicit storage and crypto backend choices, and refreshes the
// mounts list.
func (m *MountsView) AddMountWithOptions(ctx context.Context, opts controller.AddMountOptions) error {
	m.touchAutoLock()
	m.clearError()

	if m.store == nil {
		err := errors.New("store client not configured")
		m.setError(err.Error())

		return err
	}

	normalized := normalizeAddMountOptions(opts)
	if err := controller.ValidateAddMountOptions(normalized); err != nil {
		m.setError(err.Error())

		return err
	}

	if err := m.executeAddMount(ctx, normalized); err != nil {
		m.setError("Failed to add mount: " + err.Error())

		return fmt.Errorf("add mount: %w", err)
	}

	m.hideForms()
	_ = m.Refresh(ctx)
	m.notifyMountsChanged(addMountSuccessMessage(normalized))

	return nil
}

// CloneMount validates inputs, clones remoteURL into alias, and refreshes the
// mounts list.
func (m *MountsView) CloneMount(ctx context.Context, remoteURL, alias string) error {
	m.touchAutoLock()
	m.clearError()

	if m.store == nil {
		err := errors.New("store client not configured")
		m.setError(err.Error())

		return err
	}

	cleanAlias := strings.TrimSpace(alias)
	if err := controller.ValidateSubmountAlias(cleanAlias); err != nil {
		m.setError(err.Error())

		return err
	}

	cleanURL := strings.TrimSpace(remoteURL)
	if err := validateCloneRemoteURL(cleanURL); err != nil {
		m.setError(err.Error())

		return err
	}

	if err := m.store.CloneMount(ctx, cleanURL, cleanAlias); err != nil {
		m.setError("Failed to clone mount: " + err.Error())

		return fmt.Errorf("clone mount: %w", err)
	}

	m.hideForms()
	_ = m.Refresh(ctx)
	m.notifyMountsChanged("Cloned mount " + sanitize.Untrusted(cleanAlias))

	return nil
}

// RemoveMount unmounts submount alias (refusing the root store) and refreshes
// the mounts list. Callers invoked from UI actions must confirm via modal first.
func (m *MountsView) RemoveMount(ctx context.Context, alias string) error {
	m.touchAutoLock()
	m.clearError()

	if m.store == nil {
		err := errors.New("store client not configured")
		m.setError(err.Error())

		return err
	}

	if strings.TrimSpace(alias) == "" {
		err := errors.New("root store cannot be removed")
		m.setError(err.Error())

		return err
	}

	if err := m.store.RemoveMount(ctx, alias); err != nil {
		m.setError("Failed to remove mount: " + err.Error())

		return fmt.Errorf("remove mount: %w", err)
	}

	_ = m.Refresh(ctx)
	m.notifyMountsChanged("Removed mount " + sanitize.Untrusted(alias))

	return nil
}

// Wipe cancels in-flight async operations, dismisses active confirmation
// dialogs, clears form inputs, and resets displayed mount metadata. Safe to
// invoke on vault lock or window close.
func (m *MountsView) Wipe() {
	m.cancelInFlightOps()
	m.dismissActiveConfirm()
	m.hideForms()
	m.mounts = nil
	m.addIdentities = nil
	clear(m.addIdentityLabels)
	m.addSelectedKeyID = ""
	m.hasMountEnv = false
	m.clearSelection()
	m.countLabel.SetText("0 mounts")
	m.clearError()
	m.listWidget.UnselectAll()
	m.listWidget.Refresh()
}

// WaitIdle blocks until all background mount operations and identity lookups
// have finished. Intended for deterministic headless tests.
func (m *MountsView) WaitIdle() {
	m.opWG.Wait()
}

// Inspection accessors for headless Fyne tests.

// MountCount returns the number of loaded mounts.
func (m *MountsView) MountCount() int { return len(m.mounts) }

// MountDisplayText returns the sanitized list row text for mount index idx.
func (m *MountsView) MountDisplayText(idx int) string {
	if idx < 0 || idx >= len(m.mounts) {
		return ""
	}

	return formatMountRow(m.mounts[idx])
}

// SelectedAlias returns the raw alias of the currently selected mount.
func (m *MountsView) SelectedAlias() string {
	if !m.hasSelection || m.selectedIdx < 0 || m.selectedIdx >= len(m.mounts) {
		return ""
	}

	return m.mounts[m.selectedIdx].Alias
}

// SelectedDetailTexts returns sanitized alias, path, badges, and access texts.
func (m *MountsView) SelectedDetailTexts() (string, string, string, string) {
	return m.aliasLabel.Text, m.pathLabel.Text, m.badgesLabel.Text, m.accessLabel.Text
}

// ErrorText returns the sanitized error banner text.
func (m *MountsView) ErrorText() string { return m.errorBanner.Text }

// AddMountButton returns the Add Mount form toggle button.
func (m *MountsView) AddMountButton() *widget.Button { return m.addToggleBtn }

// CloneMountButton returns the Clone Mount form toggle button.
func (m *MountsView) CloneMountButton() *widget.Button { return m.cloneToggleBtn }

// RemoveMountButton returns the Remove Mount button.
func (m *MountsView) RemoveMountButton() *widget.Button { return m.removeBtn }

// AddModeRadio returns the Add Mount mode radio group (Create vs Existing).
func (m *MountsView) AddModeRadio() *widget.RadioGroup { return m.addModeRadio }

// AddAliasEntry returns the Add Mount alias entry widget.
func (m *MountsView) AddAliasEntry() *widget.Entry { return m.addAliasEntry }

// AddPathEntry returns the Add Mount path entry widget.
func (m *MountsView) AddPathEntry() *widget.Entry { return m.addPathEntry }

// AddStorageSelect returns the Add Mount storage backend selector widget.
func (m *MountsView) AddStorageSelect() *widget.Select { return m.addStorageSelect }

// AddCryptoSelect returns the Add Mount crypto backend selector widget.
func (m *MountsView) AddCryptoSelect() *widget.Select { return m.addCryptoSelect }

// AddKeySelect returns the Add Mount encryption identity selector widget.
func (m *MountsView) AddKeySelect() *widget.Select { return m.addKeySelect }

// AddKeyRefreshButton returns the Add Mount key-loading button.
func (m *MountsView) AddKeyRefreshButton() *widget.Button { return m.addKeyRefreshBtn }

// AddKeyHintText returns the sanitized hint text shown below the key selector.
func (m *MountsView) AddKeyHintText() string { return m.addKeyHintLabel.Text }

// AddSubmitButton returns the Add Mount submit button.
func (m *MountsView) AddSubmitButton() *widget.Button { return m.addSubmitBtn }

// CloneAliasEntry returns the Clone Mount alias entry widget.
func (m *MountsView) CloneAliasEntry() *widget.Entry { return m.cloneAliasEntry }

// CloneURLEntry returns the Clone Mount remote URL entry widget.
func (m *MountsView) CloneURLEntry() *widget.Entry { return m.cloneURLEntry }

// CloneSubmitButton returns the Clone Mount submit button.
func (m *MountsView) CloneSubmitButton() *widget.Button { return m.cloneSubmitBtn }

// ActiveConfirmModal returns the currently open confirmation modal, if any.
func (m *MountsView) ActiveConfirmModal() *modals.ConfirmModal { return m.activeConfirm }

func (m *MountsView) handleRefreshClicked() {
	m.touchAutoLock()

	ctx, cancel := context.WithTimeout(context.Background(), mountsOpTimeout)
	defer cancel()

	_ = m.Refresh(ctx)
}

func (m *MountsView) handleRemoveClicked() {
	if !m.hasSelection || m.selectedIdx < 0 || m.selectedIdx >= len(m.mounts) {
		return
	}

	mt := m.mounts[m.selectedIdx]
	if mt.Alias == "" {
		return
	}

	m.touchAutoLock()

	handleDecision := func(confirmed bool) {
		m.activeConfirm = nil
		if !confirmed {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), mountsOpTimeout)
		defer cancel()

		_ = m.RemoveMount(ctx, mt.Alias)
	}

	if m.ConfirmRemoveFunc != nil {
		m.ConfirmRemoveFunc(mt.Alias, handleDecision)

		return
	}

	cleanAlias := sanitize.Untrusted(mt.Alias)
	cleanPath := sanitize.Untrusted(mt.Path)
	msg := fmt.Sprintf(
		"Unmount %q (%s) from your gopass configuration?\n\nLocal files on disk are not deleted, but secrets under this mount will no longer be visible.",
		cleanAlias,
		cleanPath,
	)

	confirm := modals.NewConfirmModal(m.window, modals.ConfirmOptions{
		Title:        "Remove Mount?",
		Message:      msg,
		Target:       cleanAlias,
		ConfirmLabel: "Remove Mount",
		CancelLabel:  "Cancel",
		Destructive:  true,
	}, handleDecision)
	m.activeConfirm = confirm
	confirm.Show()
}

func (m *MountsView) cancelInFlightOps() {
	m.opMu.Lock()
	m.opGen++
	m.idGen++
	cancelOp := m.activeCancel
	m.activeCancel = nil
	cancelID := m.idCancel
	m.idCancel = nil
	m.busy = false
	m.loadingKeyIDs = false
	m.opMu.Unlock()

	if cancelOp != nil {
		cancelOp()
	}

	if cancelID != nil {
		cancelID()
	}
}

func (m *MountsView) clearSelection() {
	m.selectedIdx = -1
	m.hasSelection = false
	m.aliasLabel.SetText("")
	m.pathLabel.SetText("")
	m.badgesLabel.SetText("")
	m.accessLabel.SetText("")
	m.removeBtn.Disable()
	m.detailPane.Hide()
	m.emptyState.Show()
}

func (m *MountsView) dismissActiveConfirm() {
	if m.activeConfirm != nil {
		dlg := m.activeConfirm
		m.activeConfirm = nil
		dlg.Dismiss()
	}
}

func (m *MountsView) notifyMountsChanged(statusMsg string) {
	if m.OnStatus != nil {
		m.OnStatus(statusMsg)
	}

	if m.OnMountsChanged != nil {
		m.OnMountsChanged()
	}
}

func (m *MountsView) setError(msg string) {
	clean := sanitize.Untrusted(msg)
	m.errorBanner.SetText(clean)
	m.errorBanner.Show()
	if m.OnStatus != nil {
		m.OnStatus(clean)
	}
}

func (m *MountsView) clearError() {
	m.errorBanner.SetText("")
	m.errorBanner.Hide()
}

func (m *MountsView) touchAutoLock() {
	if m.autoLock != nil {
		m.autoLock.Touch()
	}
}

func formatMountRow(mt controller.MountInfo) string {
	name := controller.RootMountFilter
	if mt.Alias != "" {
		name = sanitize.Untrusted(mt.Alias)
	}

	badges := formatMountBadges(mt)
	if badges == "" {
		return name
	}

	return name + "  " + badges
}

func formatMountBadges(mt controller.MountInfo) string {
	parts := make([]string, 0, 3)

	if crypto := sanitize.Untrusted(strings.TrimSpace(mt.CryptoBackend)); crypto != "" {
		parts = append(parts, "["+crypto+"]")
	}

	if storage := sanitize.Untrusted(strings.TrimSpace(mt.Storage)); storage != "" {
		parts = append(parts, "["+storage+"]")
	}

	if mt.ReadOnly {
		parts = append(parts, "[RO]")
	}

	return strings.Join(parts, " ")
}

func validateCloneRemoteURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("remote URL must not be empty")
	}

	if sanitize.Untrusted(rawURL) != rawURL {
		return errors.New("remote URL contains forbidden control or bidirectional characters")
	}

	for _, r := range rawURL {
		if unicode.IsSpace(r) {
			return errors.New("remote URL must not contain whitespace")
		}
	}

	if strings.HasPrefix(rawURL, "-") {
		return errors.New("remote URL must not start with '-'")
	}

	if strings.Contains(rawURL, "::") {
		return errors.New("remote URL must not use Git remote-helper syntax")
	}

	if strings.Contains(rawURL, "://") {
		u, err := url.Parse(rawURL)
		if err != nil {
			return errors.New("malformed remote URL")
		}

		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "ssh" {
			return fmt.Errorf("unsupported remote URL scheme %q (use https://, ssh://, or user@host:repo)", sanitize.Untrusted(scheme))
		}

		if u.Host == "" || u.Hostname() == "" || strings.HasPrefix(u.Hostname(), "-") {
			return errors.New("remote URL is missing a valid host")
		}

		return nil
	}

	colon := strings.IndexByte(rawURL, ':')
	if colon <= 1 || colon >= len(rawURL)-1 {
		return errors.New("remote URL must use https://, ssh://, or SCP-like user@host:repo syntax")
	}

	host := rawURL[:colon]
	if _, after, ok := strings.Cut(host, "@"); ok {
		host = after
	}

	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, `/\`) {
		return errors.New("remote URL has an invalid SCP host")
	}

	switch strings.ToLower(host) {
	case "http", "https", "file", "git", "ftp", "ftps", "ssh", "ext", "fd", "javascript", "data":
		return errors.New("remote URL uses a disallowed scheme")
	}

	return nil
}

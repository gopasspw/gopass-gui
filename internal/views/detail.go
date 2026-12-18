package views

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const (
	maskedBulletDisplay = "••••••••••••"
	maskedValueDots     = "••••••••"
	detailOpTimeout     = 10 * time.Second
	emptyCardWidth      = float32(380)
	emptyLogoWidth      = float32(84)
	emptyLogoHeight     = float32(130)
)

// DetailView displays the selected decrypted secret: masked password honoring
// show.safecontent and additive show.hidden-keys, concealed copy actions via
// controller.ClipboardController, structured KV table with http(s)://-only
// links, live TOTP widget, gopass:// reference jump, sanitized selectable
// multi-line notes, binary attachment download with 0o600 warning, and a
// revision history drawer.
type DetailView struct {
	store    controller.StoreClient
	vault    *controller.VaultController
	clip     *controller.ClipboardController
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnNavigate     func(targetPath string)
	OnEdit         func(path string)
	OnRename       func(path string)
	OnDelete       func(path string)
	OnStatus       func(msg string)
	OnShortcut     func(shortcut fyne.Shortcut)
	SaveBinaryFunc func(suggestedName string, data []byte) error
	AsyncOps       bool

	root            *SwapContainer
	emptyState      fyne.CanvasObject
	placeholder     *widget.Label
	vaultSummaryLbl *widget.Label
	loadingState    fyne.CanvasObject
	loadingLabel    *widget.Label
	detailScroll    *container.Scroll
	titleLabel      *widget.Label
	mountBadge      *widget.Label
	mountPill       *StatusPill
	readOnlyPill    *StatusPill
	safeContentPill *StatusPill
	editBtn         *widget.Button
	renameBtn       *widget.Button
	deleteBtn       *widget.Button
	revisionsBtn    *widget.Button
	revBanner       fyne.CanvasObject
	revBannerLabel  *widget.Label
	revLatestBtn    *widget.Button
	refBanner       fyne.CanvasObject
	refLabel        *widget.Label
	refJumpBtn      *widget.Button
	passwordLabel   *widget.Label
	revealPwBtn     *widget.Button
	copyPwBtn       *widget.Button
	totpView        *TOTPView
	kvHeader        *ThemedText
	kvBox           *fyne.Container
	binaryCard      fyne.CanvasObject
	binaryInfoLabel *widget.Label
	downloadBinBtn  *widget.Button
	notesSection    fyne.CanvasObject
	notesText       *SelectableText
	copyNotesBtn    *widget.Button
	revDrawer       fyne.CanvasObject
	revList         *widget.List

	activeSecret    *controller.SecretView
	activePolicy    controller.EffectivePolicy
	revisions       []controller.RevisionInfo
	revDrawerOpen   bool
	activeDialog    dialog.Dialog
	kvValueObjects  map[string]fyne.CanvasObject
	kvRevealButtons map[string]*widget.Button
	kvCopyButtons   map[string]*widget.Button

	bgMu     sync.Mutex
	bgGen    uint64
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
}

// NewDetailView creates a DetailView bound to store, vault, clip, autoLock, and window.
func NewDetailView(
	store controller.StoreClient,
	vault *controller.VaultController,
	clip *controller.ClipboardController,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *DetailView {
	d := &DetailView{
		store:           store,
		vault:           vault,
		clip:            clip,
		autoLock:        autoLock,
		window:          window,
		kvValueObjects:  make(map[string]fyne.CanvasObject),
		kvRevealButtons: make(map[string]*widget.Button),
		kvCopyButtons:   make(map[string]*widget.Button),
	}

	d.buildEmptyAndLoadingStates()
	headerCard := d.buildHeaderCard()
	d.buildBanners()
	pwCard := d.buildPasswordCard()
	d.totpView = NewTOTPView(store, clip, autoLock, func(msg string) {
		d.notifyStatus(msg)
	})
	kvCard := d.buildKVCard()
	d.buildBinaryNotesAndRevisions()

	body := container.NewPadded(container.NewVBox(
		headerCard,
		d.revBanner,
		d.refBanner,
		pwCard,
		d.totpView.CanvasObject(),
		kvCard,
		d.binaryCard,
		d.notesSection,
		d.revDrawer,
	))

	d.detailScroll = container.NewVScroll(body)
	d.detailScroll.Hide()

	d.root = NewSwapContainer(d.emptyState)

	return d
}

func (d *DetailView) buildEmptyAndLoadingStates() {
	d.placeholder = widget.NewLabel("Select a secret from the list to view its details.")
	d.placeholder.Alignment = fyne.TextAlignCenter
	d.placeholder.Wrapping = fyne.TextWrapWord

	d.vaultSummaryLbl = widget.NewLabel("")
	d.vaultSummaryLbl.Alignment = fyne.TextAlignCenter
	d.vaultSummaryLbl.Hide()

	logo := assets.NewLogoImage(emptyLogoWidth, emptyLogoHeight)
	title := NewThemedText(
		"gopass",
		theme.ColorNameForeground,
		theme.SizeNameHeadingText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignCenter,
	)

	hints := container.NewCenter(container.NewHBox(
		NewStatusPill("Ctrl+K  Search", PillNeutral),
		NewStatusPill("Ctrl+L  Lock", PillNeutral),
	))

	emptyCard := NewFixedWidth(emptyCardWidth, NewSurfaceCardWithPadding(container.NewVBox(
		NewVSpacer(4),
		container.NewCenter(logo),
		NewVSpacer(4),
		title,
		d.placeholder,
		d.vaultSummaryLbl,
		NewVSpacer(6),
		hints,
		NewVSpacer(4),
	), 22))
	d.emptyState = container.NewCenter(container.NewPadded(emptyCard))

	d.loadingLabel = widget.NewLabel("Decrypting secret...")
	d.loadingLabel.Alignment = fyne.TextAlignCenter
	d.loadingState = container.NewCenter(NewSurfaceCardWithPadding(container.NewVBox(
		widget.NewProgressBarInfinite(),
		d.loadingLabel,
	), 20))
	d.loadingState.Hide()
}

func (d *DetailView) buildHeaderCard() fyne.CanvasObject {
	d.titleLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	d.titleLabel.Wrapping = fyne.TextWrapBreak
	d.mountBadge = widget.NewLabel("")

	d.mountPill = NewStatusPill("", PillAccent)
	d.readOnlyPill = NewStatusPill("Read-Only", PillDanger)
	d.readOnlyPill.Hide()
	d.safeContentPill = NewStatusPill("Safe Content", PillWarning)
	d.safeContentPill.Hide()

	d.editBtn = widget.NewButtonWithIcon("Edit", theme.DocumentCreateIcon(), d.handleEdit)
	d.editBtn.Disable()
	d.renameBtn = widget.NewButtonWithIcon("Rename", theme.FileIcon(), d.handleRename)
	d.renameBtn.Disable()
	d.deleteBtn = widget.NewButtonWithIcon("Delete", theme.DeleteIcon(), d.handleDelete)
	d.deleteBtn.Importance = widget.DangerImportance
	d.deleteBtn.Disable()
	d.revisionsBtn = widget.NewButtonWithIcon("Revisions", theme.HistoryIcon(), d.handleToggleRevisions)
	d.revisionsBtn.Disable()

	pillsRow := container.NewHBox(d.mountPill, d.readOnlyPill, d.safeContentPill)
	headerActions := container.NewHBox(d.revisionsBtn, d.editBtn, d.renameBtn, d.deleteBtn)
	headerContent := container.NewVBox(
		container.NewBorder(nil, nil, nil, headerActions, d.titleLabel),
		pillsRow,
	)

	return NewSurfaceCard(headerContent)
}

func (d *DetailView) buildBanners() {
	d.revBannerLabel = widget.NewLabel("")
	d.revLatestBtn = widget.NewButton("Return to Latest", d.handleReturnToLatest)
	d.revLatestBtn.Importance = widget.HighImportance
	d.revBanner = NewSurfaceCardWithPadding(
		container.NewBorder(nil, nil, d.revBannerLabel, d.revLatestBtn),
		10,
	)
	d.revBanner.Hide()

	d.refLabel = widget.NewLabel("")
	d.refJumpBtn = widget.NewButtonWithIcon("Jump to Target", theme.NavigateNextIcon(), d.handleJumpRef)
	d.refJumpBtn.Importance = widget.HighImportance
	d.refBanner = NewSurfaceCardWithPadding(
		container.NewBorder(nil, nil, d.refLabel, d.refJumpBtn),
		10,
	)
	d.refBanner.Hide()
}

func (d *DetailView) buildPasswordCard() fyne.CanvasObject {
	pwHeading := NewThemedText(
		"PASSWORD",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	d.passwordLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	d.passwordLabel.Wrapping = fyne.TextWrapBreak
	d.revealPwBtn = widget.NewButtonWithIcon("Reveal", theme.VisibilityIcon(), d.handleTogglePasswordReveal)
	d.revealPwBtn.Disable()
	d.copyPwBtn = widget.NewButtonWithIcon("Copy", theme.ContentCopyIcon(), d.handleCopyPassword)
	d.copyPwBtn.Importance = widget.HighImportance
	d.copyPwBtn.Disable()

	return NewSurfaceCard(container.NewVBox(
		pwHeading,
		container.NewBorder(nil, nil, nil, container.NewHBox(d.revealPwBtn, d.copyPwBtn), d.passwordLabel),
	))
}

func (d *DetailView) buildKVCard() fyne.CanvasObject {
	d.kvHeader = NewThemedText(
		"FIELDS",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	d.kvBox = container.NewVBox()

	return NewSurfaceCard(container.NewVBox(
		d.kvHeader,
		d.kvBox,
	))
}

func (d *DetailView) buildBinaryNotesAndRevisions() {
	binHeading := NewThemedText(
		"BINARY ATTACHMENT",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	d.binaryInfoLabel = widget.NewLabel("")
	d.downloadBinBtn = widget.NewButtonWithIcon("Download (0600)...", theme.DownloadIcon(), d.handleDownloadBinary)
	d.downloadBinBtn.Importance = widget.HighImportance
	d.downloadBinBtn.Disable()
	d.binaryCard = NewSurfaceCard(container.NewVBox(
		binHeading,
		container.NewBorder(nil, nil, d.binaryInfoLabel, d.downloadBinBtn),
	))
	d.binaryCard.Hide()

	notesHeading := NewThemedText(
		"NOTES",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	d.copyNotesBtn = widget.NewButtonWithIcon("Copy", theme.ContentCopyIcon(), d.handleCopyNotes)
	d.copyNotesBtn.Disable()
	d.notesText = NewSelectableText(
		func(selected string) {
			d.copyField("notes", selected)
		},
		func() {
			if d.autoLock != nil {
				d.autoLock.Touch()
			}
		},
	)
	d.notesText.SetOnShortcut(func(shortcut fyne.Shortcut) bool {
		if d.OnShortcut != nil {
			d.OnShortcut(shortcut)

			return true
		}

		return false
	})
	d.notesSection = NewSurfaceCard(container.NewVBox(
		container.NewBorder(nil, nil, notesHeading, d.copyNotesBtn),
		d.notesText,
	))
	d.notesSection.Hide()

	revHeading := NewThemedText(
		"REVISION HISTORY",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	d.revList = widget.NewList(
		func() int { return len(d.revisions) },
		func() fyne.CanvasObject { return widget.NewLabel("revision") },
		d.updateRevisionItem,
	)
	d.revList.OnSelected = d.handleRevisionSelected
	revScroll := container.NewGridWrap(fyne.NewSize(400, 160), d.revList)
	d.revDrawer = NewSurfaceCard(container.NewVBox(
		revHeading,
		revScroll,
	))
	d.revDrawer.Hide()
}

// CanvasObject returns the root Fyne widget for layout embedding.
func (d *DetailView) CanvasObject() fyne.CanvasObject {
	return d.root.CanvasObject()
}

// SetVaultSummary updates the subtle vault summary shown on the branded empty state.
func (d *DetailView) SetVaultSummary(secretCount, mountCount int) {
	if secretCount <= 0 && mountCount <= 0 {
		d.vaultSummaryLbl.SetText("")
		d.vaultSummaryLbl.Hide()

		return
	}

	if mountCount <= 1 {
		d.vaultSummaryLbl.SetText(fmt.Sprintf("%d secrets in vault", secretCount))
	} else {
		d.vaultSummaryLbl.SetText(fmt.Sprintf("%d secrets across %d mounts", secretCount, mountCount))
	}

	d.vaultSummaryLbl.Show()
}

// ShowLoading wipes any prior decrypted content and shows a loading indicator
// while an asynchronous secret load runs off the UI thread.
func (d *DetailView) ShowLoading(path string) {
	d.Wipe()
	d.loadingLabel.SetText("Decrypting " + sanitize.Truncated(path, 48) + "...")
	d.root.SetActive(d.loadingState)
}

// RenderLoaded displays a secret and pre-fetched OTP result loaded off the UI
// thread without invoking any synchronous StoreClient calls. Must run on UI thread.
func (d *DetailView) RenderLoaded(
	sec *controller.SecretView,
	policy controller.EffectivePolicy,
	otp *controller.OTPCode,
	otpErr error,
) {
	if sec == nil {
		d.Wipe()

		return
	}

	d.applySecretUI(sec, policy)
	clipTimeout := time.Duration(policy.ClipTimeoutSec) * time.Second
	d.totpView.ShowLoaded(sec.Path, sec.HasOTP, otp, otpErr, clipTimeout)
	d.root.SetActive(d.detailScroll)
	d.detailScroll.ScrollToTop()
}

// SelectSecret loads and renders the secret at path (and optional revision)
// through VaultController, immediately wiping any prior decrypted widgets.
func (d *DetailView) SelectSecret(ctx context.Context, path, revision string) error {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	d.Wipe()

	if d.vault == nil {
		return nil
	}

	sec, policy, err := d.vault.Select(ctx, path, revision)
	if err != nil {
		d.notifyStatus("Failed to open secret: " + sanitize.Untrusted(err.Error()))

		return err
	}

	d.renderSecret(ctx, sec, policy)

	return nil
}

// StopBackground stops any active background ticker (such as the TOTP 1s ticker)
// and cancels any in-flight async revision load. Safe to call from any goroutine.
func (d *DetailView) StopBackground() {
	d.cancelBackgroundOp()
	if d.totpView != nil {
		d.totpView.Stop()
	}
}

// WaitPending waits for any asynchronous detail view operation to finish.
func (d *DetailView) WaitPending() {
	d.bgWG.Wait()
}

func (d *DetailView) cancelBackgroundOp() {
	d.bgMu.Lock()
	d.bgGen++
	cancel := d.bgCancel
	d.bgCancel = nil
	d.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
}

// Wipe immediately stops the TOTP ticker, wipes the decrypted SecretView,
// dismisses any open dialog, and overwrites all Fyne text widget buffers to "".
// Must be called on the Fyne UI thread.
func (d *DetailView) Wipe() {
	d.cancelBackgroundOp()

	if d.totpView != nil {
		d.totpView.Wipe()
	}

	if d.activeDialog != nil {
		d.activeDialog.Hide()
		d.activeDialog = nil
	}

	if d.activeSecret != nil {
		d.activeSecret.Wipe()
		d.activeSecret = nil
	}

	d.activePolicy = controller.EffectivePolicy{}
	d.revisions = nil
	d.revDrawerOpen = false

	d.titleLabel.SetText("")
	d.mountBadge.SetText("")
	d.mountPill.Set("", PillAccent)
	d.mountPill.Hide()
	d.readOnlyPill.Hide()
	d.safeContentPill.Hide()
	d.revBannerLabel.SetText("")
	d.revBanner.Hide()
	d.refLabel.SetText("")
	d.refBanner.Hide()
	d.passwordLabel.SetText("")
	d.revealPwBtn.SetText("Reveal")
	d.revealPwBtn.Disable()
	d.copyPwBtn.Disable()
	d.editBtn.Disable()
	d.renameBtn.Disable()
	d.deleteBtn.Disable()
	d.revisionsBtn.Disable()

	d.kvBox.RemoveAll()
	clear(d.kvValueObjects)
	clear(d.kvRevealButtons)
	clear(d.kvCopyButtons)

	d.binaryInfoLabel.SetText("")
	d.downloadBinBtn.Disable()
	d.binaryCard.Hide()

	d.notesText.Clear()
	d.copyNotesBtn.Disable()
	d.notesSection.Hide()

	d.revList.UnselectAll()
	d.revList.Refresh()
	d.revDrawer.Hide()

	d.root.SetActive(d.emptyState)
}

// Test inspection helpers.

// TitleText returns the sanitized rendered secret title.
func (d *DetailView) TitleText() string { return d.titleLabel.Text }

// PasswordText returns the currently rendered password label text.
func (d *DetailView) PasswordText() string { return d.passwordLabel.Text }

// NotesText returns the currently rendered notes text.
func (d *DetailView) NotesText() string { return d.notesText.Text }

// NotesWidget returns the read-only selectable notes widget.
func (d *DetailView) NotesWidget() *SelectableText { return d.notesText }

// CopyNotesButton returns the notes copy button.
func (d *DetailView) CopyNotesButton() *widget.Button { return d.copyNotesBtn }

// RevealPasswordButton returns the password reveal toggle button.
func (d *DetailView) RevealPasswordButton() *widget.Button { return d.revealPwBtn }

// CopyPasswordButton returns the password copy button.
func (d *DetailView) CopyPasswordButton() *widget.Button { return d.copyPwBtn }

// EditButton returns the Edit action button.
func (d *DetailView) EditButton() *widget.Button { return d.editBtn }

// RenameButton returns the Rename action button.
func (d *DetailView) RenameButton() *widget.Button { return d.renameBtn }

// DeleteButton returns the Delete action button.
func (d *DetailView) DeleteButton() *widget.Button { return d.deleteBtn }

// RevisionsButton returns the Revisions drawer toggle button.
func (d *DetailView) RevisionsButton() *widget.Button { return d.revisionsBtn }

// JumpRefButton returns the gopass:// reference jump button.
func (d *DetailView) JumpRefButton() *widget.Button { return d.refJumpBtn }

// DownloadBinaryButton returns the binary attachment download button.
func (d *DetailView) DownloadBinaryButton() *widget.Button { return d.downloadBinBtn }

// TOTP returns the embedded TOTPView.
func (d *DetailView) TOTP() *TOTPView { return d.totpView }

// KVValueWidget returns the rendered CanvasObject (Hyperlink or Label) for key.
func (d *DetailView) KVValueWidget(key string) fyne.CanvasObject {
	return d.kvValueObjects[strings.ToLower(strings.TrimSpace(key))]
}

// KVRevealButton returns the reveal toggle button for a masked KV key, if present.
func (d *DetailView) KVRevealButton(key string) *widget.Button {
	return d.kvRevealButtons[strings.ToLower(strings.TrimSpace(key))]
}

// KVCopyButton returns the copy button for a KV key, if present.
func (d *DetailView) KVCopyButton(key string) *widget.Button {
	return d.kvCopyButtons[strings.ToLower(strings.TrimSpace(key))]
}

// RevisionDrawerVisible reports whether the revision history drawer is currently open.
func (d *DetailView) RevisionDrawerVisible() bool { return d.revDrawer.Visible() }

// Revisions returns a snapshot of the loaded revision list.
func (d *DetailView) Revisions() []controller.RevisionInfo {
	return slices.Clone(d.revisions)
}

func (d *DetailView) renderSecret(ctx context.Context, sec *controller.SecretView, policy controller.EffectivePolicy) {
	d.applySecretUI(sec, policy)

	// Live TOTP view.
	clipTimeout := time.Duration(policy.ClipTimeoutSec) * time.Second
	d.totpView.ShowSecret(ctx, sec.Path, sec.HasOTP, clipTimeout)

	d.root.SetActive(d.detailScroll)
	d.detailScroll.ScrollToTop()
}

func (d *DetailView) applySecretUI(sec *controller.SecretView, policy controller.EffectivePolicy) {
	d.activeSecret = sec
	d.activePolicy = policy

	d.titleLabel.SetText(sanitize.Untrusted(sec.Path))

	mountName := sanitize.Untrusted(sec.Mount)
	if mountName == "" {
		mountName = controller.RootMountFilter
	}

	badge := "Mount: " + mountName
	d.mountPill.Set("Mount: "+mountName, PillAccent)
	d.mountPill.Show()

	if policy.ReadOnly {
		badge += "  [Read-Only]"
		d.readOnlyPill.Show()
	} else {
		d.readOnlyPill.Hide()
	}

	if policy.SafeContent {
		badge += "  [Safe Content]"
		d.safeContentPill.Show()
	} else {
		d.safeContentPill.Hide()
	}

	d.mountBadge.SetText(badge)

	// Strictly enforce monotonic core.readonly on mutation controls.
	if policy.ReadOnly {
		d.editBtn.Disable()
		d.renameBtn.Disable()
		d.deleteBtn.Disable()
	} else {
		d.editBtn.Enable()
		d.renameBtn.Enable()
		d.deleteBtn.Enable()
	}

	d.revisionsBtn.Enable()

	// Historical revision banner.
	if sec.Revision != "" && sec.Revision != "latest" {
		d.revBannerLabel.SetText("Viewing revision: " + sanitize.Truncated(sec.Revision, 16))
		d.revBanner.Show()
	} else {
		d.revBannerLabel.SetText("")
		d.revBanner.Hide()
	}

	// gopass:// reference banner.
	if target, isRef := controller.SecretRefTarget(sec); isRef {
		d.refLabel.SetText("Reference -> " + sanitize.Untrusted(target))
		d.refBanner.Show()
	} else {
		d.refLabel.SetText("")
		d.refBanner.Hide()
	}

	// Password rendering (masked by default; honors show.safecontent & VaultController reveal state).
	d.renderPassword()

	// Structured KV table.
	d.renderKVTable()

	// Binary attachment section.
	if sec.IsBinary {
		decoded, suggested := DecodeBinaryPayload(sec)
		size := len(decoded)
		clear(decoded)

		mime := sanitize.Untrusted(sec.MimeType)
		if mime == "" {
			mime = "application/octet-stream"
		}

		d.binaryInfoLabel.SetText(fmt.Sprintf("%s (%s, %d bytes)", sanitize.Untrusted(suggested), mime, size))
		d.downloadBinBtn.Enable()
		d.binaryCard.Show()
	} else {
		d.binaryInfoLabel.SetText("")
		d.downloadBinBtn.Disable()
		d.binaryCard.Hide()
	}

	// Multi-line Notes section (read-only selectable text; copies route via ClipboardController).
	if sec.Body != "" && !sec.IsBinary {
		d.notesText.SetContent(sanitize.UntrustedText(sec.Body))
		d.copyNotesBtn.Enable()
		d.notesSection.Show()
	} else {
		d.notesText.Clear()
		d.copyNotesBtn.Disable()
		d.notesSection.Hide()
	}
}

func (d *DetailView) renderPassword() {
	if d.activeSecret == nil || d.activeSecret.Password == "" {
		d.passwordLabel.SetText("(empty)")
		d.revealPwBtn.SetText("Reveal")
		d.revealPwBtn.Disable()
		d.copyPwBtn.Disable()

		return
	}

	d.revealPwBtn.Enable()
	d.copyPwBtn.Enable()

	if d.vault == nil || d.vault.IsPasswordMasked() {
		d.passwordLabel.SetText(maskedBulletDisplay)
		d.revealPwBtn.SetText("Reveal")

		return
	}

	d.passwordLabel.SetText(sanitize.Untrusted(d.activeSecret.Password))
	d.revealPwBtn.SetText("Hide")
}

func (d *DetailView) renderKVTable() {
	d.kvBox.RemoveAll()
	clear(d.kvValueObjects)
	clear(d.kvRevealButtons)
	clear(d.kvCopyButtons)

	if d.activeSecret == nil || len(d.activeSecret.Keys) == 0 {
		d.kvBox.Add(widget.NewLabel("No metadata fields."))

		return
	}

	for idx, kv := range d.activeSecret.Keys {
		if idx > 0 {
			d.kvBox.Add(widget.NewSeparator())
		}

		rawKey := kv.Key
		normKey := strings.ToLower(strings.TrimSpace(rawKey))
		displayKey := sanitize.Untrusted(rawKey)
		joinedVal := strings.Join(kv.Values, ", ")

		keyLabel := widget.NewLabelWithStyle(displayKey, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
		masked := d.vault != nil && d.vault.IsKeyMasked(rawKey)

		var valObj fyne.CanvasObject
		if masked {
			valObj = widget.NewLabelWithStyle(maskedValueDots, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
		} else if safeURL, ok := sanitize.SafeHTTPURL(joinedVal); ok {
			valObj = widget.NewHyperlink(sanitize.Untrusted(joinedVal), safeURL)
		} else {
			lbl := widget.NewLabel(sanitize.Untrusted(joinedVal))
			lbl.Wrapping = fyne.TextWrapBreak
			valObj = lbl
		}

		d.kvValueObjects[normKey] = valObj

		actions := container.NewHBox()
		if d.isKeyProtectable(rawKey) {
			btnText := "Hide"
			if masked {
				btnText = "Reveal"
			}

			keyCopy := rawKey
			revealBtn := widget.NewButton(btnText, func() {
				if d.autoLock != nil {
					d.autoLock.Touch()
				}

				if d.vault != nil {
					d.vault.ToggleKeyReveal(keyCopy)
					d.renderKVTable()
				}
			})
			d.kvRevealButtons[normKey] = revealBtn
			actions.Add(revealBtn)
		}

		keyCopy := rawKey
		valCopy := joinedVal
		copyBtn := widget.NewButtonWithIcon("Copy", theme.ContentCopyIcon(), func() {
			d.copyField(keyCopy, valCopy)
		})
		d.kvCopyButtons[normKey] = copyBtn
		actions.Add(copyBtn)

		row := container.NewBorder(nil, nil, keyLabel, actions, valObj)
		d.kvBox.Add(row)
	}
}

func (d *DetailView) isKeyProtectable(key string) bool {
	if d.vault == nil || d.activeSecret == nil {
		return false
	}

	if d.vault.IsKeyMasked(key) {
		return true
	}

	// If currently revealed, check if policy/safecontent would mask it by default.
	norm := strings.ToLower(strings.TrimSpace(key))
	if d.activePolicy.IsKeyHidden(norm) {
		return true
	}

	if d.activePolicy.SafeContent {
		switch norm {
		case "hotp", "otpauth", "passkey", "password", "totp":
			return true
		}

		for _, kv := range d.activeSecret.Keys {
			if !strings.EqualFold(kv.Key, "unsafe-keys") {
				continue
			}

			for _, v := range kv.Values {
				for item := range strings.SplitSeq(v, ",") {
					if strings.EqualFold(strings.TrimSpace(item), norm) {
						return true
					}
				}
			}
		}
	}

	return false
}

func (d *DetailView) handleTogglePasswordReveal() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.vault == nil || d.activeSecret == nil {
		return
	}

	d.vault.TogglePasswordReveal()
	d.renderPassword()
}

func (d *DetailView) handleCopyPassword() {
	if d.activeSecret == nil || d.activeSecret.Password == "" {
		return
	}

	d.copyField("password", d.activeSecret.Password)
}

func (d *DetailView) handleCopyNotes() {
	if d.activeSecret == nil || d.activeSecret.Body == "" || d.activeSecret.IsBinary {
		return
	}

	if selected := d.notesText.SelectedText(); selected != "" {
		d.copyField("notes", selected)

		return
	}

	d.copyField("notes", d.activeSecret.Body)
}

func (d *DetailView) copyField(fieldLabel, value string) {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.clip == nil || d.activeSecret == nil {
		return
	}

	buf := []byte(value)
	defer clear(buf)

	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
	defer cancel()

	timeout := time.Duration(d.activePolicy.ClipTimeoutSec) * time.Second
	if err := d.clip.Copy(ctx, d.activeSecret.Path, fieldLabel, buf, timeout); err != nil {
		d.notifyStatus("Clipboard copy failed: " + sanitize.Untrusted(err.Error()))
	}
}

func (d *DetailView) handleJumpRef() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil {
		return
	}

	target, ok := controller.SecretRefTarget(d.activeSecret)
	if !ok {
		return
	}

	if d.OnNavigate != nil {
		d.OnNavigate(target)

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
	defer cancel()

	_ = d.SelectSecret(ctx, target, "")
}

func (d *DetailView) handleEdit() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil || d.activePolicy.ReadOnly {
		return
	}

	if d.OnEdit != nil {
		d.OnEdit(d.activeSecret.Path)

		return
	}

	d.notifyStatus("Edit action not configured.")
}

func (d *DetailView) handleRename() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil || d.activePolicy.ReadOnly {
		return
	}

	if d.OnRename != nil {
		d.OnRename(d.activeSecret.Path)

		return
	}

	d.notifyStatus("Rename action not configured.")
}

func (d *DetailView) handleDelete() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil || d.activePolicy.ReadOnly {
		return
	}

	if d.OnDelete != nil {
		d.OnDelete(d.activeSecret.Path)

		return
	}

	d.notifyStatus("Delete action not configured.")
}

func (d *DetailView) handleToggleRevisions() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil || d.store == nil {
		return
	}

	if d.revDrawerOpen {
		d.revDrawerOpen = false
		d.revDrawer.Hide()

		return
	}

	path := d.activeSecret.Path
	if !d.AsyncOps {
		ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
		defer cancel()

		revs, err := d.store.ListRevisions(ctx, path)
		if err != nil {
			d.notifyStatus("Failed to load revisions: " + sanitize.Untrusted(err.Error()))

			return
		}

		d.revisions = revs
		d.revDrawerOpen = true
		d.revList.UnselectAll()
		d.revList.Refresh()
		d.revDrawer.Show()

		return
	}

	d.cancelBackgroundOp()
	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)

	d.bgMu.Lock()
	d.bgGen++
	gen := d.bgGen
	d.bgCancel = cancel
	d.bgMu.Unlock()

	d.revisionsBtn.Disable()
	d.bgWG.Add(1)
	go func() {
		defer d.bgWG.Done()
		defer cancel()

		revs, err := d.store.ListRevisions(ctx, path)
		fyne.Do(func() {
			d.bgMu.Lock()
			stale := d.bgGen != gen
			if !stale {
				d.bgCancel = nil
			}
			d.bgMu.Unlock()
			if stale {
				return
			}

			d.revisionsBtn.Enable()
			if err != nil {
				d.notifyStatus("Failed to load revisions: " + sanitize.Untrusted(err.Error()))

				return
			}

			d.revisions = revs
			d.revDrawerOpen = true
			d.revList.UnselectAll()
			d.revList.Refresh()
			d.revDrawer.Show()
		})
	}()
}

func (d *DetailView) updateRevisionItem(id widget.ListItemID, obj fyne.CanvasObject) {
	lbl, ok := obj.(*widget.Label)
	if !ok || id < 0 || id >= len(d.revisions) {
		return
	}

	r := d.revisions[id]
	shortHash := sanitize.Truncated(r.Hash, 10)
	author := sanitize.Untrusted(r.Author)
	subject := sanitize.Truncated(r.Subject, 60)
	dateStr := r.Date.UTC().Format("2006-01-02 15:04")

	lbl.SetText(fmt.Sprintf("%s | %s | %s | %s", shortHash, dateStr, author, subject))
}

func (d *DetailView) handleRevisionSelected(id widget.ListItemID) {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil || id < 0 || id >= len(d.revisions) {
		return
	}

	path := d.activeSecret.Path
	revHash := d.revisions[id].Hash
	d.loadSecretWithMode(path, revHash)
}

func (d *DetailView) handleReturnToLatest() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil {
		return
	}

	path := d.activeSecret.Path
	d.loadSecretWithMode(path, "")
}

func (d *DetailView) loadSecretWithMode(path, revision string) {
	if !d.AsyncOps {
		ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
		defer cancel()

		_ = d.SelectSecret(ctx, path, revision)

		return
	}

	d.ShowLoading(path)
	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)

	d.bgMu.Lock()
	d.bgGen++
	gen := d.bgGen
	d.bgCancel = cancel
	d.bgMu.Unlock()

	d.bgWG.Add(1)
	go func() {
		defer d.bgWG.Done()
		defer cancel()

		sec, pol, err := d.vault.Select(ctx, path, revision)
		var otp *controller.OTPCode
		var otpErr error
		if err == nil && sec != nil && sec.HasOTP && d.store != nil {
			otp, otpErr = d.store.OTPCode(ctx, sec.Path)
		}

		fyne.Do(func() {
			d.bgMu.Lock()
			stale := d.bgGen != gen
			if !stale {
				d.bgCancel = nil
			}
			d.bgMu.Unlock()
			if stale {
				if sec != nil {
					sec.Wipe()
				}

				if otp != nil {
					otp.Wipe()
				}

				return
			}

			if err != nil {
				d.Wipe()
				d.notifyStatus("Failed to open secret: " + sanitize.Untrusted(err.Error()))

				return
			}

			d.RenderLoaded(sec, pol, otp, otpErr)
		})
	}()
}

func (d *DetailView) handleDownloadBinary() {
	if d.autoLock != nil {
		d.autoLock.Touch()
	}

	if d.activeSecret == nil || !d.activeSecret.IsBinary {
		return
	}

	decoded, suggested := DecodeBinaryPayload(d.activeSecret)
	if d.window == nil {
		defer clear(decoded)

		if d.SaveBinaryFunc != nil {
			if err := d.SaveBinaryFunc(suggested, decoded); err != nil {
				d.notifyStatus("Binary save failed: " + sanitize.Untrusted(err.Error()))
			}
		}

		return
	}

	msg := fmt.Sprintf(
		"Saving %q writes unencrypted binary data to disk with 0600 permissions.\n\nDo you want to continue?",
		sanitize.Untrusted(suggested),
	)

	confirm := dialog.NewConfirm("Write Unencrypted Binary (0600)?", msg, func(confirmed bool) {
		defer clear(decoded)
		d.activeDialog = nil

		if !confirmed {
			return
		}

		if d.SaveBinaryFunc != nil {
			if err := d.SaveBinaryFunc(suggested, decoded); err != nil {
				d.notifyStatus("Binary save failed: " + sanitize.Untrusted(err.Error()))
			} else {
				d.notifyStatus("Saved binary attachment (0600): " + sanitize.Untrusted(suggested))
			}

			return
		}

		payloadCopy := slices.Clone(decoded)
		saveDlg := dialog.NewFileSave(func(uc fyne.URIWriteCloser, err error) {
			defer clear(payloadCopy)
			d.activeDialog = nil

			if err != nil {
				d.notifyStatus("Binary save error: " + sanitize.Untrusted(err.Error()))

				return
			}

			if uc == nil {
				return
			}

			destPath := uc.URI().Path()
			_ = uc.Close()

			if destPath != "" {
				if writeErr := WriteBinaryFile(destPath, payloadCopy); writeErr != nil {
					d.notifyStatus("Binary save failed: " + sanitize.Untrusted(writeErr.Error()))

					return
				}

				d.notifyStatus("Saved binary attachment (0600): " + sanitize.Untrusted(filepath.Base(destPath)))
			}
		}, d.window)
		saveDlg.SetFileName(sanitize.Untrusted(suggested))
		d.activeDialog = saveDlg
		saveDlg.Show()
	}, d.window)

	d.activeDialog = confirm
	confirm.Show()
}

func (d *DetailView) notifyStatus(msg string) {
	if d.OnStatus != nil {
		d.OnStatus(msg)
	}
}

// DecodeBinaryPayload extracts the binary attachment bytes and a sanitized
// suggested filename from sec. Callers MUST clear the returned slice after use.
func DecodeBinaryPayload(sec *controller.SecretView) ([]byte, string) {
	if sec == nil {
		return nil, "attachment.bin"
	}

	isBase64 := false
	suggested := ""

	for _, kv := range sec.Keys {
		switch strings.ToLower(strings.TrimSpace(kv.Key)) {
		case "content-transfer-encoding":
			for _, v := range kv.Values {
				if strings.EqualFold(strings.TrimSpace(v), "base64") {
					isBase64 = true
				}
			}
		case "content-disposition":
			for _, v := range kv.Values {
				if fn := extractFilenameFromDisposition(v); fn != "" {
					suggested = fn
				}
			}
		}
	}

	if suggested == "" {
		base := sanitize.Untrusted(filepath.Base(sec.Path))
		if base == "" || base == "." || base == "/" {
			base = "attachment"
		}

		suggested = base + ".bin"
	}

	if isBase64 && strings.TrimSpace(sec.Body) != "" {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sec.Body)); err == nil {
			return decoded, suggested
		}
	}

	return slices.Clone(sec.Raw), suggested
}

// WriteBinaryFile writes data to destPath with strict 0o600 permissions.
func WriteBinaryFile(destPath string, data []byte) error {
	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open binary destination: %w", err)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()

		return fmt.Errorf("write binary destination: %w", err)
	}

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()

		return fmt.Errorf("chmod 0600: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close binary destination: %w", err)
	}

	return nil
}

func extractFilenameFromDisposition(val string) string {
	lower := strings.ToLower(val)
	idx := strings.Index(lower, "filename=")
	if idx < 0 {
		return ""
	}

	raw := strings.TrimSpace(val[idx+len("filename="):])
	if semi := strings.IndexByte(raw, ';'); semi >= 0 {
		raw = raw[:semi]
	}

	raw = strings.Trim(strings.TrimSpace(raw), `"'`)
	clean := sanitize.Untrusted(raw)
	clean = filepath.Base(strings.ReplaceAll(clean, `\`, "/"))
	if clean == "" || clean == "." || clean == ".." || clean == "/" {
		return ""
	}

	return clean
}

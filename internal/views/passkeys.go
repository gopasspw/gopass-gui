package views

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/secrets/secparse"
	"github.com/gopasspw/gopass/pkg/passkey"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	passkeysOpTimeout   = 20 * time.Second
	passkeysSplitOffset = 0.48
	maxCXFImportBytes   = 32 << 20 // 32 MiB cap matching pkg/passkey.
)

// passkeyStoreAdapter adapts controller.StoreClient to passkey.SecretStore so
// CXF import/export uses github.com/gopasspw/gopass/pkg/passkey directly.
type passkeyStoreAdapter struct {
	store controller.StoreClient
}

func (a passkeyStoreAdapter) List(ctx context.Context) ([]string, error) {
	return a.store.List(ctx)
}

func (a passkeyStoreAdapter) Get(ctx context.Context, name, _ string) (gopass.Secret, error) {
	raw, err := a.store.RawGet(ctx, name)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	sec, parseErr := secparse.Parse(raw)
	if parseErr != nil {
		return nil, parseErr
	}

	return sec, nil
}

func (a passkeyStoreAdapter) Set(ctx context.Context, name string, sec gopass.Byter) error {
	raw := slices.Clone(sec.Bytes())
	defer clear(raw)

	return a.store.Set(ctx, name, raw)
}

// PasskeysView browses stored WebAuthn/FIDO2 passkeys (sanitized RP-ID,
// username, credential ID, creation time) and performs FIDO Credential Exchange
// Format (CXF) import/export via github.com/gopasspw/gopass/pkg/passkey.
// Write/import controls are gated strictly on core.readonly, destructive/secret
// transfers require fail-closed confirmation, and all sensitive CXF/private-key
// buffers are zeroed immediately on completion, close, or vault lock.
type PasskeysView struct {
	store    controller.StoreClient
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnSelectSecret    func(secretPath string)
	OnPasskeysChanged func()
	OnStatus          func(msg string)
	OnClose           func()
	ConfirmImportFunc func(count int, onResult func(confirmed bool))
	ConfirmExportFunc func(count int, onResult func(confirmed bool))
	PickImportFunc    func(onData func(data []byte, err error))
	SaveExportFunc    func(suggestedName string, data []byte) error

	root         *fyne.Container
	countLabel   *widget.Label
	refreshBtn   *widget.Button
	importBtn    *widget.Button
	exportBtn    *widget.Button
	closeBtn     *widget.Button
	roBanner     *widget.Label
	errorBanner  *widget.Label
	filterEntry  *widget.Entry
	listWidget   *widget.List
	emptyState   *fyne.Container
	detailPane   *fyne.Container
	rpIDLabel    *widget.Label
	userLabel    *widget.Label
	credIDLabel  *widget.Label
	createdLabel *widget.Label
	pathLabel    *widget.Label
	openBtn      *widget.Button

	policy       controller.EffectivePolicy
	allPasskeys  []controller.PasskeyInfo
	filtered     []controller.PasskeyInfo
	selectedIdx  int
	hasSelection bool

	bufMu              sync.Mutex
	pendingImportBytes []byte
	pendingImportCreds []*passkey.Credential
	pendingExportBytes []byte
	activeConfirm      *modals.ConfirmModal
	activeDialog       dialog.Dialog
}

// NewPasskeysView constructs a PasskeysView bound to store, autoLock, and window.
func NewPasskeysView(
	store controller.StoreClient,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *PasskeysView {
	p := &PasskeysView{
		store:       store,
		autoLock:    autoLock,
		window:      window,
		selectedIdx: -1,
	}

	titleLbl := widget.NewLabelWithStyle("Passkeys", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.countLabel = widget.NewLabel("0 passkeys")
	p.refreshBtn = widget.NewButtonWithIcon("Refresh", theme.ViewRefreshIcon(), p.handleRefreshClicked)
	p.importBtn = widget.NewButtonWithIcon("Import CXF", theme.UploadIcon(), p.handleImportClicked)
	p.exportBtn = widget.NewButtonWithIcon("Export CXF", theme.DownloadIcon(), p.handleExportClicked)
	p.closeBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), func() {
		p.touchAutoLock()
		p.zeroSensitiveBuffers()
		if p.OnClose != nil {
			p.OnClose()
		}
	})

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		container.NewHBox(titleLbl, p.countLabel),
		container.NewHBox(p.importBtn, p.exportBtn, p.refreshBtn, p.closeBtn),
	)

	p.roBanner = widget.NewLabel("")
	p.roBanner.Wrapping = fyne.TextWrapWord
	p.roBanner.Hide()

	p.errorBanner = widget.NewLabel("")
	p.errorBanner.Wrapping = fyne.TextWrapWord
	p.errorBanner.Hide()

	p.filterEntry = widget.NewEntry()
	p.filterEntry.SetPlaceHolder("Filter by RP-ID, username, or secret path...")
	p.filterEntry.OnChanged = func(_ string) {
		p.touchAutoLock()
		p.applyFilter()
	}

	p.listWidget = widget.NewList(
		func() int { return len(p.filtered) },
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("placeholder")
			lbl.Truncation = fyne.TextTruncateEllipsis

			return lbl
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			lbl, ok := obj.(*widget.Label)
			if !ok || id < 0 || id >= len(p.filtered) {
				return
			}

			lbl.SetText(formatPasskeyRow(p.filtered[id]))
		},
	)
	p.listWidget.OnSelected = func(id widget.ListItemID) {
		p.touchAutoLock()
		p.SelectPasskey(id)
	}

	p.emptyState = container.NewCenter(widget.NewLabel("No passkey selected."))

	p.rpIDLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.rpIDLabel.Wrapping = fyne.TextWrapBreak
	p.userLabel = widget.NewLabel("")
	p.userLabel.Wrapping = fyne.TextWrapBreak
	p.credIDLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	p.credIDLabel.Wrapping = fyne.TextWrapBreak
	p.createdLabel = widget.NewLabel("")
	p.pathLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	p.pathLabel.Wrapping = fyne.TextWrapBreak

	p.openBtn = widget.NewButtonWithIcon("Open Secret", theme.DocumentIcon(), p.handleOpenSecret)
	p.openBtn.Disable()

	p.detailPane = container.NewVBox(
		widget.NewLabelWithStyle("Relying Party (RP-ID)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.rpIDLabel,
		widget.NewLabelWithStyle("Username", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.userLabel,
		widget.NewLabelWithStyle("Credential ID", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.credIDLabel,
		widget.NewLabelWithStyle("Created", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.createdLabel,
		widget.NewLabelWithStyle("Secret Path", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.pathLabel,
		widget.NewSeparator(),
		container.NewHBox(p.openBtn),
	)
	p.detailPane.Hide()

	leftPane := container.NewBorder(p.filterEntry, nil, nil, nil, p.listWidget)
	rightPane := container.NewVScroll(container.NewStack(p.emptyState, p.detailPane))
	split := container.NewHSplit(leftPane, rightPane)
	split.Offset = passkeysSplitOffset

	topBox := container.NewVBox(header, p.roBanner, p.errorBanner)
	p.root = container.NewPadded(container.NewBorder(topBox, nil, nil, nil, split))
	p.applyReadOnlyGating()

	return p
}

// CanvasObject returns the root Fyne widget for embedding inside MainWindow.
func (p *PasskeysView) CanvasObject() fyne.CanvasObject { return p.root }

// Refresh reloads passkey metadata and EffectivePolicy for the passkey prefix.
func (p *PasskeysView) Refresh(ctx context.Context) error {
	p.clearError()

	if p.store == nil {
		err := errors.New("store client not configured")
		p.setError(err.Error())

		return err
	}

	prefix := p.passkeyPrefix(ctx)
	pol, polErr := p.store.EffectivePolicy(ctx, prefix)
	if polErr != nil {
		pol = controller.EffectivePolicy{ReadOnly: true}
		p.setError("Failed to inspect store policy: " + polErr.Error())
	}

	p.policy = pol.Clone()
	p.applyReadOnlyGating()

	pks, err := p.store.ListPasskeys(ctx)
	if err != nil {
		p.setError("Some passkeys could not be loaded: " + err.Error())
	}

	p.allPasskeys = slices.Clone(pks)
	p.applyFilter()

	return err
}

// SelectPasskey displays sanitized metadata for filtered passkey index idx.
func (p *PasskeysView) SelectPasskey(idx int) {
	if idx < 0 || idx >= len(p.filtered) {
		p.clearSelection()

		return
	}

	pk := p.filtered[idx]
	p.selectedIdx = idx
	p.hasSelection = true

	p.rpIDLabel.SetText(sanitize.Untrusted(pk.RPID))

	user := sanitize.Untrusted(pk.UserName)
	if user == "" {
		user = "(unnamed account)"
	}

	p.userLabel.SetText(user)
	p.credIDLabel.SetText(sanitize.Untrusted(pk.CredID))
	p.createdLabel.SetText(formatPasskeyTime(pk.CreatedAt))
	p.pathLabel.SetText(sanitize.Untrusted(pk.SecretPath))

	if pk.SecretPath != "" {
		p.openBtn.Enable()
	} else {
		p.openBtn.Disable()
	}

	p.emptyState.Hide()
	p.detailPane.Show()
}

// ImportCXFBytes decodes a FIDO CXF document and writes its passkeys to the
// store after strictly enforcing EffectivePolicy.ReadOnly. All input bytes and
// parsed private key structures are zeroed before returning.
func (p *PasskeysView) ImportCXFBytes(ctx context.Context, raw []byte, overwrite bool) (int, error) {
	p.touchAutoLock()
	p.clearError()

	buf := slices.Clone(raw)
	defer clear(buf)

	if err := p.requireWritable(ctx); err != nil {
		p.setError(err.Error())

		return 0, err
	}

	creds, parseErr := passkey.ImportCXF(bytes.NewReader(buf))
	defer zeroPasskeyCredentials(creds)

	if len(creds) == 0 {
		if parseErr != nil {
			p.setError("Failed to import CXF: " + parseErr.Error())

			return 0, fmt.Errorf("import cxf: %w", parseErr)
		}

		err := errors.New("no passkeys found in CXF document")
		p.setError(err.Error())

		return 0, err
	}

	imported, storeErr := p.storeImportedCredentials(ctx, creds, overwrite)
	if storeErr != nil {
		p.setError("Failed to store imported passkeys: " + storeErr.Error())

		return imported, storeErr
	}

	_ = p.Refresh(ctx)
	p.notifyPasskeysChanged(fmt.Sprintf("Imported %d passkey(s) from CXF", imported))

	return imported, parseErr
}

// ImportCXFFile reads a regular CXF file (rejecting symlinks and oversized
// files) and imports its passkeys after enforcing core.readonly.
func (p *PasskeysView) ImportCXFFile(ctx context.Context, filePath string, overwrite bool) (int, error) {
	data, err := readBoundedRegularFile(filePath, maxCXFImportBytes)
	if err != nil {
		p.setError("Failed to read CXF file: " + err.Error())

		return 0, err
	}
	defer clear(data)

	return p.ImportCXFBytes(ctx, data, overwrite)
}

// ExportCXFBytes exports stored passkeys into a FIDO CXF document using
// github.com/gopasspw/gopass/pkg/passkey. Callers MUST clear the returned byte
// slice once written or discarded.
func (p *PasskeysView) ExportCXFBytes(ctx context.Context) ([]byte, int, int, error) {
	p.touchAutoLock()
	p.clearError()

	if p.store == nil {
		err := errors.New("store client not configured")
		p.setError(err.Error())

		return nil, 0, 0, err
	}

	entries, err := p.loadExportEntries(ctx)
	defer zeroPasskeyEntries(entries)

	if err != nil && len(entries) == 0 {
		p.setError("Failed to read passkeys for export: " + err.Error())

		return nil, 0, 0, err
	}

	if len(entries) == 0 {
		noErr := errors.New("no passkeys available to export")
		p.setError(noErr.Error())

		return nil, 0, 0, noErr
	}

	var buf bytes.Buffer
	defer clear(buf.Bytes())

	exported, skipped, exportErr := passkey.ExportCXF(&buf, entries)
	if exportErr != nil {
		p.setError("Failed to export CXF: " + exportErr.Error())

		return nil, 0, 0, fmt.Errorf("export cxf: %w", exportErr)
	}

	if len(exported) == 0 {
		noneErr := errors.New("no exportable passkeys (signature-counter passkeys are skipped by CXF)")
		p.setError(noneErr.Error())

		return nil, 0, len(skipped), noneErr
	}

	out := slices.Clone(buf.Bytes())

	return out, len(exported), len(skipped), nil
}

// ExportCXFFile exports stored passkeys to a newly created 0o600 file at
// destPath and zeroes all intermediate private-key buffers before returning.
func (p *PasskeysView) ExportCXFFile(ctx context.Context, destPath string) (int, int, error) {
	data, exported, skipped, err := p.ExportCXFBytes(ctx)
	if err != nil {
		return 0, skipped, err
	}
	defer clear(data)

	if err := writePrivateNewFile(destPath, data); err != nil {
		p.setError("Failed to save CXF file: " + err.Error())

		return 0, skipped, err
	}

	p.notifyStatus(fmt.Sprintf("Exported %d passkey(s) to %s (mode 0600)", exported, sanitize.Untrusted(destPath)))

	return exported, skipped, nil
}

// StageImportForConfirmation parses raw CXF bytes into a pending buffer and
// opens the explicit fail-closed confirmation modal before writing to store.
// Locking, canceling, or calling Wipe immediately zeroes all staged buffers.
func (p *PasskeysView) StageImportForConfirmation(ctx context.Context, raw []byte) error {
	p.touchAutoLock()
	p.clearError()
	p.dismissActiveDialogs()
	p.zeroSensitiveBuffers()

	if err := p.requireWritable(ctx); err != nil {
		p.setError(err.Error())

		return err
	}

	buf := slices.Clone(raw)
	creds, err := passkey.ImportCXF(bytes.NewReader(buf))
	if len(creds) == 0 {
		clear(buf)
		zeroPasskeyCredentials(creds)
		if err == nil {
			err = errors.New("no passkeys found in CXF document")
		}

		p.setError("Failed to parse CXF document: " + err.Error())

		return err
	}

	p.bufMu.Lock()
	p.pendingImportBytes = buf
	p.pendingImportCreds = creds
	p.bufMu.Unlock()

	count := len(creds)
	handleDecision := func(confirmed bool) {
		p.activeConfirm = nil
		if !confirmed {
			p.zeroSensitiveBuffers()
			p.notifyStatus("CXF passkey import canceled.")

			return
		}

		p.bufMu.Lock()
		stagedCreds := p.pendingImportCreds
		p.pendingImportCreds = nil
		clear(p.pendingImportBytes)
		p.pendingImportBytes = nil
		p.bufMu.Unlock()

		defer zeroPasskeyCredentials(stagedCreds)

		if len(stagedCreds) == 0 {
			return
		}

		writeCtx, cancel := context.WithTimeout(context.Background(), passkeysOpTimeout)
		defer cancel()

		if wErr := p.requireWritable(writeCtx); wErr != nil {
			p.setError(wErr.Error())

			return
		}

		imported, storeErr := p.storeImportedCredentials(writeCtx, stagedCreds, false)
		if storeErr != nil {
			p.setError("Failed to store imported passkeys: " + storeErr.Error())

			return
		}

		_ = p.Refresh(writeCtx)
		p.notifyPasskeysChanged(fmt.Sprintf("Imported %d passkey(s) from CXF", imported))
	}

	if p.ConfirmImportFunc != nil {
		p.ConfirmImportFunc(count, handleDecision)

		return nil
	}

	msg := fmt.Sprintf(
		"Import %d passkey credential(s) from the selected CXF file into your password store?",
		count,
	)
	confirm := modals.NewConfirmModal(p.window, modals.ConfirmOptions{
		Title:        "Import Passkeys (CXF)?",
		Message:      msg,
		ConfirmLabel: "Import",
		CancelLabel:  "Cancel",
		Destructive:  false,
	}, handleDecision)
	p.activeConfirm = confirm
	confirm.Show()

	return nil
}

// StageExportForConfirmation builds the CXF export in memory and presents an
// explicit fail-closed confirmation warning that CXF contains unencrypted
// private keys. Canceling, closing, or calling Wipe zeroes the buffer.
func (p *PasskeysView) StageExportForConfirmation(ctx context.Context) error {
	p.touchAutoLock()
	p.clearError()
	p.dismissActiveDialogs()
	p.zeroSensitiveBuffers()

	data, exported, skipped, err := p.ExportCXFBytes(ctx)
	if err != nil {
		return err
	}

	p.bufMu.Lock()
	p.pendingExportBytes = data
	p.bufMu.Unlock()

	handleDecision := func(confirmed bool) {
		p.activeConfirm = nil
		if !confirmed {
			p.zeroSensitiveBuffers()
			p.notifyStatus("CXF passkey export canceled.")

			return
		}

		p.deliverStagedExport(exported, skipped)
	}

	if p.ConfirmExportFunc != nil {
		p.ConfirmExportFunc(exported, handleDecision)

		return nil
	}

	msg := fmt.Sprintf(
		"Export %d passkey(s) as an UNENCRYPTED FIDO CXF document?\n\n"+
			"The exported file contains plaintext passkey private keys. Save it only to a trusted location (mode 0600) and delete it after transfer.",
		exported,
	)
	if skipped > 0 {
		msg += fmt.Sprintf("\n\n(%d passkey(s) with signature counters will be skipped.)", skipped)
	}

	confirm := modals.NewConfirmModal(p.window, modals.ConfirmOptions{
		Title:        "Export Unencrypted Passkeys (CXF)?",
		Message:      msg,
		ConfirmLabel: "Export CXF",
		CancelLabel:  "Cancel",
		Destructive:  true,
	}, handleDecision)
	p.activeConfirm = confirm
	confirm.Show()

	return nil
}

// StopBackground zeroes all staged CXF and private-key buffers safely from any
// goroutine (such as AutoLockController wipe hooks).
func (p *PasskeysView) StopBackground() {
	p.zeroSensitiveBuffers()
}

// Wipe dismisses active dialogs fail-closed, zeroes all staged CXF and private
// key buffers, and clears displayed passkey metadata and filter entries.
func (p *PasskeysView) Wipe() {
	p.dismissActiveDialogs()
	p.zeroSensitiveBuffers()

	p.allPasskeys = nil
	p.filtered = nil
	p.policy = controller.EffectivePolicy{ReadOnly: true}
	p.filterEntry.SetText("")
	p.countLabel.SetText("0 passkeys")
	p.roBanner.SetText("")
	p.roBanner.Hide()
	p.clearError()
	p.clearSelection()
	p.applyReadOnlyGating()
	p.listWidget.UnselectAll()
	p.listWidget.Refresh()
}

// Inspection accessors for headless Fyne tests.

// PasskeyCount returns the number of currently visible (filtered) passkeys.
func (p *PasskeysView) PasskeyCount() int { return len(p.filtered) }

// PasskeyDisplayText returns the sanitized list row text for index idx.
func (p *PasskeysView) PasskeyDisplayText(idx int) string {
	if idx < 0 || idx >= len(p.filtered) {
		return ""
	}

	return formatPasskeyRow(p.filtered[idx])
}

// SelectedDetailTexts returns sanitized RP-ID, username, credID, created, and path texts.
func (p *PasskeysView) SelectedDetailTexts() (string, string, string, string, string) {
	return p.rpIDLabel.Text, p.userLabel.Text, p.credIDLabel.Text, p.createdLabel.Text, p.pathLabel.Text
}

// FilterEntry returns the passkey filter input entry widget.
func (p *PasskeysView) FilterEntry() *widget.Entry { return p.filterEntry }

// ImportButton returns the CXF import button.
func (p *PasskeysView) ImportButton() *widget.Button { return p.importBtn }

// ExportButton returns the CXF export button.
func (p *PasskeysView) ExportButton() *widget.Button { return p.exportBtn }

// OpenSecretButton returns the jump-to-secret button.
func (p *PasskeysView) OpenSecretButton() *widget.Button { return p.openBtn }

// ErrorText returns the sanitized error banner text.
func (p *PasskeysView) ErrorText() string { return p.errorBanner.Text }

// ReadOnlyBannerText returns the read-only policy banner text.
func (p *PasskeysView) ReadOnlyBannerText() string { return p.roBanner.Text }

// IsReadOnly reports whether passkey writes/imports are blocked by core.readonly.
func (p *PasskeysView) IsReadOnly() bool { return p.policy.ReadOnly }

// HasPendingSensitiveBuffers reports whether any staged CXF/key buffers remain in RAM.
func (p *PasskeysView) HasPendingSensitiveBuffers() bool {
	p.bufMu.Lock()
	defer p.bufMu.Unlock()

	return len(p.pendingImportBytes) > 0 || len(p.pendingImportCreds) > 0 || len(p.pendingExportBytes) > 0
}

// ActiveConfirmModal returns the currently open confirmation modal, if any.
func (p *PasskeysView) ActiveConfirmModal() *modals.ConfirmModal { return p.activeConfirm }

func (p *PasskeysView) handleRefreshClicked() {
	p.touchAutoLock()

	ctx, cancel := context.WithTimeout(context.Background(), passkeysOpTimeout)
	defer cancel()

	_ = p.Refresh(ctx)
}

func (p *PasskeysView) handleOpenSecret() {
	if !p.hasSelection || p.selectedIdx < 0 || p.selectedIdx >= len(p.filtered) {
		return
	}

	p.touchAutoLock()
	if p.OnSelectSecret != nil {
		p.OnSelectSecret(p.filtered[p.selectedIdx].SecretPath)
	}
}

func (p *PasskeysView) handleImportClicked() {
	if p.policy.ReadOnly {
		return
	}

	p.touchAutoLock()

	onLoaded := func(data []byte, err error) {
		defer clear(data)

		if err != nil {
			p.setError("Failed to read CXF file: " + err.Error())

			return
		}

		if len(data) == 0 {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), passkeysOpTimeout)
		defer cancel()

		_ = p.StageImportForConfirmation(ctx, data)
	}

	if p.PickImportFunc != nil {
		p.PickImportFunc(onLoaded)

		return
	}

	if p.window == nil || p.window.Canvas() == nil {
		return
	}

	dlg := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		p.activeDialog = nil
		if err != nil {
			onLoaded(nil, err)

			return
		}

		if r == nil {
			return
		}

		defer func() { _ = r.Close() }()

		data, readErr := io.ReadAll(io.LimitReader(r, maxCXFImportBytes+1))
		if readErr != nil {
			clear(data)
			onLoaded(nil, readErr)

			return
		}

		if len(data) > maxCXFImportBytes {
			clear(data)
			onLoaded(nil, fmt.Errorf("CXF file exceeds maximum size of %d bytes", maxCXFImportBytes))

			return
		}

		onLoaded(data, nil)
	}, p.window)
	p.activeDialog = dlg
	dlg.Show()
}

func (p *PasskeysView) handleExportClicked() {
	p.touchAutoLock()

	ctx, cancel := context.WithTimeout(context.Background(), passkeysOpTimeout)
	defer cancel()

	_ = p.StageExportForConfirmation(ctx)
}

func (p *PasskeysView) deliverStagedExport(exported, skipped int) {
	p.bufMu.Lock()
	data := p.pendingExportBytes
	p.pendingExportBytes = nil
	p.bufMu.Unlock()

	if len(data) == 0 {
		return
	}

	suggested := "gopass-passkeys.cxf.json"

	if p.SaveExportFunc != nil {
		defer clear(data)

		if err := p.SaveExportFunc(suggested, data); err != nil {
			p.setError("Failed to save CXF export: " + err.Error())

			return
		}

		p.notifyStatus(formatExportSuccess(exported, skipped))

		return
	}

	if p.window == nil || p.window.Canvas() == nil {
		clear(data)

		return
	}

	// Keep data tracked under bufMu so Wipe() during save dialog zeroes it.
	p.bufMu.Lock()
	p.pendingExportBytes = data
	p.bufMu.Unlock()

	dlg := dialog.NewFileSave(func(w fyne.URIWriteCloser, err error) {
		p.activeDialog = nil

		p.bufMu.Lock()
		payload := p.pendingExportBytes
		p.pendingExportBytes = nil
		p.bufMu.Unlock()
		defer clear(payload)

		if err != nil {
			p.setError("Failed to open export destination: " + err.Error())

			return
		}

		if w == nil {
			p.notifyStatus("CXF passkey export canceled.")

			return
		}

		destPath := ""
		if u := w.URI(); u != nil {
			destPath = u.Path()
		}

		_ = w.Close()

		if destPath == "" {
			p.setError("Export destination path is unavailable.")

			return
		}

		if writeErr := WriteBinaryFile(destPath, payload); writeErr != nil {
			p.setError("Failed to save CXF export: " + writeErr.Error())

			return
		}

		p.notifyStatus(formatExportSuccess(exported, skipped))
	}, p.window)
	dlg.SetFileName(suggested)
	p.activeDialog = dlg
	dlg.Show()
}

func (p *PasskeysView) loadExportEntries(ctx context.Context) ([]passkey.Entry, error) {
	ps := passkey.NewStore(ctx, passkeyStoreAdapter{store: p.store})

	var errs []error
	entries, err := ps.List(ctx, "")
	if err != nil {
		errs = append(errs, err)
	}

	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if e.Credential == nil {
			continue
		}

		seen[e.Name+"\x00"+passkey.Base64URL(e.Credential.ID).String()] = struct{}{}
	}

	// Also inspect paths reported by StoreClient.ListPasskeys (e.g. submounts).
	if infos, listErr := p.store.ListPasskeys(ctx); listErr == nil {
		loadedPaths := make(map[string]bool)
		for _, info := range infos {
			if info.SecretPath == "" || loadedPaths[info.SecretPath] {
				continue
			}

			loadedPaths[info.SecretPath] = true
			loaded, loadErr := ps.Load(ctx, info.SecretPath)
			if loadErr != nil {
				errs = append(errs, loadErr)
			}

			for _, e := range loaded {
				if e.Credential == nil {
					continue
				}

				key := e.Name + "\x00" + passkey.Base64URL(e.Credential.ID).String()
				if _, dup := seen[key]; dup {
					zeroPasskeyCredential(e.Credential)

					continue
				}

				seen[key] = struct{}{}
				entries = append(entries, e)
			}
		}
	}

	return entries, errors.Join(errs...)
}

func (p *PasskeysView) storeImportedCredentials(
	ctx context.Context,
	creds []*passkey.Credential,
	overwrite bool,
) (int, error) {
	ps := passkey.NewStore(ctx, passkeyStoreAdapter{store: p.store})
	imported := 0

	for _, cred := range creds {
		var err error
		if overwrite {
			_, err = ps.PutOverwrite(ctx, cred)
		} else {
			_, err = ps.Put(ctx, cred)
		}

		if err != nil {
			return imported, fmt.Errorf("store passkey for %q: %w", sanitize.Untrusted(cred.RPID), err)
		}

		imported++
	}

	return imported, nil
}

func (p *PasskeysView) passkeyPrefix(ctx context.Context) string {
	if p.store == nil {
		return passkey.Folder
	}

	prefix := passkey.NewStore(ctx, passkeyStoreAdapter{store: p.store}).Prefix()
	if prefix == "" {
		return passkey.Folder
	}

	return prefix
}

func (p *PasskeysView) requireWritable(ctx context.Context) error {
	if p.store == nil {
		return errors.New("store client not configured")
	}

	prefix := p.passkeyPrefix(ctx)
	pol, err := p.store.EffectivePolicy(ctx, prefix)
	if err != nil {
		p.policy = controller.EffectivePolicy{ReadOnly: true}
		p.applyReadOnlyGating()

		return fmt.Errorf("effective policy: %w", err)
	}

	p.policy = pol.Clone()
	p.applyReadOnlyGating()

	if pol.ReadOnly {
		return fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(prefix))
	}

	return nil
}

func (p *PasskeysView) applyReadOnlyGating() {
	if p.policy.ReadOnly {
		p.roBanner.SetText("Read-only store (core.readonly): CXF passkey import is disabled.")
		p.roBanner.Show()
		p.importBtn.Disable()

		return
	}

	p.roBanner.SetText("")
	p.roBanner.Hide()
	p.importBtn.Enable()
}

func (p *PasskeysView) applyFilter() {
	query := strings.ToLower(strings.TrimSpace(p.filterEntry.Text))
	filtered := make([]controller.PasskeyInfo, 0, len(p.allPasskeys))

	for _, pk := range p.allPasskeys {
		if query == "" ||
			strings.Contains(strings.ToLower(pk.RPID), query) ||
			strings.Contains(strings.ToLower(pk.UserName), query) ||
			strings.Contains(strings.ToLower(pk.SecretPath), query) ||
			strings.Contains(strings.ToLower(pk.CredID), query) {
			filtered = append(filtered, pk)
		}
	}

	p.filtered = filtered
	p.countLabel.SetText(fmt.Sprintf("%d passkey(s)", len(p.filtered)))
	p.listWidget.UnselectAll()
	p.listWidget.Refresh()

	if len(p.filtered) == 0 {
		p.clearSelection()

		return
	}

	p.SelectPasskey(0)
}

func (p *PasskeysView) clearSelection() {
	p.selectedIdx = -1
	p.hasSelection = false
	p.rpIDLabel.SetText("")
	p.userLabel.SetText("")
	p.credIDLabel.SetText("")
	p.createdLabel.SetText("")
	p.pathLabel.SetText("")
	p.openBtn.Disable()
	p.detailPane.Hide()
	p.emptyState.Show()
}

func (p *PasskeysView) dismissActiveDialogs() {
	if p.activeConfirm != nil {
		dlg := p.activeConfirm
		p.activeConfirm = nil
		dlg.Dismiss()
	}

	if p.activeDialog != nil {
		dlg := p.activeDialog
		p.activeDialog = nil
		dlg.Hide()
	}
}

func (p *PasskeysView) zeroSensitiveBuffers() {
	p.bufMu.Lock()
	clear(p.pendingImportBytes)
	p.pendingImportBytes = nil
	zeroPasskeyCredentials(p.pendingImportCreds)
	p.pendingImportCreds = nil
	clear(p.pendingExportBytes)
	p.pendingExportBytes = nil
	p.bufMu.Unlock()
}

func (p *PasskeysView) notifyPasskeysChanged(msg string) {
	p.notifyStatus(msg)
	if p.OnPasskeysChanged != nil {
		p.OnPasskeysChanged()
	}
}

func (p *PasskeysView) notifyStatus(msg string) {
	if p.OnStatus != nil {
		p.OnStatus(sanitize.Untrusted(msg))
	}
}

func (p *PasskeysView) setError(msg string) {
	clean := sanitize.Untrusted(msg)
	p.errorBanner.SetText(clean)
	p.errorBanner.Show()
	p.notifyStatus(clean)
}

func (p *PasskeysView) clearError() {
	p.errorBanner.SetText("")
	p.errorBanner.Hide()
}

func (p *PasskeysView) touchAutoLock() {
	if p.autoLock != nil {
		p.autoLock.Touch()
	}
}

func formatPasskeyRow(pk controller.PasskeyInfo) string {
	rpID := sanitize.Untrusted(pk.RPID)
	user := sanitize.Untrusted(pk.UserName)
	if user == "" {
		user = "(unnamed)"
	}

	cred := sanitize.Truncated(pk.CredID, 16)
	created := formatPasskeyDateShort(pk.CreatedAt)

	return fmt.Sprintf("%s — %s [%s] (%s)", rpID, user, cred, created)
}

func formatPasskeyTime(t time.Time) string {
	if t.IsZero() {
		return "Unknown"
	}

	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatPasskeyDateShort(t time.Time) string {
	if t.IsZero() {
		return "—"
	}

	return t.UTC().Format("2006-01-02")
}

func formatExportSuccess(exported, skipped int) string {
	if skipped > 0 {
		return fmt.Sprintf("Exported %d passkey(s) to CXF (mode 0600); skipped %d counter-based passkey(s).", exported, skipped)
	}

	return fmt.Sprintf("Exported %d passkey(s) to CXF (mode 0600).", exported)
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("file path must not be empty")
	}

	fi, err := os.Lstat(trimmed)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", sanitize.Untrusted(trimmed), err)
	}

	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %q (symlinks and directories are rejected)", sanitize.Untrusted(trimmed))
	}

	fh, err := os.Open(trimmed)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", sanitize.Untrusted(trimmed), err)
	}

	defer func() { _ = fh.Close() }()

	data, err := io.ReadAll(io.LimitReader(fh, maxBytes+1))
	if err != nil {
		clear(data)

		return nil, fmt.Errorf("read %q: %w", sanitize.Untrusted(trimmed), err)
	}

	if int64(len(data)) > maxBytes {
		clear(data)

		return nil, fmt.Errorf("file exceeds maximum size of %d bytes", maxBytes)
	}

	return data, nil
}

func writePrivateNewFile(path string, data []byte) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return errors.New("destination path must not be empty")
	}

	fh, err := os.OpenFile(trimmed, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create private file %q: %w", sanitize.Untrusted(trimmed), err)
	}

	_, writeErr := fh.Write(data)
	closeErr := fh.Close()
	if writeErr != nil {
		_ = os.Remove(trimmed)

		return fmt.Errorf("write private file %q: %w", sanitize.Untrusted(trimmed), writeErr)
	}

	if closeErr != nil {
		_ = os.Remove(trimmed)

		return fmt.Errorf("close private file %q: %w", sanitize.Untrusted(trimmed), closeErr)
	}

	return nil
}

func zeroPasskeyEntries(entries []passkey.Entry) {
	for i := range entries {
		zeroPasskeyCredential(entries[i].Credential)
		entries[i].Credential = nil
	}
}

func zeroPasskeyCredentials(creds []*passkey.Credential) {
	for i := range creds {
		zeroPasskeyCredential(creds[i])
		creds[i] = nil
	}
}

func zeroPasskeyCredential(cred *passkey.Credential) {
	if cred == nil {
		return
	}

	clear(cred.ID)
	cred.ID = nil
	clear(cred.UserHandle)
	cred.UserHandle = nil

	switch k := cred.Key.(type) {
	case *ecdsa.PrivateKey:
		if k != nil && k.D != nil {
			k.D.SetInt64(0)
		}
	case ed25519.PrivateKey:
		clear(k)
	case *rsa.PrivateKey:
		if k != nil {
			if k.D != nil {
				k.D.SetInt64(0)
			}

			for _, prime := range k.Primes {
				if prime != nil {
					prime.SetInt64(0)
				}
			}
		}
	}

	cred.Key = nil
}

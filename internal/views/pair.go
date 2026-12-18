package views

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/gopasspw/gopass/pkg/pair"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	pairOpTimeout            = 30 * time.Second
	pairDefaultAnimInterval  = 700 * time.Millisecond
	pairModeALabel           = "Mode A: Quick 1-Way QR (Ephemeral Key in RAM)"
	pairModeBLabel           = "Mode B: High-Assurance (Device Request -> 1-Way QR)"
	pairDefaultTTLOption     = "10m"
	pairPassGenMemorableSize = 24
)

// PairMode selects between Mode A (ephemeral mobile key sealed under a one-time
// scrypt transfer passphrase) and Mode B (keyless response sealed strictly to
// the device's age public key: post-quantum hybrid MLKEM768-X25519 or X25519).
type PairMode int

const (
	// PairModeA provisions fresh revocable ephemeral mobile key(s) in RAM.
	PairModeA PairMode = iota
	// PairModeB authorizes a device-generated gopass-pair-req request.
	PairModeB
)

type pairMountRow struct {
	info        controller.MountInfo
	cryptoNorm  string
	readOnly    bool
	unsupported bool
	check       *widget.Check
	remoteEntry *widget.Entry
	rowBox      *fyne.Container
}

type pairSelectedMount struct {
	alias         string
	cryptoBackend string
	remoteURL     string
}

// PairView implements the offline, zero-network gopass pair desktop QR wizard
// powered by github.com/gopasspw/gopass/pkg/pair. It supports Mode A (ephemeral
// keys in RAM + hidden one-time transfer passphrase + animated/steppable GP1:
// QR frames) and Mode B (paste/load gopass-pair-req -> 1-way age-encrypted QR),
// sanitizes all untrusted device names/labels (TB-1), enforces core.readonly,
// requires explicit fail-closed confirmation before adding recipients, and
// zeroes all sensitive buffers on seal, close, or vault lock.
type PairView struct {
	store    controller.StoreClient
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnRecipientsChanged  func()
	OnStatus             func(msg string)
	OnClose              func()
	ConfirmAuthorizeFunc func(summary string, onResult func(confirmed bool))
	SaveSealedFunc       func(suggestedName string, data []byte) error
	PickRequestFileFunc  func(onData func(data []byte, err error))

	nowFn            func() time.Time
	scryptWorkFactor int
	animInterval     time.Duration

	root        *fyne.Container
	body        *fyne.Container
	bodyScroll  *container.Scroll
	modeRadio   *widget.RadioGroup
	refreshBtn  *widget.Button
	closeBtn    *widget.Button
	errorBanner *widget.Label

	mountsCard    *fyne.Container
	mountsBox     *fyne.Container
	mobileROCheck *widget.Check
	ttlSelect     *widget.Select

	modeASection     *fyne.Container
	deviceNameEntry  *widget.Entry
	passphraseEntry  *widget.Entry
	confirmPassEntry *widget.Entry
	togglePassVisBtn *widget.Button
	genPassBtn       *widget.Button
	sshKeyCheck      *widget.Check
	generateModeABtn *widget.Button

	modeBSection     *fyne.Container
	reqInputEntry    *widget.Entry
	loadReqFileBtn   *widget.Button
	parseReqBtn      *widget.Button
	reqSummaryLabel  *widget.Label
	generateModeBBtn *widget.Button

	qrSection        *fyne.Container
	qrSummaryLabel   *widget.Label
	qrImage          *canvas.Image
	frameStatusLabel *widget.Label
	frameDataLabel   *widget.Label
	sshPubKeyLabel   *widget.Label
	prevFrameBtn     *widget.Button
	nextFrameBtn     *widget.Button
	playPauseBtn     *widget.Button
	saveFileBtn      *widget.Button
	doneWipeBtn      *widget.Button

	mode      PairMode
	mountRows []*pairMountRow
	passShown bool

	stateMu       sync.Mutex
	pendingKeys   *pairEphemeralKeys
	pendingPass   []byte
	sealedPayload []byte
	parsedReq     *pair.PairRequest
	frames        []string
	currentFrame  int
	animPlaying   bool
	animGen       uint64
	animStopCh    chan struct{}
	animWG        sync.WaitGroup

	activeConfirm *modals.ConfirmModal
	activeDialog  dialog.Dialog
}

// NewPairView constructs a PairView bound to store, autoLock, and window.
func NewPairView(
	store controller.StoreClient,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *PairView {
	p := &PairView{
		store:        store,
		autoLock:     autoLock,
		window:       window,
		nowFn:        time.Now,
		animInterval: pairDefaultAnimInterval,
		mode:         PairModeA,
	}

	titleLbl := widget.NewLabelWithStyle("Pair Mobile Device (gopass pair)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	p.refreshBtn = widget.NewButtonWithIcon("Refresh Mounts", theme.ViewRefreshIcon(), p.handleRefreshClicked)
	p.closeBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), func() {
		p.touchAutoLock()
		p.Wipe()
		if p.OnClose != nil {
			p.OnClose()
		}
	})

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		titleLbl,
		container.NewHBox(p.refreshBtn, p.closeBtn),
	)

	p.errorBanner = widget.NewLabel("")
	p.errorBanner.Wrapping = fyne.TextWrapWord
	p.errorBanner.Hide()

	p.modeRadio = widget.NewRadioGroup([]string{pairModeALabel, pairModeBLabel}, p.handleModeChanged)
	p.modeRadio.Horizontal = true
	p.modeRadio.Selected = pairModeALabel

	p.mountsBox = container.NewVBox(widget.NewLabel("No mounts loaded."))
	p.mobileROCheck = widget.NewCheck("Configure mounts as read-only on paired mobile device", nil)
	p.ttlSelect = widget.NewSelect([]string{"5m", "10m", "30m", "1h"}, nil)
	p.ttlSelect.SetSelected(pairDefaultTTLOption)

	p.buildModeASection()
	p.buildModeBSection()
	p.buildQRSection()

	p.mountsCard = container.NewVBox(
		widget.NewLabelWithStyle("Mounts to Share", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.mountsBox,
		container.NewHBox(p.mobileROCheck, widget.NewLabel("Pairing TTL:"), p.ttlSelect),
		widget.NewSeparator(),
	)

	p.body = container.NewVBox(
		p.errorBanner,
		p.modeRadio,
		widget.NewSeparator(),
		p.mountsCard,
		p.modeASection,
		p.modeBSection,
		p.qrSection,
	)

	p.bodyScroll = container.NewVScroll(p.body)
	p.root = container.NewPadded(container.NewBorder(header, nil, nil, nil, p.bodyScroll))

	return p
}

func (p *PairView) buildModeASection() {
	p.deviceNameEntry = widget.NewEntry()
	p.deviceNameEntry.SetPlaceHolder("Device name (e.g. Pixel 9)")

	p.passphraseEntry = widget.NewPasswordEntry()
	p.passphraseEntry.SetPlaceHolder("One-time transfer passphrase (required)")

	p.confirmPassEntry = widget.NewPasswordEntry()
	p.confirmPassEntry.SetPlaceHolder("Confirm one-time transfer passphrase")

	p.togglePassVisBtn = widget.NewButtonWithIcon("Show", theme.VisibilityIcon(), p.togglePassphraseVisibility)
	p.genPassBtn = widget.NewButtonWithIcon("Generate", theme.ViewRefreshIcon(), p.handleGeneratePassphrase)
	p.sshKeyCheck = widget.NewCheck("Generate dedicated ephemeral Ed25519 SSH deploy key (in RAM)", nil)

	p.generateModeABtn = widget.NewButtonWithIcon("Generate Mode A Pairing QR", theme.ConfirmIcon(), p.handleGenerateModeAClicked)
	p.generateModeABtn.Importance = widget.HighImportance

	passRow := container.NewBorder(nil, nil, nil, container.NewHBox(p.togglePassVisBtn, p.genPassBtn), p.passphraseEntry)

	p.modeASection = container.NewVBox(
		widget.NewLabelWithStyle("Mode A — Ephemeral Mobile Key in RAM", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Device Name", p.deviceNameEntry),
			widget.NewFormItem("Transfer Passphrase", passRow),
			widget.NewFormItem("Confirm Passphrase", p.confirmPassEntry),
		),
		p.sshKeyCheck,
		container.NewHBox(p.generateModeABtn),
	)
}

func (p *PairView) buildModeBSection() {
	p.reqInputEntry = widget.NewMultiLineEntry()
	p.reqInputEntry.SetMinRowsVisible(4)
	p.reqInputEntry.TextStyle = fyne.TextStyle{Monospace: true}
	p.reqInputEntry.SetPlaceHolder("Paste gopass-pair-req://... URI or .gopass-pair-req JSON here")

	p.loadReqFileBtn = widget.NewButtonWithIcon("Load Request File", theme.FolderOpenIcon(), p.handleLoadRequestFileClicked)
	p.parseReqBtn = widget.NewButtonWithIcon("Parse Request", theme.SearchIcon(), p.handleParseRequestClicked)

	p.reqSummaryLabel = widget.NewLabel("Paste or load a Mode B device pairing request to inspect its public keys.")
	p.reqSummaryLabel.Wrapping = fyne.TextWrapWord

	p.generateModeBBtn = widget.NewButtonWithIcon("Generate Mode B Response QR", theme.ConfirmIcon(), p.handleGenerateModeBClicked)
	p.generateModeBBtn.Importance = widget.HighImportance
	p.generateModeBBtn.Disable()

	p.modeBSection = container.NewVBox(
		widget.NewLabelWithStyle("Mode B — Device-Generated Keys (Keyless 1-Way QR)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.reqInputEntry,
		container.NewHBox(p.loadReqFileBtn, p.parseReqBtn),
		p.reqSummaryLabel,
		container.NewHBox(p.generateModeBBtn),
	)
	p.modeBSection.Hide()
}

func (p *PairView) buildQRSection() {
	p.qrSummaryLabel = widget.NewLabel("")
	p.qrSummaryLabel.Wrapping = fyne.TextWrapWord

	p.qrImage = &canvas.Image{
		FillMode:  canvas.ImageFillContain,
		ScaleMode: canvas.ImageScalePixels,
	}
	p.qrImage.SetMinSize(fyne.NewSize(pairQRImageSizePx, pairQRImageSizePx))

	p.frameStatusLabel = widget.NewLabel("")
	p.frameStatusLabel.Alignment = fyne.TextAlignCenter

	p.frameDataLabel = widget.NewLabelWithStyle("", fyne.TextAlignCenter, fyne.TextStyle{Monospace: true})
	p.frameDataLabel.Wrapping = fyne.TextWrapBreak

	p.sshPubKeyLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	p.sshPubKeyLabel.Wrapping = fyne.TextWrapBreak
	p.sshPubKeyLabel.Hide()

	p.prevFrameBtn = widget.NewButtonWithIcon("Previous", theme.NavigateBackIcon(), p.PrevFrame)
	p.nextFrameBtn = widget.NewButtonWithIcon("Next", theme.NavigateNextIcon(), p.NextFrame)
	p.playPauseBtn = widget.NewButtonWithIcon("Play Animation", theme.MediaPlayIcon(), p.ToggleAnimation)
	p.saveFileBtn = widget.NewButtonWithIcon("Save .age File (0600)", theme.DocumentSaveIcon(), p.handleSaveSealedClicked)
	p.doneWipeBtn = widget.NewButtonWithIcon("Done & Wipe", theme.DeleteIcon(), p.Wipe)
	p.doneWipeBtn.Importance = widget.DangerImportance

	controls := container.NewHBox(
		p.prevFrameBtn,
		p.nextFrameBtn,
		p.playPauseBtn,
		p.saveFileBtn,
		p.doneWipeBtn,
	)

	p.qrSection = container.NewVBox(
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Pairing QR Output (GP1: Frames)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		p.qrSummaryLabel,
		container.NewCenter(p.qrImage),
		p.frameStatusLabel,
		p.frameDataLabel,
		container.NewCenter(controls),
		p.sshPubKeyLabel,
	)
	p.qrSection.Hide()
}

// CanvasObject returns the root Fyne widget for embedding inside MainWindow.
func (p *PairView) CanvasObject() fyne.CanvasObject { return p.root }

// Refresh reloads configured mounts and EffectivePolicy states so read-only and
// unsupported mounts are hard-disabled before pairing.
func (p *PairView) Refresh(ctx context.Context) error {
	p.clearError()

	if p.store == nil {
		err := errors.New("store client not configured")
		p.setError(err.Error())

		return err
	}

	mounts, err := p.store.Mounts(ctx)
	if err != nil {
		p.setError("Failed to load mounts: " + err.Error())

		return fmt.Errorf("list mounts: %w", err)
	}

	p.rebuildMountRows(ctx, mounts)

	return nil
}

// SetMode switches the wizard between PairModeA and PairModeB.
func (p *PairView) SetMode(mode PairMode) {
	p.touchAutoLock()
	p.clearError()
	p.mode = mode

	if mode == PairModeB {
		p.modeRadio.Selected = pairModeBLabel
		p.modeRadio.Refresh()
		p.modeASection.Hide()
		p.modeBSection.Show()
		p.refreshLayout()

		return
	}

	p.modeRadio.Selected = pairModeALabel
	p.modeRadio.Refresh()
	p.modeBSection.Hide()
	p.modeASection.Show()
	p.refreshLayout()
}

// ParseModeBRequest parses a raw Mode B gopass-pair-req:// URI or JSON payload,
// updates the sanitized request summary, and enables Mode B QR generation.
func (p *PairView) ParseModeBRequest(raw []byte) (*pair.PairRequest, error) {
	p.touchAutoLock()
	p.clearError()

	req, err := pair.ParsePairRequest(raw, pair.WithNow(p.now))
	if err != nil {
		p.clearParsedRequest()
		p.reqSummaryLabel.SetText("Invalid pairing request.")
		p.setError("Invalid pairing request: " + err.Error())

		return nil, err
	}

	p.stateMu.Lock()
	clearStoredRequest(p.parsedReq)
	p.parsedReq = req
	p.stateMu.Unlock()

	p.reqSummaryLabel.SetText(formatPairRequestSummary(req))
	p.generateModeBBtn.Enable()
	p.notifyStatus("Parsed pairing request for " + sanitize.Untrusted(req.DeviceName))

	return req, nil
}

// LoadModeBRequestFile reads a regular .gopass-pair-req file (rejecting
// symlinks and files exceeding pair.MaxRequestURILen) and parses it.
func (p *PairView) LoadModeBRequestFile(path string) (*pair.PairRequest, error) {
	data, err := readBoundedRegularFile(path, pair.MaxRequestURILen)
	if err != nil {
		p.clearParsedRequest()
		p.setError("Failed to read pairing request file: " + err.Error())

		return nil, err
	}

	p.reqInputEntry.SetText(strings.TrimSpace(string(data)))

	return p.ParseModeBRequest(data)
}

// PrevFrame steps backward to the previous GP1 QR frame.
func (p *PairView) PrevFrame() {
	p.touchAutoLock()
	p.stepFrame(-1)
}

// NextFrame steps forward to the next GP1 QR frame.
func (p *PairView) NextFrame() {
	p.touchAutoLock()
	p.stepFrame(1)
}

// ToggleAnimation starts or pauses automatic cycling of multi-frame GP1 QR codes.
func (p *PairView) ToggleAnimation() {
	p.touchAutoLock()

	p.stateMu.Lock()
	playing := p.animPlaying
	frameCount := len(p.frames)
	p.stateMu.Unlock()

	if playing {
		p.StopAnimation()

		return
	}

	if frameCount <= 1 {
		return
	}

	p.StartAnimation()
}

// StartAnimation begins cycling through multi-frame GP1 QR codes on a ticker.
func (p *PairView) StartAnimation() {
	p.StopAnimation()

	p.stateMu.Lock()
	if len(p.frames) <= 1 {
		p.stateMu.Unlock()

		return
	}

	stopCh := make(chan struct{})
	p.animGen++
	gen := p.animGen
	p.animStopCh = stopCh
	p.animPlaying = true
	interval := p.animInterval
	if interval <= 0 {
		interval = pairDefaultAnimInterval
	}
	p.stateMu.Unlock()

	p.playPauseBtn.SetText("Pause Animation")
	p.playPauseBtn.SetIcon(theme.MediaPauseIcon())

	p.animWG.Add(1)
	go func() {
		defer p.animWG.Done()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				p.advanceFrameFromTicker(gen)
			}
		}
	}()
}

// StopAnimation halts the QR animation ticker and waits for its goroutine to exit.
func (p *PairView) StopAnimation() {
	p.stopAnimationGoroutine()
	p.playPauseBtn.SetText("Play Animation")
	p.playPauseBtn.SetIcon(theme.MediaPlayIcon())
}

// StopBackground halts animation and zeroes all sensitive byte buffers safely
// from any goroutine (such as AutoLockController wipe hooks).
func (p *PairView) StopBackground() {
	p.stopAnimationGoroutine()
	p.zeroSensitiveState()
}

// Wipe halts background animation, dismisses active confirmation/file dialogs
// fail-closed, zeroes all ephemeral keys, passphrases, sealed payloads, and
// GP1 QR frames, and clears every input and output widget.
func (p *PairView) Wipe() {
	p.stopAnimationGoroutine()
	p.dismissActiveDialogs()
	p.zeroSensitiveState()

	p.passShown = false
	p.passphraseEntry.Password = true
	p.confirmPassEntry.Password = true
	p.passphraseEntry.SetText("")
	p.confirmPassEntry.SetText("")
	p.passphraseEntry.Refresh()
	p.confirmPassEntry.Refresh()
	p.togglePassVisBtn.SetText("Show")

	p.deviceNameEntry.SetText("")
	p.sshKeyCheck.SetChecked(false)
	p.reqInputEntry.SetText("")
	p.reqSummaryLabel.SetText("Paste or load a Mode B device pairing request to inspect its public keys.")
	p.generateModeBBtn.Disable()

	p.qrSummaryLabel.SetText("")
	p.frameStatusLabel.SetText("")
	p.frameDataLabel.SetText("")
	p.sshPubKeyLabel.SetText("")
	p.sshPubKeyLabel.Hide()
	p.qrImage.Image = nil
	p.qrImage.Refresh()
	p.qrSection.Hide()

	p.playPauseBtn.SetText("Play Animation")
	p.playPauseBtn.SetIcon(theme.MediaPlayIcon())
	p.clearError()
}

// Inspection accessors for headless Fyne tests.

// Mode returns the currently selected pairing mode (PairModeA or PairModeB).
func (p *PairView) Mode() PairMode { return p.mode }

// MountRowCount returns the number of rendered mount rows.
func (p *PairView) MountRowCount() int { return len(p.mountRows) }

// MountCheckbox returns the selection checkbox for mount row idx.
func (p *PairView) MountCheckbox(idx int) *widget.Check {
	if idx < 0 || idx >= len(p.mountRows) {
		return nil
	}

	return p.mountRows[idx].check
}

// MountRemoteEntry returns the Git remote URL entry for mount row idx.
func (p *PairView) MountRemoteEntry(idx int) *widget.Entry {
	if idx < 0 || idx >= len(p.mountRows) {
		return nil
	}

	return p.mountRows[idx].remoteEntry
}

// DeviceNameEntry returns the Mode A device name entry.
func (p *PairView) DeviceNameEntry() *widget.Entry { return p.deviceNameEntry }

// PassphraseEntry returns the hidden Mode A one-time transfer passphrase entry.
func (p *PairView) PassphraseEntry() *widget.Entry { return p.passphraseEntry }

// ConfirmPassphraseEntry returns the Mode A passphrase confirmation entry.
func (p *PairView) ConfirmPassphraseEntry() *widget.Entry { return p.confirmPassEntry }

// SSHKeyCheck returns the Mode A ephemeral SSH deploy key checkbox.
func (p *PairView) SSHKeyCheck() *widget.Check { return p.sshKeyCheck }

// GenerateModeAButton returns the Mode A generate button.
func (p *PairView) GenerateModeAButton() *widget.Button { return p.generateModeABtn }

// RequestInputEntry returns the Mode B pairing request input entry.
func (p *PairView) RequestInputEntry() *widget.Entry { return p.reqInputEntry }

// ParseRequestButton returns the Mode B parse button.
func (p *PairView) ParseRequestButton() *widget.Button { return p.parseReqBtn }

// GenerateModeBButton returns the Mode B generate button.
func (p *PairView) GenerateModeBButton() *widget.Button { return p.generateModeBBtn }

// RequestSummaryText returns the sanitized Mode B request preview label text.
func (p *PairView) RequestSummaryText() string { return p.reqSummaryLabel.Text }

// MobileReadOnlyCheck returns the paired-device read-only checkbox.
func (p *PairView) MobileReadOnlyCheck() *widget.Check { return p.mobileROCheck }

// QRVisible reports whether the QR output panel is currently visible.
func (p *PairView) QRVisible() bool { return p.qrSection.Visible() }

// QRSummaryText returns the sanitized QR summary text.
func (p *PairView) QRSummaryText() string { return p.qrSummaryLabel.Text }

// FrameStatusText returns the rendered frame status text ("Frame X / N").
func (p *PairView) FrameStatusText() string { return p.frameStatusLabel.Text }

// SSHPubKeyText returns the rendered SSH deploy public key label text.
func (p *PairView) SSHPubKeyText() string { return p.sshPubKeyLabel.Text }

// ErrorText returns the sanitized error banner text.
func (p *PairView) ErrorText() string { return p.errorBanner.Text }

// QRImage returns the canvas.Image displaying the current QR frame.
func (p *PairView) QRImage() *canvas.Image { return p.qrImage }

// PrevFrameButton returns the Previous QR frame button.
func (p *PairView) PrevFrameButton() *widget.Button { return p.prevFrameBtn }

// NextFrameButton returns the Next QR frame button.
func (p *PairView) NextFrameButton() *widget.Button { return p.nextFrameBtn }

// PlayPauseButton returns the Play/Pause QR animation button.
func (p *PairView) PlayPauseButton() *widget.Button { return p.playPauseBtn }

// DoneWipeButton returns the Done & Wipe button.
func (p *PairView) DoneWipeButton() *widget.Button { return p.doneWipeBtn }

// ActiveConfirmModal returns the currently open authorization confirm modal.
func (p *PairView) ActiveConfirmModal() *modals.ConfirmModal { return p.activeConfirm }

// Frames returns a defensive copy of the currently active GP1 QR frames.
func (p *PairView) Frames() []string {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	return slices.Clone(p.frames)
}

// CurrentFrameIndex returns the 0-based index of the currently shown QR frame.
func (p *PairView) CurrentFrameIndex() int {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	return p.currentFrame
}

// IsAnimating reports whether multi-frame QR animation is currently active.
func (p *PairView) IsAnimating() bool {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	return p.animPlaying
}

// HasSensitiveBuffers reports whether any ephemeral private keys, transfer
// passphrase bytes, sealed ciphertext, or QR frames remain in memory.
func (p *PairView) HasSensitiveBuffers() bool {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	hasKeys := p.pendingKeys != nil &&
		(len(p.pendingKeys.agePriv) > 0 || len(p.pendingKeys.pgpPriv) > 0 || len(p.pendingKeys.sshPriv) > 0)

	return hasKeys || len(p.pendingPass) > 0 || len(p.sealedPayload) > 0 || len(p.frames) > 0
}

func (p *PairView) handleModeChanged(selected string) {
	if selected == pairModeBLabel {
		p.SetMode(PairModeB)

		return
	}

	p.SetMode(PairModeA)
}

func (p *PairView) handleRefreshClicked() {
	p.touchAutoLock()

	ctx, cancel := context.WithTimeout(context.Background(), pairOpTimeout)
	defer cancel()

	_ = p.Refresh(ctx)
}

func (p *PairView) togglePassphraseVisibility() {
	p.touchAutoLock()
	p.passShown = !p.passShown
	p.passphraseEntry.Password = !p.passShown
	p.confirmPassEntry.Password = !p.passShown
	p.passphraseEntry.Refresh()
	p.confirmPassEntry.Refresh()

	if p.passShown {
		p.togglePassVisBtn.SetText("Hide")
	} else {
		p.togglePassVisBtn.SetText("Show")
	}
}

func (p *PairView) handleGeneratePassphrase() {
	p.touchAutoLock()
	p.clearError()

	if p.store == nil {
		p.setError("Store client not configured.")

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), pairOpTimeout)
	defer cancel()

	pw, err := p.store.GeneratePassword(ctx, controller.GeneratePasswordOpts{
		Mode:      controller.PasswordGenModeMemorable,
		Length:    pairPassGenMemorableSize,
		Memorable: true,
	})
	if err != nil {
		p.setError("Failed to generate transfer passphrase: " + err.Error())

		return
	}

	p.passphraseEntry.SetText(pw)
	p.confirmPassEntry.SetText(pw)
	p.notifyStatus("Generated one-time transfer passphrase.")
}

func (p *PairView) handleLoadRequestFileClicked() {
	p.touchAutoLock()
	p.clearError()

	onLoaded := func(data []byte, err error) {
		if err != nil {
			p.setError("Failed to read pairing request: " + err.Error())

			return
		}

		if len(data) == 0 {
			return
		}

		p.reqInputEntry.SetText(strings.TrimSpace(string(data)))
		_, _ = p.ParseModeBRequest(data)
	}

	if p.PickRequestFileFunc != nil {
		p.PickRequestFileFunc(onLoaded)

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

		data, readErr := io.ReadAll(io.LimitReader(r, pair.MaxRequestURILen+1))
		if readErr != nil {
			onLoaded(nil, readErr)

			return
		}

		if len(data) > pair.MaxRequestURILen {
			onLoaded(nil, fmt.Errorf("%w: file exceeds %d bytes", pair.ErrPayloadTooLarge, pair.MaxRequestURILen))

			return
		}

		onLoaded(data, nil)
	}, p.window)
	p.activeDialog = dlg
	dlg.Show()
}

func (p *PairView) handleParseRequestClicked() {
	_, _ = p.ParseModeBRequest([]byte(p.reqInputEntry.Text))
}

func (p *PairView) handleGenerateModeAClicked() {
	p.touchAutoLock()
	p.clearError()
	p.dismissActiveDialogs()

	deviceName, err := sanitizePairDeviceName(p.deviceNameEntry.Text)
	if err != nil {
		p.setError("Invalid device name: " + err.Error())

		return
	}

	passStr := p.passphraseEntry.Text
	confirmStr := p.confirmPassEntry.Text
	if passStr == "" {
		p.setError("One-time transfer passphrase is required.")

		return
	}

	if passStr != confirmStr {
		p.setError("Transfer passphrase and confirmation do not match.")

		return
	}

	ttl, err := parsePairTTLSelection(p.ttlSelect.Selected)
	if err != nil {
		p.setError(err.Error())

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), pairOpTimeout)
	defer cancel()

	targets, err := p.collectSelectedMounts(ctx)
	if err != nil {
		p.setError(err.Error())

		return
	}

	usePQ, legacyMatched, err := resolvePairViewAgeKeyMode(ctx, p.store, targets)
	if err != nil {
		p.setError(err.Error())

		return
	}

	needPGP := hasOpenPGPPairMount(targets)
	wantSSH := p.sshKeyCheck.Checked

	keys, err := generateEphemeralPairKeys(deviceName, usePQ, needPGP, wantSSH, p.now)
	if err != nil {
		p.setError("Failed to generate ephemeral mobile keys: " + err.Error())

		return
	}

	passBytes := []byte(passStr)
	p.stateMu.Lock()
	if p.pendingKeys != nil {
		p.pendingKeys.Zero()
	}

	clear(p.pendingPass)
	p.pendingKeys = keys
	p.pendingPass = passBytes
	p.stateMu.Unlock()

	readOnlyMobile := p.mobileROCheck.Checked
	summary := formatModeAConfirmSummary(deviceName, keys, targets, readOnlyMobile, legacyMatched)

	p.confirmAuthorization(
		"Authorize & Generate Mode A Pairing QR?",
		summary,
		deviceName,
		func(confirmed bool) {
			if !confirmed {
				p.clearPendingModeA()
				p.notifyStatus("Mode A pairing canceled.")

				return
			}

			execCtx, execCancel := context.WithTimeout(context.Background(), pairOpTimeout)
			defer execCancel()

			p.completeModeAPairing(execCtx, deviceName, targets, readOnlyMobile, ttl)
		},
	)
}

func (p *PairView) completeModeAPairing(
	ctx context.Context,
	deviceName string,
	targets []pairSelectedMount,
	readOnlyMobile bool,
	ttl time.Duration,
) {
	p.stateMu.Lock()
	keys := p.pendingKeys
	passBytes := p.pendingPass
	p.pendingKeys = nil
	p.pendingPass = nil
	p.stateMu.Unlock()

	defer keys.Zero()
	defer clear(passBytes)

	if keys == nil || len(passBytes) == 0 {
		p.setError("Pairing session was wiped before sealing.")

		return
	}

	mountConfigs, err := p.authorizeAndBuildMountConfigs(
		ctx,
		targets,
		keys.ageRecipient,
		keys.pgpFP,
		keys.pgpPub,
		readOnlyMobile,
	)
	if err != nil {
		p.setError(err.Error())

		return
	}

	now := p.now().UTC()
	bundle := &pair.ProvisionBundle{
		Version:           pair.ProvisionBundleVersion,
		DeviceName:        deviceName,
		CreatedAt:         now,
		ExpiresAt:         now.Add(ttl),
		AgeIdentity:       slices.Clone(keys.agePriv),
		OpenPGPPrivateKey: slices.Clone(keys.pgpPriv),
		SSHPrivateKey:     slices.Clone(keys.sshPriv),
		Mounts:            mountConfigs,
	}
	defer bundle.Zero()

	opts := []pair.Option{pair.WithNow(p.now)}
	if p.scryptWorkFactor > 0 {
		opts = append(opts, pair.WithScryptWorkFactor(p.scryptWorkFactor))
	}

	sealed, err := pair.SealProvisionBundle(bundle, passBytes, opts...)
	if err != nil {
		p.setError("Failed to seal Mode A pairing bundle: " + err.Error())

		return
	}

	// Wipe passphrase UI entries immediately once sealed so plaintext never lingers.
	p.passphraseEntry.SetText("")
	p.confirmPassEntry.SetText("")

	summary := fmt.Sprintf(
		"Mode A Pairing QR — Device: %s | Age Key: %s | Expires: %s",
		sanitize.Untrusted(deviceName),
		sanitize.Untrusted(pair.FormatAgeRecipientShort(keys.ageRecipient)),
		bundle.ExpiresAt.UTC().Format("15:04:05 UTC"),
	)

	if err := p.displaySealedFrames(sealed, summary, keys.sshPub); err != nil {
		clear(sealed)
		p.setError(err.Error())

		return
	}

	p.notifyRecipientsChanged("Generated Mode A pairing QR for " + sanitize.Untrusted(deviceName))
}

func (p *PairView) handleGenerateModeBClicked() {
	p.touchAutoLock()
	p.clearError()
	p.dismissActiveDialogs()

	p.stateMu.Lock()
	req := p.parsedReq
	p.stateMu.Unlock()

	if req == nil {
		p.setError("Parse a valid Mode B pairing request first.")

		return
	}

	if err := req.ValidateAt(p.now().UTC()); err != nil {
		p.setError("Pairing request is no longer valid: " + err.Error())

		return
	}

	ttl, err := parsePairTTLSelection(p.ttlSelect.Selected)
	if err != nil {
		p.setError(err.Error())

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), pairOpTimeout)
	defer cancel()

	targets, err := p.collectSelectedMounts(ctx)
	if err != nil {
		p.setError(err.Error())

		return
	}

	if err := validateModeBViewAgeCompatibility(ctx, p.store, targets, req.AgeRecipient); err != nil {
		p.setError(err.Error())

		return
	}

	var pgpPub []byte
	var pgpFP string
	if hasOpenPGPPairMount(targets) {
		if req.OpenPGPFingerprint == "" || req.OpenPGPPubKeyB64 == "" {
			p.setError("Selected OpenPGP/GPG mount requires OpenPGP public key metadata in the Mode B request.")

			return
		}

		decoded, decErr := base64.StdEncoding.DecodeString(req.OpenPGPPubKeyB64)
		if decErr != nil || len(decoded) == 0 {
			p.setError("Failed to decode OpenPGP public key from Mode B request.")

			return
		}

		pgpFP = strings.ToUpper(req.OpenPGPFingerprint)
		pgpPub = decoded
	}

	readOnlyMobile := p.mobileROCheck.Checked
	cleanDevice := sanitize.Untrusted(req.DeviceName)
	summary := formatModeBConfirmSummary(req, targets, readOnlyMobile)

	p.confirmAuthorization(
		"Authorize Device & Generate Mode B QR?",
		summary,
		cleanDevice,
		func(confirmed bool) {
			if !confirmed {
				p.notifyStatus("Mode B pairing canceled.")

				return
			}

			execCtx, execCancel := context.WithTimeout(context.Background(), pairOpTimeout)
			defer execCancel()

			p.completeModeBPairing(execCtx, req, targets, pgpFP, pgpPub, readOnlyMobile, ttl)
		},
	)
}

func (p *PairView) completeModeBPairing(
	ctx context.Context,
	req *pair.PairRequest,
	targets []pairSelectedMount,
	pgpFP string,
	pgpPub []byte,
	readOnlyMobile bool,
	ttl time.Duration,
) {
	mountConfigs, err := p.authorizeAndBuildMountConfigs(
		ctx,
		targets,
		req.AgeRecipient,
		pgpFP,
		pgpPub,
		readOnlyMobile,
	)
	if err != nil {
		p.setError(err.Error())

		return
	}

	now := p.now().UTC()
	resp := &pair.PairResponse{
		Version:   pair.PairResponseVersion,
		Nonce:     slices.Clone(req.Nonce),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		Mounts:    mountConfigs,
	}
	defer resp.Zero()

	sealed, err := pair.SealPairResponse(req, resp, pair.WithNow(p.now))
	if err != nil {
		p.setError("Failed to seal Mode B pairing response: " + err.Error())

		return
	}

	cleanDevice := sanitize.Untrusted(req.DeviceName)
	summary := fmt.Sprintf(
		"Mode B Keyless QR — Device: %s | Sealed to: %s | Expires: %s",
		cleanDevice,
		sanitize.Untrusted(pair.FormatAgeRecipientShort(req.AgeRecipient)),
		resp.ExpiresAt.UTC().Format("15:04:05 UTC"),
	)

	if err := p.displaySealedFrames(sealed, summary, req.SSHPubKey); err != nil {
		clear(sealed)
		p.setError(err.Error())

		return
	}

	p.notifyRecipientsChanged("Generated Mode B response QR for " + cleanDevice)
}

func (p *PairView) authorizeAndBuildMountConfigs(
	ctx context.Context,
	targets []pairSelectedMount,
	ageRecipient string,
	pgpFP string,
	pgpPub []byte,
	readOnlyMobile bool,
) ([]pair.MountConfig, error) {
	configs := make([]pair.MountConfig, 0, len(targets))

	for _, t := range targets {
		pol, polErr := p.store.EffectivePolicy(ctx, policyTargetForMount(t.alias))
		if polErr != nil {
			return nil, fmt.Errorf("effective policy for %s: %w", formatMountDisplayName(t.alias), polErr)
		}

		if pol.ReadOnly {
			return nil, fmt.Errorf("%w: %s", controller.ErrReadOnly, formatMountDisplayName(t.alias))
		}

		targetRecipient := ageRecipient
		if t.cryptoBackend == "gpg" || t.cryptoBackend == "openpgp" {
			if pgpFP == "" {
				return nil, fmt.Errorf("missing OpenPGP fingerprint for mount %s", formatMountDisplayName(t.alias))
			}

			targetRecipient = pgpFP
		}

		alreadyListed := false
		if existing, recErr := p.store.Recipients(ctx, t.alias); recErr == nil {
			for _, r := range existing {
				if strings.EqualFold(strings.TrimSpace(r.ID), targetRecipient) {
					alreadyListed = true

					break
				}
			}
		}

		if !alreadyListed {
			if err := p.store.AddRecipient(ctx, t.alias, targetRecipient); err != nil {
				return nil, fmt.Errorf(
					"authorize recipient on %s: %w",
					formatMountDisplayName(t.alias),
					err,
				)
			}
		}

		pins := collectMountPinsForPair(ctx, p.store, t.alias)
		var pubKeys map[string][]byte
		if (t.cryptoBackend == "gpg" || t.cryptoBackend == "openpgp") && pgpFP != "" && len(pgpPub) > 0 && len(pgpPub) <= pair.MaxPublicKeyBlobBytes {
			pubKeys = map[string][]byte{pgpFP: slices.Clone(pgpPub)}
		}

		configs = append(configs, pair.MountConfig{
			Alias:         t.alias,
			CryptoBackend: t.cryptoBackend,
			RemoteURL:     t.remoteURL,
			RecipientPins: pins,
			ReadOnly:      readOnlyMobile,
			PublicKeys:    pubKeys,
		})
	}

	return configs, nil
}

func (p *PairView) displaySealedFrames(sealed []byte, summary, sshPubKey string) error {
	frames, dense, err := splitPairFramesAdaptive(sealed)
	if err != nil {
		return fmt.Errorf("frame pairing payload for QR display: %w", err)
	}

	p.stopAnimationGoroutine()

	p.stateMu.Lock()
	clear(p.sealedPayload)
	p.sealedPayload = sealed
	p.frames = frames
	p.currentFrame = 0
	p.stateMu.Unlock()

	if dense {
		summary += " (dense frames — Save .age File available)"
	}

	p.qrSummaryLabel.SetText(sanitize.Untrusted(summary))

	if cleanSSH := sanitize.Untrusted(strings.TrimSpace(sshPubKey)); cleanSSH != "" {
		p.sshPubKeyLabel.SetText("SSH Deploy Public Key:\n" + cleanSSH)
		p.sshPubKeyLabel.Show()
	} else {
		p.sshPubKeyLabel.SetText("")
		p.sshPubKeyLabel.Hide()
	}

	p.renderFrame(0)
	p.qrSection.Show()
	p.refreshLayout()

	if len(frames) > 1 {
		p.prevFrameBtn.Enable()
		p.nextFrameBtn.Enable()
		p.playPauseBtn.Enable()
	} else {
		p.prevFrameBtn.Disable()
		p.nextFrameBtn.Disable()
		p.playPauseBtn.Disable()
	}

	return nil
}

func (p *PairView) renderFrame(idx int) {
	p.stateMu.Lock()
	if idx < 0 || idx >= len(p.frames) {
		p.stateMu.Unlock()

		return
	}

	frame := p.frames[idx]
	total := len(p.frames)
	p.currentFrame = idx
	p.stateMu.Unlock()

	img, err := renderPairQRImage(frame, pairQRImageSizePx)
	if err != nil {
		p.setError("Failed to render QR frame: " + err.Error())

		return
	}

	p.qrImage.Image = img
	p.qrImage.Refresh()
	p.frameStatusLabel.SetText(fmt.Sprintf("Frame %d / %d", idx+1, total))
	p.frameDataLabel.SetText(sanitize.Truncated(frame, 48))
}

func (p *PairView) stepFrame(delta int) {
	p.stateMu.Lock()
	n := len(p.frames)
	if n == 0 {
		p.stateMu.Unlock()

		return
	}

	next := (p.currentFrame + delta) % n
	if next < 0 {
		next += n
	}
	p.stateMu.Unlock()

	p.renderFrame(next)
}

func (p *PairView) advanceFrameFromTicker(gen uint64) {
	p.stateMu.Lock()
	if !p.animPlaying || p.animGen != gen || len(p.frames) <= 1 {
		p.stateMu.Unlock()

		return
	}

	next := (p.currentFrame + 1) % len(p.frames)
	p.stateMu.Unlock()

	fyne.Do(func() {
		p.stateMu.Lock()
		active := p.animPlaying && p.animGen == gen && len(p.frames) > 1
		p.stateMu.Unlock()
		if !active {
			return
		}

		p.renderFrame(next)
	})
}

func (p *PairView) handleSaveSealedClicked() {
	p.touchAutoLock()

	p.stateMu.Lock()
	payload := slices.Clone(p.sealedPayload)
	p.stateMu.Unlock()

	if len(payload) == 0 {
		return
	}

	defer clear(payload)

	suggested := "gopass-pair.age"
	if p.SaveSealedFunc != nil {
		if err := p.SaveSealedFunc(suggested, payload); err != nil {
			p.setError("Failed to save pairing file: " + err.Error())

			return
		}

		p.notifyStatus("Saved sealed pairing file (mode 0600).")

		return
	}

	if p.window == nil || p.window.Canvas() == nil {
		return
	}

	savedCopy := slices.Clone(payload)
	dlg := dialog.NewFileSave(func(w fyne.URIWriteCloser, err error) {
		p.activeDialog = nil
		defer clear(savedCopy)

		if err != nil {
			p.setError("Failed to open save destination: " + err.Error())

			return
		}

		if w == nil {
			return
		}

		destPath := ""
		if u := w.URI(); u != nil {
			destPath = u.Path()
		}

		_ = w.Close()

		if destPath == "" {
			p.setError("Save destination path is unavailable.")

			return
		}

		if writeErr := WriteBinaryFile(destPath, savedCopy); writeErr != nil {
			p.setError("Failed to write pairing file: " + writeErr.Error())

			return
		}

		p.notifyStatus("Saved sealed pairing payload (mode 0600) to " + sanitize.Untrusted(destPath))
	}, p.window)
	dlg.SetFileName(suggested)
	p.activeDialog = dlg
	dlg.Show()
}

func (p *PairView) rebuildMountRows(ctx context.Context, mounts []controller.MountInfo) {
	p.mountRows = nil
	p.mountsBox.Objects = nil

	if len(mounts) == 0 {
		p.mountsBox.Add(widget.NewLabel("No mounts configured."))
		p.mountsBox.Refresh()
		p.refreshLayout()

		return
	}

	selectedDefault := false
	for _, mt := range mounts {
		cryptoNorm := normalizePairCryptoBackend(mt.CryptoBackend)
		unsupported := pair.ValidateCryptoBackend(cryptoNorm) != nil

		ro := mt.ReadOnly
		if !ro && p.store != nil {
			pol, err := p.store.EffectivePolicy(ctx, policyTargetForMount(mt.Alias))
			if err != nil || pol.ReadOnly {
				ro = true
			}
		}

		label := formatMountDisplayName(mt.Alias)
		if cryptoNorm != "" {
			label += " [" + sanitize.Untrusted(cryptoNorm) + "]"
		}

		switch {
		case ro:
			label += " [RO - cannot pair]"
		case unsupported:
			label += " [unsupported backend]"
		}

		chk := widget.NewCheck(label, nil)
		remoteEntry := widget.NewEntry()
		remoteEntry.SetPlaceHolder("Git remote URL (https://... or git@host:org/repo.git)")
		if detected := detectMountRemoteURL(mt.Path); detected != "" {
			remoteEntry.SetText(detected)
		}

		if ro || unsupported {
			chk.SetChecked(false)
			chk.Disable()
			remoteEntry.Disable()
		} else if !selectedDefault {
			chk.SetChecked(true)
			selectedDefault = true
		}

		rowBox := container.NewBorder(nil, nil, chk, nil, remoteEntry)
		row := &pairMountRow{
			info:        mt,
			cryptoNorm:  cryptoNorm,
			readOnly:    ro,
			unsupported: unsupported,
			check:       chk,
			remoteEntry: remoteEntry,
			rowBox:      rowBox,
		}

		p.mountRows = append(p.mountRows, row)
		p.mountsBox.Add(rowBox)
	}

	p.mountsBox.Refresh()
	p.refreshLayout()
}

func (p *PairView) collectSelectedMounts(ctx context.Context) ([]pairSelectedMount, error) {
	selected := make([]pairSelectedMount, 0, len(p.mountRows))
	for _, row := range p.mountRows {
		if !row.check.Checked {
			continue
		}

		if row.readOnly {
			return nil, fmt.Errorf("%w: %s", controller.ErrReadOnly, formatMountDisplayName(row.info.Alias))
		}

		if p.store != nil {
			pol, err := p.store.EffectivePolicy(ctx, policyTargetForMount(row.info.Alias))
			if err != nil {
				return nil, fmt.Errorf("effective policy for %s: %w", formatMountDisplayName(row.info.Alias), err)
			}

			if pol.ReadOnly {
				return nil, fmt.Errorf("%w: %s", controller.ErrReadOnly, formatMountDisplayName(row.info.Alias))
			}
		}

		if err := pair.ValidateCryptoBackend(row.cryptoNorm); err != nil {
			return nil, fmt.Errorf("mount %s uses unsupported crypto backend: %w", formatMountDisplayName(row.info.Alias), err)
		}

		remoteURL := strings.TrimSpace(row.remoteEntry.Text)
		if err := pair.ValidateRemoteURL(remoteURL); err != nil {
			return nil, fmt.Errorf("mount %s remote URL invalid: %w", formatMountDisplayName(row.info.Alias), err)
		}

		selected = append(selected, pairSelectedMount{
			alias:         row.info.Alias,
			cryptoBackend: row.cryptoNorm,
			remoteURL:     remoteURL,
		})
	}

	if len(selected) == 0 {
		return nil, errors.New("select at least one writable mount with a valid https:// or SSH Git remote")
	}

	return selected, nil
}

func (p *PairView) confirmAuthorization(title, message, target string, onResult func(confirmed bool)) {
	wrapped := func(confirmed bool) {
		p.activeConfirm = nil
		if onResult != nil {
			onResult(confirmed)
		}
	}

	if p.ConfirmAuthorizeFunc != nil {
		p.ConfirmAuthorizeFunc(message, wrapped)

		return
	}

	confirm := modals.NewConfirmModal(p.window, modals.ConfirmOptions{
		Title:        title,
		Message:      message,
		Target:       sanitize.Untrusted(target),
		ConfirmLabel: "Authorize & Generate QR",
		CancelLabel:  "Cancel",
		Destructive:  false,
	}, wrapped)
	p.activeConfirm = confirm
	confirm.Show()
}

func (p *PairView) clearPendingModeA() {
	p.stateMu.Lock()
	if p.pendingKeys != nil {
		p.pendingKeys.Zero()
		p.pendingKeys = nil
	}

	clear(p.pendingPass)
	p.pendingPass = nil
	p.stateMu.Unlock()
}

func (p *PairView) clearParsedRequest() {
	p.stateMu.Lock()
	clearStoredRequest(p.parsedReq)
	p.parsedReq = nil
	p.stateMu.Unlock()
	p.generateModeBBtn.Disable()
}

func (p *PairView) stopAnimationGoroutine() {
	p.stateMu.Lock()
	stopCh := p.animStopCh
	p.animStopCh = nil
	p.animPlaying = false
	p.animGen++
	p.stateMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}

	p.animWG.Wait()
}

func (p *PairView) zeroSensitiveState() {
	p.stateMu.Lock()
	if p.pendingKeys != nil {
		p.pendingKeys.Zero()
		p.pendingKeys = nil
	}

	clear(p.pendingPass)
	p.pendingPass = nil
	clear(p.sealedPayload)
	p.sealedPayload = nil
	clearStoredRequest(p.parsedReq)
	p.parsedReq = nil

	for i := range p.frames {
		p.frames[i] = ""
	}

	p.frames = nil
	p.currentFrame = 0
	p.stateMu.Unlock()
}

func (p *PairView) dismissActiveDialogs() {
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

func (p *PairView) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn().UTC()
	}

	return time.Now().UTC()
}

func (p *PairView) notifyRecipientsChanged(msg string) {
	p.notifyStatus(msg)
	if p.OnRecipientsChanged != nil {
		p.OnRecipientsChanged()
	}
}

func (p *PairView) notifyStatus(msg string) {
	if p.OnStatus != nil {
		p.OnStatus(sanitize.Untrusted(msg))
	}
}

func (p *PairView) setError(msg string) {
	clean := sanitize.Untrusted(msg)
	p.errorBanner.SetText(clean)
	p.errorBanner.Show()
	p.refreshLayout()
	p.notifyStatus(clean)
}

func (p *PairView) clearError() {
	p.errorBanner.SetText("")
	p.errorBanner.Hide()
	p.refreshLayout()
}

func (p *PairView) refreshLayout() {
	if p.mountsCard != nil {
		p.mountsCard.Refresh()
	}

	if p.body != nil {
		p.body.Refresh()
	}

	if p.bodyScroll != nil {
		p.bodyScroll.Refresh()
	}
}

func (p *PairView) touchAutoLock() {
	if p.autoLock != nil {
		p.autoLock.Touch()
	}
}

func clearStoredRequest(req *pair.PairRequest) {
	if req == nil {
		return
	}

	clear(req.Nonce)
	req.Nonce = nil
}

func hasOpenPGPPairMount(targets []pairSelectedMount) bool {
	for _, t := range targets {
		if t.cryptoBackend == "gpg" || t.cryptoBackend == "openpgp" {
			return true
		}
	}

	return false
}

func parsePairTTLSelection(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return pair.DefaultTTL, nil
	}

	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 || d > pair.MaxTTL {
		return 0, fmt.Errorf("invalid pairing TTL %q (must be between 1s and %s)", sanitize.Untrusted(trimmed), pair.MaxTTL)
	}

	return d, nil
}

func formatPairAgeKeyLabel(recip string) string {
	short := sanitize.Untrusted(pair.FormatAgeRecipientShort(recip))
	if pair.IsPostQuantumAgeRecipient(recip) {
		return short + " (post-quantum hybrid MLKEM768-X25519)"
	}

	return short + " (classical X25519)"
}

func formatPairRequestSummary(req *pair.PairRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Device: %s\n", sanitize.Untrusted(req.DeviceName))
	fmt.Fprintf(&b, "Age Public Key: %s\n", formatPairAgeKeyLabel(req.AgeRecipient))
	if req.OpenPGPFingerprint != "" {
		fmt.Fprintf(&b, "OpenPGP Fingerprint: %s\n", sanitize.Untrusted(req.OpenPGPFingerprint))
	}

	if req.SSHPubKey != "" {
		fmt.Fprintf(&b, "SSH Public Key: %s\n", sanitize.Truncated(req.SSHPubKey, 72))
	}

	fmt.Fprintf(&b, "Session Nonce: %d bytes (verified)", len(req.Nonce))

	return b.String()
}

func formatModeAConfirmSummary(
	deviceName string,
	keys *pairEphemeralKeys,
	targets []pairSelectedMount,
	readOnlyMobile bool,
	legacyMatched bool,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Add newly generated ephemeral mobile recipient key(s) for %q to %d mount(s)?\n\n",
		sanitize.Untrusted(deviceName), len(targets))
	fmt.Fprintf(&b, "Age Public Key: %s\n", formatPairAgeKeyLabel(keys.ageRecipient))
	if legacyMatched {
		b.WriteString("Note: Using classical X25519 key to match existing legacy store recipients.\n")
		b.WriteString("Tip: Run 'gopass recipients migrate-pqc' to upgrade this store to post-quantum age.\n")
	}

	if keys.pgpFP != "" {
		fmt.Fprintf(&b, "OpenPGP Key: %s\n", sanitize.Untrusted(keys.pgpFP))
	}

	if keys.sshPub != "" {
		b.WriteString("SSH Deploy Key: Ed25519 (generated in RAM)\n")
	}

	fmt.Fprintf(&b, "Mobile Read-Only: %t\nMounts:\n", readOnlyMobile)
	for _, t := range targets {
		fmt.Fprintf(&b, "  - %s (%s, %s)\n",
			formatMountDisplayName(t.alias),
			sanitize.Untrusted(t.cryptoBackend),
			sanitize.Untrusted(t.remoteURL))
	}

	return strings.TrimSpace(b.String())
}

func formatModeBConfirmSummary(
	req *pair.PairRequest,
	targets []pairSelectedMount,
	readOnlyMobile bool,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Authorize device %q and add its public key(s) as recipients to %d mount(s)?\n\n",
		sanitize.Untrusted(req.DeviceName), len(targets))
	fmt.Fprintf(&b, "Age Public Key: %s\n", formatPairAgeKeyLabel(req.AgeRecipient))
	if req.OpenPGPFingerprint != "" {
		fmt.Fprintf(&b, "OpenPGP Fingerprint: %s\n", sanitize.Untrusted(req.OpenPGPFingerprint))
	}

	fmt.Fprintf(&b, "Mobile Read-Only: %t\nMounts:\n", readOnlyMobile)
	for _, t := range targets {
		fmt.Fprintf(&b, "  - %s (%s, %s)\n",
			formatMountDisplayName(t.alias),
			sanitize.Untrusted(t.cryptoBackend),
			sanitize.Untrusted(t.remoteURL))
	}

	return strings.TrimSpace(b.String())
}

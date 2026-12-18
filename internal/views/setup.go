package views

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const (
	setupWindowWidth    float32 = 760
	setupWindowHeight   float32 = 680
	setupCardWidth      float32 = 660
	setupLogoWidth      float32 = 44
	setupLogoHeight     float32 = 68
	setupInspectTimeout         = 15 * time.Second
	setupKeyListTimeout         = 20 * time.Second
	setupExecuteTimeout         = 5 * time.Minute
)

// SetupStep identifies the active page of the first-run SetupWizard.
type SetupStep int

const (
	// SetupStepMode lets the user choose between new vault, clone, create team, or join team.
	SetupStepMode SetupStep = iota
	// SetupStepConfig collects encryption, key, storage, remote, and team configuration.
	SetupStepConfig
	// SetupStepDone displays the initialized vault summary and transitions to the main window.
	SetupStepDone
)

// SetupWizardConfig groups the dependencies required to construct SetupWizard.
type SetupWizardConfig struct {
	App         fyne.App
	Service     controller.SetupService
	Title       string
	Theme       *uitheme.Theme
	AsyncOps    bool
	OnCompleted func(store controller.StoreClient, result controller.SetupResult)
	OnCancel    func()
}

// SetupWizard renders the branded first-run GUI onboarding wizard so users can
// create a new vault, clone an existing Git vault, or create/join a team vault
// without switching to the command line.
type SetupWizard struct {
	fyneApp  fyne.App
	window   fyne.Window
	ctrl     *controller.SetupController
	theme    *uitheme.Theme
	asyncOps bool

	OnCompleted func(store controller.StoreClient, result controller.SetupResult)
	OnCancel    func()

	stepPill      *StatusPill
	subtitleLabel *ThemedText
	errorLabel    *widget.Label
	stepSwap      *SwapContainer
	backBtn       *widget.Button
	cancelBtn     *widget.Button
	nextBtn       *widget.Button

	// Step 1 widgets.
	step1View     fyne.CanvasObject
	modeRadio     *widget.RadioGroup
	modeDescLabel *widget.Label

	// Step 2 widgets.
	step2View           fyne.CanvasObject
	cryptoSection       *fyne.Container
	cryptoSelect        *widget.Select
	cryptoDescLabel     *widget.Label
	keySourceRadio      *widget.RadioGroup
	keyringUnlockBox    *fyne.Container
	keyringUnlockEntry  *widget.Entry
	keyringUnlockBtn    *widget.Button
	existingKeyBox      *fyne.Container
	existingKeySelect   *widget.Select
	refreshKeysBtn      *widget.Button
	existingKeyHint     *widget.Label
	newKeyBox           *fyne.Container
	passEntry           *widget.Entry
	confirmPassEntry    *widget.Entry
	togglePassBtn       *widget.Button
	genPassBtn          *widget.Button
	savedPassCheck      *widget.Check
	keygenNoteLabel     *widget.Label
	teamSection         *fyne.Container
	teamAliasEntry      *widget.Entry
	teamRemoteEntry     *widget.Entry
	teamCheckKeysBox    *widget.Check
	cloneSection        *fyne.Container
	cloneRemoteEntry    *widget.Entry
	cloneCheckKeysBox   *widget.Check
	storageSelect       *widget.Select
	storageDescLabel    *widget.Label
	newRemoteRow        *fyne.Container
	newRemoteEntry      *widget.Entry
	authorNameEntry     *widget.Entry
	authorEmailEntry    *widget.Entry
	storePathEntry      *widget.Entry
	progressBox         *fyne.Container
	progressBar         *widget.ProgressBarInfinite
	progressStatusLabel *widget.Label

	// Step 3 widgets.
	step3View        fyne.CanvasObject
	doneSummaryLabel *widget.Label
	doneKeyLabel     *widget.Label
	doneKeyBox       *fyne.Container
	doneTeamLabel    *widget.Label
	doneWarnLabel    *widget.Label

	mu                sync.Mutex
	step              SetupStep
	mode              controller.SetupMode
	env               controller.SetupEnvironment
	envLoaded         bool
	selectedCrypto    string
	selectedStorage   string
	useExistingKey    bool
	identitiesByBE    map[string][]controller.SetupIdentity
	selectedKeyID     string
	passShown         bool
	passGenerated     bool
	suppressPassEdit  bool
	unlockedKeyringBE string
	unlockedKeyringPW []byte
	running           bool
	closed            bool
	opGen             uint64
	activeCancel      context.CancelFunc
	opWG              sync.WaitGroup
	completedStore    controller.StoreClient
	completedResult   controller.SetupResult
	completedHanded   bool
}

// NewSetupWizard builds and initializes the first-run GUI SetupWizard window.
func NewSetupWizard(cfg SetupWizardConfig) *SetupWizard {
	title := sanitize.Untrusted(cfg.Title)
	if title == "" {
		title = "gopass — Vault Setup"
	}

	win := cfg.App.NewWindow(title)
	win.SetIcon(assets.AppIcon())
	win.Resize(fyne.NewSize(setupWindowWidth, setupWindowHeight))

	w := &SetupWizard{
		fyneApp:         cfg.App,
		window:          win,
		ctrl:            controller.NewSetupController(cfg.Service),
		theme:           cfg.Theme,
		asyncOps:        cfg.AsyncOps,
		OnCompleted:     cfg.OnCompleted,
		OnCancel:        cfg.OnCancel,
		step:            SetupStepMode,
		mode:            controller.SetupModeNew,
		selectedCrypto:  "age",
		selectedStorage: "gogit",
		identitiesByBE:  make(map[string][]controller.SetupIdentity),
	}

	w.buildUI()
	w.installCloseIntercept()
	w.loadEnvironment(context.Background())

	return w
}

// Window returns the underlying Fyne window hosting the wizard.
func (w *SetupWizard) Window() fyne.Window { return w.window }

// CurrentTheme returns the active theme used by the wizard.
func (w *SetupWizard) CurrentTheme() *uitheme.Theme { return w.theme }

// Step returns the currently active SetupStep.
func (w *SetupWizard) Step() SetupStep {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.step
}

// Mode returns the currently selected onboarding SetupMode.
func (w *SetupWizard) Mode() controller.SetupMode {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.mode
}

// ErrorText returns the current visible inline error banner text (empty when hidden).
func (w *SetupWizard) ErrorText() string {
	if !w.errorLabel.Visible() {
		return ""
	}

	return w.errorLabel.Text
}

// SafeStr returns a redacted summary safe for debug logs and diagnostics.
func (w *SetupWizard) SafeStr() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return fmt.Sprintf("SetupWizard{step=%d, mode=%q, crypto=%q, storage=%q, running=%t}",
		w.step, w.mode, w.selectedCrypto, w.selectedStorage, w.running)
}

// String implements fmt.Stringer without ever exposing passphrase material.
func (w *SetupWizard) String() string { return w.SafeStr() }

// WaitPending waits for any asynchronous setup or identity-discovery goroutine to finish.
func (w *SetupWizard) WaitPending() {
	w.opWG.Wait()
}

// Wipe clears all sensitive entry widgets and zeroed passphrase byte slices.
// Must be called on the Fyne UI thread.
func (w *SetupWizard) Wipe() {
	w.clearUnlockedKeyringPW()
	w.clearPassphraseEntries()
}

// Close cancels any in-flight setup operation, waits for background goroutines,
// wipes sensitive buffers, and closes any unhanded initialized store client.
func (w *SetupWizard) Close() {
	w.mu.Lock()
	w.closed = true
	w.opGen++
	cancel := w.activeCancel
	w.activeCancel = nil
	unhanded := w.completedStore
	if w.completedHanded {
		unhanded = nil
	} else {
		w.completedStore = nil
	}
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	w.opWG.Wait()
	w.clearUnlockedKeyringPW()
	w.clearPassphraseEntries()

	if unhanded != nil {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = unhanded.Close(closeCtx)
		closeCancel()
	}
}

func (w *SetupWizard) installCloseIntercept() {
	w.window.SetCloseIntercept(func() {
		w.handleCancel()
	})
}

func (w *SetupWizard) buildUI() {
	logoImg := assets.NewLogoImage(setupLogoWidth, setupLogoHeight)
	titleText := NewThemedText(
		"Welcome to gopass",
		theme.ColorNameForeground,
		theme.SizeNameHeadingText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	w.subtitleLabel = NewThemedText(
		"Set up your encrypted password vault directly in the GUI",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{},
		fyne.TextAlignLeading,
	)
	w.stepPill = NewStatusPill("Step 1 of 3", PillAccent)

	headerLeft := container.NewHBox(
		logoImg,
		NewHSpacer(6),
		container.NewVBox(titleText, w.subtitleLabel),
	)
	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		headerLeft,
		container.NewCenter(w.stepPill),
	)

	w.errorLabel = widget.NewLabel("")
	w.errorLabel.Wrapping = fyne.TextWrapWord
	w.errorLabel.Importance = widget.DangerImportance
	w.errorLabel.Hide()

	w.step1View = w.buildStep1()
	w.step2View = w.buildStep2()
	w.step3View = w.buildStep3()
	w.stepSwap = NewSwapContainer(w.step1View)

	w.backBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), w.handleBack)
	w.backBtn.Hide()

	w.cancelBtn = widget.NewButton("Cancel", w.handleCancel)

	w.nextBtn = widget.NewButtonWithIcon("Next", theme.NavigateNextIcon(), w.handleNext)
	w.nextBtn.Importance = widget.HighImportance

	footer := container.NewVBox(
		widget.NewSeparator(),
		NewVSpacer(4),
		container.NewHBox(
			w.backBtn,
			w.cancelBtn,
			layout.NewSpacer(),
			w.nextBtn,
		),
	)

	body := container.NewBorder(
		container.NewVBox(header, NewVSpacer(6), w.errorLabel),
		footer,
		nil,
		nil,
		container.NewVScroll(container.NewPadded(w.stepSwap.CanvasObject())),
	)

	card := NewSurfaceCardWithPadding(body, 20)
	w.window.SetContent(container.NewPadded(container.New(centeredMaxWidthLayout{maxWidth: setupCardWidth}, card)))
}

type centeredMaxWidthLayout struct {
	maxWidth float32
}

func (l centeredMaxWidthLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	var minW, minH float32
	for _, o := range objects {
		if !o.Visible() {
			continue
		}

		ms := o.MinSize()
		minW = max(minW, ms.Width)
		minH = max(minH, ms.Height)
	}

	if l.maxWidth > 0 {
		minW = min(max(minW, l.maxWidth), l.maxWidth)
	}

	return fyne.NewSize(minW, max(minH, 420))
}

func (l centeredMaxWidthLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	w := size.Width
	if l.maxWidth > 0 && w > l.maxWidth {
		w = l.maxWidth
	}

	x := max((size.Width-w)/2, 0)
	for _, o := range objects {
		o.Move(fyne.NewPos(x, 0))
		o.Resize(fyne.NewSize(w, size.Height))
	}
}

func (w *SetupWizard) loadEnvironment(ctx context.Context) {
	inspectCtx, cancel := context.WithTimeout(ctx, setupInspectTimeout)
	defer cancel()

	env, err := w.ctrl.Inspect(inspectCtx)
	if err != nil {
		w.showError("Unable to inspect host environment: " + err.Error())
		env = defaultFallbackSetupEnvironment()
	}

	w.applyEnvironment(env)
}

func defaultFallbackSetupEnvironment() controller.SetupEnvironment {
	return controller.SetupEnvironment{
		CryptoBackends: []controller.SetupBackendInfo{
			{Name: "age", Available: true, Default: true, Description: "Modern pure-Go encryption (post-quantum hybrid X25519+MLKEM768)"},
			{Name: "openpgp", Available: true, Description: "Pure-Go OpenPGP (pass-compatible .gpg files)"},
		},
		StorageBackends: []controller.SetupBackendInfo{
			{Name: "gogit", Available: true, Default: true, Description: "Pure-Go Git"},
			{Name: "fs", Available: true, Description: "Local filesystem only"},
		},
		KeyringExists: map[string]bool{},
		KeyringLocked: map[string]bool{},
	}
}

func (w *SetupWizard) applyEnvironment(env controller.SetupEnvironment) {
	w.mu.Lock()
	w.env = env
	w.envLoaded = true
	w.selectedCrypto = env.DefaultCryptoBackend()
	w.selectedStorage = env.DefaultStorageBackend(false)
	w.mu.Unlock()

	if env.DefaultPath != "" && w.storePathEntry.Text == "" {
		w.storePathEntry.SetText(env.DefaultPath)
	}

	if env.DefaultName != "" && w.authorNameEntry.Text == "" {
		w.authorNameEntry.SetText(sanitize.Untrusted(env.DefaultName))
	}

	if env.DefaultEmail != "" && w.authorEmailEntry.Text == "" {
		w.authorEmailEntry.SetText(sanitize.Untrusted(env.DefaultEmail))
	}

	w.refreshCryptoSelectOptions()
	w.refreshStorageSelectOptions()
	w.syncConfigFormVisibility()
}

func (w *SetupWizard) handleBack() {
	w.mu.Lock()
	if w.running || w.closed {
		w.mu.Unlock()

		return
	}

	step := w.step
	w.mu.Unlock()

	w.clearError()
	if step == SetupStepConfig {
		w.setStep(SetupStepMode)
	}
}

func (w *SetupWizard) handleCancel() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()

		return
	}

	onCancel := w.OnCancel
	w.mu.Unlock()

	w.Close()
	w.window.SetCloseIntercept(nil)
	w.window.Close()

	if onCancel != nil {
		onCancel()
	}
}

func (w *SetupWizard) handleNext() {
	w.mu.Lock()
	if w.running || w.closed {
		w.mu.Unlock()

		return
	}

	step := w.step
	w.mu.Unlock()

	w.clearError()

	switch step {
	case SetupStepMode:
		w.setStep(SetupStepConfig)
		w.syncConfigFormVisibility()
		w.maybeLoadIdentitiesForCurrentBackend(nil)
	case SetupStepConfig:
		w.submitConfig()
	case SetupStepDone:
		w.finishAndOpenVault()
	}
}

func (w *SetupWizard) setStep(step SetupStep) {
	w.mu.Lock()
	w.step = step
	mode := w.mode
	w.mu.Unlock()

	switch step {
	case SetupStepMode:
		w.stepPill.Set("Step 1 of 3", PillAccent)
		w.subtitleLabel.SetText("Choose how you want to initialize your password vault")
		w.stepSwap.SetActive(w.step1View)
		w.backBtn.Hide()
		w.cancelBtn.Show()
		w.nextBtn.SetText("Next")
		w.nextBtn.SetIcon(theme.NavigateNextIcon())
	case SetupStepConfig:
		w.stepPill.Set("Step 2 of 3", PillAccent)
		w.subtitleLabel.SetText(setupModeSubtitle(mode))
		w.stepSwap.SetActive(w.step2View)
		w.backBtn.Show()
		w.cancelBtn.Show()
		w.nextBtn.SetText(setupSubmitButtonLabel(mode))
		w.nextBtn.SetIcon(theme.ConfirmIcon())
	case SetupStepDone:
		w.stepPill.Set("Step 3 of 3", PillAccent)
		w.subtitleLabel.SetText("Your gopass vault is initialized and ready to use")
		w.stepSwap.SetActive(w.step3View)
		w.backBtn.Hide()
		w.cancelBtn.Hide()
		w.nextBtn.SetText("Open Vault")
		w.nextBtn.SetIcon(theme.LoginIcon())
	}
}

func (w *SetupWizard) submitConfig() {
	req, confirmPW, passGenerated, savedConfirmed := w.buildRequestFromForm()
	defer clear(confirmPW)

	if err := controller.ValidateSetupRequest(req, confirmPW, passGenerated, savedConfirmed); err != nil {
		req.Zero()
		w.showError(err.Error())

		return
	}

	// Wipe Fyne password entry widgets immediately so plaintext does not linger in UI memory.
	w.clearPassphraseEntries()
	w.setRunning(true, setupRunningStatusText(req.Mode))

	ctx, cancel := context.WithTimeout(context.Background(), setupExecuteTimeout)

	w.mu.Lock()
	w.opGen++
	gen := w.opGen
	w.activeCancel = cancel
	async := w.asyncOps
	w.mu.Unlock()

	if !async {
		store, res, err := w.ctrl.Execute(ctx, req)
		req.Zero()
		cancel()
		w.finishExecuteUI(gen, store, res, err)

		return
	}

	w.opWG.Add(1)
	go func() {
		defer w.opWG.Done()
		defer req.Zero()
		defer cancel()

		store, res, err := w.ctrl.Execute(ctx, req)
		fyne.Do(func() {
			w.finishExecuteUI(gen, store, res, err)
		})
	}()
}

func (w *SetupWizard) finishExecuteUI(gen uint64, store controller.StoreClient, res controller.SetupResult, err error) {
	w.mu.Lock()
	stale := w.closed || w.opGen != gen
	if !stale {
		w.activeCancel = nil
	}
	w.mu.Unlock()

	if stale {
		if store != nil {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = store.Close(closeCtx)
			closeCancel()
		}

		return
	}

	w.setRunning(false, "")

	if err != nil {
		w.showError(formatSetupError(err))

		return
	}

	w.clearUnlockedKeyringPW()

	w.mu.Lock()
	w.completedStore = store
	w.completedResult = res
	w.mu.Unlock()

	w.renderDoneSummary(res)
	w.setStep(SetupStepDone)
}

func (w *SetupWizard) finishAndOpenVault() {
	w.mu.Lock()
	if w.closed || w.completedHanded || w.completedStore == nil {
		w.mu.Unlock()

		return
	}

	w.completedHanded = true
	store := w.completedStore
	res := w.completedResult
	onCompleted := w.OnCompleted
	w.mu.Unlock()

	w.Wipe()
	w.window.SetCloseIntercept(nil)

	if onCompleted != nil {
		onCompleted(store, res)
	}

	w.window.Close()
}

func (w *SetupWizard) setRunning(running bool, statusText string) {
	w.mu.Lock()
	w.running = running
	w.mu.Unlock()

	if running {
		w.progressStatusLabel.SetText(sanitize.Untrusted(statusText))
		w.progressBox.Show()
		w.progressBar.Start()
		w.backBtn.Disable()
		w.nextBtn.Disable()
		w.cryptoSelect.Disable()
		w.storageSelect.Disable()
		w.keySourceRadio.Disable()
		w.genPassBtn.Disable()
		w.keyringUnlockBtn.Disable()
		w.refreshKeysBtn.Disable()

		return
	}

	w.progressBar.Stop()
	w.progressBox.Hide()
	w.progressStatusLabel.SetText("")
	w.backBtn.Enable()
	w.nextBtn.Enable()
	w.cryptoSelect.Enable()
	w.storageSelect.Enable()
	w.keySourceRadio.Enable()
	w.genPassBtn.Enable()
	w.keyringUnlockBtn.Enable()
	w.refreshKeysBtn.Enable()
}

func (w *SetupWizard) clearPassphraseEntries() {
	w.mu.Lock()
	w.suppressPassEdit = true
	w.passGenerated = false
	w.passShown = false
	w.mu.Unlock()

	w.passEntry.Password = true
	w.confirmPassEntry.Password = true
	w.passEntry.SetText("")
	w.confirmPassEntry.SetText("")
	w.passEntry.Refresh()
	w.confirmPassEntry.Refresh()
	w.togglePassBtn.SetText("Show")
	w.savedPassCheck.SetChecked(false)
	w.savedPassCheck.Hide()
	w.keyringUnlockEntry.SetText("")

	w.mu.Lock()
	w.suppressPassEdit = false
	w.mu.Unlock()
}

func (w *SetupWizard) clearUnlockedKeyringPW() {
	w.mu.Lock()
	clear(w.unlockedKeyringPW)
	w.unlockedKeyringPW = nil
	w.unlockedKeyringBE = ""
	w.mu.Unlock()
}

func (w *SetupWizard) setUnlockedKeyringPW(backend string, pw []byte) {
	w.mu.Lock()
	clear(w.unlockedKeyringPW)
	w.unlockedKeyringBE = backend
	w.unlockedKeyringPW = slices.Clone(pw)
	w.mu.Unlock()
}

func (w *SetupWizard) showError(msg string) {
	w.errorLabel.SetText(sanitize.Truncated(strings.TrimSpace(msg), 240))
	w.errorLabel.Show()
}

func (w *SetupWizard) clearError() {
	w.errorLabel.SetText("")
	w.errorLabel.Hide()
}

func formatSetupError(err error) string {
	if errors.Is(err, controller.ErrInvalidPassphrase) {
		return "Incorrect keyring passphrase. Please try again."
	}

	if errors.Is(err, controller.ErrAlreadyInitialized) {
		return "A password store is already initialized at this location."
	}

	if errors.Is(err, controller.ErrDeclined) {
		return "Operation canceled because a security confirmation was declined."
	}

	return sanitize.Truncated(err.Error(), 220)
}

func setupModeSubtitle(mode controller.SetupMode) string {
	switch mode {
	case controller.SetupModeClone:
		return "Clone an existing Git password store repository"
	case controller.SetupModeCreateTeam:
		return "Create your personal vault and a new shared team vault"
	case controller.SetupModeJoinTeam:
		return "Create your personal vault and join an existing team vault"
	case controller.SetupModeNew:
		return "Configure encryption, key pair, and storage for your new vault"
	default:
		return "Configure encryption, key pair, and storage for your new vault"
	}
}

func setupSubmitButtonLabel(mode controller.SetupMode) string {
	switch mode {
	case controller.SetupModeClone:
		return "Clone Vault"
	case controller.SetupModeCreateTeam:
		return "Create Personal & Team Vault"
	case controller.SetupModeJoinTeam:
		return "Initialize & Join Team"
	case controller.SetupModeNew:
		return "Initialize Vault"
	default:
		return "Initialize Vault"
	}
}

func setupRunningStatusText(mode controller.SetupMode) string {
	switch mode {
	case controller.SetupModeClone:
		return "Cloning repository and verifying password store..."
	case controller.SetupModeCreateTeam:
		return "Initializing personal vault and team submount..."
	case controller.SetupModeJoinTeam:
		return "Cloning team repository and initializing personal vault..."
	case controller.SetupModeNew:
		return "Generating key pair and initializing vault..."
	default:
		return "Generating key pair and initializing vault..."
	}
}

package views

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const (
	prefAutoLockMinutes   = "gui.autolock-minutes"
	prefClearClipOnLock   = "gui.clear-clipboard-on-lock"
	defaultWindowWidth    = 1100
	defaultWindowHeight   = 700
	defaultSplitOffset    = 0.30
	sidebarRailWidth      = float32(186)
	syncOperationTimeout  = 2 * time.Minute
	lockClearClipTimeout  = 5 * time.Second
	refreshVaultTimeout   = 15 * time.Second
	policyInspectTimeout  = 5 * time.Second
	maxAutoLockMinutesOpt = 1440
)

// NavSection identifies the active top-level view shown in MainWindow.
type NavSection string

const (
	// NavSectionVault displays the split secret tree and detail/editor/conflict pane.
	NavSectionVault NavSection = "vault"
	// NavSectionMounts displays the mounts management panel.
	NavSectionMounts NavSection = "mounts"
	// NavSectionRecipients displays the recipients diagnostics and management panel.
	NavSectionRecipients NavSection = "recipients"
	// NavSectionPasskeys displays the passkeys browser and CXF import/export panel.
	NavSectionPasskeys NavSection = "passkeys"
	// NavSectionAudit displays the explicitly-triggered vault audit and HIBP panel.
	NavSectionAudit NavSection = "audit"
	// NavSectionPair displays the offline gopass pair desktop QR wizard.
	NavSectionPair NavSection = "pair"
)

// MainWindowConfig groups the dependencies needed to construct MainWindow.
type MainWindowConfig struct {
	App           fyne.App
	Store         controller.StoreClient
	ClipWriter    controller.ClipboardWriter
	Title         string
	Theme         *uitheme.Theme
	AsyncStoreOps bool
}

// MainWindow is the main split-pane desktop vault shell featuring a branded
// left navigation rail, single-active-child content swapping, lazy-initialized
// management views, global shortcuts (Ctrl+K/Cmd+K, Ctrl+L/Cmd+L), concealed
// clipboard countdown banner, and a branded backend-aware LockScreen.
type MainWindow struct {
	fyneApp  fyne.App
	window   fyne.Window
	store    controller.StoreClient
	vault    *controller.VaultController
	syncCtrl *controller.SyncController
	clipCtrl *controller.ClipboardController
	autoLock *controller.AutoLockController
	asyncOps bool

	treeView       *TreeView
	detailView     *DetailView
	editorView     *SecretEditor
	conflictView   *ConflictView
	mountsView     *MountsView
	recipientsView *RecipientsView
	passkeysView   *PasskeysView
	auditView      *AuditView
	pairView       *PairView
	vaultPane      fyne.CanvasObject
	mainSwap       *SwapContainer
	rightSwap      *SwapContainer

	OnNewSecret          func()
	OnLockDismissModals  func()
	OnLockStateChanged   func(locked bool)
	OnTraySettingChanged func(enabled bool)
	OnWindowClose        func()
	ConfirmDeleteFunc    func(path string, onResult func(confirmed bool))
	PromptRenameFunc     func(src string, onResult func(dst string, confirmed bool))
	ConfirmOverwriteFunc func(path string, onResult func(confirmed bool))

	syncBtn          *widget.Button
	conflictsBtn     *widget.Button
	lockBtn          *widget.Button
	newSecretBtn     *widget.Button
	settingsBtn      *widget.Button
	themeBtn         *widget.Button
	navVaultBtn      *widget.Button
	navMountsBtn     *widget.Button
	navRecipientsBtn *widget.Button
	navPasskeysBtn   *widget.Button
	navAuditBtn      *widget.Button
	navPairBtn       *widget.Button
	activeSection    NavSection

	syncStatusLabel *widget.Label
	clipBanner      *fyne.Container
	clipStatusLabel *widget.Label
	clipClearBtn    *widget.Button

	unlockedContent fyne.CanvasObject
	lockScreen      *LockScreen

	dialogMu            sync.Mutex
	activeDialog        dialog.Dialog
	activeDialogCleanup func()
	shortcuts           fyne.ShortcutHandler

	clipTickMu   sync.Mutex
	clipTickStop chan struct{}
	clipTickWG   sync.WaitGroup

	bgMu         sync.Mutex
	selectGen    uint64
	selectCancel context.CancelFunc
	policyGen    uint64
	policyCancel context.CancelFunc
	refreshGen   uint64
	refreshCanFn context.CancelFunc
	bgWG         sync.WaitGroup

	themeMu     sync.RWMutex
	activeTheme *uitheme.Theme

	uiMu          sync.Mutex
	closed        bool
	unlockState   controller.UnlockState
	lockedUIShown atomic.Bool
}

// NewMainWindow builds and wires the complete main vault window shell.
func NewMainWindow(cfg MainWindowConfig) *MainWindow {
	title := sanitize.Untrusted(cfg.Title)
	if title == "" {
		title = "gopass"
	}

	win := cfg.App.NewWindow(title)
	win.SetIcon(assets.AppIcon())
	win.Resize(fyne.NewSize(defaultWindowWidth, defaultWindowHeight))

	activeTheme := cfg.Theme
	if activeTheme == nil {
		activeTheme = uitheme.New(uitheme.LoadConfig(cfg.App.Preferences()))
	}

	mw := &MainWindow{
		fyneApp:     cfg.App,
		window:      win,
		store:       cfg.Store,
		vault:       controller.NewVaultController(cfg.Store),
		asyncOps:    cfg.AsyncStoreOps,
		activeTheme: activeTheme,
	}

	mw.initControllers(cfg)
	mw.initVaultViews(cfg, win)
	mw.buildShellLayout()

	mw.lockScreen = NewLockScreen(cfg.Store, cfg.AsyncStoreOps)
	mw.lockScreen.OnUnlocked = mw.Unlock

	win.SetContent(mw.unlockedContent)
	mw.registerShortcuts()

	return mw
}

func (m *MainWindow) initControllers(cfg MainWindowConfig) {
	autoLockMin := controller.DefaultAutoLockMin
	clearOnLock := true
	if prefs := cfg.App.Preferences(); prefs != nil {
		autoLockMin = prefs.IntWithFallback(prefAutoLockMinutes, controller.DefaultAutoLockMin)
		clearOnLock = prefs.BoolWithFallback(prefClearClipOnLock, true)
	}

	m.clipCtrl = controller.NewClipboardController(cfg.ClipWriter, controller.DefaultClipTimeout, m.onClipboardStateChanged)
	m.clipCtrl.SetClearOnLock(clearOnLock)

	m.syncCtrl = controller.NewSyncController(cfg.Store, m.onSyncStateChanged)
	m.syncCtrl.SetOnPinMismatch(m.handleRecipientPinMismatch)
	m.autoLock = controller.NewAutoLockController(cfg.Store, time.Duration(autoLockMin)*time.Minute, m.onAutoLocked)

	// Register pure-Go buffer wipe hooks executed synchronously on every lock transition.
	m.autoLock.RegisterWipeHook(func() {
		m.cancelBackgroundOps()
		m.vault.SetLocked(true)
		m.syncCtrl.ClearSensitiveState()
		if m.detailView != nil {
			m.detailView.StopBackground()
		}

		m.stopManagementBackgrounds()
		m.stopClipboardTicker()

		m.uiMu.Lock()
		onLockDismiss := m.OnLockDismissModals
		m.uiMu.Unlock()
		if onLockDismiss != nil {
			onLockDismiss()
		}

		clearCtx, cancel := context.WithTimeout(context.Background(), lockClearClipTimeout)
		_ = m.clipCtrl.ClearOnLock(clearCtx)
		cancel()
	})
}

func (m *MainWindow) initVaultViews(cfg MainWindowConfig, win fyne.Window) {
	m.treeView = NewTreeView(m.vault, m.autoLock, m.handleSelectSecret, m.handleMountFilterChanged)

	m.detailView = NewDetailView(cfg.Store, m.vault, m.clipCtrl, m.autoLock, win)
	m.detailView.AsyncOps = cfg.AsyncStoreOps
	m.detailView.OnStatus = m.setStatusMessage
	m.detailView.OnNavigate = m.handleSelectSecret
	m.detailView.OnEdit = m.handleEditSecret
	m.detailView.OnRename = m.handleRenameSecret
	m.detailView.OnDelete = m.handleDeleteSecret
	m.detailView.OnShortcut = m.TypedShortcut

	m.editorView = NewSecretEditor(cfg.Store, m.vault, m.autoLock, win)
	m.editorView.OnStatus = m.setStatusMessage
	m.editorView.OnSaved = m.handleEditorSaved
	m.editorView.OnCancel = m.handleEditorCanceled
	m.editorView.CanvasObject().Hide()

	m.conflictView = NewConflictView(cfg.Store, m.syncCtrl, m.autoLock, win)
	m.conflictView.OnStatus = m.setStatusMessage
	m.conflictView.OnClose = m.showDetailPane
	m.conflictView.OnResolved = m.handleConflictResolved
	m.conflictView.CanvasObject().Hide()
}

func (m *MainWindow) buildShellLayout() {
	m.syncBtn = widget.NewButtonWithIcon("Sync", theme.ViewRefreshIcon(), m.handleSyncClicked)
	m.conflictsBtn = widget.NewButtonWithIcon("Conflicts", theme.WarningIcon(), m.handleOpenConflicts)
	m.conflictsBtn.Importance = widget.WarningImportance
	m.conflictsBtn.Hide()
	m.newSecretBtn = widget.NewButtonWithIcon("New Secret", theme.ContentAddIcon(), m.handleNewSecret)
	m.newSecretBtn.Importance = widget.HighImportance

	m.lockBtn = widget.NewButtonWithIcon("Lock Vault", theme.LogoutIcon(), func() {
		m.LockNow(controller.LockReasonManual)
	})
	m.lockBtn.Alignment = widget.ButtonAlignLeading
	m.lockBtn.Importance = widget.LowImportance

	m.settingsBtn = widget.NewButtonWithIcon("Settings", theme.SettingsIcon(), m.handleOpenSettings)
	m.settingsBtn.Alignment = widget.ButtonAlignLeading
	m.settingsBtn.Importance = widget.LowImportance

	m.themeBtn = widget.NewButtonWithIcon(m.themeButtonLabel(), theme.ColorPaletteIcon(), m.handleCycleThemeMode)
	m.themeBtn.Alignment = widget.ButtonAlignLeading
	m.themeBtn.Importance = widget.LowImportance

	sidebar := m.buildSidebarRail()

	actionBarInner := container.NewBorder(
		nil,
		nil,
		container.NewHBox(m.newSecretBtn, m.syncBtn, m.conflictsBtn),
		nil,
	)
	actionBar := container.NewVBox(
		NewSurfacePanel(theme.ColorNameHeaderBackground, 8, actionBarInner),
		widget.NewSeparator(),
	)

	// Bottom status bar with sync status + concealed clipboard countdown banner.
	m.syncStatusLabel = widget.NewLabel("Ready")
	m.clipStatusLabel = widget.NewLabel("")
	m.clipClearBtn = widget.NewButton("Clear Clipboard", m.handleClearClipboard)
	m.clipClearBtn.Importance = widget.WarningImportance
	m.clipBanner = container.NewHBox(m.clipStatusLabel, m.clipClearBtn)
	m.clipBanner.Hide()

	statusBar := container.NewVBox(
		widget.NewSeparator(),
		NewSurfacePanel(theme.ColorNameHeaderBackground, 6, container.NewBorder(
			nil,
			nil,
			m.syncStatusLabel,
			m.clipBanner,
		)),
	)

	m.rightSwap = NewSwapContainer(m.detailView.CanvasObject())
	split := container.NewHSplit(m.treeView.CanvasObject(), m.rightSwap.CanvasObject())
	split.Offset = defaultSplitOffset
	m.vaultPane = split

	m.mainSwap = NewSwapContainer(m.vaultPane)
	m.setActiveSectionVisible(NavSectionVault)

	mainColumn := container.NewBorder(actionBar, statusBar, nil, nil, m.mainSwap.CanvasObject())
	m.unlockedContent = container.NewBorder(nil, nil, sidebar, nil, mainColumn)
}

func (m *MainWindow) buildSidebarRail() fyne.CanvasObject {
	brandTitle := NewThemedText(
		"gopass",
		theme.ColorNameForeground,
		theme.SizeNameSubHeadingText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	brandHeader := container.NewHBox(
		assets.NewIconImage(28),
		NewHSpacer(4),
		container.NewCenter(brandTitle),
	)

	m.navVaultBtn = newRailButton("Vault", theme.HomeIcon(), m.OpenVault)
	m.navMountsBtn = newRailButton("Mounts", theme.FolderIcon(), m.OpenMounts)
	m.navRecipientsBtn = newRailButton("Recipients", theme.AccountIcon(), m.OpenRecipients)
	m.navPasskeysBtn = newRailButton("Passkeys", theme.ConfirmIcon(), m.OpenPasskeys)
	m.navAuditBtn = newRailButton("Audit", theme.WarningIcon(), m.OpenAudit)
	m.navPairBtn = newRailButton("Pair Device", theme.MailSendIcon(), m.OpenPair)

	navItems := container.NewVBox(
		brandHeader,
		NewVSpacer(8),
		widget.NewSeparator(),
		NewVSpacer(6),
		m.navVaultBtn,
		m.navMountsBtn,
		m.navRecipientsBtn,
		m.navPasskeysBtn,
		m.navAuditBtn,
		m.navPairBtn,
	)

	bottomItems := container.NewVBox(
		widget.NewSeparator(),
		NewVSpacer(4),
		m.themeBtn,
		m.settingsBtn,
		m.lockBtn,
	)

	railBody := container.NewBorder(navItems, bottomItems, nil, nil, layout.NewSpacer())
	railPanel := NewSurfacePanel(uitheme.ColorNameSidebarBackground, 10, railBody)

	return container.NewBorder(nil, nil, nil, widget.NewSeparator(), NewFixedWidth(sidebarRailWidth, railPanel))
}

func newRailButton(label string, icon fyne.Resource, onTap func()) *widget.Button {
	btn := widget.NewButtonWithIcon(label, icon, onTap)
	btn.Alignment = widget.ButtonAlignLeading
	btn.Importance = widget.LowImportance

	return btn
}

// Window returns the underlying fyne.Window.
func (m *MainWindow) Window() fyne.Window { return m.window }

// Vault returns the underlying VaultController.
func (m *MainWindow) Vault() *controller.VaultController { return m.vault }

// AutoLock returns the underlying AutoLockController.
func (m *MainWindow) AutoLock() *controller.AutoLockController { return m.autoLock }

// Clipboard returns the underlying ClipboardController.
func (m *MainWindow) Clipboard() *controller.ClipboardController { return m.clipCtrl }

// Sync returns the underlying SyncController.
func (m *MainWindow) Sync() *controller.SyncController { return m.syncCtrl }

// Tree returns the embedded TreeView.
func (m *MainWindow) Tree() *TreeView { return m.treeView }

// Detail returns the embedded DetailView.
func (m *MainWindow) Detail() *DetailView { return m.detailView }

// Editor returns the embedded SecretEditor.
func (m *MainWindow) Editor() *SecretEditor { return m.editorView }

// EditorVisible reports whether the secret editor is currently visible.
func (m *MainWindow) EditorVisible() bool { return m.editorView.CanvasObject().Visible() }

// Conflicts returns the embedded ConflictView.
func (m *MainWindow) Conflicts() *ConflictView { return m.conflictView }

// ConflictsVisible reports whether the Git conflict resolver pane is currently visible.
func (m *MainWindow) ConflictsVisible() bool { return m.conflictView.CanvasObject().Visible() }

// ConflictsButton returns the toolbar button that opens the conflict resolver.
func (m *MainWindow) ConflictsButton() *widget.Button { return m.conflictsBtn }

// LockScreen returns the branded LockScreen component.
func (m *MainWindow) LockScreen() *LockScreen { return m.lockScreen }

// ThemeButton returns the quick theme mode toggle button in the sidebar rail.
func (m *MainWindow) ThemeButton() *widget.Button { return m.themeBtn }

// ThemeConfig returns the active theme configuration.
func (m *MainWindow) ThemeConfig() uitheme.Config {
	m.themeMu.RLock()
	defer m.themeMu.RUnlock()

	return m.activeTheme.Config()
}

// CurrentTheme returns the active *uitheme.Theme instance.
func (m *MainWindow) CurrentTheme() *uitheme.Theme {
	m.themeMu.RLock()
	defer m.themeMu.RUnlock()

	return m.activeTheme
}

// ApplyThemeConfig updates the active gopass theme live and refreshes rail controls.
func (m *MainWindow) ApplyThemeConfig(cfg uitheme.Config) {
	next := uitheme.New(cfg)
	m.themeMu.Lock()
	m.activeTheme = next
	m.themeMu.Unlock()

	if m.fyneApp != nil && m.fyneApp.Settings() != nil {
		m.fyneApp.Settings().SetTheme(next)
	}

	if m.themeBtn != nil {
		m.themeBtn.SetText(m.themeButtonLabel())
	}
}

func (m *MainWindow) themeButtonLabel() string {
	switch m.ThemeConfig().Mode {
	case uitheme.ModeLight:
		return "Theme: Light"
	case uitheme.ModeDark:
		return "Theme: Dark"
	case uitheme.ModeAuto:
		return "Theme: Auto"
	default:
		return "Theme: Auto"
	}
}

func (m *MainWindow) handleCycleThemeMode() {
	if m.IsLocked() {
		return
	}

	m.autoLock.Touch()

	cfg := m.ThemeConfig()
	cfg.Mode = uitheme.NextMode(cfg.Mode)
	if prefs := m.fyneApp.Preferences(); prefs != nil {
		uitheme.SaveConfig(prefs, cfg)
	}

	m.ApplyThemeConfig(cfg)
	m.setStatusMessage("Theme: " + uitheme.ModeLabel(cfg.Mode))
}

// MountsView returns the lazily-initialized MountsView panel.
func (m *MainWindow) MountsView() *MountsView { return m.ensureMountsView() }

// RecipientsView returns the lazily-initialized RecipientsView panel.
func (m *MainWindow) RecipientsView() *RecipientsView { return m.ensureRecipientsView() }

// PasskeysView returns the lazily-initialized PasskeysView panel.
func (m *MainWindow) PasskeysView() *PasskeysView { return m.ensurePasskeysView() }

// AuditView returns the lazily-initialized AuditView panel.
func (m *MainWindow) AuditView() *AuditView { return m.ensureAuditView() }

// PairView returns the lazily-initialized PairView desktop QR wizard.
func (m *MainWindow) PairView() *PairView { return m.ensurePairView() }

// ActiveSection returns the currently visible top-level NavSection.
func (m *MainWindow) ActiveSection() NavSection {
	m.uiMu.Lock()
	defer m.uiMu.Unlock()

	return m.activeSection
}

// OpenVault switches MainWindow to the primary Vault view.
func (m *MainWindow) OpenVault() { m.switchSection(NavSectionVault) }

// OpenMounts switches MainWindow to the Mounts management panel and refreshes it.
func (m *MainWindow) OpenMounts() { m.switchSection(NavSectionMounts) }

// OpenRecipients switches MainWindow to the Recipients panel and refreshes it.
func (m *MainWindow) OpenRecipients() { m.switchSection(NavSectionRecipients) }

// OpenPasskeys switches MainWindow to the Passkeys panel and refreshes it.
func (m *MainWindow) OpenPasskeys() { m.switchSection(NavSectionPasskeys) }

// OpenAudit switches MainWindow to the Audit & HIBP panel without triggering any audit call.
func (m *MainWindow) OpenAudit() { m.switchSection(NavSectionAudit) }

// OpenPair switches MainWindow to the gopass pair QR wizard and refreshes mounts.
func (m *MainWindow) OpenPair() { m.switchSection(NavSectionPair) }

// VaultNavButton returns the navigation button for the Vault view.
func (m *MainWindow) VaultNavButton() *widget.Button { return m.navVaultBtn }

// MountsNavButton returns the navigation button for the Mounts view.
func (m *MainWindow) MountsNavButton() *widget.Button { return m.navMountsBtn }

// RecipientsNavButton returns the navigation button for the Recipients view.
func (m *MainWindow) RecipientsNavButton() *widget.Button { return m.navRecipientsBtn }

// PasskeysNavButton returns the navigation button for the Passkeys view.
func (m *MainWindow) PasskeysNavButton() *widget.Button { return m.navPasskeysBtn }

// AuditNavButton returns the navigation button for the Audit & HIBP view.
func (m *MainWindow) AuditNavButton() *widget.Button { return m.navAuditBtn }

// PairNavButton returns the navigation button for the Pair Wizard view.
func (m *MainWindow) PairNavButton() *widget.Button { return m.navPairBtn }

// ToolbarButtons returns toolbar buttons (sync, lock, new secret, settings) for headless UI tests.
func (m *MainWindow) ToolbarButtons() (*widget.Button, *widget.Button, *widget.Button, *widget.Button) {
	return m.syncBtn, m.lockBtn, m.newSecretBtn, m.settingsBtn
}

// UnlockButton returns the unlock button shown on the locked overlay.
func (m *MainWindow) UnlockButton() *widget.Button { return m.lockScreen.UnlockButton() }

// IsLocked reports whether the window is currently locked.
func (m *MainWindow) IsLocked() bool { return m.autoLock.IsLocked() }

// IsLockedUI reports whether the locked overlay has been applied and all UI
// buffers have finished wiping.
func (m *MainWindow) IsLockedUI() bool { return m.lockedUIShown.Load() }

// StatusText returns the current status bar message.
func (m *MainWindow) StatusText() string {
	m.uiMu.Lock()
	defer m.uiMu.Unlock()

	return m.syncStatusLabel.Text
}

// WaitPending waits for all asynchronous background store operations (secret
// selection, policy checks, vault refresh, lock-screen unlock) to complete.
func (m *MainWindow) WaitPending() {
	m.bgWG.Wait()
	if m.detailView != nil {
		m.detailView.WaitPending()
	}

	if m.lockScreen != nil {
		m.lockScreen.WaitPending()
	}
}

// ApplyStartupLock inspects the configured LockOnStartupMode and backend unlock
// status. When startup locking applies, MainWindow enters the branded locked
// state without flushing existing OS/GPG agents and returns true.
func (m *MainWindow) ApplyStartupLock(ctx context.Context, mode controller.LockOnStartupMode) bool {
	shouldLock, state := controller.ResolveStartupLock(ctx, m.store, mode)

	m.uiMu.Lock()
	m.unlockState = state
	if !shouldLock {
		m.uiMu.Unlock()

		return false
	}

	m.autoLock.SetInitialLocked(controller.LockReasonStartup)
	m.vault.SetLocked(true)
	m.lockScreen.Configure(controller.LockReasonStartup, state)
	m.window.SetContent(m.lockScreen.CanvasObject())
	m.lockedUIShown.Store(true)
	onLockState := m.OnLockStateChanged
	m.uiMu.Unlock()

	m.lockScreen.FocusInput(m.window.Canvas())

	if onLockState != nil {
		onLockState(true)
	}

	return true
}

// Refresh reloads mounts and secrets from StoreClient and updates toolbar policy gating.
func (m *MainWindow) Refresh(ctx context.Context) error {
	if m.IsLocked() {
		return controller.ErrLocked
	}

	if err := m.vault.Refresh(ctx); err != nil {
		m.setStatusMessage("Refresh failed: " + sanitize.Untrusted(err.Error()))

		return err
	}

	m.treeView.Refresh()
	m.updateVaultSummary()
	m.updateNewSecretGating(ctx, m.treeView.MountFilter())

	return nil
}

func (m *MainWindow) refreshAsync() {
	if !m.asyncOps {
		ctx, cancel := context.WithTimeout(context.Background(), refreshVaultTimeout)
		defer cancel()

		_ = m.Refresh(ctx)

		return
	}

	m.cancelRefreshOp()
	ctx, cancel := context.WithTimeout(context.Background(), refreshVaultTimeout)

	m.bgMu.Lock()
	m.refreshGen++
	gen := m.refreshGen
	m.refreshCanFn = cancel
	m.bgMu.Unlock()

	filter := m.treeView.MountFilter()
	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		defer cancel()

		err := m.vault.Refresh(ctx)
		var pol controller.EffectivePolicy
		var polErr error
		if err == nil && m.store != nil {
			target := filter
			if target == "" {
				target = controller.RootMountFilter
			}

			pol, polErr = m.store.EffectivePolicy(ctx, target)
		}

		fyne.Do(func() {
			m.bgMu.Lock()
			stale := m.refreshGen != gen
			if !stale {
				m.refreshCanFn = nil
			}
			m.bgMu.Unlock()

			if stale || m.isClosed() || m.IsLocked() {
				return
			}

			if err != nil {
				m.setStatusMessage("Refresh failed: " + sanitize.Untrusted(err.Error()))

				return
			}

			m.treeView.Refresh()
			m.updateVaultSummary()
			m.applyNewSecretGating(pol, polErr)
		})
	}()
}

func (m *MainWindow) updateVaultSummary() {
	if m.detailView == nil || m.vault == nil {
		return
	}

	m.detailView.SetVaultSummary(len(m.vault.Paths()), len(m.vault.Mounts()))
}

// LockNow immediately wipes UI buffers on the UI thread, invokes AutoLockController.LockNow,
// and shows the branded lock screen.
func (m *MainWindow) LockNow(reason controller.LockReason) {
	m.cancelBackgroundOps()
	m.stopClipboardTicker()

	m.uiMu.Lock()
	if !m.closed {
		m.wipeUIAndShowLockedLocked(reason)
	}
	m.uiMu.Unlock()

	_ = m.autoLock.LockNow(reason)
}

// ShowAndFocus displays and raises the main vault window.
func (m *MainWindow) ShowAndFocus() {
	if m.isClosed() {
		return
	}

	m.window.Show()
	m.window.RequestFocus()
	if m.IsLocked() {
		m.lockScreen.FocusInput(m.window.Canvas())
	}
}

// TriggerSync starts an asynchronous SyncAll run using the toolbar sync flow.
func (m *MainWindow) TriggerSync() {
	m.handleSyncClicked()
}

// SelectSecret opens path in the secret detail pane when the vault is unlocked.
func (m *MainWindow) SelectSecret(path string) {
	if path == "" || m.IsLocked() || m.isClosed() {
		return
	}

	m.handleSelectSecret(path)
}

// Unlock exits the locked overlay, unlocks controllers, and refreshes the vault tree.
func (m *MainWindow) Unlock() {
	m.uiMu.Lock()
	m.lockedUIShown.Store(false)
	m.autoLock.Unlock()
	m.vault.SetLocked(false)
	m.lockScreen.Wipe()
	m.window.SetContent(m.unlockedContent)
	m.syncStatusLabel.SetText("Vault unlocked")
	onLockState := m.OnLockStateChanged
	m.uiMu.Unlock()

	if onLockState != nil {
		onLockState(false)
	}

	m.refreshAsync()
}

// Close stops timers and background goroutines and wipes decrypted UI buffers.
func (m *MainWindow) Close() {
	m.uiMu.Lock()
	if m.closed {
		m.uiMu.Unlock()

		return
	}

	m.closed = true
	onClose := m.OnWindowClose
	m.uiMu.Unlock()

	if onClose != nil {
		onClose()
	}

	m.cancelBackgroundOps()
	m.autoLock.Stop()
	m.stopClipboardTicker()
	m.clipCtrl.Stop()
	m.lockScreen.Close()
	m.WaitPending()

	m.dismissActiveDialog()

	m.uiMu.Lock()
	m.wipeManagementViewsLocked()
	m.conflictView.Wipe()
	m.editorView.Wipe()
	m.detailView.Wipe()
	m.vault.WipeBuffers()
	m.uiMu.Unlock()
}

func (m *MainWindow) isClosed() bool {
	m.uiMu.Lock()
	defer m.uiMu.Unlock()

	return m.closed
}

// TypedShortcut dispatches a registered global shortcut (such as Ctrl+K / Cmd+K
// or Ctrl+L / Cmd+L) via MainWindow's ShortcutHandler.
func (m *MainWindow) TypedShortcut(sc fyne.Shortcut) {
	m.shortcuts.TypedShortcut(sc)
}

func (m *MainWindow) registerShortcuts() {
	canvas := m.window.Canvas()

	searchShortcut := &desktop.CustomShortcut{
		KeyName:  fyne.KeyK,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	searchHandler := func(_ fyne.Shortcut) {
		if m.IsLocked() {
			return
		}

		m.autoLock.Touch()
		if m.ActiveSection() != NavSectionVault {
			m.OpenVault()
		}

		m.treeView.FocusSearch(m.window.Canvas())
	}

	lockShortcut := &desktop.CustomShortcut{
		KeyName:  fyne.KeyL,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	lockHandler := func(_ fyne.Shortcut) {
		m.LockNow(controller.LockReasonManual)
	}

	m.shortcuts.AddShortcut(searchShortcut, searchHandler)
	m.shortcuts.AddShortcut(lockShortcut, lockHandler)

	if canvas != nil {
		canvas.AddShortcut(searchShortcut, searchHandler)
		canvas.AddShortcut(lockShortcut, lockHandler)
	}
}

func (m *MainWindow) onAutoLocked(reason controller.LockReason) {
	if m.isClosed() {
		return
	}

	m.cancelBackgroundOps()
	m.stopClipboardTicker()

	fyne.Do(func() {
		m.uiMu.Lock()
		if m.closed {
			m.uiMu.Unlock()

			return
		}

		onLockState := m.OnLockStateChanged
		m.wipeUIAndShowLockedLocked(reason)
		m.uiMu.Unlock()

		if onLockState != nil {
			onLockState(true)
		}
	})
}

func (m *MainWindow) wipeUIAndShowLockedLocked(reason controller.LockReason) {
	m.dismissActiveDialog()

	m.wipeManagementViewsLocked()
	m.conflictView.Wipe()
	m.editorView.Wipe()
	m.setActiveSectionVisibleLocked(NavSectionVault)
	m.showDetailPane()
	m.detailView.Wipe()
	m.treeView.ClearSearch()
	m.conflictsBtn.Hide()
	m.clipStatusLabel.SetText("")
	m.clipBanner.Hide()

	state := m.unlockStateAfterLockLocked()
	m.lockScreen.Configure(reason, state)
	m.window.SetContent(m.lockScreen.CanvasObject())
	m.lockedUIShown.Store(true)
	m.lockScreen.FocusInput(m.window.Canvas())
}

func (m *MainWindow) unlockStateAfterLockLocked() controller.UnlockState {
	if m.unlockState.NeedsPassphrase || len(m.unlockState.Backends) > 0 {
		st := m.unlockState
		st.AlreadyUnlocked = false

		return st
	}

	ctx, cancel := context.WithTimeout(context.Background(), policyInspectTimeout)
	defer cancel()

	st := controller.InspectUnlockState(ctx, m.store)
	st.AlreadyUnlocked = false
	m.unlockState = st

	return st
}

func (m *MainWindow) setActiveDialog(dlg dialog.Dialog, cleanup func()) {
	m.dialogMu.Lock()
	m.activeDialog = dlg
	m.activeDialogCleanup = cleanup
	m.dialogMu.Unlock()
}

func (m *MainWindow) clearActiveDialog() {
	m.dialogMu.Lock()
	m.activeDialog = nil
	m.activeDialogCleanup = nil
	m.dialogMu.Unlock()
}

func (m *MainWindow) dismissActiveDialog() {
	m.dialogMu.Lock()
	dlg := m.activeDialog
	cleanup := m.activeDialogCleanup
	m.activeDialog = nil
	m.activeDialogCleanup = nil
	m.dialogMu.Unlock()

	if cleanup != nil {
		cleanup()
	}

	if dlg != nil {
		dlg.Hide()
	}
}

func (m *MainWindow) setStatusMessage(msg string) {
	m.syncStatusLabel.SetText(sanitize.Truncated(msg, 120))
}

func (m *MainWindow) cancelBackgroundOps() {
	m.cancelSelectOp()
	m.cancelPolicyOp()
	m.cancelRefreshOp()
}

func (m *MainWindow) cancelSelectOp() {
	m.bgMu.Lock()
	m.selectGen++
	cancel := m.selectCancel
	m.selectCancel = nil
	m.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func (m *MainWindow) cancelPolicyOp() {
	m.bgMu.Lock()
	m.policyGen++
	cancel := m.policyCancel
	m.policyCancel = nil
	m.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func (m *MainWindow) cancelRefreshOp() {
	m.bgMu.Lock()
	m.refreshGen++
	cancel := m.refreshCanFn
	m.refreshCanFn = nil
	m.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func formatLockReason(reason controller.LockReason) string {
	switch reason {
	case controller.LockReasonStartup:
		return "Locked on startup."
	case controller.LockReasonManual:
		return "Locked manually."
	case controller.LockReasonIdle:
		return "Locked automatically after inactivity."
	case controller.LockReasonOSScreenLock:
		return "Locked on OS screen lock."
	case controller.LockReasonOSSleep:
		return "Locked on OS sleep."
	default:
		return "Locked."
	}
}

// Command gopass-gui launches the official cross-platform desktop GUI for gopass.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
	"github.com/gopasspw/gopass/pkg/clipboard"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/core"
	"github.com/gopasspw/gopass-gui/internal/lock"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/tray"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
	"github.com/gopasspw/gopass-gui/internal/views"
)

const (
	appID                = "pw.gopass.GopassGUI"
	prefAutoLockMinutes  = "gui.autolock-minutes"
	prefClearClipOnLock  = "gui.clear-clipboard-on-lock"
	prefLockOnStartup    = "gui.lock-on-startup"
	defaultClipTimeout   = 45
	maxUnclipTimeoutSec  = 86400 // 24 hours, matching gopass CLI unclip clamp.
	startupTimeout       = 15 * time.Second
	shutdownTimeout      = 5 * time.Second
	lockClearClipTimeout = 5 * time.Second
	secretServiceTimeout = 2 * time.Second
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

type cliOptions struct {
	quick       bool
	unclip      bool
	force       bool
	showVersion bool
	timeout     int
}

type unclipDeps struct {
	getenv         func(string) string
	unsetenv       func(string) error
	isCurrentToken func(string) bool
	removePIDFile  func(string)
	clearClipboard func(ctx context.Context, name, checksum string, force bool) error
	sleep          func(ctx context.Context, d time.Duration) error
}

type exitHandoffClipboard interface {
	controller.ClipboardWriter
	HandoffOnExit(ctx context.Context) error
}

func defaultUnclipDeps() unclipDeps {
	return unclipDeps{
		getenv:         os.Getenv,
		unsetenv:       os.Unsetenv,
		isCurrentToken: clipboard.IsCurrentUnclipToken,
		removePIDFile:  clipboard.RemoveUnclipPIDFile,
		clearClipboard: clipboard.Clear,
		sleep:          sleepContext,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, runGUI, func(c context.Context, opts cliOptions) error {
		return runUnclip(c, opts, defaultUnclipDeps())
	}); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}

		fmt.Fprintf(os.Stderr, "gopass-gui: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags(args []string, errOut io.Writer) (cliOptions, error) {
	var opts cliOptions

	fs := flag.NewFlagSet("gopass-gui", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.BoolVar(&opts.quick, "quick", false, "launch keyboard-first quick-search picker")
	fs.BoolVar(&opts.unclip, "unclip", false, "run detached clipboard auto-clear helper without GUI")
	fs.IntVar(&opts.timeout, "timeout", defaultClipTimeout, "seconds before clearing clipboard in --unclip mode")
	fs.BoolVar(&opts.force, "force", false, "clear clipboard unconditionally in --unclip mode")
	fs.BoolVar(&opts.showVersion, "version", false, "print version information and exit")

	if err := fs.Parse(args); err != nil {
		return cliOptions{}, fmt.Errorf("parse flags: %w", err)
	}

	if fs.NArg() > 0 {
		return cliOptions{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if opts.quick && opts.unclip {
		return cliOptions{}, errors.New("--quick and --unclip cannot be combined")
	}

	return opts, nil
}

func run(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	guiRunner func(context.Context, cliOptions) error,
	unclipRunner func(context.Context, cliOptions) error,
) error {
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}

	if opts.showVersion {
		fmt.Fprintf(stdout, "gopass-gui %s (%s, %s)\n", version, commit, date)

		return nil
	}

	if opts.unclip {
		return unclipRunner(ctx, opts)
	}

	return guiRunner(ctx, opts)
}

func runUnclip(ctx context.Context, opts cliOptions, deps unclipDeps) error {
	name := deps.getenv("GOPASS_UNCLIP_NAME")
	checksum := deps.getenv("GOPASS_UNCLIP_CHECKSUM")
	token := deps.getenv("GOPASS_UNCLIP_TOKEN")

	_ = deps.unsetenv("GOPASS_UNCLIP_NAME")
	_ = deps.unsetenv("GOPASS_UNCLIP_CHECKSUM")
	_ = deps.unsetenv("GOPASS_UNCLIP_TOKEN")

	if token != "" {
		defer deps.removePIDFile(token)
	}

	timeout := clampUnclipTimeout(opts.timeout)
	if timeout > 0 {
		if err := deps.sleep(ctx, time.Duration(timeout)*time.Second); err != nil {
			return nil
		}
	} else if ctx.Err() != nil {
		return nil
	}

	if !opts.force && !deps.isCurrentToken(token) {
		return nil
	}

	if err := deps.clearClipboard(ctx, name, checksum, opts.force); err != nil {
		return fmt.Errorf("clear clipboard: %w", err)
	}

	return nil
}

func clampUnclipTimeout(timeout int) int {
	if timeout < 0 {
		return 0
	}

	if timeout > maxUnclipTimeoutSec {
		return maxUnclipTimeoutSec
	}

	return timeout
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func runGUI(ctx context.Context, opts cliOptions) error {
	fyneApp := app.NewWithID(appID)
	fyneApp.SetIcon(assets.AppIcon())

	activeTheme := uitheme.New(uitheme.LoadConfig(fyneApp.Preferences()))
	fyneApp.Settings().SetTheme(activeTheme)

	autoLockMin := controller.DefaultAutoLockMin
	trayEnabled := false
	startupLockMode := controller.LockOnStartupAuto
	if prefs := fyneApp.Preferences(); prefs != nil {
		autoLockMin = prefs.IntWithFallback(prefAutoLockMinutes, controller.DefaultAutoLockMin)
		trayEnabled = tray.IsEnabled(prefs)
		startupLockMode = controller.ParseLockOnStartupMode(
			prefs.StringWithFallback(prefLockOnStartup, string(controller.LockOnStartupAuto)),
		)
	}

	dispatcher := core.NewDefaultCallbackDispatcher(nil)
	clientOpts := []core.Option{
		core.WithHostCallbacks(dispatcher.HostCallbacks()),
		core.WithPassphraseStager(dispatcher),
		core.WithAutoLockMinutes(autoLockMin),
		core.WithTrayEnabled(trayEnabled),
	}

	initCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	client, err := core.NewClient(initCtx, clientOpts...)
	cancel()

	if err != nil {
		if core.IsNotInitialized(err) {
			return runGUIWithSetup(ctx, setupFlowConfig{
				app:             fyneApp,
				opts:            opts,
				dispatcher:      dispatcher,
				theme:           activeTheme,
				service:         core.NewSetupAdapter(clientOpts...),
				clipWriter:      core.NewClipboard(),
				lockListener:    lock.NewListener(),
				trayEnabled:     trayEnabled,
				startupLockMode: startupLockMode,
				asyncOps:        true,
			})
		}

		dispatcher.Close()
		errWin := buildStartupErrorWindow(fyneApp, err)
		errWin.ShowAndRun()

		return err
	}

	clipWriter := core.NewClipboard()
	session := newGUISession(guiSessionConfig{
		app:             fyneApp,
		store:           client,
		clipWriter:      clipWriter,
		dispatcher:      dispatcher,
		lockListener:    lock.NewListener(),
		trayEnabled:     trayEnabled,
		theme:           activeTheme,
		startupLockMode: startupLockMode,
		asyncStoreOps:   true,
	})

	defer session.shutdown()

	session.startLockListener(ctx)

	var stopScaleSettle func()
	if opts.quick {
		qp := session.openQuickPicker(ctx)
		if qp == nil {
			return nil
		}

		qp.Window().Show()
		stopScaleSettle = uitheme.StartWaylandScaleSettle(ctx, fyneApp, qp.Window(), func() *uitheme.Theme {
			return activeTheme
		})
	} else {
		mw := session.openMainWindow(ctx, "")
		mw.Window().Show()
		stopScaleSettle = uitheme.StartWaylandScaleSettle(ctx, fyneApp, mw.Window(), mw.CurrentTheme)
	}

	if stopScaleSettle != nil {
		defer stopScaleSettle()
	}

	// Watch OS termination signals so SIGINT/SIGTERM perform clean shutdown and
	// detached --unclip handoff.
	sigDone := make(chan struct{})
	defer close(sigDone)

	go func() {
		select {
		case <-ctx.Done():
			fyne.Do(session.requestQuit)
		case <-sigDone:
		}
	}()

	fyneApp.Run()

	return nil
}

type guiSessionConfig struct {
	app                fyne.App
	store              controller.StoreClient
	clipWriter         exitHandoffClipboard
	dispatcher         *core.CallbackDispatcher
	lockListener       lock.ScreenLockListener
	trayHost           tray.Host
	trayEnabled        bool
	theme              *uitheme.Theme
	startupLockMode    controller.LockOnStartupMode
	asyncStoreOps      bool
	secretServiceProbe func(context.Context) tray.SecretServiceStatus
}

// guiSession coordinates the main vault window, ephemeral --quick / tray
// quick-search picker, opt-in system tray, OS screen-lock/sleep listener, and
// clean shutdown with detached --unclip handoff.
type guiSession struct {
	fyneApp            fyne.App
	store              controller.StoreClient
	clipWriter         exitHandoffClipboard
	dispatcher         *core.CallbackDispatcher
	lockListener       lock.ScreenLockListener
	trayHost           tray.Host
	theme              *uitheme.Theme
	startupLockMode    controller.LockOnStartupMode
	asyncStoreOps      bool
	secretServiceProbe func(context.Context) tray.SecretServiceStatus

	mu            sync.Mutex
	trayEnabled   bool
	trayCtrl      *tray.Controller
	mainWin       *views.MainWindow
	quickPicker   *views.QuickPicker
	quickClipCtrl *controller.ClipboardController
	quickAutoLock *controller.AutoLockController
	quitting      bool
	shutDown      bool
	ssWG          sync.WaitGroup
}

func newGUISession(cfg guiSessionConfig) *guiSession {
	return &guiSession{
		fyneApp:            cfg.app,
		store:              cfg.store,
		clipWriter:         cfg.clipWriter,
		dispatcher:         cfg.dispatcher,
		lockListener:       cfg.lockListener,
		trayHost:           cfg.trayHost,
		trayEnabled:        cfg.trayEnabled,
		theme:              cfg.theme,
		startupLockMode:    controller.ParseLockOnStartupMode(string(cfg.startupLockMode)),
		asyncStoreOps:      cfg.asyncStoreOps,
		secretServiceProbe: cfg.secretServiceProbe,
	}
}

func (s *guiSession) startLockListener(ctx context.Context) {
	if s.lockListener == nil {
		return
	}

	// Best-effort OS listener start: headless or restricted desktop sessions
	// without D-Bus continue running with idle auto-lock + manual Ctrl+L.
	_ = s.lockListener.Start(ctx, s.handleOSLockEvent)
}

func (s *guiSession) handleOSLockEvent(ev lock.Event) {
	if ev.Reason != lock.LockReasonOSScreenLock && ev.Reason != lock.LockReasonOSSleep {
		return
	}

	s.mu.Lock()
	if s.shutDown {
		s.mu.Unlock()

		return
	}

	mw := s.mainWin
	qp := s.quickPicker
	qa := s.quickAutoLock
	s.mu.Unlock()

	if qp != nil {
		fyne.Do(qp.Close)
	}

	if mw != nil {
		_ = mw.AutoLock().HandleOSEvent(ev.Reason)

		return
	}

	if qa != nil {
		_ = qa.HandleOSEvent(ev.Reason)
	}
}

func (s *guiSession) openMainWindow(ctx context.Context, selectPath string) *views.MainWindow {
	s.mu.Lock()
	existing := s.mainWin
	if existing != nil {
		s.mu.Unlock()
		if s.dispatcher != nil {
			s.dispatcher.SetWindow(existing.Window())
		}

		existing.ShowAndFocus()
		if selectPath != "" {
			existing.SelectSecret(selectPath)
		}

		return existing
	}

	// Stop standalone --quick auto-lock/clipboard controllers now that MainWindow
	// owns the session lifecycle.
	if s.quickAutoLock != nil {
		s.quickAutoLock.Stop()
		s.quickAutoLock = nil
	}

	if s.quickClipCtrl != nil {
		s.quickClipCtrl.Stop()
		s.quickClipCtrl = nil
	}

	mw := views.NewMainWindow(views.MainWindowConfig{
		App:           s.fyneApp,
		Store:         s.store,
		ClipWriter:    s.clipWriter,
		Title:         "gopass",
		Theme:         s.theme,
		AsyncStoreOps: s.asyncStoreOps,
	})
	if s.dispatcher != nil {
		s.dispatcher.SetWindow(mw.Window())
		mw.OnLockDismissModals = s.dispatcher.DismissActive
		mw.OnWindowClose = s.dispatcher.Close
	}

	mw.OnLockStateChanged = s.handleLockStateChanged
	mw.OnTraySettingChanged = s.handleTraySettingChanged
	s.mainWin = mw
	trayEnabled := s.trayEnabled
	startupMode := s.startupLockMode
	s.mu.Unlock()

	refCtx, refCancel := context.WithTimeout(ctx, startupTimeout)
	startedLocked := false
	if selectPath == "" {
		startedLocked = mw.ApplyStartupLock(refCtx, startupMode)
	}

	if !startedLocked {
		_ = mw.Refresh(refCtx)
	}
	refCancel()

	if !startedLocked && selectPath != "" {
		mw.SelectSecret(selectPath)
	}

	if trayEnabled {
		s.ensureTray(ctx, mw)
	}

	return mw
}

func (s *guiSession) openQuickPicker(ctx context.Context) *views.QuickPicker {
	s.mu.Lock()
	if s.shutDown {
		s.mu.Unlock()

		return nil
	}

	if existing := s.quickPicker; existing != nil && !existing.IsClosed() {
		s.mu.Unlock()
		existing.Window().Show()
		existing.Window().RequestFocus()
		existing.FocusSearch()

		return existing
	}

	mw := s.mainWin
	var (
		clipCtrl *controller.ClipboardController
		autoLock *controller.AutoLockController
	)

	if mw != nil {
		clipCtrl = mw.Clipboard()
		autoLock = mw.AutoLock()
	} else {
		clipCtrl, autoLock = s.ensureStandaloneQuickControllersLocked()
	}

	qp := views.NewQuickPicker(views.QuickPickerConfig{
		App:      s.fyneApp,
		Store:    s.store,
		Clip:     clipCtrl,
		AutoLock: autoLock,
		Title:    "gopass Quick Search",
		OnOpenMain: func(selectedPath string) {
			openCtx, cancel := context.WithTimeout(context.Background(), startupTimeout)
			defer cancel()

			mainWin := s.openMainWindow(openCtx, selectedPath)
			mainWin.ShowAndFocus()
		},
		OnClosed: func() {
			s.handleQuickPickerClosed()
		},
	})

	s.quickPicker = qp
	s.mu.Unlock()

	if s.dispatcher != nil {
		s.dispatcher.SetWindow(qp.Window())
	}

	refCtx, refCancel := context.WithTimeout(ctx, startupTimeout)
	_ = qp.Refresh(refCtx)
	refCancel()

	return qp
}

func (s *guiSession) ensureStandaloneQuickControllersLocked() (*controller.ClipboardController, *controller.AutoLockController) {
	if s.quickClipCtrl == nil {
		clearOnLock := true
		if prefs := s.fyneApp.Preferences(); prefs != nil {
			clearOnLock = prefs.BoolWithFallback(prefClearClipOnLock, true)
		}

		s.quickClipCtrl = controller.NewClipboardController(s.clipWriter, controller.DefaultClipTimeout, nil)
		s.quickClipCtrl.SetClearOnLock(clearOnLock)
	}

	if s.quickAutoLock == nil {
		autoLockMin := controller.DefaultAutoLockMin
		if prefs := s.fyneApp.Preferences(); prefs != nil {
			autoLockMin = prefs.IntWithFallback(prefAutoLockMinutes, controller.DefaultAutoLockMin)
		}

		clipCtrl := s.quickClipCtrl
		s.quickAutoLock = controller.NewAutoLockController(s.store, time.Duration(autoLockMin)*time.Minute, func(_ controller.LockReason) {
			s.mu.Lock()
			qp := s.quickPicker
			s.mu.Unlock()

			if qp != nil {
				fyne.Do(qp.Close)
			}
		})
		s.quickAutoLock.RegisterWipeHook(func() {
			if s.dispatcher != nil {
				s.dispatcher.DismissActive()
			}

			clearCtx, cancel := context.WithTimeout(context.Background(), lockClearClipTimeout)
			_ = clipCtrl.ClearOnLock(clearCtx)
			cancel()
		})
	}

	return s.quickClipCtrl, s.quickAutoLock
}

func (s *guiSession) handleQuickPickerClosed() {
	s.mu.Lock()
	s.quickPicker = nil
	mw := s.mainWin
	quitting := s.quitting || s.shutDown
	s.mu.Unlock()

	if !quitting && mw != nil && s.dispatcher != nil {
		s.dispatcher.SetWindow(mw.Window())
	}
}

func (s *guiSession) ensureTray(ctx context.Context, mw *views.MainWindow) {
	s.mu.Lock()
	if s.shutDown || s.trayCtrl != nil {
		s.mu.Unlock()

		return
	}

	tc := tray.New(tray.Config{
		App:                s.fyneApp,
		Host:               s.trayHost,
		Window:             mw.Window(),
		Enabled:            true,
		Title:              "gopass",
		Icon:               assets.AppIcon(),
		SecretServiceProbe: s.secretServiceProbe,
		OnQuickSearch: func() {
			qCtx, cancel := context.WithTimeout(context.Background(), startupTimeout)
			defer cancel()

			qp := s.openQuickPicker(qCtx)
			if qp != nil {
				qp.Window().Show()
				qp.Window().RequestFocus()
				qp.FocusSearch()
			}
		},
		OnOpenVault: func() {
			mw.ShowAndFocus()
		},
		OnSyncAll: func() {
			mw.TriggerSync()
		},
		OnLockNow: func() {
			mw.LockNow(controller.LockReasonManual)
		},
		OnQuit: s.requestQuit,
	})

	s.trayCtrl = tc
	active := tc.Active()
	s.mu.Unlock()

	if !active {
		return
	}

	tc.SetLocked(mw.IsLocked())

	// Hide main window to tray on window-close while tray is opted in.
	mw.Window().SetCloseIntercept(func() {
		mw.Window().Hide()
	})

	// Probe optional Linux secret-service indicator off the UI thread and apply
	// menu updates on the Fyne UI thread.
	s.ssWG.Add(1)
	go func() {
		defer s.ssWG.Done()

		probeCtx, cancel := context.WithTimeout(ctx, secretServiceTimeout)
		status := tc.ProbeSecretService(probeCtx)
		cancel()

		s.mu.Lock()
		shutDown := s.shutDown
		s.mu.Unlock()
		if shutDown {
			return
		}

		fyne.Do(func() {
			s.mu.Lock()
			isShutDown := s.shutDown
			s.mu.Unlock()
			if isShutDown {
				return
			}

			tc.SetSecretServiceStatus(status)
		})
	}()
}

func (s *guiSession) activeMainWindow() *views.MainWindow {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.mainWin
}

func (s *guiSession) activeQuickPicker() *views.QuickPicker {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.quickPicker
}

func (s *guiSession) activeTray() *tray.Controller {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.trayCtrl
}

func (s *guiSession) handleLockStateChanged(locked bool) {
	s.mu.Lock()
	tc := s.trayCtrl
	s.mu.Unlock()

	if tc != nil {
		tc.SetLocked(locked)
	}
}

func (s *guiSession) handleTraySettingChanged(enabled bool) {
	s.mu.Lock()
	s.trayEnabled = enabled
	mw := s.mainWin
	tc := s.trayCtrl
	s.mu.Unlock()

	if mw == nil {
		return
	}

	if enabled {
		if tc != nil && tc.Active() {
			mw.Window().SetCloseIntercept(func() {
				mw.Window().Hide()
			})

			return
		}

		s.ensureTray(context.Background(), mw)

		return
	}

	// When the user disables opt-in tray, stop intercepting window close so the
	// app exits cleanly when the window closes.
	mw.Window().SetCloseIntercept(nil)
}

func (s *guiSession) requestQuit() {
	s.mu.Lock()
	if s.quitting {
		s.mu.Unlock()

		return
	}

	s.quitting = true
	qp := s.quickPicker
	mw := s.mainWin
	s.mu.Unlock()

	if qp != nil {
		qp.Close()
	}

	if mw != nil {
		mw.Window().SetCloseIntercept(nil)
		mw.Window().Close()
	}

	if s.fyneApp != nil {
		s.fyneApp.Quit()
	}
}

func (s *guiSession) shutdown() {
	s.mu.Lock()
	if s.shutDown {
		s.mu.Unlock()

		return
	}

	s.shutDown = true
	s.quitting = true
	qp := s.quickPicker
	s.quickPicker = nil
	mw := s.mainWin
	s.mainWin = nil
	qa := s.quickAutoLock
	s.quickAutoLock = nil
	qc := s.quickClipCtrl
	s.quickClipCtrl = nil
	s.mu.Unlock()

	if s.lockListener != nil {
		_ = s.lockListener.Stop()
	}

	s.ssWG.Wait()

	if qp != nil {
		qp.Close()
		qp.WaitPending()
	}

	if qa != nil {
		qa.Stop()
	}

	if qc != nil {
		qc.Stop()
	}

	if s.dispatcher != nil {
		s.dispatcher.Close()
	}

	if mw != nil {
		mw.Close()
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer shutCancel()

	if s.clipWriter != nil {
		_ = s.clipWriter.HandoffOnExit(shutCtx)
	}

	if s.store != nil {
		_ = s.store.Close(shutCtx)
	}
}

type setupFlowConfig struct {
	app             fyne.App
	opts            cliOptions
	dispatcher      *core.CallbackDispatcher
	theme           *uitheme.Theme
	service         controller.SetupService
	clipWriter      exitHandoffClipboard
	lockListener    lock.ScreenLockListener
	trayHost        tray.Host
	trayEnabled     bool
	startupLockMode controller.LockOnStartupMode
	asyncOps        bool
}

type setupFlow struct {
	cfg setupFlowConfig

	mu         sync.Mutex
	wizard     *views.SetupWizard
	session    *guiSession
	stopScale  func()
	shutDown   bool
	quitting   bool
	scaleBound bool
}

func newSetupFlow(ctx context.Context, cfg setupFlowConfig) *setupFlow {
	flow := &setupFlow{
		cfg: cfg,
	}

	wizard := views.NewSetupWizard(views.SetupWizardConfig{
		App:      cfg.app,
		Service:  cfg.service,
		Title:    "gopass — Vault Setup",
		Theme:    cfg.theme,
		AsyncOps: cfg.asyncOps,
		OnCompleted: func(store controller.StoreClient, res controller.SetupResult) {
			flow.handleSetupCompleted(ctx, store, res)
		},
	})

	flow.wizard = wizard
	if cfg.dispatcher != nil {
		cfg.dispatcher.SetWindow(wizard.Window())
	}

	return flow
}

func (f *setupFlow) startScaleSettle(ctx context.Context, win fyne.Window, themeFn func() *uitheme.Theme) {
	if win == nil || f.cfg.app == nil {
		return
	}

	stop := uitheme.StartWaylandScaleSettle(ctx, f.cfg.app, win, themeFn)

	f.mu.Lock()
	prev := f.stopScale
	f.stopScale = stop
	f.scaleBound = true
	shutDown := f.shutDown
	f.mu.Unlock()

	if prev != nil {
		prev()
	}

	if shutDown && stop != nil {
		stop()
	}
}

func (f *setupFlow) handleSetupCompleted(ctx context.Context, store controller.StoreClient, _ controller.SetupResult) {
	f.mu.Lock()
	if f.shutDown || f.quitting || f.session != nil {
		f.mu.Unlock()
		if store != nil {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), shutdownTimeout)
			_ = store.Close(closeCtx)
			closeCancel()
		}

		return
	}

	session := newGUISession(guiSessionConfig{
		app:             f.cfg.app,
		store:           store,
		clipWriter:      f.cfg.clipWriter,
		dispatcher:      f.cfg.dispatcher,
		lockListener:    f.cfg.lockListener,
		trayHost:        f.cfg.trayHost,
		trayEnabled:     f.cfg.trayEnabled,
		theme:           f.cfg.theme,
		startupLockMode: f.cfg.startupLockMode,
		asyncStoreOps:   f.cfg.asyncOps,
	})
	f.session = session
	scaleBound := f.scaleBound
	f.mu.Unlock()

	session.startLockListener(ctx)

	if f.cfg.opts.quick {
		qp := session.openQuickPicker(ctx)
		if qp != nil {
			qp.Window().Show()
			if scaleBound {
				f.startScaleSettle(ctx, qp.Window(), func() *uitheme.Theme { return f.cfg.theme })
			}
		}

		return
	}

	mw := session.openMainWindow(ctx, "")
	mw.Window().Show()
	if scaleBound {
		f.startScaleSettle(ctx, mw.Window(), mw.CurrentTheme)
	}
}

func (f *setupFlow) activeSession() *guiSession {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.session
}

func (f *setupFlow) requestQuit() {
	f.mu.Lock()
	if f.quitting {
		f.mu.Unlock()

		return
	}

	f.quitting = true
	session := f.session
	wizard := f.wizard
	f.mu.Unlock()

	if session != nil {
		session.requestQuit()

		return
	}

	if wizard != nil {
		wizard.Close()
		wizard.Window().SetCloseIntercept(nil)
		wizard.Window().Close()
	}

	if f.cfg.app != nil {
		f.cfg.app.Quit()
	}
}

func (f *setupFlow) shutdown() {
	f.mu.Lock()
	if f.shutDown {
		f.mu.Unlock()

		return
	}

	f.shutDown = true
	f.quitting = true
	stopScale := f.stopScale
	f.stopScale = nil
	session := f.session
	wizard := f.wizard
	f.mu.Unlock()

	if stopScale != nil {
		stopScale()
	}

	if wizard != nil {
		wizard.Close()
	}

	if session != nil {
		session.shutdown()

		return
	}

	if f.cfg.dispatcher != nil {
		f.cfg.dispatcher.Close()
	}
}

func runGUIWithSetup(ctx context.Context, cfg setupFlowConfig) error {
	flow := newSetupFlow(ctx, cfg)
	defer flow.shutdown()

	flow.wizard.Window().Show()
	flow.startScaleSettle(ctx, flow.wizard.Window(), flow.wizard.CurrentTheme)

	sigDone := make(chan struct{})
	defer close(sigDone)

	go func() {
		select {
		case <-ctx.Done():
			fyne.Do(flow.requestQuit)
		case <-sigDone:
		}
	}()

	cfg.app.Run()

	return nil
}

func buildMainWindow(a fyne.App, store controller.StoreClient, clip controller.ClipboardWriter) *views.MainWindow {
	return views.NewMainWindow(views.MainWindowConfig{
		App:        a,
		Store:      store,
		ClipWriter: clip,
		Title:      "gopass",
	})
}

func buildStartupErrorWindow(a fyne.App, initErr error) fyne.Window {
	win := a.NewWindow("gopass — Store Unavailable")
	win.SetIcon(assets.AppIcon())
	win.Resize(fyne.NewSize(540, 360))

	logo := assets.NewLogoImage(80, 124)
	title := widget.NewLabelWithStyle("Unable to Open Password Store", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	msg := widget.NewLabel(sanitize.Truncated(initErr.Error(), 240))
	msg.Wrapping = fyne.TextWrapWord
	msg.Alignment = fyne.TextAlignCenter

	hint := widget.NewLabel("Check your gopass configuration and store permissions, then relaunch gopass-gui.")
	hint.Alignment = fyne.TextAlignCenter
	hint.Wrapping = fyne.TextWrapWord

	closeBtn := widget.NewButton("Close", func() {
		win.Close()
	})
	closeBtn.Importance = widget.HighImportance

	card := views.NewFixedWidth(440, views.NewSurfaceCardWithPadding(container.NewVBox(
		container.NewCenter(logo),
		title,
		msg,
		hint,
		views.NewVSpacer(4),
		closeBtn,
	), 20))

	win.SetContent(container.NewCenter(container.NewPadded(card)))

	return win
}

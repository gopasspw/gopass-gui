package views

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	defaultQuickWidth      = 560
	defaultQuickHeight     = 380
	defaultQuickMaxResults = 50
	quickOpTimeout         = 15 * time.Second
	quickShortcutLegend    = "Enter: Copy Password  •  Shift+Enter: Copy TOTP  •  Ctrl+Enter: Open Vault  •  Esc: Close"
)

// QuickPickerConfig groups the dependencies required to build a QuickPicker.
type QuickPickerConfig struct {
	App        fyne.App
	Store      controller.StoreClient
	Clip       *controller.ClipboardController
	AutoLock   *controller.AutoLockController
	Title      string
	MaxResults int
	OnOpenMain func(selectedPath string)
	OnClosed   func()
}

// QuickPicker implements the keyboard-first --quick secret launcher backed by
// controller.Search and controller.ClipboardController.
//
// Shortcuts:
//   - Enter: copy selected password via pkg/clipboard and close
//   - Shift+Enter: copy selected TOTP code via pkg/clipboard and close
//   - Ctrl+Enter / Cmd+Enter: open the full main vault window and close
//   - Up / Down (or Ctrl+P / Ctrl+N): navigate ranked search results
//   - Esc: wipe buffers and close
type QuickPicker struct {
	fyneApp    fyne.App
	window     fyne.Window
	store      controller.StoreClient
	clip       *controller.ClipboardController
	autoLock   *controller.AutoLockController
	maxResults int
	onOpenMain func(selectedPath string)
	onClosed   func()

	searchEntry *quickSearchEntry
	resultsList *widget.List
	emptyLabel  *widget.Label
	statusLabel *widget.Label
	copyPwBtn   *widget.Button
	copyTOTPBtn *widget.Button
	openMainBtn *widget.Button
	shortcuts   fyne.ShortcutHandler

	mu            sync.RWMutex
	paths         []string
	mounts        []controller.MountInfo
	query         string
	results       []controller.SearchResult
	selectedIdx   int
	statusText    string
	syncingSelect bool
	closed        bool
	opCancel      context.CancelFunc
	opWG          sync.WaitGroup

	busy atomic.Bool
}

// NewQuickPicker constructs and lays out a keyboard-first QuickPicker window.
func NewQuickPicker(cfg QuickPickerConfig) *QuickPicker {
	title := sanitize.Untrusted(cfg.Title)
	if title == "" {
		title = "gopass Quick Search"
	}

	maxResults := cfg.MaxResults
	if maxResults <= 0 {
		maxResults = defaultQuickMaxResults
	}

	win := cfg.App.NewWindow(title)
	win.SetIcon(assets.AppIcon())
	win.Resize(fyne.NewSize(defaultQuickWidth, defaultQuickHeight))
	win.CenterOnScreen()

	qp := &QuickPicker{
		fyneApp:     cfg.App,
		window:      win,
		store:       cfg.Store,
		clip:        cfg.Clip,
		autoLock:    cfg.AutoLock,
		maxResults:  maxResults,
		onOpenMain:  cfg.OnOpenMain,
		onClosed:    cfg.OnClosed,
		selectedIdx: -1,
	}

	qp.searchEntry = newQuickSearchEntry(
		qp.CopySelectedPassword,
		qp.CopySelectedTOTP,
		qp.OpenMainWindow,
		qp.Cancel,
		qp.SelectNext,
		qp.SelectPrev,
	)
	qp.searchEntry.SetPlaceHolder("Search secrets...")
	qp.searchEntry.OnChanged = qp.handleQueryChanged

	qp.resultsList = widget.NewList(
		qp.resultLen,
		qp.createResultItem,
		qp.updateResultItem,
	)
	qp.resultsList.OnSelected = qp.handleListSelected

	qp.emptyLabel = widget.NewLabel("No matching secrets.")
	qp.emptyLabel.Alignment = fyne.TextAlignCenter
	qp.emptyLabel.Hide()

	qp.statusLabel = widget.NewLabel("")
	qp.statusLabel.Wrapping = fyne.TextWrapWord

	qp.copyPwBtn = widget.NewButtonWithIcon("Copy Password", theme.ContentCopyIcon(), qp.CopySelectedPassword)
	qp.copyPwBtn.Importance = widget.HighImportance
	qp.copyTOTPBtn = widget.NewButtonWithIcon("Copy TOTP", theme.HistoryIcon(), qp.CopySelectedTOTP)
	qp.openMainBtn = widget.NewButtonWithIcon("Open Vault", theme.HomeIcon(), qp.OpenMainWindow)

	legend := widget.NewLabel(quickShortcutLegend)
	legend.Alignment = fyne.TextAlignCenter
	legend.Wrapping = fyne.TextWrapWord

	searchRow := container.NewBorder(nil, nil, assets.NewIconImage(28), nil, qp.searchEntry)
	footer := container.NewVBox(
		widget.NewSeparator(),
		qp.statusLabel,
		container.NewHBox(qp.copyPwBtn, qp.copyTOTPBtn, qp.openMainBtn),
		legend,
	)

	center := container.NewStack(qp.resultsList, qp.emptyLabel)
	win.SetContent(container.NewPadded(container.NewBorder(searchRow, footer, nil, nil, center)))

	qp.registerShortcuts()
	qp.updateActionButtons()

	// Use SetCloseIntercept (rather than SetOnClosed) so CallbackDispatcher.SetWindow
	// can still own SetOnClosed without overwriting QuickPicker's buffer wipe.
	win.SetCloseIntercept(func() {
		qp.Close()
	})

	qp.FocusSearch()

	return qp
}

// Window returns the underlying fyne.Window.
func (q *QuickPicker) Window() fyne.Window { return q.window }

// SearchEntry returns the focused search entry widget.
func (q *QuickPicker) SearchEntry() *widget.Entry { return &q.searchEntry.Entry }

// SearchKeyable returns the custom search entry widget implementing desktop.Keyable
// and fyne.Shortcutable (intended for headless keyboard tests).
func (q *QuickPicker) SearchKeyable() fyne.Focusable { return q.searchEntry }

// ResultsList returns the ranked search results list widget.
func (q *QuickPicker) ResultsList() *widget.List { return q.resultsList }

// CopyPasswordButton returns the Copy Password button.
func (q *QuickPicker) CopyPasswordButton() *widget.Button { return q.copyPwBtn }

// CopyTOTPButton returns the Copy TOTP button.
func (q *QuickPicker) CopyTOTPButton() *widget.Button { return q.copyTOTPBtn }

// OpenVaultButton returns the Open Vault button.
func (q *QuickPicker) OpenVaultButton() *widget.Button { return q.openMainBtn }

// FocusSearch places keyboard focus on the search input.
func (q *QuickPicker) FocusSearch() {
	if q.window != nil && q.window.Canvas() != nil {
		q.window.Canvas().Focus(q.searchEntry)
	}
}

// StatusText returns the current sanitized status bar text.
func (q *QuickPicker) StatusText() string {
	q.mu.RLock()
	defer q.mu.RUnlock()

	return q.statusText
}

// IsClosed reports whether the quick picker has been closed.
func (q *QuickPicker) IsClosed() bool {
	q.mu.RLock()
	defer q.mu.RUnlock()

	return q.closed
}

// Results returns a snapshot of the currently ranked search results.
func (q *QuickPicker) Results() []controller.SearchResult {
	q.mu.RLock()
	defer q.mu.RUnlock()

	return slices.Clone(q.results)
}

// SelectedIndex returns the currently highlighted result index, or -1 if none.
func (q *QuickPicker) SelectedIndex() int {
	q.mu.RLock()
	defer q.mu.RUnlock()

	return q.selectedIdx
}

// SelectedPath returns the raw store path for the currently highlighted result.
func (q *QuickPicker) SelectedPath() string {
	q.mu.RLock()
	defer q.mu.RUnlock()

	if q.selectedIdx < 0 || q.selectedIdx >= len(q.results) {
		return ""
	}

	return q.results[q.selectedIdx].Path
}

// ResultDisplayText returns the exact sanitized string rendered for result idx.
func (q *QuickPicker) ResultDisplayText(idx int) (string, bool) {
	q.mu.RLock()
	defer q.mu.RUnlock()

	if idx < 0 || idx >= len(q.results) {
		return "", false
	}

	return sanitize.Untrusted(q.results[idx].DisplayPath), true
}

// Refresh loads mounts and secret paths from StoreClient and populates the
// ranked search results.
func (q *QuickPicker) Refresh(ctx context.Context) error {
	if q.autoLock != nil && q.autoLock.IsLocked() {
		q.setStatus("Vault is locked.")

		return controller.ErrLocked
	}

	if q.store == nil {
		q.SetIndex(nil, nil)
		q.setStatus("No password store connected.")

		return nil
	}

	mounts, err := q.store.Mounts(ctx)
	if err != nil {
		q.setStatus("Failed to load mounts: " + sanitize.Truncated(err.Error(), 100))

		return fmt.Errorf("load mounts: %w", err)
	}

	paths, err := q.store.List(ctx)
	if err != nil {
		q.setStatus("Failed to list secrets: " + sanitize.Truncated(err.Error(), 100))

		return fmt.Errorf("list secrets: %w", err)
	}

	q.SetIndex(paths, mounts)
	q.setStatus("")

	return nil
}

// SetIndex replaces the in-memory secret path and mount index and refreshes
// ranked search results for the active query.
func (q *QuickPicker) SetIndex(paths []string, mounts []controller.MountInfo) {
	q.mu.Lock()
	q.paths = slices.Clone(paths)
	q.mounts = slices.Clone(mounts)
	q.mu.Unlock()

	q.rebuildResults()
}

// TypedShortcut dispatches QuickPicker keyboard shortcuts (such as Ctrl+Enter
// or Shift+Enter) directly.
func (q *QuickPicker) TypedShortcut(sc fyne.Shortcut) {
	q.shortcuts.TypedShortcut(sc)
}

// SelectNext moves the highlighted selection to the next search result.
func (q *QuickPicker) SelectNext() {
	q.moveSelection(1)
}

// SelectPrev moves the highlighted selection to the previous search result.
func (q *QuickPicker) SelectPrev() {
	q.moveSelection(-1)
}

func (q *QuickPicker) moveSelection(delta int) {
	if q.autoLock != nil {
		q.autoLock.Touch()
	}

	q.mu.Lock()
	n := len(q.results)
	if n == 0 {
		q.mu.Unlock()

		return
	}

	next := (q.selectedIdx + delta) % n
	if next < 0 {
		next += n
	}

	q.selectedIdx = next
	q.syncingSelect = true
	q.mu.Unlock()

	q.resultsList.Select(next)

	q.mu.Lock()
	q.syncingSelect = false
	q.mu.Unlock()
}

// CopySelectedPassword fetches the selected secret's password, copies it
// exclusively through controller.ClipboardController (never Fyne clipboard),
// wipes all decrypted buffers, and closes the picker on success.
func (q *QuickPicker) CopySelectedPassword() {
	q.copySelected("password", func(ctx context.Context, path string) ([]byte, error) {
		sec, err := q.store.Get(ctx, path, "")
		if err != nil {
			return nil, fmt.Errorf("load secret: %w", err)
		}
		defer sec.Wipe()

		if sec.Password == "" {
			return nil, fmt.Errorf("secret %s has no password", sanitize.Untrusted(path))
		}

		return []byte(sec.Password), nil
	})
}

// CopySelectedTOTP computes the selected secret's TOTP code, copies it
// exclusively through controller.ClipboardController (never Fyne clipboard),
// wipes the OTP buffer, and closes the picker on success.
func (q *QuickPicker) CopySelectedTOTP() {
	q.copySelected("totp", func(ctx context.Context, path string) ([]byte, error) {
		otp, err := q.store.OTPCode(ctx, path)
		if err != nil {
			return nil, fmt.Errorf("compute TOTP: %w", err)
		}
		defer otp.Wipe()

		if otp == nil || otp.Code == "" {
			return nil, fmt.Errorf("secret %s has no TOTP code", sanitize.Untrusted(path))
		}

		return []byte(otp.Code), nil
	})
}

// OpenMainWindow invokes OnOpenMain with the currently selected secret path
// (if any) and closes the quick picker.
func (q *QuickPicker) OpenMainWindow() {
	if q.IsClosed() {
		return
	}

	if q.autoLock != nil {
		q.autoLock.Touch()
	}

	selected := q.SelectedPath()
	onOpen := q.onOpenMain

	if onOpen != nil {
		onOpen(selected)
	}

	q.Close()
}

// Cancel wipes search buffers and closes the quick picker without copying.
func (q *QuickPicker) Cancel() {
	q.Close()
}

// Wipe clears search input, status labels, and cached paths/results on the UI
// thread without closing the window.
func (q *QuickPicker) Wipe() {
	q.mu.Lock()
	q.paths = nil
	q.mounts = nil
	q.query = ""
	q.results = nil
	q.selectedIdx = -1
	q.statusText = ""
	q.mu.Unlock()

	q.searchEntry.SetText("")
	q.statusLabel.SetText("")
	q.resultsList.UnselectAll()
	q.resultsList.Refresh()
	q.updateActionButtons()
}

// Close cancels any in-flight secret lookup, wipes UI buffers, closes the
// quick picker window, and invokes OnClosed at most once.
func (q *QuickPicker) Close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()

		return
	}

	q.closed = true
	cancelOp := q.opCancel
	q.opCancel = nil
	q.paths = nil
	q.mounts = nil
	q.query = ""
	q.results = nil
	q.selectedIdx = -1
	q.statusText = ""
	onClosed := q.onClosed
	q.mu.Unlock()

	if cancelOp != nil {
		cancelOp()
	}

	q.searchEntry.SetText("")
	q.statusLabel.SetText("")
	q.resultsList.UnselectAll()
	q.resultsList.Refresh()

	if q.window != nil {
		q.window.SetCloseIntercept(nil)
		q.window.Close()
	}

	if onClosed != nil {
		onClosed()
	}
}

// WaitPending waits for any in-flight background copy operation to finish.
// Intended for clean shutdown and deterministic tests.
func (q *QuickPicker) WaitPending() {
	q.opWG.Wait()
}

func (q *QuickPicker) copySelected(
	fieldLabel string,
	fetch func(ctx context.Context, path string) ([]byte, error),
) {
	if q.IsClosed() {
		return
	}

	if q.autoLock != nil && q.autoLock.IsLocked() {
		q.setStatus("Vault is locked.")

		return
	}

	if q.store == nil || q.clip == nil {
		q.setStatus("Store or clipboard is unavailable.")

		return
	}

	path := q.SelectedPath()
	if path == "" {
		q.setStatus("No secret selected.")

		return
	}

	if !q.busy.CompareAndSwap(false, true) {
		return
	}

	if q.autoLock != nil {
		q.autoLock.Touch()
	}

	q.setStatus(fmt.Sprintf("Copying %s for %s...", sanitize.Untrusted(fieldLabel), sanitize.Truncated(path, 48)))

	opCtx, cancel := context.WithTimeout(context.Background(), quickOpTimeout)
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		cancel()
		q.busy.Store(false)

		return
	}

	q.opCancel = cancel
	q.mu.Unlock()

	q.opWG.Add(1)
	go func() {
		defer q.opWG.Done()
		defer func() {
			cancel()
			q.mu.Lock()
			q.opCancel = nil
			q.mu.Unlock()
			q.busy.Store(false)
		}()

		err := q.executeCopy(opCtx, path, fieldLabel, fetch)
		if q.IsClosed() {
			return
		}

		fyne.Do(func() {
			if q.IsClosed() {
				return
			}

			if err != nil {
				q.setStatus("Copy failed: " + sanitize.Truncated(err.Error(), 100))

				return
			}

			q.Close()
		})
	}()
}

func (q *QuickPicker) executeCopy(
	ctx context.Context,
	path string,
	fieldLabel string,
	fetch func(ctx context.Context, path string) ([]byte, error),
) error {
	if q.autoLock != nil && q.autoLock.IsLocked() {
		return controller.ErrLocked
	}

	payload, err := fetch(ctx, path)
	if err != nil {
		return err
	}
	defer clear(payload)

	if q.autoLock != nil && q.autoLock.IsLocked() {
		return controller.ErrLocked
	}

	var clipTimeout time.Duration
	if pol, polErr := q.store.EffectivePolicy(ctx, path); polErr == nil && pol.ClipTimeoutSec > 0 {
		clipTimeout = time.Duration(pol.ClipTimeoutSec) * time.Second
	}

	return q.clip.Copy(ctx, path, fieldLabel, payload, clipTimeout)
}

func (q *QuickPicker) registerShortcuts() {
	canvas := q.window.Canvas()

	openShortcuts := []*desktop.CustomShortcut{
		{KeyName: fyne.KeyReturn, Modifier: fyne.KeyModifierControl},
		{KeyName: fyne.KeyEnter, Modifier: fyne.KeyModifierControl},
		{KeyName: fyne.KeyReturn, Modifier: fyne.KeyModifierSuper},
		{KeyName: fyne.KeyEnter, Modifier: fyne.KeyModifierSuper},
	}
	openHandler := func(_ fyne.Shortcut) {
		q.OpenMainWindow()
	}

	totpShortcuts := []*desktop.CustomShortcut{
		{KeyName: fyne.KeyReturn, Modifier: fyne.KeyModifierShift},
		{KeyName: fyne.KeyEnter, Modifier: fyne.KeyModifierShift},
	}
	totpHandler := func(_ fyne.Shortcut) {
		q.CopySelectedTOTP()
	}

	for _, sc := range openShortcuts {
		q.shortcuts.AddShortcut(sc, openHandler)
		if canvas != nil {
			canvas.AddShortcut(sc, openHandler)
		}
	}

	for _, sc := range totpShortcuts {
		q.shortcuts.AddShortcut(sc, totpHandler)
		if canvas != nil {
			canvas.AddShortcut(sc, totpHandler)
		}
	}

	if canvas != nil {
		canvas.SetOnTypedKey(func(ev *fyne.KeyEvent) {
			if ev == nil {
				return
			}

			switch ev.Name { //nolint:exhaustive // handle picker navigation and submit keys only
			case fyne.KeyEscape:
				q.Cancel()
			case fyne.KeyDown:
				q.SelectNext()
			case fyne.KeyUp:
				q.SelectPrev()
			case fyne.KeyReturn, fyne.KeyEnter:
				q.CopySelectedPassword()
			default:
			}
		})
	}
}

func (q *QuickPicker) handleQueryChanged(query string) {
	if q.autoLock != nil {
		q.autoLock.Touch()
	}

	q.mu.Lock()
	q.query = query
	q.mu.Unlock()

	q.rebuildResults()
}

func (q *QuickPicker) handleListSelected(id widget.ListItemID) {
	q.mu.Lock()
	if q.syncingSelect {
		q.mu.Unlock()

		return
	}

	if id >= 0 && id < len(q.results) {
		q.selectedIdx = id
	}
	q.mu.Unlock()

	if q.autoLock != nil {
		q.autoLock.Touch()
	}

	q.updateActionButtons()
}

func (q *QuickPicker) rebuildResults() {
	q.mu.RLock()
	paths := q.paths
	mounts := q.mounts
	query := q.query
	maxRes := q.maxResults
	q.mu.RUnlock()

	ranked := controller.Search(paths, mounts, query, "", maxRes)

	q.mu.Lock()
	q.results = ranked
	if len(ranked) > 0 {
		q.selectedIdx = 0
	} else {
		q.selectedIdx = -1
	}

	q.syncingSelect = true
	q.mu.Unlock()

	q.resultsList.Refresh()

	if len(ranked) == 0 {
		q.resultsList.UnselectAll()
		q.resultsList.Hide()
		q.emptyLabel.Show()
	} else {
		q.emptyLabel.Hide()
		q.resultsList.Show()
		q.resultsList.Select(0)
	}

	q.mu.Lock()
	q.syncingSelect = false
	q.mu.Unlock()

	q.updateActionButtons()
}

func (q *QuickPicker) updateActionButtons() {
	hasSelection := q.SelectedPath() != ""
	if hasSelection {
		q.copyPwBtn.Enable()
		q.copyTOTPBtn.Enable()
	} else {
		q.copyPwBtn.Disable()
		q.copyTOTPBtn.Disable()
	}
}

func (q *QuickPicker) resultLen() int {
	q.mu.RLock()
	defer q.mu.RUnlock()

	return len(q.results)
}

func (q *QuickPicker) createResultItem() fyne.CanvasObject {
	return widget.NewLabel("secret")
}

func (q *QuickPicker) updateResultItem(id widget.ListItemID, obj fyne.CanvasObject) {
	label, ok := obj.(*widget.Label)
	if !ok {
		return
	}

	q.mu.RLock()
	var text string
	if id >= 0 && id < len(q.results) {
		text = sanitize.Untrusted(q.results[id].DisplayPath)
	}
	q.mu.RUnlock()

	label.SetText(text)
}

func (q *QuickPicker) setStatus(msg string) {
	clean := sanitize.Truncated(msg, 120)

	q.mu.Lock()
	q.statusText = clean
	q.mu.Unlock()

	q.statusLabel.SetText(clean)
}

// quickSearchEntry extends widget.Entry to intercept keyboard-first picker
// navigation (Up/Down/Esc) and submit modifiers (Enter, Shift+Enter,
// Ctrl+Enter / Cmd+Enter) without requiring focus to leave the search field.
type quickSearchEntry struct {
	widget.Entry

	onCopyPassword func()
	onCopyTOTP     func()
	onOpenMain     func()
	onEscape       func()
	onMoveDown     func()
	onMoveUp       func()

	shiftHeld bool
	ctrlHeld  bool
}

func newQuickSearchEntry(
	onCopyPassword func(),
	onCopyTOTP func(),
	onOpenMain func(),
	onEscape func(),
	onMoveDown func(),
	onMoveUp func(),
) *quickSearchEntry {
	e := &quickSearchEntry{
		onCopyPassword: onCopyPassword,
		onCopyTOTP:     onCopyTOTP,
		onOpenMain:     onOpenMain,
		onEscape:       onEscape,
		onMoveDown:     onMoveDown,
		onMoveUp:       onMoveUp,
	}
	e.ExtendBaseWidget(e)

	return e
}

func (e *quickSearchEntry) FocusLost() {
	e.shiftHeld = false
	e.ctrlHeld = false
	e.Entry.FocusLost()
}

func (e *quickSearchEntry) KeyDown(ev *fyne.KeyEvent) {
	if ev != nil {
		e.updateModifier(ev.Name, true)
	}

	e.Entry.KeyDown(ev)
}

func (e *quickSearchEntry) KeyUp(ev *fyne.KeyEvent) {
	if ev != nil {
		e.updateModifier(ev.Name, false)
	}

	e.Entry.KeyUp(ev)
}

func (e *quickSearchEntry) updateModifier(name fyne.KeyName, pressed bool) {
	switch name { //nolint:exhaustive // track Shift/Control/Super modifiers only
	case desktop.KeyShiftLeft, desktop.KeyShiftRight:
		e.shiftHeld = pressed
	case desktop.KeyControlLeft, desktop.KeyControlRight, desktop.KeySuperLeft, desktop.KeySuperRight:
		e.ctrlHeld = pressed
	default:
	}
}

func (e *quickSearchEntry) TypedKey(ev *fyne.KeyEvent) {
	if ev == nil {
		return
	}

	switch ev.Name { //nolint:exhaustive // intercept quick-picker keys and delegate all others
	case fyne.KeyEscape:
		if e.onEscape != nil {
			e.onEscape()
		}

		return
	case fyne.KeyDown:
		if e.onMoveDown != nil {
			e.onMoveDown()
		}

		return
	case fyne.KeyUp:
		if e.onMoveUp != nil {
			e.onMoveUp()
		}

		return
	case fyne.KeyReturn, fyne.KeyEnter:
		e.submitActive()

		return
	default:
	}

	e.Entry.TypedKey(ev)
}

func (e *quickSearchEntry) submitActive() {
	switch {
	case e.ctrlHeld:
		if e.onOpenMain != nil {
			e.onOpenMain()
		}
	case e.shiftHeld:
		if e.onCopyTOTP != nil {
			e.onCopyTOTP()
		}
	default:
		if e.onCopyPassword != nil {
			e.onCopyPassword()
		}
	}
}

func (e *quickSearchEntry) TypedShortcut(sc fyne.Shortcut) {
	if cs, ok := sc.(*desktop.CustomShortcut); ok && e.handleCustomShortcut(cs) {
		return
	}

	e.Entry.TypedShortcut(sc)
}

func (e *quickSearchEntry) handleCustomShortcut(cs *desktop.CustomShortcut) bool {
	switch cs.KeyName { //nolint:exhaustive // intercept picker submit and list navigation shortcuts
	case fyne.KeyReturn, fyne.KeyEnter:
		if cs.Modifier&(fyne.KeyModifierControl|fyne.KeyModifierSuper) != 0 {
			if e.onOpenMain != nil {
				e.onOpenMain()
			}

			return true
		}

		if cs.Modifier == fyne.KeyModifierShift {
			if e.onCopyTOTP != nil {
				e.onCopyTOTP()
			}

			return true
		}
	case fyne.KeyN:
		if cs.Modifier == fyne.KeyModifierControl && e.onMoveDown != nil {
			e.onMoveDown()

			return true
		}
	case fyne.KeyP:
		if cs.Modifier == fyne.KeyModifierControl && e.onMoveUp != nil {
			e.onMoveUp()

			return true
		}
	default:
	}

	return false
}

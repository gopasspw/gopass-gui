package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"fyne.io/fyne/v2"
	"github.com/gopasspw/gopass/pkg/gopass/api"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
)

var (
	// ErrWindowUnavailable is returned when a security callback is invoked while
	// no open Fyne window is attached or after the dispatcher has been closed.
	ErrWindowUnavailable = errors.New("ui window unavailable")

	// ErrSSHHostKeyMismatch is returned whenever an SSH server presents a host
	// key that conflicts with a pinned ssh_known_hosts entry. Override is never
	// permitted.
	ErrSSHHostKeyMismatch = errors.New("ssh host key mismatch: connection aborted")
)

// CallbackHandlers supplies the UI-thread modal presenters invoked by
// CallbackDispatcher. Every nil handler field fails closed.
type CallbackHandlers struct {
	PromptPassphrase        func(parent fyne.Window, reason string, confirm bool, onResult func(passphrase []byte, ok bool)) func()
	ConfirmKeyImport        func(parent fyne.Window, keyID string, names []string, onResult func(approved bool)) func()
	ReviewRecipientPins     func(parent fyne.Window, statuses []controller.RecipientPinStatus, onResult func(approved bool)) func()
	ReviewKeyringRecipients func(parent fyne.Window, current, previous []string, onResult func(approved bool)) func()
	VerifySSHHostKey        func(parent fyne.Window, hostname, keyType, fingerprintSHA256 string, knownMismatch bool, onResult func(decision api.HostKeyDecision)) func()
	CredentialsForURL       func(ctx context.Context, rawURL string) (*api.GitCredentials, error)
}

// DefaultModalHandlers returns CallbackHandlers wired to the fail-closed Fyne
// security modals in internal/modals.
func DefaultModalHandlers() CallbackHandlers {
	return CallbackHandlers{
		PromptPassphrase:        modals.ShowUnlockModal,
		ConfirmKeyImport:        modals.ShowKeyImportModal,
		ReviewRecipientPins:     modals.ShowRecipientsTOFUModal,
		ReviewKeyringRecipients: modals.ShowKeyringReviewModal,
		VerifySSHHostKey:        modals.ShowSSHHostKeyModal,
	}
}

// CallbackDispatcher is a thread-safe synchronous bridge between gopass
// api.HostCallbacks (invoked from background worker goroutines) and Fyne's
// main UI thread (fyne.DoAndWait).
//
// Every callback fails closed when its handler is nil, when the context is
// canceled, when no open window is attached, when the attached window closes,
// when DismissActive is called (such as on vault lock), or when Close is called.
type CallbackDispatcher struct {
	handlers  CallbackHandlers
	promptSem chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once

	runSync  func(fn func()) bool
	runAsync func(fn func())

	mu             sync.Mutex
	window         fyne.Window
	winClosedCh    chan struct{}
	closed         bool
	nextModalID    uint64
	activeModalID  uint64
	activeDismiss  func()
	activeCancelCh chan struct{}
	stagedPW       []byte
}

// NewCallbackDispatcher creates a CallbackDispatcher bound to win (which may be
// nil initially and attached later via SetWindow) using handlers. Any nil field
// inside handlers fails closed.
func NewCallbackDispatcher(win fyne.Window, handlers CallbackHandlers) *CallbackDispatcher {
	d := &CallbackDispatcher{
		handlers:  handlers,
		promptSem: make(chan struct{}, 1),
		closedCh:  make(chan struct{}),
		runSync:   defaultRunOnMainThread,
		runAsync:  defaultRunAsyncOnMainThread,
	}

	if win != nil {
		d.SetWindow(win)
	}

	return d
}

// NewDefaultCallbackDispatcher creates a CallbackDispatcher wired to the
// standard fail-closed security modals in internal/modals.
func NewDefaultCallbackDispatcher(win fyne.Window) *CallbackDispatcher {
	return NewCallbackDispatcher(win, DefaultModalHandlers())
}

// SetWindow attaches or detaches the Fyne parent window used to display modals.
// Passing nil detaches the window and fails closed any active or subsequent
// callback until an open window is attached.
func (d *CallbackDispatcher) SetWindow(win fyne.Window) {
	if d == nil {
		return
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()

		return
	}

	oldWinCh := d.winClosedCh
	dismiss, cancelCh := d.clearActiveLocked()
	d.window = win
	if win != nil {
		d.winClosedCh = make(chan struct{})
	} else {
		d.winClosedCh = nil
	}
	d.mu.Unlock()

	if oldWinCh != nil {
		close(oldWinCh)
	}

	if cancelCh != nil {
		close(cancelCh)
	}

	d.dispatchDismissAsync(dismiss)

	if win != nil {
		target := win
		target.SetOnClosed(func() {
			d.detachWindow(target)
		})
	}
}

// DismissActive dismisses any currently open security modal fail-closed (for
// example when the vault locks) while keeping the dispatcher usable for future
// prompts such as unlock.
func (d *CallbackDispatcher) DismissActive() {
	if d == nil {
		return
	}

	d.mu.Lock()
	d.clearStagedPassphraseLocked()
	dismiss, cancelCh := d.clearActiveLocked()
	d.mu.Unlock()

	if cancelCh != nil {
		close(cancelCh)
	}

	d.dispatchDismissAsync(dismiss)
}

// StagePassphrase stores a one-shot passphrase supplied via the inline lock
// screen so an immediately following non-confirm PromptPassphrase callback can
// consume it without prompting twice. Any prior staged bytes are zeroed first.
func (d *CallbackDispatcher) StagePassphrase(passphrase []byte) {
	if d == nil {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	d.clearStagedPassphraseLocked()
	if d.closed || len(passphrase) == 0 {
		return
	}

	d.stagedPW = slices.Clone(passphrase)
}

// ClearStagedPassphrase immediately zeroes and clears any staged passphrase.
func (d *CallbackDispatcher) ClearStagedPassphrase() {
	if d == nil {
		return
	}

	d.mu.Lock()
	d.clearStagedPassphraseLocked()
	d.mu.Unlock()
}

func (d *CallbackDispatcher) clearStagedPassphraseLocked() {
	if len(d.stagedPW) > 0 {
		clear(d.stagedPW)
		d.stagedPW = nil
	}
}

func (d *CallbackDispatcher) takeStagedPassphrase() ([]byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed || len(d.stagedPW) == 0 {
		return nil, false
	}

	out := d.stagedPW
	d.stagedPW = nil

	return out, true
}

// Close permanently shuts down the dispatcher, detaches any window, dismisses
// any active modal fail-closed, and unblocks all waiting callbacks.
func (d *CallbackDispatcher) Close() {
	if d == nil {
		return
	}

	d.mu.Lock()
	d.closed = true
	d.window = nil
	d.clearStagedPassphraseLocked()
	oldWinCh := d.winClosedCh
	d.winClosedCh = nil
	dismiss, cancelCh := d.clearActiveLocked()
	d.mu.Unlock()

	d.closeOnce.Do(func() {
		close(d.closedCh)
	})

	if oldWinCh != nil {
		close(oldWinCh)
	}

	if cancelCh != nil {
		close(cancelCh)
	}

	d.dispatchDismissAsync(dismiss)
}

// HostCallbacks returns an api.HostCallbacks struct wired to this dispatcher.
// Every nil handler in CallbackHandlers fails closed without ever falling back
// to terminal prompts or auto-approval.
func (d *CallbackDispatcher) HostCallbacks() api.HostCallbacks {
	return api.HostCallbacks{
		PromptPassphrase:        d.PromptPassphrase,
		ConfirmKeyImport:        d.ConfirmKeyImport,
		ReviewRecipientPins:     d.ReviewRecipientPins,
		ReviewKeyringRecipients: d.ReviewKeyringRecipients,
		TransportProvider:       dispatcherTransportProvider{d: d},
	}
}

type passphraseResult struct {
	passphrase []byte
	ok         bool
}

// PromptPassphrase synchronously requests a passphrase or PIN on the Fyne main
// UI thread. Fails closed when the handler is nil, the window is closed, the
// context is canceled, or the user cancels.
func (d *CallbackDispatcher) PromptPassphrase(ctx context.Context, reason string, confirm bool) ([]byte, error) {
	if d == nil || d.handlers.PromptPassphrase == nil {
		return nil, fmt.Errorf("passphrase prompt: %w: %w", controller.ErrDeclined, api.ErrCallbackNotConfigured)
	}

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("passphrase prompt: %w: %w", controller.ErrDeclined, err)
		}
	}

	if !confirm {
		if staged, ok := d.takeStagedPassphrase(); ok {
			return staged, nil
		}
	}

	handler := d.handlers.PromptPassphrase
	res, err := dispatchModal(
		d,
		ctx,
		func(parent fyne.Window, send func(passphraseResult)) func() {
			return handler(parent, reason, confirm, func(pw []byte, ok bool) {
				if !ok {
					clear(pw)
					send(passphraseResult{})

					return
				}

				send(passphraseResult{passphrase: pw, ok: true})
			})
		},
		passphraseResult{},
		func(late passphraseResult) {
			clear(late.passphrase)
		},
	)
	if err != nil {
		return nil, fmt.Errorf("passphrase prompt: %w", err)
	}

	if !res.ok {
		clear(res.passphrase)

		return nil, fmt.Errorf("passphrase prompt: %w", controller.ErrDeclined)
	}

	return res.passphrase, nil
}

// ConfirmKeyImport synchronously requests explicit user review before importing
// a GPG public key from a repository's .public-keys/ directory. Always fails
// closed (false) on nil handler, closed window, canceled context, or cancel.
func (d *CallbackDispatcher) ConfirmKeyImport(ctx context.Context, keyID string, names []string) bool {
	if d == nil || d.handlers.ConfirmKeyImport == nil {
		return false
	}

	handler := d.handlers.ConfirmKeyImport
	namesCopy := slices.Clone(names)

	approved, err := dispatchModal(
		d,
		ctx,
		func(parent fyne.Window, send func(bool)) func() {
			return handler(parent, keyID, namesCopy, send)
		},
		false,
		nil,
	)
	if err != nil {
		return false
	}

	return approved
}

// ReviewRecipientPins synchronously requests explicit user review of changed
// recipients.check v2 pins on the Fyne UI thread. Empty status lists, nil
// handlers, closed windows, canceled contexts, or user rejection always fail
// closed.
func (d *CallbackDispatcher) ReviewRecipientPins(ctx context.Context, statuses []api.RecipientPinStatus) (bool, error) {
	if d == nil || d.handlers.ReviewRecipientPins == nil {
		return false, fmt.Errorf("recipient pin review: %w: %w", controller.ErrDeclined, api.ErrCallbackNotConfigured)
	}

	if len(statuses) == 0 {
		return false, fmt.Errorf("recipient pin review: %w", controller.ErrDeclined)
	}

	ctrlStatuses := convertAPIPinStatuses(statuses)
	handler := d.handlers.ReviewRecipientPins

	approved, err := dispatchModal(
		d,
		ctx,
		func(parent fyne.Window, send func(bool)) func() {
			return handler(parent, ctrlStatuses, send)
		},
		false,
		nil,
	)
	if err != nil {
		return false, fmt.Errorf("recipient pin review: %w", err)
	}

	if !approved {
		return false, fmt.Errorf("recipient pin review: %w", controller.ErrDeclined)
	}

	return true, nil
}

// ReviewKeyringRecipients synchronously requests explicit user review of
// changes to the local age identity keyring recipient list before disk write.
func (d *CallbackDispatcher) ReviewKeyringRecipients(ctx context.Context, current, previous []string) (bool, error) {
	if d == nil || d.handlers.ReviewKeyringRecipients == nil {
		return false, fmt.Errorf("keyring recipients review: %w: %w", controller.ErrDeclined, api.ErrCallbackNotConfigured)
	}

	if len(current) == 0 {
		return false, fmt.Errorf("keyring recipients review: %w", controller.ErrDeclined)
	}

	handler := d.handlers.ReviewKeyringRecipients
	curCopy := slices.Clone(current)
	prevCopy := slices.Clone(previous)

	approved, err := dispatchModal(
		d,
		ctx,
		func(parent fyne.Window, send func(bool)) func() {
			return handler(parent, curCopy, prevCopy, send)
		},
		false,
		nil,
	)
	if err != nil {
		return false, fmt.Errorf("keyring recipients review: %w", err)
	}

	if !approved {
		return false, fmt.Errorf("keyring recipients review: %w", controller.ErrDeclined)
	}

	return true, nil
}

// VerifySSHHostKey synchronously displays the SSH host-key TOFU prompt (first
// connect) or hard-fail mismatch warning on the Fyne UI thread.
//
// When knownMismatch is true, VerifySSHHostKey ALWAYS returns
// (api.HostKeyReject, ErrSSHHostKeyMismatch) regardless of any UI response.
func (d *CallbackDispatcher) VerifySSHHostKey(
	ctx context.Context,
	hostname, keyType, fingerprintSHA256 string,
	knownMismatch bool,
) (api.HostKeyDecision, error) {
	if d == nil || d.handlers.VerifySSHHostKey == nil {
		if knownMismatch {
			return api.HostKeyReject, fmt.Errorf("ssh host key verification: %w: %w", controller.ErrDeclined, ErrSSHHostKeyMismatch)
		}

		return api.HostKeyReject, fmt.Errorf("ssh host key verification: %w: %w", controller.ErrDeclined, api.ErrCallbackNotConfigured)
	}

	handler := d.handlers.VerifySSHHostKey

	dec, err := dispatchModal(
		d,
		ctx,
		func(parent fyne.Window, send func(api.HostKeyDecision)) func() {
			return handler(parent, hostname, keyType, fingerprintSHA256, knownMismatch, send)
		},
		api.HostKeyReject,
		nil,
	)

	// Hard-fail invariant: known host-key mismatches can NEVER be overridden.
	if knownMismatch {
		return api.HostKeyReject, fmt.Errorf("ssh host key verification: %w: %w", controller.ErrDeclined, ErrSSHHostKeyMismatch)
	}

	if err != nil {
		return api.HostKeyReject, fmt.Errorf("ssh host key verification: %w", err)
	}

	switch dec {
	case api.HostKeyAcceptOnce, api.HostKeyAcceptAndPin:
		return dec, nil
	case api.HostKeyReject:
		return api.HostKeyReject, fmt.Errorf("ssh host key verification: %w", controller.ErrDeclined)
	default:
		return api.HostKeyReject, fmt.Errorf("ssh host key verification: %w", controller.ErrDeclined)
	}
}

type dispatcherTransportProvider struct {
	d *CallbackDispatcher
}

func (p dispatcherTransportProvider) CredentialsForURL(ctx context.Context, rawURL string) (*api.GitCredentials, error) {
	if p.d == nil {
		return nil, fmt.Errorf("transport credentials: %w", api.ErrCallbackNotConfigured)
	}

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("transport credentials: %w: %w", controller.ErrDeclined, err)
		}
	}

	p.d.mu.Lock()
	closed := p.d.closed
	credFn := p.d.handlers.CredentialsForURL
	p.d.mu.Unlock()

	if closed {
		return nil, fmt.Errorf("transport credentials: %w: %w", controller.ErrDeclined, ErrWindowUnavailable)
	}

	if credFn == nil {
		// Returning (nil, nil) tells gogit no provider-managed credentials exist
		// so desktop SSH agent / git credential helpers can operate normally
		// while VerifySSHHostKey remains fail-closed.
		return nil, nil //nolint:nilnil // gopass TransportProvider contract: (nil, nil) means no provider-managed credentials
	}

	return credFn(ctx, rawURL)
}

func (p dispatcherTransportProvider) VerifySSHHostKey(
	ctx context.Context,
	hostname, keyType, fingerprintSHA256 string,
	knownMismatch bool,
) (api.HostKeyDecision, error) {
	return p.d.VerifySSHHostKey(ctx, hostname, keyType, fingerprintSHA256, knownMismatch)
}

type modalResultBox[T any] struct {
	ch       chan T
	onLate   func(T)
	mu       sync.Mutex
	sent     bool
	finished bool
}

func newModalResultBox[T any](onLate func(T)) *modalResultBox[T] {
	return &modalResultBox[T]{
		ch:     make(chan T, 1),
		onLate: onLate,
	}
}

func (b *modalResultBox[T]) send(val T) {
	b.mu.Lock()
	if !b.finished && !b.sent {
		b.sent = true
		b.ch <- val
		b.mu.Unlock()

		return
	}
	b.mu.Unlock()

	if b.onLate != nil {
		b.onLate(val)
	}
}

func (b *modalResultBox[T]) finish() {
	b.mu.Lock()
	b.finished = true
	b.mu.Unlock()
}

func (b *modalResultBox[T]) abort() {
	b.mu.Lock()
	b.finished = true
	var leftover T
	hasLeftover := false
	select {
	case leftover = <-b.ch:
		hasLeftover = true
	default:
	}
	b.mu.Unlock()

	if hasLeftover && b.onLate != nil {
		b.onLate(leftover)
	}
}

func dispatchModal[T any](
	d *CallbackDispatcher,
	ctx context.Context,
	show func(parent fyne.Window, send func(T)) func(),
	zeroVal T,
	onLate func(T),
) (T, error) {
	if d == nil {
		return zeroVal, fmt.Errorf("%w: %w", controller.ErrDeclined, api.ErrCallbackNotConfigured)
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if err := d.acquirePromptSlot(ctx); err != nil {
		return zeroVal, err
	}
	defer func() { <-d.promptSem }()

	win, winClosedCh, err := d.snapshotWindow()
	if err != nil {
		return zeroVal, err
	}

	box := newModalResultBox(onLate)
	cancelCh := make(chan struct{})
	modalID, shownOK := d.showModalOnUI(win, cancelCh, func(parent fyne.Window) func() {
		return show(parent, box.send)
	})
	if !shownOK {
		box.abort()

		return zeroVal, fmt.Errorf("%w: %w", controller.ErrDeclined, ErrWindowUnavailable)
	}

	select {
	case val := <-box.ch:
		d.clearActiveIf(modalID)
		box.finish()

		if ctxErr := ctx.Err(); ctxErr != nil {
			if onLate != nil {
				onLate(val)
			}

			return zeroVal, fmt.Errorf("%w: %w", controller.ErrDeclined, ctxErr)
		}

		return val, nil

	case <-ctx.Done():
		d.dismissActiveSyncIf(modalID)
		box.abort()

		return zeroVal, fmt.Errorf("%w: %w", controller.ErrDeclined, ctx.Err())

	case <-cancelCh:
		box.abort()

		return zeroVal, controller.ErrDeclined

	case <-winClosedCh:
		d.dismissActiveSyncIf(modalID)
		box.abort()

		return zeroVal, fmt.Errorf("%w: %w", controller.ErrDeclined, ErrWindowUnavailable)

	case <-d.closedCh:
		d.dismissActiveSyncIf(modalID)
		box.abort()

		return zeroVal, fmt.Errorf("%w: %w", controller.ErrDeclined, ErrWindowUnavailable)
	}
}

func (d *CallbackDispatcher) acquirePromptSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", controller.ErrDeclined, err)
	}

	_, initWinClosedCh, err := d.snapshotWindow()
	if err != nil {
		return err
	}

	select {
	case d.promptSem <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", controller.ErrDeclined, ctx.Err())
	case <-initWinClosedCh:
		return fmt.Errorf("%w: %w", controller.ErrDeclined, ErrWindowUnavailable)
	case <-d.closedCh:
		return fmt.Errorf("%w: %w", controller.ErrDeclined, ErrWindowUnavailable)
	}

	if err := ctx.Err(); err != nil {
		<-d.promptSem

		return fmt.Errorf("%w: %w", controller.ErrDeclined, err)
	}

	return nil
}

func (d *CallbackDispatcher) showModalOnUI(
	win fyne.Window,
	cancelCh chan struct{},
	open func(parent fyne.Window) func(),
) (uint64, bool) {
	var (
		modalID uint64
		shownOK bool
	)

	ran := d.runSync(func() {
		if !d.isWindowUsableOnUI(win) {
			return
		}

		dismiss := open(win)
		id, registered := d.registerActive(win, dismiss, cancelCh)
		if !registered {
			if dismiss != nil {
				dismiss()
			}

			return
		}

		modalID = id
		shownOK = true
	})

	return modalID, ran && shownOK
}

func (d *CallbackDispatcher) snapshotWindow() (fyne.Window, chan struct{}, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed || d.window == nil || d.winClosedCh == nil {
		return nil, nil, fmt.Errorf("%w: %w", controller.ErrDeclined, ErrWindowUnavailable)
	}

	return d.window, d.winClosedCh, nil
}

func (d *CallbackDispatcher) isWindowUsableOnUI(win fyne.Window) bool {
	if win == nil || win.Canvas() == nil {
		return false
	}

	d.mu.Lock()
	closed := d.closed
	cur := d.window
	d.mu.Unlock()

	if closed || cur != win {
		return false
	}

	app := fyne.CurrentApp()
	if app != nil && app.Driver() != nil {
		if !slices.Contains(app.Driver().AllWindows(), win) {
			return false
		}
	}

	return true
}

func (d *CallbackDispatcher) registerActive(win fyne.Window, dismiss func(), cancelCh chan struct{}) (uint64, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed || d.window != win {
		return 0, false
	}

	d.nextModalID++
	d.activeModalID = d.nextModalID
	d.activeDismiss = dismiss
	d.activeCancelCh = cancelCh

	return d.activeModalID, true
}

func (d *CallbackDispatcher) clearActiveIf(modalID uint64) {
	d.mu.Lock()
	if d.activeModalID == modalID {
		d.activeModalID = 0
		d.activeDismiss = nil
		d.activeCancelCh = nil
	}
	d.mu.Unlock()
}

func (d *CallbackDispatcher) dismissActiveSyncIf(modalID uint64) {
	d.mu.Lock()
	var dismiss func()
	if d.activeModalID == modalID {
		dismiss = d.activeDismiss
		d.activeModalID = 0
		d.activeDismiss = nil
		d.activeCancelCh = nil
	}
	d.mu.Unlock()

	if dismiss != nil {
		_ = d.runSync(dismiss)
	}
}

func (d *CallbackDispatcher) clearActiveLocked() (func(), chan struct{}) {
	dismiss := d.activeDismiss
	cancelCh := d.activeCancelCh
	d.activeModalID = 0
	d.activeDismiss = nil
	d.activeCancelCh = nil

	return dismiss, cancelCh
}

func (d *CallbackDispatcher) detachWindow(win fyne.Window) {
	d.mu.Lock()
	if d.window != win {
		d.mu.Unlock()

		return
	}

	d.window = nil
	oldWinCh := d.winClosedCh
	d.winClosedCh = nil
	dismiss, cancelCh := d.clearActiveLocked()
	d.mu.Unlock()

	if oldWinCh != nil {
		close(oldWinCh)
	}

	if cancelCh != nil {
		close(cancelCh)
	}

	d.dispatchDismissAsync(dismiss)
}

func (d *CallbackDispatcher) dispatchDismissAsync(dismiss func()) {
	if dismiss == nil {
		return
	}

	d.runAsync(dismiss)
}

func convertAPIPinStatuses(statuses []api.RecipientPinStatus) []controller.RecipientPinStatus {
	out := make([]controller.RecipientPinStatus, 0, len(statuses))
	for _, st := range statuses {
		added, removed := diffIDs(st.OldIDs, st.NewIDs)
		out = append(out, controller.RecipientPinStatus{
			Mount:       st.Store,
			RelPath:     st.IDFile,
			Backend:     st.Crypto,
			ExpectedPin: st.OldHash,
			ActualPin:   st.NewHash,
			Added:       added,
			Removed:     removed,
			NeedsAck:    st.HasChanges,
		})
	}

	return out
}

func defaultRunOnMainThread(fn func()) bool {
	app := fyne.CurrentApp()
	if app == nil || app.Driver() == nil {
		return false
	}

	fyne.DoAndWait(fn)

	return true
}

func defaultRunAsyncOnMainThread(fn func()) {
	app := fyne.CurrentApp()
	if app == nil || app.Driver() == nil {
		return
	}

	fyne.Do(fn)
}

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	// DefaultClipTimeout is the default clipboard auto-clear timeout matching gopass.
	DefaultClipTimeout = 45 * time.Second

	clipboardClearTimeout = 5 * time.Second
)

// ClipboardWriter abstracts OS concealed clipboard writes and verification-aware
// clears. Production implementations in internal/core MUST delegate exclusively
// to github.com/gopasspw/gopass/pkg/clipboard (never Fyne's Clipboard.SetContent).
type ClipboardWriter interface {
	CopyTo(ctx context.Context, name string, content []byte, timeout time.Duration) error
	Clear(ctx context.Context, name string, force bool) error
}

// ClipboardState describes the active clipboard auto-clear countdown for UI display.
// SecretName and FieldLabel are sanitized via sanitize.Untrusted; secret bytes are
// never retained in ClipboardState.
type ClipboardState struct {
	Active     bool
	SecretName string
	FieldLabel string
	CopiedAt   time.Time
	ExpiresAt  time.Time
	Timeout    time.Duration
}

// Remaining returns the time remaining until clipboard auto-clear, clamped to >= 0.
func (s ClipboardState) Remaining(now time.Time) time.Duration {
	if !s.Active || s.ExpiresAt.IsZero() {
		return 0
	}

	rem := s.ExpiresAt.Sub(now)
	if rem < 0 {
		return 0
	}

	return rem
}

// ClipboardController orchestrates secret clipboard copies with countdown state
// tracking, predecessor timer cancellation on rapid copy, and clear-on-lock.
type ClipboardController struct {
	writer ClipboardWriter

	// ioMu serializes OS clipboard writes/clears so rapid concurrent copies
	// never overwrite newer secrets out of order. Lock ordering is always
	// ioMu -> mu when both are acquired.
	ioMu sync.Mutex

	mu             sync.Mutex
	defaultTimeout time.Duration
	clearOnLock    bool
	stopped        bool
	gen            uint64
	timer          *time.Timer
	rawName        string
	state          ClipboardState
	onStateChange  func(ClipboardState)
	now            func() time.Time
}

// NewClipboardController creates a ClipboardController backed by writer.
// Clear-on-lock defaults to true; defaultTimeout defaults to DefaultClipTimeout
// when <= 0.
func NewClipboardController(
	writer ClipboardWriter,
	defaultTimeout time.Duration,
	onStateChange func(ClipboardState),
) *ClipboardController {
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultClipTimeout
	}

	return &ClipboardController{
		writer:         writer,
		defaultTimeout: defaultTimeout,
		clearOnLock:    true,
		onStateChange:  onStateChange,
		now:            time.Now,
	}
}

// SetClearOnLock configures whether ClearOnLock clears the active secret.
func (c *ClipboardController) SetClearOnLock(enabled bool) {
	c.mu.Lock()
	c.clearOnLock = enabled
	c.mu.Unlock()
}

// State returns a snapshot of the current clipboard countdown state.
func (c *ClipboardController) State() ClipboardState {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.state
}

// Copy writes content to the OS clipboard via ClipboardWriter, cancels any
// predecessor auto-clear countdown, and schedules a new auto-clear timer.
// A defensive copy of content is wiped immediately after the write completes.
func (c *ClipboardController) Copy(
	ctx context.Context,
	name string,
	fieldLabel string,
	content []byte,
	timeout time.Duration,
) error {
	if c.writer == nil {
		return errors.New("clipboard writer not configured")
	}

	buf := slices.Clone(content)
	defer clear(buf)

	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()

		return errors.New("clipboard controller stopped")
	}

	effTimeout := timeout
	if effTimeout <= 0 {
		effTimeout = c.defaultTimeout
	}

	c.gen++
	myGen := c.gen
	c.stopTimerLocked()
	c.mu.Unlock()

	c.ioMu.Lock()

	c.mu.Lock()
	if c.stopped || c.gen != myGen {
		c.mu.Unlock()
		c.ioMu.Unlock()

		return nil
	}
	c.mu.Unlock()

	err := c.writer.CopyTo(ctx, name, buf, effTimeout)
	clear(buf)

	var (
		nextState ClipboardState
		cb        func(ClipboardState)
		notify    bool
	)

	c.mu.Lock()
	if err == nil && !c.stopped && c.gen == myGen {
		now := c.now()
		c.rawName = name
		c.state = ClipboardState{
			Active:     true,
			SecretName: sanitize.Untrusted(name),
			FieldLabel: sanitize.Untrusted(fieldLabel),
			CopiedAt:   now,
			ExpiresAt:  now.Add(effTimeout),
			Timeout:    effTimeout,
		}
		c.timer = time.AfterFunc(effTimeout, func() {
			c.onTimerExpired(myGen, name)
		})
		nextState = c.state
		cb = c.onStateChange
		notify = true
	}
	c.mu.Unlock()

	c.ioMu.Unlock()

	if err != nil {
		return fmt.Errorf("copy to clipboard: %w", err)
	}

	if notify && cb != nil {
		cb(nextState)
	}

	return nil
}

// ClearNow cancels any active countdown and clears the clipboard if a secret
// is active or force is true.
func (c *ClipboardController) ClearNow(ctx context.Context, force bool) error {
	if c.writer == nil {
		return nil
	}

	c.mu.Lock()
	c.gen++
	c.stopTimerLocked()

	wasActive := c.state.Active
	rawName := c.rawName
	c.state = ClipboardState{}
	c.rawName = ""
	cb := c.onStateChange
	c.mu.Unlock()

	var err error
	if wasActive || force {
		c.ioMu.Lock()
		err = c.writer.Clear(ctx, rawName, force)
		c.ioMu.Unlock()
	}

	if wasActive && cb != nil {
		cb(ClipboardState{})
	}

	if err != nil {
		return fmt.Errorf("clear clipboard: %w", err)
	}

	return nil
}

// ClearOnLock clears the clipboard when the vault locks if clear-on-lock is enabled.
func (c *ClipboardController) ClearOnLock(ctx context.Context) error {
	c.mu.Lock()
	enabled := c.clearOnLock
	c.mu.Unlock()

	if !enabled {
		return nil
	}

	return c.ClearNow(ctx, false)
}

// Stop cancels any pending auto-clear timer without invoking ClipboardWriter.
func (c *ClipboardController) Stop() {
	c.mu.Lock()
	c.stopped = true
	c.gen++
	c.stopTimerLocked()
	c.state = ClipboardState{}
	c.rawName = ""
	c.mu.Unlock()
}

func (c *ClipboardController) stopTimerLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}

func (c *ClipboardController) onTimerExpired(gen uint64, rawName string) {
	c.mu.Lock()
	if c.stopped || c.gen != gen {
		c.mu.Unlock()

		return
	}

	c.timer = nil
	c.state = ClipboardState{}
	c.rawName = ""
	cb := c.onStateChange
	c.mu.Unlock()

	c.ioMu.Lock()
	c.mu.Lock()
	stillCurrent := !c.stopped && c.gen == gen
	c.mu.Unlock()

	if stillCurrent && c.writer != nil {
		clearCtx, cancel := context.WithTimeout(context.Background(), clipboardClearTimeout)
		_ = c.writer.Clear(clearCtx, rawName, false)
		cancel()
	}
	c.ioMu.Unlock()

	if stillCurrent && cb != nil {
		cb(ClipboardState{})
	}
}

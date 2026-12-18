// Package lock provides cross-platform OS screen-lock and sleep/suspend event
// listeners (Linux D-Bus login1/ScreenSaver, macOS NSWorkspace, Windows
// WTS_SESSION_LOCK/PBT_APMSUSPEND) for triggering automatic vault locks.
//
// It intentionally has zero Fyne imports so it builds and tests cleanly on
// every target platform without GUI toolkits.
package lock

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

const (
	// LockReasonOSScreenLock indicates the OS session or screen became locked.
	LockReasonOSScreenLock = controller.LockReasonOSScreenLock

	// LockReasonOSSleep indicates the OS is entering sleep or suspend.
	LockReasonOSSleep = controller.LockReasonOSSleep
)

// ErrAlreadyStarted is returned if ScreenLockListener.Start is invoked while
// the listener is already running.
var ErrAlreadyStarted = errors.New("screen lock listener already started")

// Event describes a single OS screen-lock or sleep/suspend notification.
type Event struct {
	Reason    controller.LockReason
	Source    string
	Timestamp time.Time
}

// ScreenLockListener watches platform-native OS screen-lock and sleep/suspend
// notifications and delivers them to onEvent until Stop is called or ctx is
// canceled.
//
// Implementations MUST make Stop idempotent and MUST NOT leak goroutines or
// OS handles once Stop returns.
type ScreenLockListener interface {
	Start(ctx context.Context, onEvent func(Event)) error
	Stop() error
}

// NewListener returns the platform-native ScreenLockListener for the current OS.
func NewListener() ScreenLockListener {
	return newPlatformListener()
}

// BindAutoLock starts listener and routes every OS screen-lock or sleep event
// directly to autoLock.HandleOSEvent.
func BindAutoLock(
	ctx context.Context,
	listener ScreenLockListener,
	autoLock *controller.AutoLockController,
) error {
	if listener == nil {
		return nil
	}

	return listener.Start(ctx, func(ev Event) {
		if autoLock == nil {
			return
		}

		reason := ev.Reason
		if reason != LockReasonOSScreenLock && reason != LockReasonOSSleep {
			return
		}

		_ = autoLock.HandleOSEvent(reason)
	})
}

// NoopListener is a fallback ScreenLockListener for platforms without native
// screen-lock/sleep hooks (or when CGo is disabled on macOS).
type NoopListener struct {
	mu      sync.Mutex
	started bool
	stopped bool
}

// NewNoopListener returns a ScreenLockListener that safely accepts Start/Stop
// without emitting events.
func NewNoopListener() *NoopListener {
	return &NoopListener{}
}

// Start marks the no-op listener active until Stop is called.
func (n *NoopListener) Start(_ context.Context, _ func(Event)) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.started && !n.stopped {
		return ErrAlreadyStarted
	}

	n.started = true
	n.stopped = false

	return nil
}

// Stop marks the no-op listener stopped and is safe to call repeatedly.
func (n *NoopListener) Stop() error {
	n.mu.Lock()
	n.stopped = true
	n.mu.Unlock()

	return nil
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}

	return ctx
}

func normalizeHandler(onEvent func(Event)) func(Event) {
	if onEvent == nil {
		return func(Event) {}
	}

	return onEvent
}

package controller

import (
	"slices"
	"sync"
	"time"
)

// DefaultAutoLockMin is the default idle auto-lock timeout in minutes
// (matching user-only gui.autolock-minutes default).
const DefaultAutoLockMin = 10

// LockReason identifies what triggered a vault lock transition.
type LockReason string

const (
	// LockReasonManual indicates an explicit user lock (e.g., Ctrl+L / Cmd+L).
	LockReasonManual LockReason = "manual"

	// LockReasonStartup indicates the vault started in the locked state on launch.
	LockReasonStartup LockReason = "startup"

	// LockReasonIdle indicates the configured idle timer expired.
	LockReasonIdle LockReason = "idle"

	// LockReasonOSScreenLock indicates the OS session/screen locked.
	LockReasonOSScreenLock LockReason = "os_screen_lock"

	// LockReasonOSSleep indicates the OS is entering sleep/suspend.
	LockReasonOSSleep LockReason = "os_sleep"
)

// AutoLockController coordinates manual locks, configurable idle timers, and
// OS screen-lock/sleep triggers. On lock it wipes all registered buffers,
// calls StoreClient.Lock(), and notifies the UI lock callback outside its mutex.
type AutoLockController struct {
	store StoreClient

	mu          sync.Mutex
	idleTimeout time.Duration
	locked      bool
	stopped     bool
	lastReason  LockReason
	timer       *time.Timer
	timerGen    uint64
	wipeHooks   []func()
	onLock      func(LockReason)
}

// NewAutoLockController creates an AutoLockController starting in the unlocked
// state. If idleTimeout > 0, the idle timer starts immediately.
func NewAutoLockController(store StoreClient, idleTimeout time.Duration, onLock func(LockReason)) *AutoLockController {
	if idleTimeout < 0 {
		idleTimeout = 0
	}

	a := &AutoLockController{
		store:       store,
		idleTimeout: idleTimeout,
		onLock:      onLock,
	}

	a.mu.Lock()
	a.resetTimerLocked()
	a.mu.Unlock()

	return a
}

// RegisterWipeHook registers a callback invoked on every lock transition to
// zero in-memory decrypted secret buffers and UI text widgets.
func (a *AutoLockController) RegisterWipeHook(fn func()) {
	if fn == nil {
		return
	}

	a.mu.Lock()
	a.wipeHooks = append(a.wipeHooks, fn)
	a.mu.Unlock()
}

// SetIdleMinutes configures the idle auto-lock timeout in minutes. A value <= 0
// disables automatic idle locking.
func (a *AutoLockController) SetIdleMinutes(minutes int) {
	if minutes <= 0 {
		a.SetIdleTimeout(0)

		return
	}

	a.SetIdleTimeout(time.Duration(minutes) * time.Minute)
}

// SetIdleTimeout configures the idle auto-lock duration and resets any active
// idle timer when unlocked.
func (a *AutoLockController) SetIdleTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}

	a.mu.Lock()
	a.idleTimeout = d
	a.resetTimerLocked()
	a.mu.Unlock()
}

// IdleTimeout returns the configured idle auto-lock duration.
func (a *AutoLockController) IdleTimeout() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.idleTimeout
}

// Touch records user activity and restarts the idle timer when unlocked.
// Calling Touch while locked or stopped is a no-op.
func (a *AutoLockController) Touch() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.locked || a.stopped {
		return
	}

	a.resetTimerLocked()
}

// Unlock marks the controller unlocked and restarts the idle timer.
func (a *AutoLockController) Unlock() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.stopped {
		return
	}

	a.locked = false
	a.resetTimerLocked()
}

// SetInitialLocked marks the controller locked on startup without invoking
// StoreClient.Lock() or external callbacks so pre-existing agents (e.g.
// gpg-agent) are not flushed unnecessarily.
func (a *AutoLockController) SetInitialLocked(reason LockReason) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.stopped {
		return
	}

	a.locked = true
	a.lastReason = reason
	a.stopTimerLocked()
}

// IsLocked reports whether the vault is currently locked.
func (a *AutoLockController) IsLocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.locked
}

// LastLockReason returns the reason for the most recent lock transition.
func (a *AutoLockController) LastLockReason() LockReason {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.lastReason
}

// LockNow immediately transitions the vault to locked, runs all wipe hooks,
// invokes StoreClient.Lock(), and calls the onLock callback. Calling LockNow
// when already locked is an idempotent no-op.
func (a *AutoLockController) LockNow(reason LockReason) error {
	a.mu.Lock()
	if a.locked {
		a.mu.Unlock()

		return nil
	}

	a.locked = true
	a.lastReason = reason
	a.stopTimerLocked()

	hooks := slices.Clone(a.wipeHooks)
	onLock := a.onLock
	a.mu.Unlock()

	return a.executeLock(reason, hooks, onLock)
}

// HandleOSEvent routes an OS screen-lock or sleep event to LockNow.
func (a *AutoLockController) HandleOSEvent(reason LockReason) error {
	return a.LockNow(reason)
}

// Stop halts the idle timer and prevents further timer-driven callbacks.
func (a *AutoLockController) Stop() {
	a.mu.Lock()
	a.stopped = true
	a.stopTimerLocked()
	a.mu.Unlock()
}

func (a *AutoLockController) resetTimerLocked() {
	a.stopTimerLocked()

	if a.stopped || a.locked || a.idleTimeout <= 0 {
		return
	}

	gen := a.timerGen
	a.timer = time.AfterFunc(a.idleTimeout, func() {
		a.onTimerFired(gen)
	})
}

func (a *AutoLockController) stopTimerLocked() {
	a.timerGen++
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
}

func (a *AutoLockController) onTimerFired(gen uint64) {
	a.mu.Lock()
	if a.stopped || a.locked || a.timerGen != gen {
		a.mu.Unlock()

		return
	}

	a.locked = true
	a.lastReason = LockReasonIdle
	a.timer = nil

	hooks := slices.Clone(a.wipeHooks)
	onLock := a.onLock
	a.mu.Unlock()

	_ = a.executeLock(LockReasonIdle, hooks, onLock)
}

func (a *AutoLockController) executeLock(reason LockReason, hooks []func(), onLock func(LockReason)) error {
	// Wipe in-memory buffers first so plaintext is cleared even if StoreClient.Lock fails.
	for _, fn := range hooks {
		fn()
	}

	var lockErr error
	if a.store != nil {
		lockErr = a.store.Lock()
	}

	if onLock != nil {
		onLock(reason)
	}

	return lockErr
}

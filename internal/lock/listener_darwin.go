//go:build darwin && cgo

package lock

/*
#cgo LDFLAGS: -framework AppKit -framework Foundation

#include <stdint.h>

void *gopassStartMacOSLockListener(uint64_t handle);
void gopassStopMacOSLockListener(void *ctx);
*/
import "C"

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	macEventCodeSleep      = 1
	macEventCodeScreenLock = 2
)

var (
	macListenerSeq atomic.Uint64
	macListenersMu sync.RWMutex
	macListeners   = make(map[uint64]func(Event))
)

type darwinListener struct {
	mu      sync.Mutex
	running bool
	handle  uint64
	native  unsafe.Pointer
	cancel  context.CancelFunc
	watchWG sync.WaitGroup
}

func newPlatformListener() ScreenLockListener {
	return &darwinListener{}
}

// Start registers NSWorkspace sleep/session-resign observers and the
// com.apple.screenIsLocked distributed notification observer on macOS.
func (d *darwinListener) Start(ctx context.Context, onEvent func(Event)) error {
	ctx = normalizeContext(ctx)
	handler := normalizeHandler(onEvent)

	d.mu.Lock()
	if d.running {
		d.mu.Unlock()

		return ErrAlreadyStarted
	}

	handle := macListenerSeq.Add(1)
	macListenersMu.Lock()
	macListeners[handle] = handler
	macListenersMu.Unlock()

	native := C.gopassStartMacOSLockListener(C.uint64_t(handle))
	if native == nil {
		macListenersMu.Lock()
		delete(macListeners, handle)
		macListenersMu.Unlock()
		d.mu.Unlock()

		return errors.New("register macOS NSWorkspace lock observer failed")
	}

	runCtx, cancel := context.WithCancel(ctx)
	d.running = true
	d.handle = handle
	d.native = native
	d.cancel = cancel

	d.watchWG.Add(1)
	go func() {
		defer d.watchWG.Done()
		<-runCtx.Done()
		d.stopNative()
	}()

	d.mu.Unlock()

	return nil
}

// Stop unregisters all NSWorkspace and distributed notification observers and
// releases their Objective-C handles.
func (d *darwinListener) Stop() error {
	d.mu.Lock()
	cancel := d.cancel
	d.cancel = nil
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	d.stopNative()
	d.watchWG.Wait()

	return nil
}

func (d *darwinListener) stopNative() {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()

		return
	}

	handle := d.handle
	native := d.native
	d.running = false
	d.handle = 0
	d.native = nil
	d.mu.Unlock()

	macListenersMu.Lock()
	delete(macListeners, handle)
	macListenersMu.Unlock()

	if native != nil {
		C.gopassStopMacOSLockListener(native)
	}
}

//export gopassOnMacOSLockEvent
func gopassOnMacOSLockEvent(handle C.uint64_t, code C.int) {
	macListenersMu.RLock()
	handler := macListeners[uint64(handle)]
	macListenersMu.RUnlock()

	if handler == nil {
		return
	}

	var ev Event
	now := time.Now().UTC()

	switch int(code) {
	case macEventCodeSleep:
		ev = Event{
			Reason:    LockReasonOSSleep,
			Source:    "darwin.nsworkspace.will_sleep",
			Timestamp: now,
		}
	case macEventCodeScreenLock:
		ev = Event{
			Reason:    LockReasonOSScreenLock,
			Source:    "darwin.nsworkspace.screen_lock",
			Timestamp: now,
		}
	default:
		return
	}

	// Dispatch asynchronously so callbacks can safely call Stop or acquire locks
	// without blocking the macOS notification delivery thread.
	go handler(ev)
}

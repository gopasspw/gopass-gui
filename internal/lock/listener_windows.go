//go:build windows

package lock

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy          = 0x0002
	wmClose            = 0x0010
	wmPowerBroadcast   = 0x0218
	wmWTSSessionChange = 0x02B1

	pbtAPMSuspend        = 0x0004
	wtsSessionLock       = 0x0007
	notifyForThisSession = 0

	winEventQueueSize = 16
)

var (
	user32DLL   = windows.NewLazySystemDLL("user32.dll")
	wtsapi32DLL = windows.NewLazySystemDLL("wtsapi32.dll")
	kernel32DLL = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW          = kernel32DLL.NewProc("GetModuleHandleW")
	procRegisterClassExW          = user32DLL.NewProc("RegisterClassExW")
	procUnregisterClassW          = user32DLL.NewProc("UnregisterClassW")
	procCreateWindowExW           = user32DLL.NewProc("CreateWindowExW")
	procDestroyWindow             = user32DLL.NewProc("DestroyWindow")
	procDefWindowProcW            = user32DLL.NewProc("DefWindowProcW")
	procGetMessageW               = user32DLL.NewProc("GetMessageW")
	procTranslateMessage          = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW          = user32DLL.NewProc("DispatchMessageW")
	procPostMessageW              = user32DLL.NewProc("PostMessageW")
	procPostQuitMessage           = user32DLL.NewProc("PostQuitMessage")
	procWTSRegisterSessionNotif   = wtsapi32DLL.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotif = wtsapi32DLL.NewProc("WTSUnRegisterSessionNotification")

	winClassSeq      atomic.Uint64
	winWndProcOnce   sync.Once
	winWndProcPtr    uintptr
	winDispatchMu    sync.RWMutex
	winDispatchTable = make(map[uintptr]chan Event)
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type windowsListener struct {
	mu      sync.Mutex
	running bool
	hwnd    uintptr
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newPlatformListener() ScreenLockListener {
	return &windowsListener{}
}

// Start creates a hidden top-level Win32 message window on a dedicated OS
// thread, registers for WTS_SESSION_LOCK via WTSRegisterSessionNotification,
// and listens for WM_WTSSESSION_CHANGE and WM_POWERBROADCAST (PBT_APMSUSPEND).
func (w *windowsListener) Start(ctx context.Context, onEvent func(Event)) error {
	ctx = normalizeContext(ctx)
	handler := normalizeHandler(onEvent)

	w.mu.Lock()
	if w.running {
		w.mu.Unlock()

		return ErrAlreadyStarted
	}

	runCtx, cancel := context.WithCancel(ctx)
	events := make(chan Event, winEventQueueSize)
	ready := make(chan winStartResult, 1)

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		runWindowsMessageLoop(ready, events)
	}()

	res := <-ready
	if res.err != nil {
		cancel()
		w.wg.Wait()
		w.mu.Unlock()

		return res.err
	}

	w.running = true
	w.hwnd = res.hwnd
	w.cancel = cancel

	// Event dispatcher goroutine runs handler outside Win32 WndProc so callers
	// may safely invoke Stop() or acquire locks inside onEvent.
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		for {
			select {
			case <-runCtx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}

				handler(ev)
			}
		}
	}()

	// Context cancellation watcher posts WM_CLOSE to wake GetMessageW cleanly.
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		<-runCtx.Done()
		_, _, _ = procPostMessageW.Call(res.hwnd, wmClose, 0, 0)
	}()

	w.mu.Unlock()

	return nil
}

// Stop closes the hidden Win32 listener window, unregisters session
// notifications, and waits for all background goroutines to exit cleanly.
func (w *windowsListener) Stop() error {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()

		return nil
	}

	hwnd := w.hwnd
	cancel := w.cancel
	w.running = false
	w.hwnd = 0
	w.cancel = nil
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}

	w.wg.Wait()

	return nil
}

type winStartResult struct {
	hwnd uintptr
	err  error
}

func runWindowsMessageLoop(ready chan<- winStartResult, events chan Event) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(events)

	hInstRaw, _, _ := procGetModuleHandleW.Call(0)
	hInst := windows.Handle(hInstRaw)

	className := fmt.Sprintf("GopassGUILockListener_%d", winClassSeq.Add(1))
	classNamePtr, err := windows.UTF16PtrFromString(className)
	if err != nil {
		ready <- winStartResult{err: fmt.Errorf("encode window class name: %w", err)}

		return
	}

	winWndProcOnce.Do(func() {
		winWndProcPtr = syscall.NewCallback(winLockWndProc)
	})

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})), //nolint:gosec // Win32 WNDCLASSEXW ABI requires struct size
		LpfnWndProc:   winWndProcPtr,
		HInstance:     hInst,
		LpszClassName: classNamePtr,
	}

	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))) //nolint:gosec // Win32 RegisterClassExW pointer
	if atom == 0 {
		ready <- winStartResult{err: fmt.Errorf("RegisterClassExW: %w", regErr)}

		return
	}

	defer func() {
		_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), uintptr(hInst)) //nolint:gosec // Win32 UnregisterClassW pointer
	}()

	// Create a hidden top-level window (NOT HWND_MESSAGE) because Windows only
	// delivers WM_POWERBROADCAST broadcasts to top-level windows.
	hwnd, _, createErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classNamePtr)), //nolint:gosec // Win32 CreateWindowExW class name pointer
		0,
		0,
		0, 0, 0, 0,
		0,
		0,
		uintptr(hInst),
		0,
	)
	if hwnd == 0 {
		ready <- winStartResult{err: fmt.Errorf("CreateWindowExW: %w", createErr)}

		return
	}

	winDispatchMu.Lock()
	winDispatchTable[hwnd] = events
	winDispatchMu.Unlock()

	defer func() {
		winDispatchMu.Lock()
		delete(winDispatchTable, hwnd)
		winDispatchMu.Unlock()
	}()

	wtsOK, _, wtsErr := procWTSRegisterSessionNotif.Call(hwnd, notifyForThisSession)
	if wtsOK == 0 {
		_, _, _ = procDestroyWindow.Call(hwnd)
		ready <- winStartResult{err: fmt.Errorf("WTSRegisterSessionNotification: %w", wtsErr)}

		return
	}

	ready <- winStartResult{hwnd: hwnd}

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0) //nolint:gosec // Win32 GetMessageW struct pointer
		if int32(ret) <= 0 {
			break
		}

		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg))) //nolint:gosec // Win32 TranslateMessage struct pointer
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg))) //nolint:gosec // Win32 DispatchMessageW struct pointer
	}
}

func winLockWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch uint32(msg) {
	case wmWTSSessionChange, wmPowerBroadcast:
		if ev, ok := classifyWin32Message(uint32(msg), wParam); ok {
			winDispatchMu.RLock()
			ch := winDispatchTable[hwnd]
			winDispatchMu.RUnlock()

			if ch != nil {
				select {
				case ch <- ev:
				default:
				}
			}
		}

		return 0

	case wmClose:
		_, _, _ = procWTSUnRegisterSessionNotif.Call(hwnd)
		_, _, _ = procDestroyWindow.Call(hwnd)

		return 0

	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)

		return 0

	default:
		ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)

		return ret
	}
}

func classifyWin32Message(msg uint32, wParam uintptr) (Event, bool) {
	now := time.Now().UTC()

	switch msg {
	case wmWTSSessionChange:
		if wParam == wtsSessionLock {
			return Event{
				Reason:    LockReasonOSScreenLock,
				Source:    "win32.wts_session_lock",
				Timestamp: now,
			}, true
		}
	case wmPowerBroadcast:
		if wParam == pbtAPMSuspend {
			return Event{
				Reason:    LockReasonOSSleep,
				Source:    "win32.pbt_apmsuspend",
				Timestamp: now,
			}, true
		}
	}

	return Event{}, false
}

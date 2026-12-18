//go:build linux

package lock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	dbusLogin1Dest         = "org.freedesktop.login1"
	dbusLogin1Path         = dbus.ObjectPath("/org/freedesktop/login1")
	dbusLogin1ManagerIface = "org.freedesktop.login1.Manager"
	dbusLogin1SessionIface = "org.freedesktop.login1.Session"

	dbusSignalBufSize    = 32
	dbusSetupCallTimeout = 2 * time.Second
)

var screenSaverInterfaces = []string{
	"org.freedesktop.ScreenSaver",
	"org.gnome.ScreenSaver",
	"org.cinnamon.ScreenSaver",
	"org.mate.ScreenSaver",
	"org.xfce.ScreenSaver",
}

type dbusConn interface {
	AddMatchSignalContext(ctx context.Context, options ...dbus.MatchOption) error
	Signal(ch chan<- *dbus.Signal)
	RemoveSignal(ch chan<- *dbus.Signal)
	Close() error
}

type dbusDialFunc func() (dbusConn, error)

type linuxListener struct {
	dialSystem  dbusDialFunc
	dialSession dbusDialFunc
	resolveSess func(ctx context.Context, conn dbusConn) dbus.ObjectPath

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	conns   []dbusConn
	wg      sync.WaitGroup
}

func newPlatformListener() ScreenLockListener {
	return newLinuxListener(
		func() (dbusConn, error) { return dbus.ConnectSystemBus() },
		func() (dbusConn, error) { return dbus.ConnectSessionBus() },
		resolveCurrentLogin1Session,
	)
}

func newLinuxListener(
	dialSystem dbusDialFunc,
	dialSession dbusDialFunc,
	resolveSess func(ctx context.Context, conn dbusConn) dbus.ObjectPath,
) *linuxListener {
	return &linuxListener{
		dialSystem:  dialSystem,
		dialSession: dialSession,
		resolveSess: resolveSess,
	}
}

// Start connects to the Linux D-Bus system and session buses (as available)
// and subscribes to systemd-logind Session.Lock / Manager.PrepareForSleep and
// desktop ScreenSaver ActiveChanged signals.
func (l *linuxListener) Start(ctx context.Context, onEvent func(Event)) error {
	ctx = normalizeContext(ctx)
	handler := normalizeHandler(onEvent)

	l.mu.Lock()
	if l.running {
		l.mu.Unlock()

		return ErrAlreadyStarted
	}

	runCtx, cancel := context.WithCancel(ctx)
	var (
		conns  []dbusConn
		sigChs []chan *dbus.Signal
		errs   []error
	)

	if conn, ch, err := l.openBus(runCtx, "system", l.dialSystem, l.subscribeSystemBus); err != nil {
		errs = append(errs, err)
	} else if conn != nil {
		conns = append(conns, conn)
		sigChs = append(sigChs, ch)
	}

	if conn, ch, err := l.openBus(runCtx, "session", l.dialSession, subscribeSessionBus); err != nil {
		errs = append(errs, err)
	} else if conn != nil {
		conns = append(conns, conn)
		sigChs = append(sigChs, ch)
	}

	if len(conns) == 0 {
		cancel()
		l.mu.Unlock()

		if len(errs) == 0 {
			return errors.New("no dbus listeners configured")
		}

		return errors.Join(errs...)
	}

	l.running = true
	l.cancel = cancel
	l.conns = conns

	for i, conn := range conns {
		ch := sigChs[i]
		c := conn
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.watchSignals(runCtx, c, ch, handler)
		}()
	}

	l.mu.Unlock()

	return nil
}

// Stop cancels D-Bus signal subscriptions, closes private bus connections, and
// waits for all listener goroutines to exit cleanly.
func (l *linuxListener) Stop() error {
	l.mu.Lock()
	if !l.running {
		l.mu.Unlock()

		return nil
	}

	cancel := l.cancel
	l.cancel = nil
	l.running = false
	l.conns = nil
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	l.wg.Wait()

	return nil
}

func (l *linuxListener) openBus(
	ctx context.Context,
	label string,
	dial dbusDialFunc,
	subscribe func(context.Context, dbusConn) error,
) (dbusConn, chan *dbus.Signal, error) {
	if dial == nil {
		return nil, nil, nil
	}

	conn, err := dial()
	if err != nil {
		return nil, nil, fmt.Errorf("connect %s dbus: %w", label, err)
	}

	if err := subscribe(ctx, conn); err != nil {
		_ = conn.Close()

		return nil, nil, fmt.Errorf("subscribe %s dbus: %w", label, err)
	}

	ch := make(chan *dbus.Signal, dbusSignalBufSize)
	conn.Signal(ch)

	return conn, ch, nil
}

func (l *linuxListener) subscribeSystemBus(ctx context.Context, conn dbusConn) error {
	subCtx, cancel := context.WithTimeout(ctx, dbusSetupCallTimeout)
	defer cancel()

	if err := conn.AddMatchSignalContext(
		subCtx,
		dbus.WithMatchInterface(dbusLogin1ManagerIface),
		dbus.WithMatchMember("PrepareForSleep"),
	); err != nil {
		return err
	}

	sessionOpts := []dbus.MatchOption{
		dbus.WithMatchInterface(dbusLogin1SessionIface),
		dbus.WithMatchMember("Lock"),
	}

	if l.resolveSess != nil {
		if sessionPath := l.resolveSess(subCtx, conn); sessionPath.IsValid() && sessionPath != "/" {
			sessionOpts = append(sessionOpts, dbus.WithMatchObjectPath(sessionPath))
		}
	}

	return conn.AddMatchSignalContext(subCtx, sessionOpts...)
}

func subscribeSessionBus(ctx context.Context, conn dbusConn) error {
	subCtx, cancel := context.WithTimeout(ctx, dbusSetupCallTimeout)
	defer cancel()

	var firstErr error
	subscribed := 0

	for _, iface := range screenSaverInterfaces {
		err := conn.AddMatchSignalContext(
			subCtx,
			dbus.WithMatchInterface(iface),
			dbus.WithMatchMember("ActiveChanged"),
		)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		subscribed++
	}

	if err := conn.AddMatchSignalContext(
		subCtx,
		dbus.WithMatchInterface("com.canonical.Unity.Session"),
		dbus.WithMatchMember("Locked"),
	); err == nil {
		subscribed++
	} else if firstErr == nil {
		firstErr = err
	}

	if subscribed == 0 {
		return firstErr
	}

	return nil
}

func (l *linuxListener) watchSignals(
	ctx context.Context,
	conn dbusConn,
	ch chan *dbus.Signal,
	onEvent func(Event),
) {
	defer func() {
		conn.RemoveSignal(ch)
		_ = conn.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case sig, ok := <-ch:
			if !ok {
				return
			}

			if ev, matched := parseDBusSignal(sig); matched {
				onEvent(ev)
			}
		}
	}
}

func resolveCurrentLogin1Session(ctx context.Context, conn dbusConn) dbus.ObjectPath {
	realConn, ok := conn.(*dbus.Conn)
	if !ok || realConn == nil {
		return ""
	}

	obj := realConn.Object(dbusLogin1Dest, dbusLogin1Path)

	if sessionID := os.Getenv("XDG_SESSION_ID"); sessionID != "" {
		var path dbus.ObjectPath
		if err := obj.CallWithContext(ctx, dbusLogin1ManagerIface+".GetSession", 0, sessionID).Store(&path); err == nil && path.IsValid() {
			return path
		}
	}

	pid := os.Getpid()
	if pid > 0 {
		var path dbus.ObjectPath
		if err := obj.CallWithContext(ctx, dbusLogin1ManagerIface+".GetSessionByPID", 0, uint32(pid)).Store(&path); err == nil && path.IsValid() {
			return path
		}
	}

	return ""
}

// parseDBusSignal classifies Linux D-Bus login1 and ScreenSaver signals into
// platform-neutral lock Events. Unlock/resume transitions return ok=false.
func parseDBusSignal(sig *dbus.Signal) (Event, bool) {
	if sig == nil {
		return Event{}, false
	}

	now := time.Now().UTC()

	switch sig.Name {
	case dbusLogin1SessionIface + ".Lock":
		return Event{
			Reason:    LockReasonOSScreenLock,
			Source:    "dbus.login1.session.lock",
			Timestamp: now,
		}, true

	case dbusLogin1ManagerIface + ".PrepareForSleep":
		if active, ok := firstBoolBody(sig.Body); ok && active {
			return Event{
				Reason:    LockReasonOSSleep,
				Source:    "dbus.login1.prepare_for_sleep",
				Timestamp: now,
			}, true
		}

		return Event{}, false

	case "org.freedesktop.ScreenSaver.ActiveChanged",
		"org.gnome.ScreenSaver.ActiveChanged",
		"org.cinnamon.ScreenSaver.ActiveChanged",
		"org.mate.ScreenSaver.ActiveChanged",
		"org.xfce.ScreenSaver.ActiveChanged":
		if active, ok := firstBoolBody(sig.Body); ok && active {
			return Event{
				Reason:    LockReasonOSScreenLock,
				Source:    "dbus.screensaver.active_changed",
				Timestamp: now,
			}, true
		}

		return Event{}, false

	case "com.canonical.Unity.Session.Locked":
		return Event{
			Reason:    LockReasonOSScreenLock,
			Source:    "dbus.unity.session.locked",
			Timestamp: now,
		}, true

	default:
		return Event{}, false
	}
}

func firstBoolBody(body []any) (bool, bool) {
	if len(body) == 0 {
		return false, false
	}

	b, ok := body[0].(bool)

	return b, ok
}

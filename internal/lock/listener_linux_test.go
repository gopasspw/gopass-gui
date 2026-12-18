//go:build linux

package lock

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeDBusConn struct {
	mu           sync.Mutex
	addMatchErr  error
	matchRules   int
	signalChs    []chan<- *dbus.Signal
	closed       bool
	removedCount int
}

func (f *fakeDBusConn) AddMatchSignalContext(_ context.Context, _ ...dbus.MatchOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.addMatchErr != nil {
		return f.addMatchErr
	}

	f.matchRules++

	return nil
}

func (f *fakeDBusConn) Signal(ch chan<- *dbus.Signal) {
	f.mu.Lock()
	f.signalChs = append(f.signalChs, ch)
	f.mu.Unlock()
}

func (f *fakeDBusConn) RemoveSignal(ch chan<- *dbus.Signal) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.removedCount++
	for i, existing := range f.signalChs {
		if existing == ch {
			f.signalChs = append(f.signalChs[:i], f.signalChs[i+1:]...)

			return
		}
	}
}

func (f *fakeDBusConn) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()

	return nil
}

func (f *fakeDBusConn) Emit(sig *dbus.Signal) {
	f.mu.Lock()
	chs := make([]chan<- *dbus.Signal, len(f.signalChs))
	copy(chs, f.signalChs)
	f.mu.Unlock()

	for _, ch := range chs {
		ch <- sig
	}
}

func (f *fakeDBusConn) IsClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.closed
}

func (f *fakeDBusConn) MatchRules() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.matchRules
}

func TestParseDBusSignal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		sig        *dbus.Signal
		wantOK     bool
		wantReason string
	}{
		{
			name:   "nil signal ignored",
			sig:    nil,
			wantOK: false,
		},
		{
			name:       "login1 Session.Lock emits screen lock",
			sig:        &dbus.Signal{Name: "org.freedesktop.login1.Session.Lock"},
			wantOK:     true,
			wantReason: string(LockReasonOSScreenLock),
		},
		{
			name:       "login1 PrepareForSleep true emits sleep",
			sig:        &dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{true}},
			wantOK:     true,
			wantReason: string(LockReasonOSSleep),
		},
		{
			name:   "login1 PrepareForSleep false (resume) ignored",
			sig:    &dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{false}},
			wantOK: false,
		},
		{
			name:   "login1 PrepareForSleep malformed body ignored",
			sig:    &dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{"true"}},
			wantOK: false,
		},
		{
			name:       "freedesktop ScreenSaver ActiveChanged true emits screen lock",
			sig:        &dbus.Signal{Name: "org.freedesktop.ScreenSaver.ActiveChanged", Body: []any{true}},
			wantOK:     true,
			wantReason: string(LockReasonOSScreenLock),
		},
		{
			name:   "freedesktop ScreenSaver ActiveChanged false ignored",
			sig:    &dbus.Signal{Name: "org.freedesktop.ScreenSaver.ActiveChanged", Body: []any{false}},
			wantOK: false,
		},
		{
			name:       "gnome ScreenSaver ActiveChanged true emits screen lock",
			sig:        &dbus.Signal{Name: "org.gnome.ScreenSaver.ActiveChanged", Body: []any{true}},
			wantOK:     true,
			wantReason: string(LockReasonOSScreenLock),
		},
		{
			name:       "unity Session.Locked emits screen lock",
			sig:        &dbus.Signal{Name: "com.canonical.Unity.Session.Locked"},
			wantOK:     true,
			wantReason: string(LockReasonOSScreenLock),
		},
		{
			name:   "unrelated dbus signal ignored",
			sig:    &dbus.Signal{Name: "org.freedesktop.DBus.NameAcquired", Body: []any{":1.42"}},
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ev, ok := parseDBusSignal(tc.sig)
			assert.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.wantReason, string(ev.Reason))
				assert.NotEmpty(t, ev.Source)
				assert.False(t, ev.Timestamp.IsZero())
			}
		})
	}
}

func TestLinuxListenerDispatchesSystemAndSessionSignals(t *testing.T) {
	t.Parallel()

	sysBus := &fakeDBusConn{}
	sessBus := &fakeDBusConn{}

	listener := newLinuxListener(
		func() (dbusConn, error) { return sysBus, nil },
		func() (dbusConn, error) { return sessBus, nil },
		func(context.Context, dbusConn) dbus.ObjectPath { return "/org/freedesktop/login1/session/_31" },
	)

	eventsCh := make(chan Event, 8)
	require.NoError(t, listener.Start(t.Context(), func(ev Event) {
		eventsCh <- ev
	}))

	// Double Start fails cleanly.
	require.ErrorIs(t, listener.Start(t.Context(), nil), ErrAlreadyStarted)

	assert.Equal(t, 2, sysBus.MatchRules())
	assert.GreaterOrEqual(t, sessBus.MatchRules(), 2)

	// Emit sleep (true), resume (false -> ignored), session lock, and screensaver active.
	sysBus.Emit(&dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{true}})
	sysBus.Emit(&dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Body: []any{false}})
	sysBus.Emit(&dbus.Signal{Name: "org.freedesktop.login1.Session.Lock"})
	sessBus.Emit(&dbus.Signal{Name: "org.freedesktop.ScreenSaver.ActiveChanged", Body: []any{false}})
	sessBus.Emit(&dbus.Signal{Name: "org.freedesktop.ScreenSaver.ActiveChanged", Body: []any{true}})

	var got []Event
	deadline := time.After(2 * time.Second)
	for len(got) < 3 {
		select {
		case ev := <-eventsCh:
			got = append(got, ev)
		case <-deadline:
			t.Fatalf("timed out waiting for 3 lock events, got %d", len(got))
		}
	}

	var sawSleep, sawLogin1Lock, sawScreenSaver bool
	for _, ev := range got {
		switch ev.Source {
		case "dbus.login1.prepare_for_sleep":
			assert.Equal(t, LockReasonOSSleep, ev.Reason)
			sawSleep = true
		case "dbus.login1.session.lock":
			assert.Equal(t, LockReasonOSScreenLock, ev.Reason)
			sawLogin1Lock = true
		case "dbus.screensaver.active_changed":
			assert.Equal(t, LockReasonOSScreenLock, ev.Reason)
			sawScreenSaver = true
		}
	}

	assert.True(t, sawSleep)
	assert.True(t, sawLogin1Lock)
	assert.True(t, sawScreenSaver)

	// Stop cleans up signal registrations and closes both private bus connections.
	require.NoError(t, listener.Stop())
	require.NoError(t, listener.Stop(), "repeated Stop must be idempotent")
	assert.True(t, sysBus.IsClosed())
	assert.True(t, sessBus.IsClosed())
}

func TestLinuxListenerPartialAndFullBusFailures(t *testing.T) {
	t.Parallel()

	t.Run("succeeds when only session bus connects", func(t *testing.T) {
		t.Parallel()

		sessBus := &fakeDBusConn{}
		listener := newLinuxListener(
			func() (dbusConn, error) { return nil, errors.New("system bus unavailable") },
			func() (dbusConn, error) { return sessBus, nil },
			nil,
		)

		got := make(chan Event, 1)
		require.NoError(t, listener.Start(t.Context(), func(ev Event) {
			got <- ev
		}))

		sessBus.Emit(&dbus.Signal{Name: "org.freedesktop.ScreenSaver.ActiveChanged", Body: []any{true}})

		select {
		case ev := <-got:
			assert.Equal(t, LockReasonOSScreenLock, ev.Reason)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for screensaver event")
		}

		require.NoError(t, listener.Stop())
		assert.True(t, sessBus.IsClosed())
	})

	t.Run("returns joined error when both buses fail", func(t *testing.T) {
		t.Parallel()

		listener := newLinuxListener(
			func() (dbusConn, error) { return nil, errors.New("no system bus") },
			func() (dbusConn, error) { return nil, errors.New("no session bus") },
			nil,
		)

		err := listener.Start(t.Context(), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no system bus")
		assert.Contains(t, err.Error(), "no session bus")
	})

	t.Run("closes connection on subscribe failure", func(t *testing.T) {
		t.Parallel()

		badBus := &fakeDBusConn{addMatchErr: errors.New("match denied")}
		listener := newLinuxListener(
			func() (dbusConn, error) { return badBus, nil },
			nil,
			nil,
		)

		err := listener.Start(t.Context(), nil)
		require.Error(t, err)
		assert.True(t, badBus.IsClosed())
	})
}

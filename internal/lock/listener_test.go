package lock

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

type fakeListener struct {
	mu      sync.Mutex
	started bool
	stopped bool
	onEvent func(Event)
}

func (f *fakeListener) Start(_ context.Context, onEvent func(Event)) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.started && !f.stopped {
		return ErrAlreadyStarted
	}

	f.started = true
	f.stopped = false
	f.onEvent = onEvent

	return nil
}

func (f *fakeListener) Stop() error {
	f.mu.Lock()
	f.stopped = true
	f.onEvent = nil
	f.mu.Unlock()

	return nil
}

func (f *fakeListener) Emit(ev Event) {
	f.mu.Lock()
	cb := f.onEvent
	f.mu.Unlock()

	if cb != nil {
		cb(ev)
	}
}

type lockCountStore struct {
	controller.StoreClient
	mu        sync.Mutex
	lockCalls int
}

func (s *lockCountStore) Lock() error {
	s.mu.Lock()
	s.lockCalls++
	s.mu.Unlock()

	return nil
}

func (s *lockCountStore) LockCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.lockCalls
}

func TestNoopListenerLifecycle(t *testing.T) {
	t.Parallel()

	l := NewNoopListener()
	require.NoError(t, l.Stop(), "Stop before Start must be idempotent")

	require.NoError(t, l.Start(t.Context(), nil))
	require.ErrorIs(t, l.Start(t.Context(), nil), ErrAlreadyStarted)

	require.NoError(t, l.Stop())
	require.NoError(t, l.Stop(), "repeated Stop must be idempotent")

	// Restarting after Stop succeeds cleanly.
	require.NoError(t, l.Start(t.Context(), func(Event) {}))
	require.NoError(t, l.Stop())
}

func TestNewListenerReturnsNonNil(t *testing.T) {
	t.Parallel()

	l := NewListener()
	require.NotNil(t, l)
	require.NoError(t, l.Stop())
}

func TestBindAutoLockDispatchesOSScreenLockAndSleepConcurrently(t *testing.T) {
	t.Parallel()

	store := &lockCountStore{}

	var (
		mu      sync.Mutex
		reasons []controller.LockReason
		wiped   int
	)

	autoLock := controller.NewAutoLockController(store, 0, func(r controller.LockReason) {
		mu.Lock()
		reasons = append(reasons, r)
		mu.Unlock()
	})
	defer autoLock.Stop()

	autoLock.RegisterWipeHook(func() {
		mu.Lock()
		wiped++
		mu.Unlock()
	})

	fl := &fakeListener{}
	require.NoError(t, BindAutoLock(t.Context(), fl, autoLock))
	defer func() {
		require.NoError(t, fl.Stop())
	}()

	// Unknown / non-OS reasons must be ignored safely.
	fl.Emit(Event{Reason: controller.LockReason("bogus"), Source: "test", Timestamp: time.Now()})
	assert.False(t, autoLock.IsLocked())
	assert.Equal(t, 0, store.LockCalls())

	// Concurrent OS screen-lock events must trigger exactly one lock while locked.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fl.Emit(Event{
				Reason:    LockReasonOSScreenLock,
				Source:    "test.screen_lock",
				Timestamp: time.Now(),
			})
		}()
	}
	wg.Wait()

	assert.True(t, autoLock.IsLocked())
	assert.Equal(t, LockReasonOSScreenLock, autoLock.LastLockReason())
	assert.Equal(t, 1, store.LockCalls())

	// Unlock and emit OS sleep event.
	autoLock.Unlock()
	assert.False(t, autoLock.IsLocked())

	fl.Emit(Event{
		Reason:    LockReasonOSSleep,
		Source:    "test.sleep",
		Timestamp: time.Now(),
	})

	assert.True(t, autoLock.IsLocked())
	assert.Equal(t, LockReasonOSSleep, autoLock.LastLockReason())
	assert.Equal(t, 2, store.LockCalls())

	mu.Lock()
	assert.Equal(t, 2, wiped)
	assert.Equal(t, []controller.LockReason{LockReasonOSScreenLock, LockReasonOSSleep}, reasons)
	mu.Unlock()
}

func TestBindAutoLockNilGuards(t *testing.T) {
	t.Parallel()

	require.NoError(t, BindAutoLock(t.Context(), nil, nil))

	fl := &fakeListener{}
	require.NoError(t, BindAutoLock(t.Context(), fl, nil))
	fl.Emit(Event{Reason: LockReasonOSScreenLock, Source: "test"})
	require.NoError(t, fl.Stop())
}

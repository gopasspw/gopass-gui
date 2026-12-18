package controller

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockUnlockableStore struct {
	*mockStore
	status      UnlockState
	statusErr   error
	expectedPW  []byte
	unlockCalls int
}

func (m *mockUnlockableStore) UnlockStatus(_ context.Context) (UnlockState, error) {
	if m.statusErr != nil {
		return UnlockState{}, m.statusErr
	}

	return m.status, nil
}

func (m *mockUnlockableStore) Unlock(_ context.Context, passphrase []byte) error {
	m.unlockCalls++
	if len(passphrase) == 0 || !bytes.Equal(passphrase, m.expectedPW) {
		return ErrInvalidPassphrase
	}

	m.status.AlreadyUnlocked = true

	return nil
}

func TestResolveStartupLockModesAndBackends(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	t.Run("auto locks age store needing passphrase", func(t *testing.T) {
		t.Parallel()

		st := &mockUnlockableStore{
			mockStore: newMockStore(),
			status: UnlockState{
				NeedsPassphrase: true,
				AlreadyUnlocked: false,
				Backends:        []string{"age\u202e", "gpg"},
				PromptReason:    "Enter age\u202e passphrase",
			},
		}

		locked, info := ResolveStartupLock(ctx, st, LockOnStartupAuto)
		assert.True(t, locked)
		assert.True(t, info.NeedsPassphrase)
		assert.Equal(t, []string{"age", "gpg"}, info.Backends)
		assert.Equal(t, "Enter age passphrase", info.PromptReason)
		assert.NotContains(t, info.PromptReason, "\u202e")
	})

	t.Run("auto skips lock when age agent is already unlocked", func(t *testing.T) {
		t.Parallel()

		st := &mockUnlockableStore{
			mockStore: newMockStore(),
			status: UnlockState{
				NeedsPassphrase: true,
				AlreadyUnlocked: true,
				Backends:        []string{"age"},
			},
		}

		locked, info := ResolveStartupLock(ctx, st, LockOnStartupAuto)
		assert.False(t, locked)
		assert.True(t, info.AlreadyUnlocked)
	})

	t.Run("auto skips lock for gpg-only store", func(t *testing.T) {
		t.Parallel()

		st := &mockUnlockableStore{
			mockStore: newMockStore(),
			status: UnlockState{
				NeedsPassphrase: false,
				Backends:        []string{"gpg"},
			},
		}

		locked, info := ResolveStartupLock(ctx, st, LockOnStartupAuto)
		assert.False(t, locked)
		assert.False(t, info.NeedsPassphrase)
	})

	t.Run("always locks even for gpg-only store", func(t *testing.T) {
		t.Parallel()

		st := &mockUnlockableStore{
			mockStore: newMockStore(),
			status: UnlockState{
				NeedsPassphrase: false,
				Backends:        []string{"gpg"},
			},
		}

		locked, info := ResolveStartupLock(ctx, st, LockOnStartupAlways)
		assert.True(t, locked)
		assert.False(t, info.NeedsPassphrase)
	})

	t.Run("never skips lock even when age needs passphrase", func(t *testing.T) {
		t.Parallel()

		st := &mockUnlockableStore{
			mockStore: newMockStore(),
			status: UnlockState{
				NeedsPassphrase: true,
				Backends:        []string{"age"},
			},
		}

		locked, info := ResolveStartupLock(ctx, st, LockOnStartupNever)
		assert.False(t, locked)
		assert.True(t, info.NeedsPassphrase)
	})

	t.Run("UnlockStore validates passphrase and reports ErrInvalidPassphrase", func(t *testing.T) {
		t.Parallel()

		st := &mockUnlockableStore{
			mockStore:  newMockStore(),
			expectedPW: []byte("correct-horse-battery"),
			status: UnlockState{
				NeedsPassphrase: true,
				Backends:        []string{"age"},
			},
		}

		require.ErrorIs(t, UnlockStore(ctx, st, []byte("wrong")), ErrInvalidPassphrase)
		require.NoError(t, UnlockStore(ctx, st, []byte("correct-horse-battery")))
		assert.Equal(t, 2, st.unlockCalls)
		assert.True(t, st.status.AlreadyUnlocked)
	})

	t.Run("SetInitialLocked locks controller without invoking StoreClient.Lock", func(t *testing.T) {
		t.Parallel()

		st := newMockStore()
		al := NewAutoLockController(st, 5*time.Minute, nil)
		defer al.Stop()

		al.SetInitialLocked(LockReasonStartup)
		assert.True(t, al.IsLocked())
		assert.Equal(t, LockReasonStartup, al.LastLockReason())
		assert.Equal(t, 0, st.lockCount)

		al.Unlock()
		assert.False(t, al.IsLocked())
	})

	t.Run("startup mode label round-trips", func(t *testing.T) {
		t.Parallel()

		for _, m := range []LockOnStartupMode{LockOnStartupAuto, LockOnStartupAlways, LockOnStartupNever} {
			assert.Equal(t, m, LockOnStartupFromLabel(LockOnStartupLabel(m)))
			assert.Equal(t, m, ParseLockOnStartupMode(string(m)))
		}
	})
}

//go:build linux

package tray

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

type fakeNameOwnerChecker struct {
	owned   bool
	callErr error
	closed  bool
	gotName string
}

func (f *fakeNameOwnerChecker) NameHasOwner(_ context.Context, name string) (bool, error) {
	f.gotName = name

	return f.owned, f.callErr
}

func (f *fakeNameOwnerChecker) Close() error {
	f.closed = true

	return nil
}

func TestProbeSecretServiceLinux(t *testing.T) {
	t.Parallel()

	t.Run("active when org.freedesktop.secrets has owner", func(t *testing.T) {
		t.Parallel()

		checker := &fakeNameOwnerChecker{owned: true}
		st := probeSecretService(t.Context(), func() (nameOwnerChecker, error) {
			return checker, nil
		})
		assert.Equal(t, SecretServiceActive, st.State)
		assert.Equal(t, secretServiceBusName, st.Detail)
		assert.Equal(t, secretServiceBusName, checker.gotName)
		assert.True(t, checker.closed)
	})

	t.Run("inactive when org.freedesktop.secrets has no owner", func(t *testing.T) {
		t.Parallel()

		checker := &fakeNameOwnerChecker{owned: false}
		st := probeSecretService(t.Context(), func() (nameOwnerChecker, error) {
			return checker, nil
		})
		assert.Equal(t, SecretServiceInactive, st.State)
		assert.Empty(t, st.Detail)
		assert.True(t, checker.closed)
	})

	t.Run("unsupported on bus dial failure", func(t *testing.T) {
		t.Parallel()

		st := probeSecretService(t.Context(), func() (nameOwnerChecker, error) {
			return nil, errors.New("no session bus")
		})
		assert.Equal(t, SecretServiceUnsupported, st.State)
	})

	t.Run("unsupported on NameHasOwner error", func(t *testing.T) {
		t.Parallel()

		checker := &fakeNameOwnerChecker{callErr: errors.New("dbus call failed")}
		st := probeSecretService(t.Context(), func() (nameOwnerChecker, error) {
			return checker, nil
		})
		assert.Equal(t, SecretServiceUnsupported, st.State)
		assert.True(t, checker.closed)
	})
}

//go:build linux

package tray

import (
	"context"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	secretServiceBusName = "org.freedesktop.secrets"
	secretServiceTimeout = time.Second
)

type nameOwnerChecker interface {
	NameHasOwner(ctx context.Context, name string) (bool, error)
	Close() error
}

type dbusNameOwnerChecker struct {
	conn *dbus.Conn
}

func (d dbusNameOwnerChecker) NameHasOwner(ctx context.Context, name string) (bool, error) {
	var hasOwner bool
	err := d.conn.BusObject().CallWithContext(
		ctx,
		"org.freedesktop.DBus.NameHasOwner",
		0,
		name,
	).Store(&hasOwner)

	return hasOwner, err
}

func (d dbusNameOwnerChecker) Close() error {
	return d.conn.Close()
}

func defaultSecretServiceProbe(ctx context.Context) SecretServiceStatus {
	return probeSecretService(ctx, func() (nameOwnerChecker, error) {
		conn, err := dbus.ConnectSessionBus()
		if err != nil {
			return nil, err
		}

		return dbusNameOwnerChecker{conn: conn}, nil
	})
}

// probeSecretService performs a read-only org.freedesktop.DBus.NameHasOwner
// lookup for org.freedesktop.secrets without ever activating a daemon or
// reading keyring items.
func probeSecretService(ctx context.Context, dial func() (nameOwnerChecker, error)) SecretServiceStatus {
	if dial == nil {
		return SecretServiceStatus{State: SecretServiceUnsupported}
	}

	checker, err := dial()
	if err != nil || checker == nil {
		return SecretServiceStatus{State: SecretServiceUnsupported}
	}
	defer func() {
		_ = checker.Close()
	}()

	callCtx, cancel := context.WithTimeout(ctx, secretServiceTimeout)
	defer cancel()

	owned, err := checker.NameHasOwner(callCtx, secretServiceBusName)
	if err != nil {
		return SecretServiceStatus{State: SecretServiceUnsupported}
	}

	if owned {
		return SecretServiceStatus{
			State:  SecretServiceActive,
			Detail: secretServiceBusName,
		}
	}

	return SecretServiceStatus{State: SecretServiceInactive}
}

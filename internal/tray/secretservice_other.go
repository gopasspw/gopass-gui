//go:build !linux

package tray

import "context"

func defaultSecretServiceProbe(_ context.Context) SecretServiceStatus {
	return SecretServiceStatus{State: SecretServiceUnsupported}
}

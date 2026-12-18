//go:build (!linux && !windows && !darwin) || (darwin && !cgo)

package lock

func newPlatformListener() ScreenLockListener {
	return NewNoopListener()
}

//go:build !linux

package uitheme

import (
	"context"

	"fyne.io/fyne/v2"
)

// StartWaylandScaleSettle is a no-op on non-Linux platforms.
func StartWaylandScaleSettle(
	_ context.Context,
	_ fyne.App,
	_ fyne.Window,
	_ func() *Theme,
) func() {
	return func() {}
}

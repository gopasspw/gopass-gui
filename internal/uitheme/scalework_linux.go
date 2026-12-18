//go:build linux

package uitheme

import (
	"context"
	"os"
	"time"

	"fyne.io/fyne/v2"
)

const (
	waylandScaleProbeCoord    = float32(1000)
	waylandScalePollInterval  = 60 * time.Millisecond
	waylandScaleMaxWaitWindow = 1800 * time.Millisecond
)

// StartWaylandScaleSettle works around a Fyne v2.8.x Wayland fractional-scale
// text-cache bug: the initial frame is painted at texScale=1.0 before
// wp_fractional_scale_v1 delivers the real compositor scale (e.g. 1.25x), and
// Fyne's scaled() callback updates texScale without clearing textTextures.
//
// Once the canvas pixel coordinate reflects a non-1.0 (or changed) scale, this
// helper re-applies a cloned Theme once so Fyne flushes cached 1.0x text
// textures via RescaleContext -> DeleteTextTexturesFor. Returns a stop function
// safe to call multiple times.
func StartWaylandScaleSettle(
	ctx context.Context,
	fyneApp fyne.App,
	win fyne.Window,
	currentTheme func() *Theme,
) func() {
	if fyneApp == nil || win == nil || currentTheme == nil {
		return func() {}
	}

	if os.Getenv("WAYLAND_DISPLAY") == "" || os.Getenv("FYNE_PLATFORM") == "x11" {
		return func() {}
	}

	settleCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		defer close(done)
		defer cancel()

		ticker := time.NewTicker(waylandScalePollInterval)
		defer ticker.Stop()

		deadline := time.NewTimer(waylandScaleMaxWaitWindow)
		defer deadline.Stop()

		initialPx := sampleCanvasScalePx(settleCtx, win)
		flushed := false

		for !flushed {
			select {
			case <-settleCtx.Done():
				return
			case <-deadline.C:
				return
			case <-ticker.C:
				px := sampleCanvasScalePx(settleCtx, win)
				if px <= 0 {
					continue
				}

				if px != int(waylandScaleProbeCoord) || (initialPx > 0 && px != initialPx) {
					flushed = true
					fyne.Do(func() {
						if settleCtx.Err() != nil {
							return
						}

						if th := currentTheme(); th != nil {
							fyneApp.Settings().SetTheme(th.Clone())
						}
					})
				}
			}
		}
	}()

	return func() {
		cancel()
		<-done
	}
}

func sampleCanvasScalePx(ctx context.Context, win fyne.Window) int {
	if win == nil || ctx.Err() != nil {
		return 0
	}

	ch := make(chan int, 1)
	fyne.Do(func() {
		if ctx.Err() != nil {
			return
		}

		c := win.Canvas()
		if c == nil {
			ch <- 0

			return
		}

		px, _ := c.PixelCoordinateForPosition(fyne.NewPos(waylandScaleProbeCoord, 0))
		ch <- px
	})

	select {
	case px := <-ch:
		return px
	case <-ctx.Done():
		return 0
	}
}

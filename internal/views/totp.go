// Package views implements the Fyne desktop UI views for gopass-gui.
package views

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const totpFetchTimeout = 5 * time.Second

// TOTPView renders a live TOTP/HOTP one-time code, a countdown progress bar
// backed by a 1-second ticker, and a concealed copy action routed exclusively
// through controller.ClipboardController.
type TOTPView struct {
	store    controller.StoreClient
	clip     *controller.ClipboardController
	autoLock *controller.AutoLockController

	onStatus func(string)

	root           fyne.CanvasObject
	codeLabel      *widget.Label
	remainingLabel *widget.Label
	remainingPill  *StatusPill
	progress       *widget.ProgressBar
	copyBtn        *widget.Button

	mu          sync.Mutex
	activePath  string
	current     *controller.OTPCode
	clipTimeout time.Duration
	stopCh      chan struct{}
	wg          sync.WaitGroup
	now         func() time.Time
}

// NewTOTPView constructs a TOTPView bound to store, clip, and autoLock.
func NewTOTPView(
	store controller.StoreClient,
	clip *controller.ClipboardController,
	autoLock *controller.AutoLockController,
	onStatus func(string),
) *TOTPView {
	v := &TOTPView{
		store:    store,
		clip:     clip,
		autoLock: autoLock,
		onStatus: onStatus,
		now:      time.Now,
	}

	title := NewThemedText(
		"ONE-TIME PASSWORD",
		uitheme.ColorNameMutedForeground,
		theme.SizeNameCaptionText,
		fyne.TextStyle{Bold: true},
		fyne.TextAlignLeading,
	)
	v.codeLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	v.remainingLabel = widget.NewLabel("")
	v.remainingPill = NewStatusPill("", PillAccent)
	v.remainingPill.Hide()

	v.progress = widget.NewProgressBar()
	v.progress.Min = 0
	v.progress.Max = 1
	v.progress.TextFormatter = func() string { return "" }

	v.copyBtn = widget.NewButtonWithIcon("Copy OTP", theme.ContentCopyIcon(), v.handleCopy)
	v.copyBtn.Importance = widget.HighImportance
	v.copyBtn.Disable()

	codeRow := container.NewBorder(nil, nil, v.codeLabel, container.NewHBox(v.remainingPill, v.copyBtn))
	cardContent := container.NewVBox(
		title,
		codeRow,
		v.progress,
	)
	v.root = NewSurfaceCard(cardContent)
	v.root.Hide()

	return v
}

// CanvasObject returns the root Fyne widget for layout embedding.
func (v *TOTPView) CanvasObject() fyne.CanvasObject {
	return v.root
}

// Visible reports whether the TOTP panel is currently visible.
func (v *TOTPView) Visible() bool {
	return v.root.Visible()
}

// CodeText returns the currently rendered OTP text (intended for tests).
func (v *TOTPView) CodeText() string {
	return v.codeLabel.Text
}

// RemainingText returns the currently rendered countdown label (intended for tests).
func (v *TOTPView) RemainingText() string {
	return v.remainingLabel.Text
}

// CopyButton returns the Copy OTP button (intended for tests).
func (v *TOTPView) CopyButton() *widget.Button {
	return v.copyBtn
}

// ShowSecret loads the OTP code for path when hasOTP is true and starts a 1s
// countdown ticker for TOTP codes. Any previous ticker is stopped cleanly first.
func (v *TOTPView) ShowSecret(ctx context.Context, path string, hasOTP bool, clipTimeout time.Duration) {
	v.Stop()

	if !hasOTP || path == "" || v.store == nil {
		v.clearWidgets()

		return
	}

	code, err := v.store.OTPCode(ctx, path)
	v.ShowLoaded(path, hasOTP, code, err, clipTimeout)
}

// ShowLoaded renders an OTP code that was already fetched off the UI thread
// and starts the 1s countdown ticker for TOTP codes. Must be called on the UI thread.
func (v *TOTPView) ShowLoaded(
	path string,
	hasOTP bool,
	code *controller.OTPCode,
	fetchErr error,
	clipTimeout time.Duration,
) {
	v.Stop()

	if !hasOTP || path == "" {
		v.clearWidgets()

		return
	}

	if fetchErr != nil || code == nil {
		v.codeLabel.SetText("OTP unavailable")
		v.remainingLabel.SetText("")
		v.remainingPill.Hide()
		v.progress.SetValue(0)
		v.copyBtn.Disable()
		v.root.Show()

		if fetchErr != nil && v.onStatus != nil {
			v.onStatus("OTP error: " + sanitize.Untrusted(fetchErr.Error()))
		}

		return
	}

	stopCh := make(chan struct{})

	v.mu.Lock()
	v.activePath = path
	v.current = &controller.OTPCode{
		Code:      code.Code,
		ExpiresAt: code.ExpiresAt,
		Period:    code.Period,
	}
	v.clipTimeout = clipTimeout
	v.stopCh = stopCh
	v.mu.Unlock()

	v.applyCodeUI(code, v.now())
	v.root.Show()

	if code.Period > 0 {
		v.wg.Add(1)
		go v.runTicker(path, stopCh)
	}
}

// Stop halts the active 1-second ticker goroutine, waits for it to exit
// cleanly, and wipes the cached OTP code in memory. Safe to call from any goroutine.
func (v *TOTPView) Stop() {
	v.mu.Lock()
	stopCh := v.stopCh
	v.stopCh = nil
	v.activePath = ""
	if v.current != nil {
		v.current.Wipe()
		v.current = nil
	}
	v.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}

	v.wg.Wait()
}

// Wipe stops the ticker, clears cached OTP state, clears all Fyne text widgets,
// and hides the panel. Must be called on the Fyne UI thread.
func (v *TOTPView) Wipe() {
	v.Stop()
	v.clearWidgets()
}

func (v *TOTPView) clearWidgets() {
	v.codeLabel.SetText("")
	v.remainingLabel.SetText("")
	v.remainingPill.Set("", PillAccent)
	v.remainingPill.Hide()
	v.progress.SetValue(0)
	v.copyBtn.Disable()
	v.root.Hide()
}

func (v *TOTPView) handleCopy() {
	if v.autoLock != nil {
		v.autoLock.Touch()
	}

	v.mu.Lock()
	path := v.activePath
	timeout := v.clipTimeout
	code := ""
	if v.current != nil {
		code = v.current.Code
	}
	v.mu.Unlock()

	if code == "" || v.clip == nil {
		return
	}

	buf := []byte(code)
	defer clear(buf)

	ctx, cancel := context.WithTimeout(context.Background(), totpFetchTimeout)
	defer cancel()

	if err := v.clip.Copy(ctx, path, "TOTP", buf, timeout); err != nil && v.onStatus != nil {
		v.onStatus("Copy OTP failed: " + sanitize.Untrusted(err.Error()))
	}
}

func (v *TOTPView) runTicker(path string, stopCh <-chan struct{}) {
	defer v.wg.Done()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			v.onTick(path, stopCh)
		}
	}
}

func (v *TOTPView) onTick(path string, stopCh <-chan struct{}) {
	v.mu.Lock()
	if v.activePath != path || v.current == nil {
		v.mu.Unlock()

		return
	}

	cur := *v.current
	v.mu.Unlock()

	now := v.now()
	if cur.Period > 0 && !cur.ExpiresAt.IsZero() && !now.Before(cur.ExpiresAt) {
		ctx, cancel := context.WithTimeout(context.Background(), totpFetchTimeout)
		done := make(chan struct{})
		go func() {
			select {
			case <-stopCh:
				cancel()
			case <-done:
			}
		}()

		nextCode, err := v.store.OTPCode(ctx, path)
		close(done)
		cancel()

		if err != nil {
			return
		}

		v.mu.Lock()
		if v.activePath != path {
			v.mu.Unlock()
			nextCode.Wipe()

			return
		}

		if v.current != nil {
			v.current.Wipe()
		}

		v.current = nextCode
		cur = *nextCode
		v.mu.Unlock()
		now = v.now()
	}

	snapshot := cur
	fyne.Do(func() {
		v.mu.Lock()
		stillActive := v.activePath == path
		v.mu.Unlock()
		if !stillActive {
			return
		}

		v.applyCodeUI(&snapshot, now)
	})
}

func (v *TOTPView) applyCodeUI(code *controller.OTPCode, now time.Time) {
	if code == nil {
		v.clearWidgets()

		return
	}

	v.codeLabel.SetText(formatOTPCode(code.Code))
	v.copyBtn.Enable()

	if code.Period <= 0 || code.ExpiresAt.IsZero() {
		v.remainingLabel.SetText("HOTP")
		v.remainingPill.Set("HOTP", PillNeutral)
		v.remainingPill.Show()
		v.progress.SetValue(1)

		return
	}

	rem := code.ExpiresAt.Sub(now)
	if rem < 0 {
		rem = 0
	}

	remSec := int(rem.Round(time.Second) / time.Second)
	if remSec > code.Period {
		remSec = code.Period
	}

	remStr := fmt.Sprintf("%ds", remSec)
	tone := PillAccent
	if remSec <= 5 {
		tone = PillWarning
	}

	v.remainingLabel.SetText(remStr)
	v.remainingPill.Set(remStr, tone)
	v.remainingPill.Show()
	v.progress.SetValue(float64(remSec) / float64(code.Period))
}

func formatOTPCode(raw string) string {
	clean := sanitize.Untrusted(strings.TrimSpace(raw))
	if len(clean) == 6 {
		return clean[:3] + " " + clean[3:]
	}

	if len(clean) == 8 {
		return clean[:4] + " " + clean[4:]
	}

	return clean
}

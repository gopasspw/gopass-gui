//go:build screenshots

package views

import (
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/assets"
	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

func buildDemoStore() *viewMockStore {
	store := newViewMockStore()
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/home/alice/.local/share/gopass/stores/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "work", Path: "/home/alice/.local/share/gopass/stores/work", CryptoBackend: "gpg", Storage: "gitfs"},
	}
	store.policies[""] = controller.EffectivePolicy{
		SafeContent:    true,
		HiddenKeys:     []string{"recovery_token"},
		ClipTimeoutSec: 45,
		AutoLockMin:    10,
	}
	store.policies["work"] = controller.EffectivePolicy{
		SafeContent:    true,
		HiddenKeys:     []string{"recovery_token"},
		ClipTimeoutSec: 45,
		AutoLockMin:    10,
	}

	now := time.Date(2026, 12, 18, 14, 30, 0, 0, time.UTC)

	store.secrets["personal/email/fastmail.com"] = &controller.SecretView{
		Path:     "personal/email/fastmail.com",
		Password: "demo-fastmail-password",
		Keys: []controller.KVEntry{
			{Key: "username", Values: []string{"alice@example.org"}},
			{Key: "url", Values: []string{"https://app.fastmail.com"}},
		},
		HasOTP: true,
	}
	store.secrets["personal/github.com/alice"] = &controller.SecretView{
		Path:     "personal/github.com/alice",
		Password: "demo-personal-gh-password",
		Keys: []controller.KVEntry{
			{Key: "username", Values: []string{"alice-dev"}},
			{Key: "url", Values: []string{"https://github.com"}},
		},
		HasOTP: true,
	}
	store.secrets["work/aws/production-console"] = &controller.SecretView{
		Path:     "work/aws/production-console",
		Mount:    "work",
		Password: "demo-aws-password",
		Keys: []controller.KVEntry{
			{Key: "account_id", Values: []string{"1234-5678-9012"}},
			{Key: "username", Values: []string{"alice.ops"}},
			{Key: "url", Values: []string{"https://console.aws.amazon.com"}},
		},
		HasOTP: true,
	}
	store.secrets["work/cloud/github.com"] = &controller.SecretView{
		Path:     "work/cloud/github.com",
		Mount:    "work",
		Password: "demo-not-a-real-password",
		Keys: []controller.KVEntry{
			{Key: "username", Values: []string{"alice@acme.example"}},
			{Key: "url", Values: []string{"https://github.com/acme-corp"}},
			{Key: "recovery_token", Values: []string{"demo-hidden-recovery-code"}},
		},
		Body:   "Organization release maintainer account.\nHardware security key is primary; TOTP is configured as backup.",
		HasOTP: true,
	}
	store.secrets["work/db/postgres-primary"] = &controller.SecretView{
		Path:     "work/db/postgres-primary",
		Mount:    "work",
		Password: "demo-db-password",
		Keys: []controller.KVEntry{
			{Key: "host", Values: []string{"pg-prod.internal.example"}},
			{Key: "port", Values: []string{"5432"}},
			{Key: "username", Values: []string{"dbadmin"}},
		},
	}
	store.secrets["work/infra/cloudflare"] = &controller.SecretView{
		Path:     "work/infra/cloudflare",
		Mount:    "work",
		Password: "demo-cf-password",
		Keys: []controller.KVEntry{
			{Key: "username", Values: []string{"ops@acme.example"}},
			{Key: "url", Values: []string{"https://dash.cloudflare.com"}},
		},
		HasOTP: true,
	}

	store.otpCodes["work/cloud/github.com"] = &controller.OTPCode{
		Code:      "482917",
		ExpiresAt: time.Now().Add(22 * time.Second),
		Period:    30,
	}
	store.otpCodes["work/aws/production-console"] = &controller.OTPCode{
		Code:      "731049",
		ExpiresAt: time.Now().Add(18 * time.Second),
		Period:    30,
	}
	store.revisions["work/cloud/github.com"] = []controller.RevisionInfo{
		{Hash: "a1b2c3d4", Author: "Alice Meyer", Date: now, Subject: "Rotate backup recovery token"},
		{Hash: "9f8e7d6c", Author: "Alice Meyer", Date: now.Add(-72 * time.Hour), Subject: "Add backup TOTP seed"},
		{Hash: "4c3b2a10", Author: "Bob Lindner", Date: now.Add(-336 * time.Hour), Subject: "Initial team org credentials"},
	}

	return store
}

func savePNG(t *testing.T, path string, img image.Image) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	f, err := os.Create(path)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	require.NoError(t, png.Encode(f, img))
}

func setCanvasScale(c fyne.Canvas, scale float32) {
	type scalable interface {
		SetScale(float32)
	}
	if sc, ok := c.(scalable); ok {
		sc.SetScale(scale)
	}
}

func TestGenerateScreenshots(t *testing.T) {
	outDir := filepath.Join("..", "..", "docs", "screenshots")

	savePNG(t, filepath.Join(outDir, "vault-light.png"), captureVaultScreenshot(t, uitheme.ModeLight))
	vaultDarkImg := captureVaultScreenshot(t, uitheme.ModeDark)
	savePNG(t, filepath.Join(outDir, "vault-dark.png"), vaultDarkImg)
	savePNG(t, filepath.Join(outDir, "quick-search.png"), captureQuickSearchScreenshot(t))
	savePNG(t, filepath.Join(outDir, "pair-wizard.png"), capturePairWizardScreenshot(t))
	savePNG(t, filepath.Join(outDir, "social-preview.png"), captureSocialPreview(t, vaultDarkImg))
}

func captureVaultScreenshot(t *testing.T, mode uitheme.Mode) image.Image {
	t.Helper()

	app := test.NewTempApp(t)
	th := uitheme.New(uitheme.Config{
		Mode:     mode,
		Font:     uitheme.FontGo,
		FontSize: uitheme.FontSizeDefault,
	})
	app.Settings().SetTheme(th)

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      buildDemoStore(),
		ClipWriter: &viewMockClipboard{},
		Title:      "gopass",
		Theme:      th,
	})
	defer mw.Close()

	mw.Window().Resize(fyne.NewSize(1160, 780))
	setCanvasScale(mw.Window().Canvas(), 1.25)
	require.NoError(t, mw.Refresh(t.Context()))
	mw.Tree().TreeWidget().OpenAllBranches()
	mw.SelectSecret("work/cloud/github.com")
	mw.WaitPending()
	mw.Detail().WaitPending()
	mw.Tree().TreeWidget().Select("secret:work/cloud/github.com")

	return mw.Window().Canvas().Capture()
}

func captureQuickSearchScreenshot(t *testing.T) image.Image {
	t.Helper()

	app := test.NewTempApp(t)
	th := uitheme.New(uitheme.Config{
		Mode:     uitheme.ModeDark,
		Font:     uitheme.FontGo,
		FontSize: uitheme.FontSizeDefault,
	})
	app.Settings().SetTheme(th)

	clipCtrl := controller.NewClipboardController(&viewMockClipboard{}, 45*time.Second, nil)
	defer clipCtrl.Stop()

	qp := NewQuickPicker(QuickPickerConfig{
		App:   app,
		Store: buildDemoStore(),
		Clip:  clipCtrl,
		Title: "gopass Quick Search",
	})
	defer qp.Close()

	qp.Window().Resize(fyne.NewSize(620, 400))
	setCanvasScale(qp.Window().Canvas(), 1.5)
	require.NoError(t, qp.Refresh(t.Context()))
	qp.SearchEntry().SetText("work")
	qp.Window().Canvas().Focus(qp.SearchEntry())

	return qp.Window().Canvas().Capture()
}

func capturePairWizardScreenshot(t *testing.T) image.Image {
	t.Helper()

	app := test.NewTempApp(t)
	th := uitheme.New(uitheme.Config{
		Mode:     uitheme.ModeLight,
		Font:     uitheme.FontGo,
		FontSize: uitheme.FontSizeDefault,
	})
	app.Settings().SetTheme(th)

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      buildDemoStore(),
		ClipWriter: &viewMockClipboard{},
		Title:      "gopass",
		Theme:      th,
	})
	defer mw.Close()

	mw.Window().Resize(fyne.NewSize(1160, 780))
	setCanvasScale(mw.Window().Canvas(), 1.25)
	require.NoError(t, mw.Refresh(t.Context()))
	mw.OpenPair()
	pv := mw.PairView()
	if len(pv.mountRows) > 0 {
		pv.mountRows[0].remoteEntry.SetText("git@git.example.org:alice/passwords.git")
	}
	pv.DeviceNameEntry().SetText("Alice Pixel 9")
	pv.PassphraseEntry().SetText("correct-horse-battery-staple")
	pv.ConfirmPassphraseEntry().SetText("correct-horse-battery-staple")
	test.Tap(pv.GenerateModeAButton())
	if pv.ActiveConfirmModal() != nil {
		test.Tap(pv.ActiveConfirmModal().ConfirmButton())
	}

	// Fyne's headless software renderer does not clip Entry placeholders
	// scrolled above VScroll; clear off-screen placeholders before capture.
	pv.deviceNameEntry.SetPlaceHolder("")
	pv.passphraseEntry.SetPlaceHolder("")
	pv.confirmPassEntry.SetPlaceHolder("")
	for _, r := range pv.mountRows {
		r.remoteEntry.SetPlaceHolder("")
	}
	if pv.bodyScroll != nil {
		pv.bodyScroll.ScrollToBottom()
	}

	return mw.Window().Canvas().Capture()
}

func captureSocialPreview(t *testing.T, vaultDarkImg image.Image) image.Image {
	t.Helper()

	app := test.NewTempApp(t)
	th := uitheme.New(uitheme.Config{
		Mode:     uitheme.ModeDark,
		Font:     uitheme.FontGo,
		FontSize: uitheme.FontSizeLarge,
	})
	app.Settings().SetTheme(th)

	win := app.NewWindow("social-preview")
	defer win.Close()
	win.Resize(fyne.NewSize(1280, 640))
	setCanvasScale(win.Canvas(), 1.0)

	bg := canvas.NewLinearGradient(
		color.NRGBA{R: 13, G: 25, B: 34, A: 255},
		color.NRGBA{R: 23, G: 58, B: 74, A: 255},
		135,
	)

	logoImg := canvas.NewImageFromResource(assets.AppIcon())
	logoImg.FillMode = canvas.ImageFillContain
	logoImg.SetMinSize(fyne.NewSize(88, 88))

	titleTxt := canvas.NewText("gopass-gui", color.NRGBA{R: 244, G: 248, B: 251, A: 255})
	titleTxt.TextSize = 48
	titleTxt.TextStyle = fyne.TextStyle{Bold: true}

	tagTxt := canvas.NewText("Official Desktop GUI for gopass", color.NRGBA{R: 107, G: 215, B: 229, A: 255})
	tagTxt.TextSize = 22
	tagTxt.TextStyle = fyne.TextStyle{Bold: true}

	b1 := canvas.NewText("•  100% Go + Fyne native widgets — zero WebView / JS", color.NRGBA{R: 205, G: 221, B: 232, A: 255})
	b1.TextSize = 18
	b2 := canvas.NewText("•  Concealed clipboard auto-clear & OS auto-lock", color.NRGBA{R: 205, G: 221, B: 232, A: 255})
	b2.TextSize = 18
	b3 := canvas.NewText("•  Multi-mount GPG & age, live TOTP, offline QR pairing", color.NRGBA{R: 205, G: 221, B: 232, A: 255})
	b3.TextSize = 18
	b4 := canvas.NewText("•  Linux (Wayland & X11)  •  macOS  •  Windows", color.NRGBA{R: 158, G: 186, B: 204, A: 255})
	b4.TextSize = 16

	headerRow := container.NewHBox(
		logoImg,
		NewHSpacer(14),
		container.NewVBox(layout.NewSpacer(), titleTxt, tagTxt, layout.NewSpacer()),
	)

	leftCol := container.NewVBox(
		layout.NewSpacer(),
		headerRow,
		NewVSpacer(26),
		b1,
		NewVSpacer(8),
		b2,
		NewVSpacer(8),
		b3,
		NewVSpacer(18),
		b4,
		layout.NewSpacer(),
	)

	framed := addBorderFrame(vaultDarkImg, color.NRGBA{R: 107, G: 215, B: 229, A: 140})
	previewImg := canvas.NewImageFromImage(framed)
	previewImg.FillMode = canvas.ImageFillContain
	previewImg.SetMinSize(fyne.NewSize(650, 440))

	body := container.NewPadded(
		container.NewBorder(
			nil, nil,
			container.NewHBox(NewHSpacer(28), leftCol),
			container.NewHBox(container.NewCenter(previewImg), NewHSpacer(20)),
			widget.NewLabel(""),
		),
	)

	win.SetContent(container.NewStack(bg, body))

	return win.Canvas().Capture()
}

func addBorderFrame(src image.Image, borderColor color.Color) image.Image {
	b := src.Bounds()
	pad := 4
	dst := image.NewNRGBA(image.Rect(0, 0, b.Dx()+2*pad, b.Dy()+2*pad))
	draw.Draw(dst, dst.Bounds(), &image.Uniform{C: borderColor}, image.Point{}, draw.Src)
	draw.Draw(dst, image.Rect(pad, pad, pad+b.Dx(), pad+b.Dy()), src, b.Min, draw.Src)

	return dst
}

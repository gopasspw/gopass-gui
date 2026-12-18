package views

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestDetailViewSanitizationMaskingSafeURLsAndReadOnly(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}

	roMount := "corp"
	secretPath := roMount + "/prod\u202edb\x1b[31m"
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: roMount, Path: "/corp", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
	}
	store.policies[roMount] = controller.EffectivePolicy{
		ReadOnly:       true,
		SafeContent:    true,
		HiddenKeys:     []string{"api_secret"},
		ClipTimeoutSec: 30,
		AutoLockMin:    10,
	}
	store.secrets[secretPath] = &controller.SecretView{
		Path:     secretPath,
		Mount:    roMount,
		Password: "UltraSecret\u202ePass",
		Keys: []controller.KVEntry{
			{Key: "url", Values: []string{"https://console.example.com/db"}},
			{Key: "evil_js", Values: []string{"javascript:alert(1)"}},
			{Key: "evil_file", Values: []string{"file:///etc/passwd"}},
			{Key: "evil_data", Values: []string{"data:text/html,<script>alert(1)</script>"}},
			{Key: "api_secret", Values: []string{"tok-hidden-123"}},
			{Key: "user\u202e", Values: []string{"alice\u202e\x07"}},
		},
		Body:   "Line 1\u202e\x1b[2J\nLine 2\tindented",
		HasOTP: true,
	}
	store.otpCodes[secretPath] = &controller.OTPCode{
		Code:      "654321",
		ExpiresAt: time.Now().Add(20 * time.Second),
		Period:    30,
	}

	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	clipCtrl := controller.NewClipboardController(clipWriter, 30*time.Second, nil)
	defer clipCtrl.Stop()

	dv := NewDetailView(store, vault, clipCtrl, nil, win)
	defer dv.Wipe()

	require.NoError(t, dv.SelectSecret(t.Context(), secretPath, ""))

	// 1. Title & Notes strip Bidi overrides and C0/C1 control characters.
	assert.Equal(t, "corp/proddb[31m", dv.TitleText())
	assert.NotContains(t, dv.TitleText(), "\u202e")
	assert.NotContains(t, dv.TitleText(), "\x1b")
	assert.Equal(t, "Line 1[2J\nLine 2\tindented", dv.NotesText())
	assert.NotContains(t, dv.NotesText(), "\u202e")

	// 2. Password is masked by default under show.safecontent; Reveal toggles it.
	assert.Equal(t, maskedBulletDisplay, dv.PasswordText())
	test.Tap(dv.RevealPasswordButton())
	assert.Equal(t, "UltraSecretPass", dv.PasswordText())
	assert.NotContains(t, dv.PasswordText(), "\u202e")

	// 3. Copy password routes exclusively through ClipboardWriter, never Fyne clipboard.
	test.Tap(dv.CopyPasswordButton())
	snap := clipWriter.Snapshot()
	assert.Equal(t, 1, snap.copies)
	assert.Equal(t, secretPath, snap.name)
	assert.Equal(t, "UltraSecret\u202ePass", snap.content)
	assert.Empty(t, app.Clipboard().Content(), "Fyne clipboard must never receive secrets")

	// 4. Additive show.hidden-keys masks api_secret until explicit reveal.
	apiObj := dv.KVValueWidget("api_secret")
	apiLbl, ok := apiObj.(*widget.Label)
	require.True(t, ok)
	assert.Equal(t, maskedValueDots, apiLbl.Text)

	apiRevealBtn := dv.KVRevealButton("api_secret")
	require.NotNil(t, apiRevealBtn)
	test.Tap(apiRevealBtn)
	apiLblAfter, ok := dv.KVValueWidget("api_secret").(*widget.Label)
	require.True(t, ok)
	assert.Equal(t, "tok-hidden-123", apiLblAfter.Text)

	// 5. Safe HTTP(S) URLs render as Hyperlink; unsafe schemes NEVER render as Hyperlink.
	safeLink, ok := dv.KVValueWidget("url").(*widget.Hyperlink)
	require.True(t, ok, "https URL must render as clickable Hyperlink")
	assert.Equal(t, "https://console.example.com/db", safeLink.URL.String())

	for _, unsafeKey := range []string{"evil_js", "evil_file", "evil_data"} {
		obj := dv.KVValueWidget(unsafeKey)
		require.NotNil(t, obj, "unsafe key %s should render as plain label", unsafeKey)
		_, isHyperlink := obj.(*widget.Hyperlink)
		assert.False(t, isHyperlink, "unsafe URL %s must NEVER render as Hyperlink", unsafeKey)
		_, isLabel := obj.(*widget.Label)
		assert.True(t, isLabel, "unsafe URL %s must render as plain Label", unsafeKey)
	}

	// 6. Read-only policy hard-disables Edit and Delete controls.
	assert.True(t, dv.EditButton().Disabled(), "Edit must be disabled on read-only mount")
	assert.True(t, dv.DeleteButton().Disabled(), "Delete must be disabled on read-only mount")

	// 7. Live TOTP renders formatted code and copies through ClipboardWriter.
	assert.True(t, dv.TOTP().Visible())
	assert.Equal(t, "654 321", dv.TOTP().CodeText())
	test.Tap(dv.TOTP().CopyButton())
	snap = clipWriter.Snapshot()
	assert.Equal(t, 2, snap.copies)
	assert.Equal(t, "654321", snap.content)
	assert.Empty(t, app.Clipboard().Content(), "Fyne clipboard must never receive OTP codes")

	// 8. Wipe immediately clears all decrypted text widgets and stops TOTP.
	dv.Wipe()
	assert.Empty(t, dv.TitleText())
	assert.Empty(t, dv.PasswordText())
	assert.Empty(t, dv.NotesText())
	assert.Empty(t, dv.TOTP().CodeText())
	assert.False(t, dv.TOTP().Visible())
}

func TestDetailViewRefJumpBinaryDownloadAndRevisions(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}

	rawPayload := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42}
	store.secrets["app/ref"] = &controller.SecretView{
		Path:     "app/ref",
		Password: "gopass://app/target",
		Ref:      "gopass://app/target",
	}
	store.secrets["app/target"] = &controller.SecretView{
		Path:     "app/target",
		Password: "target-password-latest",
		Body:     "latest notes",
	}
	store.revisions["app/target"] = []controller.RevisionInfo{
		{
			Hash:    "abcdef1234567890",
			Author:  "Alice\u202e <alice@example.com>",
			Date:    time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC),
			Subject: "Rotate\u202e password",
		},
	}
	store.revViews["app/target@abcdef1234567890"] = &controller.SecretView{
		Path:     "app/target",
		Revision: "abcdef1234567890",
		Password: "target-password-old",
	}
	store.secrets["app/binary"] = &controller.SecretView{
		Path:     "app/binary",
		IsBinary: true,
		MimeType: "application/octet-stream",
		Keys: []controller.KVEntry{
			{Key: "Content-Disposition", Values: []string{`attachment; filename="../../evil\u202e.key"`}},
			{Key: "Content-Transfer-Encoding", Values: []string{"Base64"}},
		},
		Body: base64.StdEncoding.EncodeToString(rawPayload),
	}

	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	clipCtrl := controller.NewClipboardController(clipWriter, 30*time.Second, nil)
	defer clipCtrl.Stop()

	dv := NewDetailView(store, vault, clipCtrl, nil, win)
	defer dv.Wipe()

	// 1. gopass:// reference jump navigates to target secret.
	require.NoError(t, dv.SelectSecret(t.Context(), "app/ref", ""))
	test.Tap(dv.JumpRefButton())
	assert.Equal(t, "app/target", dv.TitleText())
	assert.False(t, dv.EditButton().Disabled(), "writable mount enables Edit")
	assert.False(t, dv.DeleteButton().Disabled(), "writable mount enables Delete")

	// 2. Revision history drawer loads revisions and switches to older revision.
	test.Tap(dv.RevisionsButton())
	assert.True(t, dv.RevisionDrawerVisible())
	require.Len(t, dv.Revisions(), 1)

	dv.handleRevisionSelected(0)
	test.Tap(dv.RevealPasswordButton())
	assert.Equal(t, "target-password-old", dv.PasswordText())

	dv.handleReturnToLatest()
	assert.Equal(t, maskedBulletDisplay, dv.PasswordText(), "returning to latest must re-mask password")
	test.Tap(dv.RevealPasswordButton())
	assert.Equal(t, "target-password-latest", dv.PasswordText())

	// 3. Binary payload decoding sanitizes filename and WriteBinaryFile enforces 0o600.
	decoded, suggested := DecodeBinaryPayload(store.secrets["app/binary"])
	assert.Equal(t, rawPayload, decoded)
	assert.NotContains(t, suggested, "..")
	assert.NotContains(t, suggested, "/")

	dest := filepath.Join(t.TempDir(), "secret.bin")
	require.NoError(t, WriteBinaryFile(dest, decoded))
	gotBytes, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, rawPayload, gotBytes)

	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(dest)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}
}

func TestMainWindowShortcutsReadOnlyAndLockBufferClearing(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}

	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "ro", Path: "/ro", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
	}
	store.policies["ro"] = controller.EffectivePolicy{ReadOnly: true, SafeContent: true}
	store.secrets["work/api"] = &controller.SecretView{
		Path:     "work/api",
		Password: "my-secret-value",
		Body:     "sensitive note",
	}

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      store,
		ClipWriter: clipWriter,
		Title:      "gopass",
	})
	defer func() {
		mw.Close()
		mw.Window().Close()
	}()

	require.NoError(t, mw.Refresh(t.Context()))

	// Toolbar New Secret button disables when switching to read-only mount.
	_, lockBtn, newBtn, _ := mw.ToolbarButtons()
	assert.False(t, newBtn.Disabled(), "writable root mount enables New Secret")

	mw.Tree().MountSelect().SetSelected("ro [RO]")
	assert.True(t, newBtn.Disabled(), "read-only mount must disable New Secret")

	mw.Tree().MountSelect().SetSelected(allMountsLabel)
	assert.False(t, newBtn.Disabled())

	// Select secret, reveal password, and copy to clipboard.
	require.NoError(t, mw.Detail().SelectSecret(t.Context(), "work/api", ""))
	test.Tap(mw.Detail().RevealPasswordButton())
	assert.Equal(t, "my-secret-value", mw.Detail().PasswordText())
	assert.Equal(t, "sensitive note", mw.Detail().NotesText())
	test.Tap(mw.Detail().CopyPasswordButton())

	// Ctrl+K / Cmd+K shortcut focuses search entry.
	mw.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyK,
		Modifier: fyne.KeyModifierShortcutDefault,
	})
	assert.Equal(t, mw.Tree().SearchEntry(), mw.Window().Canvas().Focused())
	test.Type(mw.Tree().SearchEntry(), "api")
	assert.Equal(t, "api", mw.Tree().SearchEntry().Text)

	// Lock button immediately clears decrypted UI buffers, search entry, clipboard, and calls StoreClient.Lock().
	test.Tap(lockBtn)
	assert.True(t, mw.IsLocked())
	assert.Equal(t, 1, store.LockCalls())
	assert.Empty(t, mw.Detail().PasswordText(), "locked state must wipe password label")
	assert.Empty(t, mw.Detail().NotesText(), "locked state must wipe notes label")
	assert.Empty(t, mw.Detail().TitleText(), "locked state must wipe title label")
	assert.Empty(t, mw.Tree().SearchEntry().Text, "locked state must clear search entry")

	snap := clipWriter.Snapshot()
	assert.GreaterOrEqual(t, snap.clears, 1, "clear-on-lock must clear active clipboard secret")

	// Unlock restores unlocked vault view.
	test.Tap(mw.UnlockButton())
	assert.False(t, mw.IsLocked())

	// Ctrl+L / Cmd+L shortcut also triggers immediate lock.
	mw.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyL,
		Modifier: fyne.KeyModifierShortcutDefault,
	})
	assert.True(t, mw.IsLocked())
	assert.Equal(t, 2, store.LockCalls())

	// Idle auto-lock from background timer goroutine wipes buffers safely under -race.
	test.Tap(mw.UnlockButton())
	require.NoError(t, mw.Detail().SelectSecret(t.Context(), "work/api", ""))
	test.Tap(mw.Detail().RevealPasswordButton())
	assert.Equal(t, "my-secret-value", mw.Detail().PasswordText())

	mw.AutoLock().SetIdleTimeout(25 * time.Millisecond)
	require.Eventually(t, func() bool {
		return mw.IsLocked() && mw.IsLockedUI()
	}, 2*time.Second, 10*time.Millisecond, "idle auto-lock must wipe decrypted password buffer")
	assert.Empty(t, mw.Detail().PasswordText(), "idle auto-lock must wipe password label")
	assert.Equal(t, 3, store.LockCalls())
}

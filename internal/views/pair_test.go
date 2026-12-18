package views

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"fyne.io/fyne/v2/test"
	"github.com/gopasspw/gopass/pkg/pair"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func reassemblePairFrames(t *testing.T, frames []string) []byte {
	t.Helper()

	require.NotEmpty(t, frames)
	asm := pair.NewFrameAssembler()
	for i, f := range frames {
		require.True(t, strings.HasPrefix(f, pair.FramePrefix), "frame %d must start with GP1:", i)
		done, err := asm.Add(f)
		require.NoError(t, err)
		if i < len(frames)-1 {
			assert.False(t, done)
		} else {
			assert.True(t, done)
		}
	}

	raw, err := asm.Bytes()
	require.NoError(t, err)

	return raw
}

func TestPairViewModeAEphemeralKeySanitizationQRFramesAnimationAndWipe(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	pinHash := "v2:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/nonexistent-root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "ro", Path: "/nonexistent-ro", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
		{Alias: "plainmnt", Path: "/nonexistent-plain", CryptoBackend: "plain", Storage: "fs"},
	}
	store.policies["ro"] = controller.EffectivePolicy{ReadOnly: true}
	store.pinStatusesByMnt[""] = []controller.RecipientPinStatus{
		{
			Mount:     "",
			RelPath:   ".age-recipients",
			Backend:   "age",
			ActualPin: pinHash,
		},
	}

	pv := NewPairView(store, nil, win)
	pv.scryptWorkFactor = pair.MinScryptWorkFactor
	pv.animInterval = 15 * time.Millisecond
	defer pv.Wipe()

	require.NoError(t, pv.Refresh(t.Context()))
	require.Equal(t, 3, pv.MountRowCount())

	// 1. core.readonly and plain mounts are hard-disabled for pairing.
	assert.False(t, pv.MountCheckbox(0).Disabled())
	assert.True(t, pv.MountCheckbox(0).Checked)
	assert.True(t, pv.MountCheckbox(1).Disabled(), "read-only mount must be disabled for pairing")
	assert.False(t, pv.MountCheckbox(1).Checked)
	assert.True(t, pv.MountCheckbox(2).Disabled(), "plain crypto backend must be disabled for pairing")

	// 2. Transfer passphrase inputs are hidden password entries by default.
	assert.True(t, pv.PassphraseEntry().Password, "transfer passphrase must be masked")
	assert.True(t, pv.ConfirmPassphraseEntry().Password, "confirm passphrase must be masked")

	// Enter adversarial Bidi/control device name, hidden passphrase, SSH key opt-in, and remote URL.
	pv.MountRemoteEntry(0).SetText("https://git.example.com/alice/passwords.git")
	pv.DeviceNameEntry().SetText("Pixel\u202e 9\x1b[31m\x00")
	pv.PassphraseEntry().SetText("one-time-transfer-secret")
	pv.ConfirmPassphraseEntry().SetText("one-time-transfer-secret")
	pv.SSHKeyCheck().SetChecked(true)
	pv.MobileReadOnlyCheck().SetChecked(true)

	// 3. Tapping Generate opens fail-closed confirmation modal; Cancel zeroes RAM keys & makes 0 recipient mutations.
	test.Tap(pv.GenerateModeAButton())
	confirmDlg := pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	assert.True(t, pv.HasSensitiveBuffers(), "ephemeral keys should be staged while awaiting confirm")
	assert.NotContains(t, confirmDlg.MessageText(), "\u202e")
	assert.NotContains(t, confirmDlg.TargetText(), "\u202e")

	test.Tap(confirmDlg.CancelButton())
	assert.Nil(t, pv.ActiveConfirmModal())
	assert.False(t, pv.HasSensitiveBuffers(), "canceling Mode A confirmation must zero ephemeral keys and passphrase")
	addCalls, _, _ := store.RecipientMutationCounts()
	assert.Equal(t, 0, addCalls)

	// 4. Confirming authorizes ephemeral recipient, seals ProvisionBundle, clears passphrase entries, and renders GP1 QR frames.
	test.Tap(pv.GenerateModeAButton())
	confirmDlg = pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())

	assert.True(t, pv.QRVisible())
	require.NotNil(t, pv.QRImage().Image)
	assert.Empty(t, pv.PassphraseEntry().Text, "transfer passphrase entry must clear immediately after sealing")
	assert.Empty(t, pv.ConfirmPassphraseEntry().Text)

	// Displayed labels strip Bidi and control characters.
	assert.Contains(t, pv.QRSummaryText(), "Pixel 9[31m")
	assert.NotContains(t, pv.QRSummaryText(), "\u202e")
	assert.NotContains(t, pv.QRSummaryText(), "\x1b")
	assert.NotContains(t, pv.QRSummaryText(), "\x00")
	assert.Contains(t, pv.SSHPubKeyText(), "ssh-ed25519")

	// Added recipient matches the ephemeral post-quantum hybrid age key inside the decrypted ProvisionBundle.
	added := store.AddedRecipientsSnapshot()
	require.Len(t, added, 1)
	addedAgeRecip := strings.TrimPrefix(added[0], ":")
	assert.True(t, strings.HasPrefix(addedAgeRecip, "age1pq1"))

	// Reassemble emitted GP1 frames and decrypt with the one-time transfer passphrase.
	frames := pv.Frames()
	require.Greater(t, len(frames), 1, "Mode A bundle with SSH key should span multiple GP1 QR frames")
	ciphertext := reassemblePairFrames(t, frames)

	bundle, err := pair.OpenProvisionBundle(ciphertext, []byte("one-time-transfer-secret"))
	require.NoError(t, err)
	defer bundle.Zero()

	assert.Equal(t, "Pixel 9[31m", bundle.DeviceName)
	assert.NotEmpty(t, bundle.SSHPrivateKey)
	parsedAgeID, err := age.ParseHybridIdentity(string(bundle.AgeIdentity))
	require.NoError(t, err)
	assert.Equal(t, addedAgeRecip, parsedAgeID.Recipient().String())
	require.Len(t, bundle.Mounts, 1)
	assert.Empty(t, bundle.Mounts[0].Alias)
	assert.Equal(t, "age", bundle.Mounts[0].CryptoBackend)
	assert.Equal(t, "https://git.example.com/alice/passwords.git", bundle.Mounts[0].RemoteURL)
	assert.True(t, bundle.Mounts[0].ReadOnly)
	assert.Equal(t, pinHash, bundle.Mounts[0].RecipientPins[".age-recipients"])

	// Wrong passphrase fails decryption cleanly.
	_, wrongErr := pair.OpenProvisionBundle(ciphertext, []byte("wrong-passphrase"))
	require.ErrorIs(t, wrongErr, pair.ErrDecryptFailed)

	// 5. Steppable & animated QR playback runs cleanly under -race.
	assert.Equal(t, 0, pv.CurrentFrameIndex())
	test.Tap(pv.NextFrameButton())
	assert.Equal(t, 1, pv.CurrentFrameIndex())
	assert.Contains(t, pv.FrameStatusText(), "Frame 2 /")
	test.Tap(pv.PrevFrameButton())
	assert.Equal(t, 0, pv.CurrentFrameIndex())

	test.Tap(pv.PlayPauseButton())
	assert.True(t, pv.IsAnimating())
	require.Eventually(t, func() bool {
		return pv.CurrentFrameIndex() > 0
	}, 2*time.Second, 10*time.Millisecond)
	test.Tap(pv.PlayPauseButton())
	assert.False(t, pv.IsAnimating())

	// 6. Done & Wipe zeroes sealed payload, frames, QR image, and all text buffers.
	test.Tap(pv.DoneWipeButton())
	assert.False(t, pv.QRVisible())
	assert.False(t, pv.HasSensitiveBuffers())
	assert.Empty(t, pv.Frames())
	assert.Nil(t, pv.QRImage().Image)
	assert.Empty(t, pv.DeviceNameEntry().Text)
	assert.Empty(t, pv.QRSummaryText())
	assert.Empty(t, pv.SSHPubKeyText())
}

func TestPairViewModeAOpenPGPMountEphemeralKey(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/nonexistent-gpg", CryptoBackend: "gpgcli", Storage: "gitfs"},
	}

	pv := NewPairView(store, nil, win)
	pv.scryptWorkFactor = pair.MinScryptWorkFactor
	defer pv.Wipe()

	require.NoError(t, pv.Refresh(t.Context()))
	pv.MountRemoteEntry(0).SetText("git@git.example.com:alice/gpg-store.git")
	pv.DeviceNameEntry().SetText("iPhone 16")
	pv.PassphraseEntry().SetText("gpg-transfer-pass")
	pv.ConfirmPassphraseEntry().SetText("gpg-transfer-pass")

	test.Tap(pv.GenerateModeAButton())
	confirmDlg := pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	assert.Contains(t, confirmDlg.MessageText(), "OpenPGP Key:")
	test.Tap(confirmDlg.ConfirmButton())

	require.True(t, pv.QRVisible())
	added := store.AddedRecipientsSnapshot()
	require.Len(t, added, 1)
	fp := strings.TrimPrefix(added[0], ":")
	assert.Len(t, fp, 40)

	ciphertext := reassemblePairFrames(t, pv.Frames())
	bundle, err := pair.OpenProvisionBundle(ciphertext, []byte("gpg-transfer-pass"))
	require.NoError(t, err)
	defer bundle.Zero()

	assert.Contains(t, string(bundle.OpenPGPPrivateKey), "BEGIN PGP PRIVATE KEY BLOCK")
	require.Len(t, bundle.Mounts, 1)
	assert.Equal(t, "gpg", bundle.Mounts[0].CryptoBackend)
	assert.Contains(t, string(bundle.Mounts[0].PublicKeys[fp]), "BEGIN PGP PUBLIC KEY BLOCK")

	pv.Wipe()
	assert.False(t, pv.HasSensitiveBuffers())
}

func TestPairViewModeBRequestURIFileRejectionAndAgeEncryptedQR(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// Create a real mobile post-quantum hybrid age identity and Mode B PairRequest.
	deviceID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	otherID, err := age.GenerateHybridIdentity()
	require.NoError(t, err)

	req, err := pair.NewPairRequest("GrapheneOS Phone", deviceID.Recipient().String())
	require.NoError(t, err)
	uri, err := pair.EncodePairRequestURI(req)
	require.NoError(t, err)

	store := newViewMockStore()
	pinHash := "v2:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/nonexistent-root", CryptoBackend: "age", Storage: "gitfs"},
	}
	store.pinStatusesByMnt[""] = []controller.RecipientPinStatus{
		{
			Mount:     "",
			RelPath:   ".age-recipients",
			Backend:   "age",
			ActualPin: pinHash,
		},
	}

	pv := NewPairView(store, nil, win)
	defer pv.Wipe()

	require.NoError(t, pv.Refresh(t.Context()))
	pv.SetMode(PairModeB)
	assert.Equal(t, PairModeB, pv.Mode())
	assert.True(t, pv.GenerateModeBButton().Disabled(), "Mode B generate must stay disabled before parsing a request")

	// 1. Adversarial Mode B request with Bidi override is rejected with sanitized error.
	badJSON := []byte(`{"version":"gopass-pair-req-v1","device_name":"Bad\u202eDevice","age_recipient":"` + deviceID.Recipient().String() + `","nonce":"AAAAAAAAAAAAAAAAAAAAAA==","created_at":"2026-12-19T12:00:00Z"}`)
	_, badErr := pv.ParseModeBRequest(badJSON)
	require.Error(t, badErr)
	assert.NotContains(t, pv.ErrorText(), "\u202e")
	assert.True(t, pv.GenerateModeBButton().Disabled())

	// 2. Load valid .gopass-pair-req JSON file from disk and verify symlink rejection.
	reqJSON, err := pair.MarshalPairRequest(req)
	require.NoError(t, err)
	reqFile := filepath.Join(t.TempDir(), "device.gopass-pair-req")
	require.NoError(t, os.WriteFile(reqFile, reqJSON, 0o600))

	if runtime.GOOS != "windows" {
		linkFile := filepath.Join(t.TempDir(), "evil-link.gopass-pair-req")
		require.NoError(t, os.Symlink(reqFile, linkFile))
		_, symErr := pv.LoadModeBRequestFile(linkFile)
		require.Error(t, symErr)
	}

	parsedFromFile, err := pv.LoadModeBRequestFile(reqFile)
	require.NoError(t, err)
	assert.Equal(t, "GrapheneOS Phone", parsedFromFile.DeviceName)
	assert.False(t, pv.GenerateModeBButton().Disabled())

	// Also verify pasting compact gopass-pair-req:// URI works and abbreviates long age1pq1... key cleanly.
	pv.RequestInputEntry().SetText(uri)
	test.Tap(pv.ParseRequestButton())
	assert.Contains(t, pv.RequestSummaryText(), "GrapheneOS Phone")
	assert.Contains(t, pv.RequestSummaryText(), pair.FormatAgeRecipientShort(deviceID.Recipient().String()))
	assert.Contains(t, pv.RequestSummaryText(), "post-quantum hybrid")

	// 3. Configure remote URL, verify cancel fails closed, then confirm and verify 1-way age-encrypted QR.
	pv.MountRemoteEntry(0).SetText("https://git.example.com/alice/vault.git")
	test.Tap(pv.GenerateModeBButton())
	confirmDlg := pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.CancelButton())
	addCalls, _, _ := store.RecipientMutationCounts()
	assert.Equal(t, 0, addCalls)

	test.Tap(pv.GenerateModeBButton())
	confirmDlg = pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())

	require.True(t, pv.QRVisible())
	require.NotNil(t, pv.QRImage().Image)

	added := store.AddedRecipientsSnapshot()
	require.Equal(t, []string{":" + deviceID.Recipient().String()}, added)

	ciphertext := reassemblePairFrames(t, pv.Frames())

	// Decrypting with wrong device key MUST fail.
	_, wrongKeyErr := pair.OpenPairResponse(ciphertext, req.Nonce, otherID)
	require.ErrorIs(t, wrongKeyErr, pair.ErrDecryptFailed)

	// Decrypting with device's asymmetric age X25519 identity succeeds and verifies echoed nonce.
	resp, err := pair.OpenPairResponse(ciphertext, req.Nonce, deviceID)
	require.NoError(t, err)
	defer resp.Zero()

	assert.Equal(t, req.Nonce, resp.Nonce)
	require.Len(t, resp.Mounts, 1)
	assert.Equal(t, "https://git.example.com/alice/vault.git", resp.Mounts[0].RemoteURL)
	assert.Equal(t, pinHash, resp.Mounts[0].RecipientPins[".age-recipients"])

	// Wipe clears Mode B request, frames, and QR image.
	pv.Wipe()
	assert.False(t, pv.QRVisible())
	assert.False(t, pv.HasSensitiveBuffers())
	assert.Empty(t, pv.RequestInputEntry().Text)
	assert.True(t, pv.GenerateModeBButton().Disabled())
}

func TestMainWindowLockWipesActivePairWizardMidAnimationAndConfirm(t *testing.T) {
	app := test.NewTempApp(t)
	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}

	// Create a real temporary git config to test safe remote.origin.url auto-detection.
	repoDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repoDir, ".git"), 0o700))
	require.NoError(t, os.WriteFile(
		filepath.Join(repoDir, ".git", "config"),
		[]byte("[remote \"origin\"]\n\turl = https://git.example.com/team/store.git\n"),
		0o600,
	))

	store.mounts = []controller.MountInfo{
		{Alias: "", Path: repoDir, CryptoBackend: "age", Storage: "gitfs"},
	}

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      store,
		ClipWriter: clipWriter,
		Title:      "gopass",
	})
	defer mw.Close()

	pv := mw.PairView()
	pv.scryptWorkFactor = pair.MinScryptWorkFactor
	pv.animInterval = 15 * time.Millisecond

	// 1. Navigate to Pair Wizard via nav button and verify remote URL auto-detection.
	test.Tap(mw.PairNavButton())
	assert.Equal(t, NavSectionPair, mw.ActiveSection())
	assert.Equal(t, "https://git.example.com/team/store.git", pv.MountRemoteEntry(0).Text)

	// 2. Lock mid-confirmation: modal dismissed fail-closed, ephemeral keys zeroed, 0 recipients added.
	pv.DeviceNameEntry().SetText("Locked Phone")
	pv.PassphraseEntry().SetText("secret-transfer-pw")
	pv.ConfirmPassphraseEntry().SetText("secret-transfer-pw")
	test.Tap(pv.GenerateModeAButton())
	require.NotNil(t, pv.ActiveConfirmModal())
	assert.True(t, pv.HasSensitiveBuffers())

	mw.LockNow(controller.LockReasonManual)
	assert.True(t, mw.IsLocked())
	assert.Equal(t, NavSectionVault, mw.ActiveSection())
	assert.Nil(t, pv.ActiveConfirmModal())
	assert.False(t, pv.HasSensitiveBuffers(), "vault lock must zero pending ephemeral keys and passphrase")
	assert.Empty(t, pv.PassphraseEntry().Text)
	addCalls, _, _ := store.RecipientMutationCounts()
	assert.Equal(t, 0, addCalls)

	// 3. Unlock, generate animated multi-frame QR, then lock mid-animation under -race.
	mw.Unlock()
	test.Tap(mw.PairNavButton())
	pv.DeviceNameEntry().SetText("Animated Phone")
	pv.PassphraseEntry().SetText("secret-transfer-pw-2")
	pv.ConfirmPassphraseEntry().SetText("secret-transfer-pw-2")
	pv.SSHKeyCheck().SetChecked(true)

	test.Tap(pv.GenerateModeAButton())
	require.NotNil(t, pv.ActiveConfirmModal())
	test.Tap(pv.ActiveConfirmModal().ConfirmButton())
	require.True(t, pv.QRVisible())

	pv.StartAnimation()
	assert.True(t, pv.IsAnimating())

	mw.LockNow(controller.LockReasonOSScreenLock)
	assert.False(t, pv.IsAnimating(), "lock must stop QR animation goroutine cleanly")
	assert.False(t, pv.QRVisible())
	assert.False(t, pv.HasSensitiveBuffers())
	assert.Empty(t, pv.Frames())
	assert.Nil(t, pv.QRImage().Image)
	assert.Equal(t, NavSectionVault, mw.ActiveSection())

	// 4. Navigating away from Pair Wizard also wipes active QR frames & buffers.
	mw.Unlock()
	test.Tap(mw.PairNavButton())
	pv.DeviceNameEntry().SetText("Tab Switch Phone")
	pv.PassphraseEntry().SetText("secret-transfer-pw-3")
	pv.ConfirmPassphraseEntry().SetText("secret-transfer-pw-3")
	test.Tap(pv.GenerateModeAButton())
	require.NotNil(t, pv.ActiveConfirmModal())
	test.Tap(pv.ActiveConfirmModal().ConfirmButton())
	require.True(t, pv.QRVisible())

	test.Tap(mw.VaultNavButton())
	assert.Equal(t, NavSectionVault, mw.ActiveSection())
	assert.False(t, pv.QRVisible())
	assert.False(t, pv.HasSensitiveBuffers())
	assert.Empty(t, pv.Frames())
}

func TestPairViewStoreAwareLegacyFallbackAndMismatchRejections(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	pqDesktop, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	legacyDesktop, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	store := newViewMockStore()
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/nonexistent-pq", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "legacy", Path: "/nonexistent-legacy", CryptoBackend: "age", Storage: "gitfs"},
	}
	store.recipients[""] = []controller.RecipientInfo{
		{ID: pqDesktop.Recipient().String(), Status: "valid"},
	}
	store.recipients["legacy"] = []controller.RecipientInfo{
		{ID: legacyDesktop.Recipient().String(), Status: "valid"},
	}

	pv := NewPairView(store, nil, win)
	pv.scryptWorkFactor = pair.MinScryptWorkFactor
	defer pv.Wipe()

	require.NoError(t, pv.Refresh(t.Context()))
	pv.MountRemoteEntry(0).SetText("https://git.example.com/alice/pq.git")
	pv.MountRemoteEntry(1).SetText("https://git.example.com/alice/legacy.git")

	// 1. Mode A selecting BOTH PQ root and legacy mount fails closed upfront.
	pv.MountCheckbox(0).SetChecked(true)
	pv.MountCheckbox(1).SetChecked(true)
	pv.DeviceNameEntry().SetText("Pixel 9")
	pv.PassphraseEntry().SetText("pair-secret")
	pv.ConfirmPassphraseEntry().SetText("pair-secret")

	test.Tap(pv.GenerateModeAButton())
	assert.Nil(t, pv.ActiveConfirmModal(), "mixed PQ+classical mounts must fail before confirmation")
	assert.Contains(t, pv.ErrorText(), "migrate-pqc")

	// 2. Mode A selecting ONLY legacy mount auto-matches classical X25519 with migration tip.
	pv.MountCheckbox(0).SetChecked(false)
	pv.MountCheckbox(1).SetChecked(true)

	test.Tap(pv.GenerateModeAButton())
	confirmDlg := pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	assert.Contains(t, confirmDlg.MessageText(), "classical X25519")
	assert.Contains(t, confirmDlg.MessageText(), "migrate-pqc")
	test.Tap(confirmDlg.ConfirmButton())

	require.True(t, pv.QRVisible())
	added := store.AddedRecipientsSnapshot()
	require.Len(t, added, 1)
	addedLegacyRecip := strings.TrimPrefix(added[0], "legacy:")
	assert.True(t, strings.HasPrefix(addedLegacyRecip, "age1"))
	assert.False(t, strings.HasPrefix(addedLegacyRecip, "age1pq1"))

	ct := reassemblePairFrames(t, pv.Frames())
	bundle, err := pair.OpenProvisionBundle(ct, []byte("pair-secret"))
	require.NoError(t, err)
	defer bundle.Zero()
	parsedX, err := age.ParseX25519Identity(string(bundle.AgeIdentity))
	require.NoError(t, err)
	assert.Equal(t, addedLegacyRecip, parsedX.Recipient().String())

	// 3. Mode B PQ request against legacy mount fails closed upfront.
	pv.SetMode(PairModeB)
	mobilePQ, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	pqReq, err := pair.NewPairRequest("NewPhone", mobilePQ.Recipient().String())
	require.NoError(t, err)
	pqURI, err := pair.EncodePairRequestURI(pqReq)
	require.NoError(t, err)
	_, err = pv.ParseModeBRequest([]byte(pqURI))
	require.NoError(t, err)

	test.Tap(pv.GenerateModeBButton())
	assert.Nil(t, pv.ActiveConfirmModal(), "PQ request against legacy mount must fail before confirmation")
	assert.Contains(t, pv.ErrorText(), "migrate-pqc")

	// 4. Mode B classical request against PQ mount fails closed upfront.
	pv.MountCheckbox(0).SetChecked(true)
	pv.MountCheckbox(1).SetChecked(false)
	mobileX, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	xReq, err := pair.NewPairRequest("OldPhone", mobileX.Recipient().String())
	require.NoError(t, err)
	xURI, err := pair.EncodePairRequestURI(xReq)
	require.NoError(t, err)
	_, err = pv.ParseModeBRequest([]byte(xURI))
	require.NoError(t, err)

	test.Tap(pv.GenerateModeBButton())
	assert.Nil(t, pv.ActiveConfirmModal(), "classical request against PQ mount must fail before confirmation")
	assert.Contains(t, pv.ErrorText(), "post-quantum")
}

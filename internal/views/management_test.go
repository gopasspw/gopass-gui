package views

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/gopasspw/gopass/pkg/passkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestMountsViewBadgesSanitizationCRUDAndFailClosedRemove(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	evilAlias := "corp\u202e\x1b[31m"
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/srv/root\u202e", CryptoBackend: "age", Storage: "gitfs", ReadOnly: false},
		{Alias: evilAlias, Path: "/srv/corp\x07", CryptoBackend: "gpg", Storage: "gogit", ReadOnly: true},
	}

	mv := NewMountsView(store, nil, win)
	defer mv.Wipe()

	changedCalls := 0
	mv.OnMountsChanged = func() { changedCalls++ }

	require.NoError(t, mv.Refresh(t.Context()))
	require.Equal(t, 2, mv.MountCount())

	// 1. Badges & TB-1 Bidi/control-char sanitization in list and detail panes.
	assert.Equal(t, "<root>  [age] [gitfs]", mv.MountDisplayText(0))
	assert.Equal(t, "corp[31m  [gpg] [gogit] [RO]", mv.MountDisplayText(1))
	assert.NotContains(t, mv.MountDisplayText(1), "\u202e")
	assert.NotContains(t, mv.MountDisplayText(1), "\x1b")

	// Root store cannot be removed.
	mv.SelectMount(0)
	assert.True(t, mv.RemoveMountButton().Disabled(), "root mount must disable Remove Mount")
	require.Error(t, mv.RemoveMount(t.Context(), ""))

	// Submount displays sanitized details and enables Remove Mount.
	mv.SelectMount(1)
	aliasTxt, pathTxt, badgesTxt, accessTxt := mv.SelectedDetailTexts()
	assert.Equal(t, "corp[31m", aliasTxt)
	assert.Equal(t, "/srv/corp", pathTxt)
	assert.Equal(t, "[gpg] [gogit] [RO]", badgesTxt)
	assert.Contains(t, accessTxt, "[RO]")
	assert.False(t, mv.RemoveMountButton().Disabled())

	// 2. Remove Mount opens explicit fail-closed confirmation modal; cancel makes zero changes.
	test.Tap(mv.RemoveMountButton())
	confirmDlg := mv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	assert.NotContains(t, confirmDlg.TargetText(), "\u202e")
	test.Tap(confirmDlg.CancelButton())
	assert.Nil(t, mv.ActiveConfirmModal())

	_, _, rmCalls := store.MountMutationCounts()
	assert.Equal(t, 0, rmCalls)
	assert.Equal(t, 2, mv.MountCount())

	// Confirming removes the submount.
	test.Tap(mv.RemoveMountButton())
	confirmDlg = mv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())
	_, _, rmCalls = store.MountMutationCounts()
	assert.Equal(t, 1, rmCalls)
	assert.Equal(t, 1, mv.MountCount())
	assert.Equal(t, 1, changedCalls)

	// 3. Add Mount validates adversarial inputs before calling store.
	test.Tap(mv.AddMountButton())
	mv.WaitIdle()
	require.Error(t, mv.AddMount(t.Context(), "../escape", "/tmp/store"))
	require.Error(t, mv.AddMount(t.Context(), "bad\u202ename", "/tmp/store"))
	require.Error(t, mv.AddMount(t.Context(), "<root>", "/tmp/store"))
	require.Error(t, mv.AddMount(t.Context(), "work", "/tmp/bad\x00path"))

	test.Type(mv.AddAliasEntry(), "work")
	assert.Equal(t, filepath.Join("/home/user/.local/share/gopass/stores", "work"), mv.AddPathEntry().Text)
	mv.AddPathEntry().SetText("/srv/work")
	test.Tap(mv.AddSubmitButton())
	mv.WaitIdle()
	addCalls, _, _ := store.MountMutationCounts()
	assert.Equal(t, 1, addCalls)
	assert.Equal(t, 2, mv.MountCount())
	assert.Equal(t, 2, changedCalls)

	// 4. Clone Mount rejects unsafe remote schemes/helpers and accepts https/SSH.
	test.Tap(mv.CloneMountButton())
	require.Error(t, mv.CloneMount(t.Context(), "file:///etc/passwd", "evil"))
	require.Error(t, mv.CloneMount(t.Context(), "ext::sh -c id", "evil"))
	require.Error(t, mv.CloneMount(t.Context(), "-u=evil", "evil"))
	require.Error(t, mv.CloneMount(t.Context(), "javascript:alert(1)", "evil"))

	test.Type(mv.CloneAliasEntry(), "team")
	test.Type(mv.CloneURLEntry(), "https://git.example.com/team/pass.git")
	test.Tap(mv.CloneSubmitButton())
	mv.WaitIdle()
	_, cloneCalls, _ := store.MountMutationCounts()
	assert.Equal(t, 1, cloneCalls)
	assert.Equal(t, "https://git.example.com/team/pass.git", store.lastCloneURL)
	assert.Equal(t, "team", store.lastCloneAlias)
	assert.Equal(t, 3, mv.MountCount())

	// 5. Wipe dismisses active confirm modal fail-closed and clears displayed state.
	mv.SelectMount(1)
	test.Tap(mv.RemoveMountButton())
	require.NotNil(t, mv.ActiveConfirmModal())
	mv.Wipe()
	assert.Nil(t, mv.ActiveConfirmModal())
	assert.Equal(t, 0, mv.MountCount())
	_, _, rmCallsAfter := store.MountMutationCounts()
	assert.Equal(t, 1, rmCallsAfter, "Wipe must dismiss confirm modal fail-closed")
}

func TestMountsViewAddFormAutoPathAndBackendSelection(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	storesDir := filepath.Join(string(filepath.Separator), "home", "alice", ".local", "share", "gopass", "stores")
	store.mountStoresDir = storesDir
	store.mountEnv = &controller.SetupEnvironment{
		CryptoBackends: []controller.SetupBackendInfo{
			{Name: "age", Available: true, Default: true},
			{Name: "openpgp", Available: true},
			{Name: "gpgcli", Available: false, Reason: "gpg not found"},
		},
		StorageBackends: []controller.SetupBackendInfo{
			{Name: "gitfs", Available: true, Default: true},
			{Name: "gogit", Available: true},
			{Name: "fs", Available: true},
		},
		KeyringExists: map[string]bool{"age": true, "openpgp": true},
		KeyringLocked: map[string]bool{"age": false, "openpgp": true},
	}
	store.mountIdentities = map[string][]controller.SetupIdentity{
		"age":     {{ID: "age1alice", Formatted: "age1alice\u202e"}},
		"openpgp": {{ID: "0xOPENPGP1", Formatted: "Alice <alice@example.com>"}},
	}

	mv := NewMountsView(store, nil, win)
	defer mv.Wipe()

	require.NoError(t, mv.Refresh(t.Context()))

	// 1. Opening Add Mount defaults to Create mode, inspects available backends,
	// excludes unavailable gpgcli, and auto-loads unlocked age identities.
	test.Tap(mv.AddMountButton())
	mv.WaitIdle()
	assert.Equal(t, mountModeCreateLabel, mv.AddModeRadio().Selected)
	assert.Equal(t, mountStorageGitFSLabel, mv.AddStorageSelect().Selected)
	assert.Equal(t, mountCryptoAgeLabel, mv.AddCryptoSelect().Selected)
	assert.NotContains(t, mv.AddCryptoSelect().Options, mountCryptoGPGCLILabel)
	assert.Equal(t, "age1alice", mv.AddKeySelect().Selected, "identity label must be sanitized")
	assert.Equal(t, 1, store.ListIdentityCalls("age"))

	// 2. Typing alias pre-populates Path using <storesDir>/<alias> (with '/' -> '-').
	test.Type(mv.AddAliasEntry(), "foo")
	assert.Equal(t, filepath.Join(storesDir, "foo"), mv.AddPathEntry().Text)

	mv.AddAliasEntry().SetText("team/prod")
	assert.Equal(t, filepath.Join(storesDir, "team-prod"), mv.AddPathEntry().Text)

	// Invalid traversal alias clears auto-populated path rather than producing unsafe path.
	mv.AddAliasEntry().SetText("../escape")
	assert.Empty(t, mv.AddPathEntry().Text)

	mv.AddAliasEntry().SetText("work")
	assert.Equal(t, filepath.Join(storesDir, "work"), mv.AddPathEntry().Text)

	// Manual path override is preserved across subsequent alias edits.
	customPath := filepath.Join(string(filepath.Separator), "srv", "custom-work")
	mv.AddPathEntry().SetText(customPath)
	mv.AddAliasEntry().SetText("work2")
	assert.Equal(t, customPath, mv.AddPathEntry().Text)

	// Clearing path re-enables auto-population from alias.
	mv.AddPathEntry().SetText("")
	mv.AddAliasEntry().SetText("foo")
	assert.Equal(t, filepath.Join(storesDir, "foo"), mv.AddPathEntry().Text)

	// 3. Switching to locked non-loaded backend (openpgp) does not auto-prompt until Load Keys.
	mv.AddCryptoSelect().SetSelected(mountCryptoOpenPGPLabel)
	mv.WaitIdle()
	assert.Equal(t, 0, store.ListIdentityCalls("openpgp"), "locked non-loaded keyring must not auto-prompt")
	assert.Contains(t, mv.AddKeyHintText(), "Load Keys")

	// Explicit Load Keys loads openpgp identities and auto-selects the first key.
	test.Tap(mv.AddKeyRefreshButton())
	mv.WaitIdle()
	assert.Equal(t, 1, store.ListIdentityCalls("openpgp"))
	assert.Equal(t, "Alice <alice@example.com>", mv.AddKeySelect().Selected)

	// Select gogit storage and submit to create the new mount.
	mv.AddStorageSelect().SetSelected(mountStorageGoGitLabel)
	test.Tap(mv.AddSubmitButton())
	mv.WaitIdle()

	gotOpts := store.LastAddMountOptions()
	assert.True(t, gotOpts.Create)
	assert.Equal(t, "foo", gotOpts.Alias)
	assert.Equal(t, filepath.Join(storesDir, "foo"), gotOpts.Path)
	assert.Equal(t, "gogit", gotOpts.StorageBackend)
	assert.Equal(t, "openpgp", gotOpts.CryptoBackend)
	assert.Equal(t, []string{"0xOPENPGP1"}, gotOpts.Keys)

	// 4. Switching to Mount existing directory mode offers Auto-detect and explicit backends.
	test.Tap(mv.AddMountButton())
	mv.WaitIdle()
	mv.AddModeRadio().SetSelected(mountModeExistingLabel)
	assert.Equal(t, mountBackendAutoLabel, mv.AddStorageSelect().Selected)
	assert.Equal(t, mountBackendAutoLabel, mv.AddCryptoSelect().Selected)

	mv.AddAliasEntry().SetText("legacy")
	assert.Equal(t, filepath.Join(storesDir, "legacy"), mv.AddPathEntry().Text)
	mv.AddStorageSelect().SetSelected(mountStorageFSLabel)
	mv.AddCryptoSelect().SetSelected(mountCryptoAgeLabel)
	test.Tap(mv.AddSubmitButton())
	mv.WaitIdle()

	gotExisting := store.LastAddMountOptions()
	assert.False(t, gotExisting.Create)
	assert.Equal(t, "legacy", gotExisting.Alias)
	assert.Equal(t, filepath.Join(storesDir, "legacy"), gotExisting.Path)
	assert.Equal(t, "fs", gotExisting.StorageBackend)
	assert.Equal(t, "age", gotExisting.CryptoBackend)
	assert.Empty(t, gotExisting.Keys)
}

func TestRecipientsViewDiagnosticsReadOnlyGatingAndManualTOFU(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs", ReadOnly: false},
		{Alias: "ro", Path: "/ro", CryptoBackend: "gpg", Storage: "gitfs", ReadOnly: true},
	}
	store.policies["ro"] = controller.EffectivePolicy{ReadOnly: true}
	store.recipients[""] = []controller.RecipientInfo{
		{ID: "age1valid111", DisplayName: "Alice\u202e", Status: "valid"},
		{ID: "0xEXPIRED", DisplayName: "Bob\x1b[31m", Status: "expired", Diagnostic: "expired on 2025-01-01\u202e"},
		{ID: "0xREVOKED", DisplayName: "Carol", Status: "revoked", Diagnostic: "revoked by owner"},
		{ID: "0xMISSING", DisplayName: "Dave", Status: "missing", Diagnostic: "not in local keyring"},
		{ID: "0xUNUSABLE", DisplayName: "Eve", Status: "unusable", Diagnostic: "lacks encryption subkey"},
	}
	store.recipients["ro"] = []controller.RecipientInfo{
		{ID: "0xREADONLY", DisplayName: "Locked Key", Status: "valid"},
	}
	store.pinStatusesByMnt[""] = []controller.RecipientPinStatus{
		{
			Mount:       "",
			RelPath:     ".age-recipients",
			Backend:     "age",
			ExpectedPin: "v2:1111111111111111111111111111111111111111111111111111111111111111",
			ActualPin:   "v2:2222222222222222222222222222222222222222222222222222222222222222",
			Added:       []string{"age1new\u202eattacker"},
			NeedsAck:    true,
		},
	}

	syncCtrl := controller.NewSyncController(store, nil)
	rv := NewRecipientsView(store, syncCtrl, nil, win)
	defer rv.Wipe()

	require.NoError(t, rv.Refresh(t.Context()))
	require.Equal(t, 5, rv.RecipientCount())

	// 1. ADR A-13 diagnostics banner reports all four warning classes.
	diagBanner := rv.DiagnosticSummaryText()
	assert.Contains(t, diagBanner, "1 expired")
	assert.Contains(t, diagBanner, "1 revoked")
	assert.Contains(t, diagBanner, "1 missing")
	assert.Contains(t, diagBanner, "1 unusable")

	// Rows sanitize Bidi/control chars and include status badges.
	assert.Equal(t, "[VALID] Alice (age1valid111)", rv.RecipientDisplayText(0))
	assert.Contains(t, rv.RecipientDisplayText(1), "[EXPIRED]")
	assert.NotContains(t, rv.RecipientDisplayText(1), "\x1b")
	assert.NotContains(t, rv.RecipientDisplayText(1), "\u202e")
	assert.Contains(t, rv.RecipientDisplayText(2), "[REVOKED]")
	assert.Contains(t, rv.RecipientDisplayText(3), "[MISSING]")
	assert.Contains(t, rv.RecipientDisplayText(4), "[UNUSABLE]")

	// Detail pane strips Bidi/control chars.
	rv.SelectRecipient(1)
	nameTxt, idTxt, statusTxt, diagTxt := rv.SelectedDetailTexts()
	assert.Equal(t, "Bob[31m", nameTxt)
	assert.Equal(t, "0xEXPIRED", idTxt)
	assert.Contains(t, statusTxt, "[EXPIRED]")
	assert.NotContains(t, diagTxt, "\u202e")

	// 2. Manual AckRecipients TOFU review trigger fails closed on Reject and
	// submits exact reviewed snapshot on explicit Acknowledge Changes.
	assert.Contains(t, rv.PinBannerText(), "unacknowledged pin changes")
	test.Tap(rv.AckPinsButton())
	tofuModal := rv.ActiveTOFUModal()
	require.NotNil(t, tofuModal)
	assert.NotContains(t, tofuModal.RenderedSummary(), "\u202e")
	test.Tap(tofuModal.RejectButton())
	_, _, ackCalls := store.RecipientMutationCounts()
	assert.Equal(t, 0, ackCalls, "rejecting TOFU modal must not call AckRecipients")

	test.Tap(rv.AckPinsButton())
	tofuModal = rv.ActiveTOFUModal()
	require.NotNil(t, tofuModal)
	test.Tap(tofuModal.ApproveButton())
	_, _, ackCalls = store.RecipientMutationCounts()
	assert.Equal(t, 1, ackCalls)
	assert.Empty(t, rv.PinBannerText())

	// Subsequent manual review finds no pending pins and does not call AckRecipients again.
	test.Tap(rv.AckPinsButton())
	assert.Nil(t, rv.ActiveTOFUModal())
	_, _, ackCalls = store.RecipientMutationCounts()
	assert.Equal(t, 1, ackCalls)

	// 3. Writable mount allows Add & fail-closed Remove.
	test.Type(rv.AddEntry(), "age1freshrecipient")
	test.Tap(rv.AddButton())
	addCalls, _, _ := store.RecipientMutationCounts()
	assert.Equal(t, 1, addCalls)

	rv.SelectRecipient(0)
	test.Tap(rv.RemoveButton())
	confirmDlg := rv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.CancelButton())
	_, rmCalls, _ := store.RecipientMutationCounts()
	assert.Equal(t, 0, rmCalls)

	test.Tap(rv.RemoveButton())
	confirmDlg = rv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())
	_, rmCalls, _ = store.RecipientMutationCounts()
	assert.Equal(t, 1, rmCalls)

	// 4. Read-only mount hard-disables Add/Remove controls and refuses direct mutations.
	require.NoError(t, rv.LoadMount(t.Context(), "ro"))
	assert.True(t, rv.IsReadOnly())
	assert.NotEmpty(t, rv.ReadOnlyBannerText())
	assert.True(t, rv.AddEntry().Disabled())
	assert.True(t, rv.AddButton().Disabled())
	assert.True(t, rv.RemoveButton().Disabled())

	require.ErrorIs(t, rv.AddRecipient(t.Context(), "age1blocked"), controller.ErrReadOnly)
	require.ErrorIs(t, rv.RemoveRecipient(t.Context(), "0xREADONLY"), controller.ErrReadOnly)
	addCallsAfter, rmCallsAfter, _ := store.RecipientMutationCounts()
	assert.Equal(t, 1, addCallsAfter)
	assert.Equal(t, 1, rmCallsAfter)
}

func TestPasskeysViewSanitizationCXFRoundTripReadOnlyAndBufferZeroing(t *testing.T) {
	t.Setenv("GOPASS_HOMEDIR", t.TempDir())

	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// Seed a real passkey credential stored in AKV format via pkg/passkey.
	cred, err := passkey.New(passkey.NewOptions{
		RPID:            "example.com",
		UserHandle:      []byte("user-handle-42"),
		UserName:        "alice@example.com",
		UserDisplayName: "Alice",
	})
	require.NoError(t, err)
	defer zeroPasskeyCredential(cred)

	sec := secrets.New()
	require.NoError(t, passkey.ToSecret(sec, []*passkey.Credential{cred}))
	rawSec := sec.Bytes()

	store := newViewMockStore()
	secretPath := "passkeys/example.com/alice@example.com"
	store.secrets[secretPath] = &controller.SecretView{
		Path: secretPath,
		Raw:  bytes.Clone(rawSec),
	}
	createdAt := time.Date(2026, 11, 5, 14, 30, 0, 0, time.UTC)
	store.passkeys = []controller.PasskeyInfo{
		{
			SecretPath: secretPath,
			RPID:       "example.com\u202e\x1b[31m",
			UserName:   "alice\u202e@example.com\x07",
			CredID:     passkey.Base64URL(cred.ID).String() + "\u202e",
			CreatedAt:  createdAt,
		},
	}

	pv := NewPasskeysView(store, nil, win)
	defer pv.Wipe()

	var jumpedPath string
	pv.OnSelectSecret = func(path string) { jumpedPath = path }

	require.NoError(t, pv.Refresh(t.Context()))
	require.Equal(t, 1, pv.PasskeyCount())

	// 1. Rendered passkey metadata strips Bidi and C0/C1 control characters.
	rpTxt, userTxt, credTxt, createdTxt, pathTxt := pv.SelectedDetailTexts()
	assert.Equal(t, "example.com[31m", rpTxt)
	assert.Equal(t, "alice@example.com", userTxt)
	assert.Equal(t, passkey.Base64URL(cred.ID).String(), credTxt)
	assert.Equal(t, "2026-11-05 14:30:00 UTC", createdTxt)
	assert.Equal(t, secretPath, pathTxt)
	assert.NotContains(t, pv.PasskeyDisplayText(0), "\u202e")

	// Jump to secret passes raw secret path.
	test.Tap(pv.OpenSecretButton())
	assert.Equal(t, secretPath, jumpedPath)

	// 2. CXF Export writes a 0o600 valid CXF file and fail-closed cancel zeroes buffers.
	var savedBytes []byte
	pv.SaveExportFunc = func(_ string, data []byte) error {
		savedBytes = bytes.Clone(data)

		return nil
	}

	test.Tap(pv.ExportButton())
	confirmDlg := pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	assert.True(t, pv.HasPendingSensitiveBuffers())
	test.Tap(confirmDlg.CancelButton())
	assert.False(t, pv.HasPendingSensitiveBuffers(), "canceling CXF export must zero staged private keys")
	assert.Empty(t, savedBytes)

	// Confirming exports CXF and immediately zeroes staged buffer.
	test.Tap(pv.ExportButton())
	confirmDlg = pv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())
	assert.False(t, pv.HasPendingSensitiveBuffers())
	require.NotEmpty(t, savedBytes)

	// Verify file export uses mode 0o600 and decodes via pkg/passkey.ImportCXF.
	exportPath := filepath.Join(t.TempDir(), "export.cxf.json")
	exported, skipped, err := pv.ExportCXFFile(t.Context(), exportPath)
	require.NoError(t, err)
	assert.Equal(t, 1, exported)
	assert.Equal(t, 0, skipped)

	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(exportPath)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}

	// 3. CXF Import into a fresh writable store round-trips via pkg/passkey.
	dstStore := newViewMockStore()
	pvDst := NewPasskeysView(dstStore, nil, win)
	defer pvDst.Wipe()

	imported, err := pvDst.ImportCXFFile(t.Context(), exportPath, false)
	require.NoError(t, err)
	assert.Equal(t, 1, imported)
	assert.True(t, dstStore.Exists(t.Context(), secretPath))

	// Symlink CXF import is refused (TB-1).
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(t.TempDir(), "link.cxf.json")
		require.NoError(t, os.Symlink(exportPath, linkPath))
		_, linkErr := pvDst.ImportCXFFile(t.Context(), linkPath, false)
		require.Error(t, linkErr)
	}

	// 4. Wipe during pending staged import dismisses modal fail-closed and zeroes RAM buffers.
	require.NoError(t, pvDst.StageImportForConfirmation(t.Context(), savedBytes))
	require.NotNil(t, pvDst.ActiveConfirmModal())
	assert.True(t, pvDst.HasPendingSensitiveBuffers())
	pvDst.Wipe()
	assert.Nil(t, pvDst.ActiveConfirmModal())
	assert.False(t, pvDst.HasPendingSensitiveBuffers(), "Wipe must zero pending CXF import buffers")

	// 5. core.readonly hard-disables Import CXF and refuses programmatic imports.
	roStore := newViewMockStore()
	roStore.policies[""] = controller.EffectivePolicy{ReadOnly: true}
	pvRO := NewPasskeysView(roStore, nil, win)
	defer pvRO.Wipe()

	require.NoError(t, pvRO.Refresh(t.Context()))
	assert.True(t, pvRO.IsReadOnly())
	assert.True(t, pvRO.ImportButton().Disabled())
	assert.NotEmpty(t, pvRO.ReadOnlyBannerText())

	_, roErr := pvRO.ImportCXFBytes(t.Context(), savedBytes, false)
	require.ErrorIs(t, roErr, controller.ErrReadOnly)
	setCalls, _, _ := roStore.MutationCounts()
	assert.Equal(t, 0, setCalls)
}

func TestAuditViewZeroUnsolicitedCallsHIBPConfirmSanitizationAndRaceCancel(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	secretPath := "prod/db\u202e\x1b[31m"
	store.auditFindings = []controller.AuditFinding{
		{SecretPath: "low/item", Severity: "low", Reason: "short password"},
		{SecretPath: secretPath, Severity: "high\u202e", Reason: "weak\u202e password\x07 detected"},
	}

	av := NewAuditView(store, nil, win)
	defer av.Wipe()

	// 1. Construction makes ZERO calls to store.Audit and leaves HIBP unchecked.
	totalCalls, hibpCalls := store.AuditCounts()
	assert.Equal(t, 0, totalCalls, "AuditView must never run automatically on init")
	assert.Equal(t, 0, hibpCalls, "HIBP must never run automatically")
	assert.False(t, av.HIBPCheck().Checked, "HIBP opt-in must default to unchecked")

	// 2. Local audit runs strictly offline (checkHIBP == false) on explicit Run click.
	test.Tap(av.RunAuditButton())
	av.WaitIdle()
	require.Eventually(t, func() bool {
		return av.FindingCount() == 2
	}, 2*time.Second, 10*time.Millisecond)

	totalCalls, hibpCalls = store.AuditCounts()
	assert.Equal(t, 1, totalCalls)
	assert.Equal(t, 0, hibpCalls, "local audit must never trigger HIBP network call")

	// Findings are sorted by severity (High first) and sanitized for Bidi/C0/C1.
	assert.Contains(t, av.FindingDisplayText(0), "[HIGH]")
	assert.Contains(t, av.FindingDisplayText(0), "prod/db[31m")
	assert.NotContains(t, av.FindingDisplayText(0), "\u202e")
	assert.NotContains(t, av.FindingDisplayText(0), "\x1b")
	assert.NotContains(t, av.FindingDisplayText(0), "\x07")

	sevTxt, pathTxt, reasonTxt := av.SelectedDetailTexts()
	assert.Contains(t, sevTxt, "[HIGH]")
	assert.Equal(t, "prod/db[31m", pathTxt)
	assert.Equal(t, "weak password detected", reasonTxt)

	// Jump to Secret passes raw secret path.
	var jumped string
	av.OnSelectSecret = func(path string) { jumped = path }
	test.Tap(av.JumpButton())
	assert.Equal(t, secretPath, jumped)

	// 3. Online HIBP check requires explicit opt-in AND fail-closed confirmation modal.
	av.HIBPCheck().SetChecked(true)
	test.Tap(av.RunAuditButton())
	confirmDlg := av.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.CancelButton())
	av.WaitIdle()

	totalCalls, hibpCalls = store.AuditCounts()
	assert.Equal(t, 1, totalCalls, "canceling HIBP modal must not invoke store.Audit")
	assert.Equal(t, 0, hibpCalls)

	test.Tap(av.RunAuditButton())
	confirmDlg = av.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())
	av.WaitIdle()

	require.Eventually(t, func() bool {
		_, hc := store.AuditCounts()

		return hc == 1
	}, 2*time.Second, 10*time.Millisecond)

	// 4. In-flight audit canceled & wiped cleanly on lock without data races.
	started := make(chan struct{})
	store.auditFn = func(ctx context.Context, _ bool) ([]controller.AuditFinding, error) {
		close(started)
		<-ctx.Done()

		return nil, ctx.Err()
	}

	av.HIBPCheck().SetChecked(false)
	test.Tap(av.RunAuditButton())
	<-started

	av.Wipe()
	assert.Equal(t, 0, av.FindingCount())
	assert.False(t, av.HIBPCheck().Checked, "Wipe must reset HIBP checkbox to unchecked")
}

func TestMainWindowManagementNavigationJumpAndLockWipe(t *testing.T) {
	app := test.NewTempApp(t)
	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}

	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "work", Path: "/work", CryptoBackend: "age", Storage: "gitfs"},
	}
	store.secrets["work/db"] = &controller.SecretView{
		Path:     "work/db",
		Mount:    "work",
		Password: "secret-db-password",
	}
	store.recipients[""] = []controller.RecipientInfo{
		{ID: "age1alice", DisplayName: "Alice", Status: "valid"},
	}
	store.passkeys = []controller.PasskeyInfo{
		{SecretPath: "work/db", RPID: "db.example.com", UserName: "admin", CredID: "cred-1"},
	}
	store.auditFindings = []controller.AuditFinding{
		{SecretPath: "work/db", Severity: "high", Reason: "duplicate password"},
	}

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      store,
		ClipWriter: clipWriter,
		Title:      "gopass",
	})
	defer mw.Close()

	require.NoError(t, mw.Refresh(t.Context()))
	assert.Equal(t, NavSectionVault, mw.ActiveSection())

	// Navigate across all management views via nav buttons.
	test.Tap(mw.MountsNavButton())
	assert.Equal(t, NavSectionMounts, mw.ActiveSection())
	assert.Equal(t, 2, mw.MountsView().MountCount())

	test.Tap(mw.RecipientsNavButton())
	assert.Equal(t, NavSectionRecipients, mw.ActiveSection())
	assert.Equal(t, 1, mw.RecipientsView().RecipientCount())

	test.Tap(mw.PasskeysNavButton())
	assert.Equal(t, NavSectionPasskeys, mw.ActiveSection())
	assert.Equal(t, 1, mw.PasskeysView().PasskeyCount())

	// Opening Audit MUST NEVER trigger store.Audit automatically (TB-4).
	test.Tap(mw.AuditNavButton())
	assert.Equal(t, NavSectionAudit, mw.ActiveSection())
	totalCalls, hibpCalls := store.AuditCounts()
	assert.Equal(t, 0, totalCalls)
	assert.Equal(t, 0, hibpCalls)

	// Explicitly running local audit and jumping to secret switches back to Vault DetailView.
	_, err := mw.AuditView().RunAudit(t.Context(), false)
	require.NoError(t, err)
	test.Tap(mw.AuditView().JumpButton())
	assert.Equal(t, NavSectionVault, mw.ActiveSection())
	assert.Equal(t, "work/db", mw.Detail().TitleText())

	// Open Mounts with an active Remove confirm modal, then trigger LockNow.
	test.Tap(mw.MountsNavButton())
	mw.MountsView().SelectMount(1)
	test.Tap(mw.MountsView().RemoveMountButton())
	require.NotNil(t, mw.MountsView().ActiveConfirmModal())

	mw.LockNow(controller.LockReasonManual)
	assert.True(t, mw.IsLocked())
	assert.True(t, mw.IsLockedUI())
	assert.Equal(t, NavSectionVault, mw.ActiveSection(), "lock must reset active section to Vault")
	assert.Nil(t, mw.MountsView().ActiveConfirmModal())
	assert.Equal(t, 0, mw.MountsView().MountCount())
	assert.Equal(t, 0, mw.RecipientsView().RecipientCount())
	assert.Equal(t, 0, mw.PasskeysView().PasskeyCount())
	assert.Equal(t, 0, mw.AuditView().FindingCount())
	assert.Empty(t, mw.Detail().TitleText())
}

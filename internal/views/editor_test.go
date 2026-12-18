package views

import (
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestValidateSecretPathAdversarial(t *testing.T) {
	validPaths := []string{
		"github.com",
		"work/cloud/aws-prod",
		"personal/bank_1",
	}
	for _, p := range validPaths {
		require.NoError(t, ValidateSecretPath(p), "expected valid path %q", p)
	}

	invalidPaths := []string{
		"",
		"   ",
		" work/api",
		"work/api ",
		"/leading/slash",
		"trailing/slash/",
		"double//slash",
		"../escape",
		"work/../escape",
		"work/./dot",
		`windows\backslash`,
		"work/.git/config",
		"work/.gpg-id",
		"work/.age-recipients",
		"work/.public-keys",
		"work/evil\u202ename",
		"work/evil\x1b[31mname",
		"work/nul\x00byte",
	}
	for _, p := range invalidPaths {
		require.Error(t, ValidateSecretPath(p), "expected invalid path %q to be rejected", p)
	}
}

func TestSecretEditorStructuredRawYAMLRoundTrip(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	ed := NewSecretEditor(store, vault, nil, win)
	defer ed.Wipe()

	require.NoError(t, ed.OpenNew(t.Context(), ""))

	// 1. Password entry starts masked and toggles cleanly with Show/Hide.
	assert.True(t, ed.PasswordEntry().Password, "password field must start masked")
	ed.PathEntry().SetText("work/service")
	ed.PasswordEntry().SetText("S3cr3t!Pass")
	test.Tap(ed.ShowPasswordButton())
	assert.False(t, ed.PasswordEntry().Password)
	assert.Equal(t, "Hide", ed.ShowPasswordButton().Text)
	test.Tap(ed.ShowPasswordButton())
	assert.True(t, ed.PasswordEntry().Password)
	assert.Equal(t, "Show", ed.ShowPasswordButton().Text)

	// 2. Add and remove KV rows + enter multi-line notes (including ": " to test YAML round-trip).
	test.Tap(ed.AddKVButton())
	test.Tap(ed.AddKVButton())
	test.Tap(ed.AddKVButton())
	require.Equal(t, 3, ed.KVRowCount())

	k0, v0, _ := ed.KVRowEntries(0)
	k0.SetText("username")
	v0.SetText("alice")

	k1, v1, rm1 := ed.KVRowEntries(1)
	k1.SetText("temp_key")
	v1.SetText("temp_val")

	k2, v2, _ := ed.KVRowEntries(2)
	k2.SetText("url")
	v2.SetText("https://service.example.com")

	// Removing row 1 wipes its entry buffers before removing it.
	test.Tap(rm1)
	assert.Empty(t, k1.Text, "removed KV key entry must be wiped")
	assert.Empty(t, v1.Text, "removed KV value entry must be wiped")
	require.Equal(t, 2, ed.KVRowCount())

	ed.NotesEntry().SetText("Recovery Hint: keep offline\nSecond line of notes")

	// 3. Toggle Structured -> Raw YAML.
	assert.Equal(t, EditorModeStructured, ed.Mode())
	test.Tap(ed.ToggleModeButton())
	assert.Equal(t, EditorModeRawYAML, ed.Mode())
	assert.Contains(t, ed.RawEntry().Text, "S3cr3t!Pass")
	assert.Contains(t, ed.RawEntry().Text, "---")
	assert.Contains(t, ed.RawEntry().Text, "Recovery Hint: keep offline")
	assert.Contains(t, ed.RawEntry().Text, "username: alice")
	assert.Contains(t, ed.RawEntry().Text, "url: https://service.example.com")

	// 4. Edit raw YAML directly and toggle back to Structured mode.
	ed.RawEntry().SetText("UpdatedPass#9\nRecovery Hint: keep offline\nThird line\n---\nurl: https://new.example.com\nusername: bob\n")
	test.Tap(ed.ToggleModeButton())
	assert.Equal(t, EditorModeStructured, ed.Mode())
	assert.Equal(t, "UpdatedPass#9", ed.PasswordEntry().Text)
	assert.Equal(t, "Recovery Hint: keep offline\nThird line", ed.NotesEntry().Text)
	require.Equal(t, 2, ed.KVRowCount())

	rk0, rv0, _ := ed.KVRowEntries(0)
	rk1, rv1, _ := ed.KVRowEntries(1)
	assert.Equal(t, "url", rk0.Text)
	assert.Equal(t, "https://new.example.com", rv0.Text)
	assert.Equal(t, "username", rk1.Text)
	assert.Equal(t, "bob", rv1.Text)

	// 5. Malformed YAML in Raw mode stays in Raw mode with error instead of losing edits.
	test.Tap(ed.ToggleModeButton())
	assert.Equal(t, EditorModeRawYAML, ed.Mode())
	brokenRaw := "UpdatedPass#9\n---\n: [invalid_yaml\n"
	ed.RawEntry().SetText(brokenRaw)
	err := ed.ToggleMode()
	require.Error(t, err)
	assert.Equal(t, EditorModeRawYAML, ed.Mode(), "invalid YAML must keep editor in raw mode")
	assert.Equal(t, brokenRaw, ed.RawEntry().Text, "invalid YAML must not discard user input")
	assert.NotEmpty(t, ed.ErrorText())

	// Restore valid raw content and save.
	ed.RawEntry().SetText("UpdatedPass#9\nusername: bob\nPlain note line\n")
	var savedPath string
	ed.OnSaved = func(path string) {
		savedPath = path
	}

	require.NoError(t, ed.Save(t.Context()))
	assert.Equal(t, "work/service", savedPath)
	assert.False(t, ed.IsOpen(), "editor must close after save")
	assert.Empty(t, ed.PasswordEntry().Text, "editor buffers must be wiped after save")
	assert.Empty(t, ed.RawEntry().Text, "raw buffer must be wiped after save")

	// Verify saved secret persisted cleanly in store.
	got, err := store.Get(t.Context(), "work/service", "")
	require.NoError(t, err)
	assert.Equal(t, "UpdatedPass#9", got.Password)
	assert.Equal(t, "Plain note line", got.Body)
	require.Len(t, got.Keys, 1)
	assert.Equal(t, "username", got.Keys[0].Key)
	assert.Equal(t, []string{"bob"}, got.Keys[0].Values)
}

func TestSecretEditorReadOnlyLockOut(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "ro", Path: "/ro", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
	}
	store.policies["ro"] = controller.EffectivePolicy{ReadOnly: true, SafeContent: true}
	store.secrets["ro/prod"] = &controller.SecretView{
		Path:     "ro/prod",
		Mount:    "ro",
		Password: "top-secret-ro-password",
		Body:     "top-secret-ro-notes",
	}

	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	ed := NewSecretEditor(store, vault, nil, win)
	defer ed.Wipe()

	// 1. OpenEdit on a read-only mount fails closed without populating widgets.
	err := ed.OpenEdit(t.Context(), "ro/prod")
	require.ErrorIs(t, err, controller.ErrReadOnly)
	assert.True(t, ed.IsReadOnly())
	assert.True(t, ed.SaveButton().Disabled())
	assert.True(t, ed.AddKVButton().Disabled())
	assert.True(t, ed.ToggleGeneratorButton().Disabled())
	assert.Empty(t, ed.PasswordEntry().Text, "read-only OpenEdit must never load plaintext into widgets")
	assert.Empty(t, ed.NotesEntry().Text)

	// 2. OpenNew directly on read-only mount returns ErrReadOnly and disables controls.
	err = ed.OpenNew(t.Context(), "ro")
	require.ErrorIs(t, err, controller.ErrReadOnly)
	assert.True(t, ed.SaveButton().Disabled())

	// 3. OpenNew on writable root, then targeting read-only mount path disables Save & refuses Save().
	require.NoError(t, ed.OpenNew(t.Context(), ""))
	assert.False(t, ed.SaveButton().Disabled())

	ed.PasswordEntry().SetText("attempted-write")
	ed.PathEntry().SetText("ro/attempted")
	assert.True(t, ed.IsReadOnly())
	assert.True(t, ed.SaveButton().Disabled(), "targeting read-only mount must disable Save")
	assert.True(t, ed.AddKVButton().Disabled())
	assert.True(t, ed.ToggleGeneratorButton().Disabled())

	err = ed.Save(t.Context())
	require.ErrorIs(t, err, controller.ErrReadOnly)
	setCalls, _, _ := store.MutationCounts()
	assert.Equal(t, 0, setCalls, "read-only Save must never call StoreClient.Set")
}

func TestSecretEditorDirtyGuardCancelAndBufferWiping(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	ed := NewSecretEditor(store, vault, nil, win)
	defer ed.Wipe()

	canceled := 0
	ed.OnCancel = func() {
		canceled++
	}

	// 1. Clean editor cancels immediately without dirty prompt.
	require.NoError(t, ed.OpenNew(t.Context(), ""))
	assert.False(t, ed.IsDirty())
	promptCalls := 0
	ed.ConfirmDiscardFunc = func(onResult func(discard bool)) {
		promptCalls++
		onResult(true)
	}

	test.Tap(ed.CancelButton())
	assert.Equal(t, 0, promptCalls, "clean editor must not prompt before cancel")
	assert.Equal(t, 1, canceled)
	assert.False(t, ed.IsOpen())

	// 2. Dirty editor prompts before discard; declining keeps editor open and preserves content.
	require.NoError(t, ed.OpenNew(t.Context(), ""))
	ed.PathEntry().SetText("work/draft")
	ed.PasswordEntry().SetText("UnsavedSecret!")
	test.Tap(ed.ShowPasswordButton())
	test.Tap(ed.AddKVButton())
	k0, v0, _ := ed.KVRowEntries(0)
	k0.SetText("token")
	v0.SetText("secret-tok")
	ed.NotesEntry().SetText("unsaved sensitive notes")
	test.Tap(ed.ToggleGeneratorButton())
	_, err := ed.Generator().Generate(t.Context())
	require.NoError(t, err)
	assert.True(t, ed.IsDirty())

	var pendingDecision func(bool)
	ed.ConfirmDiscardFunc = func(onResult func(discard bool)) {
		promptCalls++
		pendingDecision = onResult
	}

	test.Tap(ed.CancelButton())
	assert.Equal(t, 1, promptCalls, "dirty editor must prompt before discard")
	require.NotNil(t, pendingDecision)

	// Decline discard -> editor remains open and populated.
	pendingDecision(false)
	assert.True(t, ed.IsOpen())
	assert.Equal(t, "UnsavedSecret!", ed.PasswordEntry().Text)
	assert.Equal(t, 1, canceled)

	// Confirm discard -> editor closes and EVERY buffer is zeroed/wiped.
	test.Tap(ed.CancelButton())
	assert.Equal(t, 2, promptCalls)
	pendingDecision(true)
	assert.Equal(t, 2, canceled)
	assert.False(t, ed.IsOpen())
	assert.False(t, ed.IsDirty())
	assert.Empty(t, ed.PathEntry().Text)
	assert.Empty(t, ed.PasswordEntry().Text)
	assert.True(t, ed.PasswordEntry().Password, "password masking must reset after wipe")
	assert.Empty(t, k0.Text, "KV key buffer must be wiped")
	assert.Empty(t, v0.Text, "KV value buffer must be wiped")
	assert.Equal(t, 0, ed.KVRowCount())
	assert.Empty(t, ed.NotesEntry().Text)
	assert.Empty(t, ed.RawEntry().Text)
	assert.Empty(t, ed.Generator().PreviewText())
	assert.False(t, ed.GeneratorVisible())

	// 3. Fail-closed when dirty and no window/confirm hook is available.
	edNoWin := NewSecretEditor(store, vault, nil, nil)
	require.NoError(t, edNoWin.OpenNew(t.Context(), ""))
	edNoWin.PasswordEntry().SetText("keep-me")
	assert.True(t, edNoWin.IsDirty())
	edNoWin.Cancel()
	assert.True(t, edNoWin.IsOpen(), "dirty discard with nil window/hook must fail closed")
	assert.Equal(t, "keep-me", edNoWin.PasswordEntry().Text)
	edNoWin.Wipe()
}

func TestSecretEditorInlineGeneratorAndOverwriteConfirmation(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	store.policies[""] = controller.EffectivePolicy{
		GenerateLength:  24,
		GenerateSymbols: true,
		GenerateStrict:  true,
	}
	store.secrets["work/existing"] = &controller.SecretView{
		Path:     "work/existing",
		Password: "old-password",
	}
	store.genFn = func(opts controller.GeneratePasswordOpts) (string, error) {
		return "Gen!Strict#24CharsLongXX", nil
	}

	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	ed := NewSecretEditor(store, vault, nil, win)
	defer ed.Wipe()

	require.NoError(t, ed.OpenNew(t.Context(), ""))
	ed.PathEntry().SetText("work/existing")

	// Open inline password generator, verify monotonic policy applied, generate & insert.
	test.Tap(ed.ToggleGeneratorButton())
	assert.True(t, ed.GeneratorVisible())
	assert.True(t, ed.Generator().SymbolsCheck().Disabled())
	assert.True(t, ed.Generator().StrictCheck().Disabled())

	test.Tap(ed.Generator().GenerateButton())
	assert.Equal(t, "Gen!Strict#24CharsLongXX", ed.Generator().PreviewText())
	test.Tap(ed.Generator().InsertButton())

	assert.Equal(t, "Gen!Strict#24CharsLongXX", ed.PasswordEntry().Text)
	assert.False(t, ed.GeneratorVisible(), "inserting password hides inline generator panel")
	assert.Empty(t, ed.Generator().PreviewText(), "inserting password wipes generator preview")
	assert.True(t, ed.IsDirty())
	assert.Empty(t, app.Clipboard().Content(), "Fyne clipboard must never receive generated password")

	// Saving over an existing path in create mode requires explicit overwrite confirmation.
	var confirmCb func(bool)
	var overwritePath string
	ed.ConfirmOverwriteFunc = func(path string, onResult func(overwrite bool)) {
		overwritePath = path
		confirmCb = onResult
	}

	require.NoError(t, ed.Save(t.Context()))
	assert.Equal(t, "work/existing", overwritePath)
	require.NotNil(t, confirmCb)

	// Declining overwrite keeps old password untouched.
	confirmCb(false)
	sec, err := store.Get(t.Context(), "work/existing", "")
	require.NoError(t, err)
	assert.Equal(t, "old-password", sec.Password)
	assert.True(t, ed.IsOpen())

	// Confirming overwrite saves the newly generated password.
	require.NoError(t, ed.Save(t.Context()))
	confirmCb(true)
	sec, err = store.Get(t.Context(), "work/existing", "")
	require.NoError(t, err)
	assert.Equal(t, "Gen!Strict#24CharsLongXX", sec.Password)
	assert.False(t, ed.IsOpen())
}

func TestMainWindowEditorCRUDRenameDeleteAndLockWipe(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "ro", Path: "/ro", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
	}
	store.policies["ro"] = controller.EffectivePolicy{ReadOnly: true, SafeContent: true}
	store.secrets["ro/immutable"] = &controller.SecretView{
		Path:     "ro/immutable",
		Mount:    "ro",
		Password: "ro-pw",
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

	// 1. Read-only secret disables Edit, Rename, and Delete buttons.
	require.NoError(t, mw.Detail().SelectSecret(t.Context(), "ro/immutable", ""))
	assert.True(t, mw.Detail().EditButton().Disabled())
	assert.True(t, mw.Detail().RenameButton().Disabled())
	assert.True(t, mw.Detail().DeleteButton().Disabled())

	// 2. "New Secret" toolbar action opens editor and saves a new secret.
	_, lockBtn, newBtn, _ := mw.ToolbarButtons()
	test.Tap(newBtn)
	assert.True(t, mw.EditorVisible())
	assert.True(t, mw.Editor().IsOpen())

	mw.Editor().PathEntry().SetText("work/alpha")
	mw.Editor().PasswordEntry().SetText("alpha-pw-1")
	mw.Editor().NotesEntry().SetText("initial note")
	test.Tap(mw.Editor().SaveButton())

	assert.False(t, mw.EditorVisible())
	assert.Equal(t, "work/alpha", mw.Detail().TitleText())
	assert.False(t, mw.Detail().EditButton().Disabled())
	assert.False(t, mw.Detail().RenameButton().Disabled())
	assert.False(t, mw.Detail().DeleteButton().Disabled())

	// 3. "Edit" action opens editor with existing values and persists changes.
	test.Tap(mw.Detail().EditButton())
	assert.True(t, mw.EditorVisible())
	assert.Equal(t, "work/alpha", mw.Editor().PathEntry().Text)
	assert.True(t, mw.Editor().PathEntry().Disabled(), "path entry must be locked in edit mode")
	assert.Equal(t, "alpha-pw-1", mw.Editor().PasswordEntry().Text)

	mw.Editor().PasswordEntry().SetText("alpha-pw-2")
	test.Tap(mw.Editor().SaveButton())
	assert.False(t, mw.EditorVisible())
	test.Tap(mw.Detail().RevealPasswordButton())
	assert.Equal(t, "alpha-pw-2", mw.Detail().PasswordText())

	// 4. "Rename" refuses read-only destination and renames cleanly to writable destination.
	mw.PromptRenameFunc = func(_ string, onResult func(dst string, confirmed bool)) {
		onResult("ro/moved", true)
	}
	test.Tap(mw.Detail().RenameButton())
	assert.True(t, store.Exists(t.Context(), "work/alpha"), "rename into read-only mount must be refused")
	assert.False(t, store.Exists(t.Context(), "ro/moved"))

	mw.PromptRenameFunc = func(_ string, onResult func(dst string, confirmed bool)) {
		onResult("work/beta", true)
	}
	test.Tap(mw.Detail().RenameButton())
	assert.False(t, store.Exists(t.Context(), "work/alpha"))
	assert.True(t, store.Exists(t.Context(), "work/beta"))
	assert.Equal(t, "work/beta", mw.Detail().TitleText())

	// 5. "Delete" requires explicit confirmation (fail-closed on cancel).
	var deleteDecision func(bool)
	mw.ConfirmDeleteFunc = func(_ string, onResult func(confirmed bool)) {
		deleteDecision = onResult
	}
	test.Tap(mw.Detail().DeleteButton())
	require.NotNil(t, deleteDecision)

	// Cancel -> secret preserved.
	deleteDecision(false)
	assert.True(t, store.Exists(t.Context(), "work/beta"))

	// Confirm -> secret deleted and DetailView wiped.
	test.Tap(mw.Detail().DeleteButton())
	deleteDecision(true)
	assert.False(t, store.Exists(t.Context(), "work/beta"))
	assert.Empty(t, mw.Detail().TitleText())

	// 6. Vault lock immediately dismisses & wipes dirty editor buffers (manual + idle auto-lock).
	test.Tap(newBtn)
	assert.True(t, mw.EditorVisible())
	mw.Editor().PathEntry().SetText("work/unsaved")
	mw.Editor().PasswordEntry().SetText("unsaved-pw-in-ram")
	mw.Editor().NotesEntry().SetText("unsaved-notes-in-ram")
	test.Tap(mw.Editor().ToggleGeneratorButton())
	_, err := mw.Editor().Generator().Generate(t.Context())
	require.NoError(t, err)
	assert.True(t, mw.Editor().IsDirty())

	test.Tap(lockBtn)
	assert.True(t, mw.IsLocked())
	assert.False(t, mw.Editor().IsOpen(), "vault lock must dismiss active editor")
	assert.False(t, mw.EditorVisible(), "vault lock must hide editor pane")
	assert.Empty(t, mw.Editor().PathEntry().Text, "vault lock must wipe editor path")
	assert.Empty(t, mw.Editor().PasswordEntry().Text, "vault lock must wipe editor password")
	assert.Empty(t, mw.Editor().NotesEntry().Text, "vault lock must wipe editor notes")
	assert.Empty(t, mw.Editor().Generator().PreviewText(), "vault lock must wipe generator preview")

	// Also verify idle auto-lock wipes active dirty editor under -race.
	test.Tap(mw.UnlockButton())
	test.Tap(newBtn)
	mw.Editor().PasswordEntry().SetText("idle-lock-wiped-pw")
	assert.True(t, mw.Editor().IsDirty())

	mw.AutoLock().SetIdleTimeout(25 * time.Millisecond)
	require.Eventually(t, func() bool {
		return mw.IsLocked() && mw.IsLockedUI()
	}, 2*time.Second, 10*time.Millisecond, "idle auto-lock must dismiss and wipe active editor")
	assert.False(t, mw.Editor().IsOpen())
	assert.Empty(t, mw.Editor().PasswordEntry().Text)
}

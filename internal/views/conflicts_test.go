package views

import (
	"errors"
	"testing"

	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestComputeSideBySideDiffSanitizationAndMarkers(t *testing.T) {
	local := "pw-local\u202e\x1b[31m\nshared-line\nonly-local\x07\n"
	remote := "pw-remote\u2066\nshared-line\nonly-remote\x00\n"

	left, right := ComputeSideBySideDiff(local, remote)

	assert.Contains(t, left, "- pw-local[31m")
	assert.Contains(t, left, "  shared-line")
	assert.Contains(t, left, "- only-local")
	assert.Contains(t, right, "+ pw-remote")
	assert.Contains(t, right, "  shared-line")
	assert.Contains(t, right, "+ only-remote")

	for _, rendered := range []string{left, right} {
		assert.NotContains(t, rendered, "\u202e")
		assert.NotContains(t, rendered, "\u2066")
		assert.NotContains(t, rendered, "\x1b")
		assert.NotContains(t, rendered, "\x07")
		assert.NotContains(t, rendered, "\x00")
	}
}

func TestConflictViewSanitizationSafeContentAndReadOnly(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	roMount := "corp\u202e"
	basePath := roMount + "/prod\u202edb\x1b[31m"
	conflictPath := basePath + ".conflict-abcdef1"

	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: roMount, Path: "/corp", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
	}
	store.policies[roMount] = controller.EffectivePolicy{
		ReadOnly:    true,
		SafeContent: true,
	}
	store.secrets[basePath] = &controller.SecretView{
		Path:     basePath,
		Mount:    roMount,
		Password: "LocalPass\u202e",
		Raw:      []byte("LocalPass\u202e\nuser: alice\n"),
	}
	store.secrets[conflictPath] = &controller.SecretView{
		Path:     conflictPath,
		Mount:    roMount,
		Password: "RemotePass\x1b[31m",
		Raw:      []byte("RemotePass\x1b[31m\nuser: alice\n"),
	}
	store.conflicts = []controller.ConflictInfo{
		{
			BasePath:     basePath,
			ConflictPath: conflictPath,
			Mount:        roMount,
			ShortSHA:     "abcdef1\u202e",
		},
	}

	syncCtrl := controller.NewSyncController(store, nil)
	cv := NewConflictView(store, syncCtrl, nil, win)
	defer cv.Wipe()

	require.NoError(t, cv.Refresh(t.Context()))
	assert.Equal(t, 1, cv.ConflictCount())

	// 1. Paths strip Bidi/C0/C1 controls.
	assert.Equal(t, "corp/proddb[31m", cv.BasePathText())
	assert.NotContains(t, cv.BasePathText(), "\u202e")
	assert.NotContains(t, cv.BasePathText(), "\x1b")
	assert.NotContains(t, cv.ConflictPathText(), "\u202e")

	// 2. show.safecontent masks both diff panes until explicit Reveal Diff tap.
	assert.Equal(t, maskedConflictNotice, cv.LocalDiffText())
	assert.Equal(t, maskedConflictNotice, cv.RemoteDiffText())
	assert.True(t, cv.RevealButton().Visible())

	test.Tap(cv.RevealButton())
	assert.Contains(t, cv.LocalDiffText(), "- LocalPass")
	assert.Contains(t, cv.RemoteDiffText(), "+ RemotePass[31m")
	assert.NotContains(t, cv.LocalDiffText(), "\u202e")
	assert.NotContains(t, cv.RemoteDiffText(), "\x1b")

	// 3. core.readonly hard-disables all resolution controls & refuses direct resolve calls.
	assert.True(t, cv.IsReadOnly())
	assert.NotEmpty(t, cv.ReadOnlyBannerText())
	assert.True(t, cv.KeepLocalButton().Disabled())
	assert.True(t, cv.KeepRemoteButton().Disabled())
	assert.True(t, cv.MergeEditButton().Disabled())
	assert.True(t, cv.SaveMergeButton().Disabled())

	require.ErrorIs(t, cv.ResolveKeepLocal(t.Context()), controller.ErrReadOnly)
	require.ErrorIs(t, cv.ResolveKeepRemote(t.Context()), controller.ErrReadOnly)
	require.ErrorIs(t, cv.ResolveMerge(t.Context(), "attempted\n"), controller.ErrReadOnly)

	resolveCalls, _ := store.ResolveCounts()
	setCalls, _, _ := store.MutationCounts()
	assert.Equal(t, 0, resolveCalls)
	assert.Equal(t, 0, setCalls)

	// 4. Wipe immediately clears all rendered conflict labels & buffers.
	cv.Wipe()
	assert.Equal(t, 0, cv.ConflictCount())
	assert.Empty(t, cv.BasePathText())
	assert.Empty(t, cv.LocalDiffText())
	assert.Empty(t, cv.RemoteDiffText())
}

func TestConflictViewKeepLocalKeepRemoteAndFailClosedConfirm(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	store.secrets["work/a"] = &controller.SecretView{
		Path: "work/a",
		Raw:  []byte("local-a\nuser: alice\n"),
	}
	store.secrets["work/a.conflict-1111111"] = &controller.SecretView{
		Path: "work/a.conflict-1111111",
		Raw:  []byte("remote-a\nuser: alice\n"),
	}
	store.secrets["work/b"] = &controller.SecretView{
		Path: "work/b",
		Raw:  []byte("local-b\nuser: bob\n"),
	}
	store.secrets["work/b.conflict-2222222"] = &controller.SecretView{
		Path: "work/b.conflict-2222222",
		Raw:  []byte("remote-b\nuser: bob\n"),
	}
	store.conflicts = []controller.ConflictInfo{
		{BasePath: "work/a", ConflictPath: "work/a.conflict-1111111", ShortSHA: "1111111"},
		{BasePath: "work/b", ConflictPath: "work/b.conflict-2222222", ShortSHA: "2222222"},
	}

	syncCtrl := controller.NewSyncController(store, nil)
	cv := NewConflictView(store, syncCtrl, nil, win)
	defer cv.Wipe()

	var resolvedPaths []string
	cv.OnResolved = func(basePath string) {
		resolvedPaths = append(resolvedPaths, basePath)
	}

	require.NoError(t, cv.Refresh(t.Context()))
	require.Equal(t, 2, cv.ConflictCount())
	assert.Equal(t, "work/a", cv.BasePathText())

	// 1. Tapping Keep Local opens fail-closed ConfirmModal; canceling leaves conflict intact.
	test.Tap(cv.KeepLocalButton())
	confirmDlg := cv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.CancelButton())
	assert.Nil(t, cv.ActiveConfirmModal())
	assert.Equal(t, 2, cv.ConflictCount())
	calls, _ := store.ResolveCounts()
	assert.Equal(t, 0, calls)

	// 2. Confirming Keep Local resolves work/a and preserves local bytes.
	test.Tap(cv.KeepLocalButton())
	confirmDlg = cv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())

	assert.Equal(t, 1, cv.ConflictCount())
	assert.Equal(t, []string{"work/a"}, resolvedPaths)
	assert.False(t, store.Exists(t.Context(), "work/a.conflict-1111111"))
	rawA, err := store.RawGet(t.Context(), "work/a")
	require.NoError(t, err)
	assert.Equal(t, "local-a\nuser: alice\n", string(rawA))

	// 3. Confirming Keep Remote on remaining work/b replaces local with remote bytes.
	assert.Equal(t, "work/b", cv.BasePathText())
	test.Tap(cv.KeepRemoteButton())
	confirmDlg = cv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())

	assert.Equal(t, 0, cv.ConflictCount())
	assert.Equal(t, []string{"work/a", "work/b"}, resolvedPaths)
	assert.False(t, store.Exists(t.Context(), "work/b.conflict-2222222"))
	rawB, err := store.RawGet(t.Context(), "work/b")
	require.NoError(t, err)
	assert.Equal(t, "remote-b\nuser: bob\n", string(rawB))
}

func TestConflictViewMergeEditSafeContentBinaryAndRollbackSafety(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	store := newViewMockStore()
	store.policies[""] = controller.EffectivePolicy{SafeContent: true}
	store.secrets["app/cfg"] = &controller.SecretView{
		Path: "app/cfg",
		Raw:  []byte("pw-local\nkey_a: 1\n"),
	}
	store.secrets["app/cfg.conflict-3333333"] = &controller.SecretView{
		Path: "app/cfg.conflict-3333333",
		Raw:  []byte("pw-remote\nkey_b: 2\n"),
	}
	store.secrets["app/bin"] = &controller.SecretView{
		Path: "app/bin",
		Raw:  []byte{0x00, 0xFF, 0x01, 0x02},
	}
	store.secrets["app/bin.conflict-4444444"] = &controller.SecretView{
		Path: "app/bin.conflict-4444444",
		Raw:  []byte{0x00, 0xFE, 0x03, 0x04},
	}
	store.conflicts = []controller.ConflictInfo{
		{BasePath: "app/cfg", ConflictPath: "app/cfg.conflict-3333333", ShortSHA: "3333333"},
		{BasePath: "app/bin", ConflictPath: "app/bin.conflict-4444444", ShortSHA: "4444444"},
	}

	syncCtrl := controller.NewSyncController(store, nil)
	cv := NewConflictView(store, syncCtrl, nil, win)
	defer cv.Wipe()

	require.NoError(t, cv.Refresh(t.Context()))

	// 1. Under show.safecontent, Merge & Edit is refused until diff is revealed.
	err := cv.OpenMergeEditor()
	require.Error(t, err)
	assert.False(t, cv.MergeVisible())

	// Reveal, then open Merge & Edit.
	test.Tap(cv.RevealButton())
	test.Tap(cv.MergeEditButton())
	assert.True(t, cv.MergeVisible())
	assert.Contains(t, cv.MergeEntry().Text, mergeMarkerStart)
	assert.Contains(t, cv.MergeEntry().Text, "pw-local")
	assert.Contains(t, cv.MergeEntry().Text, "pw-remote")

	// 2. Saving with unresolved conflict markers is refused without mutating store.
	err = cv.ResolveMerge(t.Context(), cv.MergeEntry().Text)
	require.Error(t, err)
	assert.Contains(t, cv.ErrorText(), "conflict markers")
	assert.True(t, store.Exists(t.Context(), "app/cfg.conflict-3333333"))

	// 3. If store.Set fails during ResolveMerge, the conflict file MUST NOT be deleted.
	store.setErr = errors.New("simulated write error")
	err = cv.ResolveMerge(t.Context(), "pw-merged\nkey_a: 1\nkey_b: 2\n")
	require.Error(t, err)
	assert.True(t, store.Exists(t.Context(), "app/cfg.conflict-3333333"), "failed Set must never delete conflict copy")
	store.setErr = nil

	// 4. Clean merge edit -> Save Merged & Resolve -> Confirm writes merged secret, deletes conflict, wipes entry.
	cv.MergeEntry().SetText("pw-merged\nkey_a: 1\nkey_b: 2")
	test.Tap(cv.SaveMergeButton())
	confirmDlg := cv.ActiveConfirmModal()
	require.NotNil(t, confirmDlg)
	test.Tap(confirmDlg.ConfirmButton())

	assert.False(t, store.Exists(t.Context(), "app/cfg.conflict-3333333"))
	mergedRaw, err := store.RawGet(t.Context(), "app/cfg")
	require.NoError(t, err)
	assert.Equal(t, "pw-merged\nkey_a: 1\nkey_b: 2\n", string(mergedRaw))
	assert.Empty(t, cv.MergeEntry().Text, "merge entry must be wiped after resolve")
	assert.False(t, cv.MergeVisible())

	// 5. Remaining binary conflict disables Merge & Edit and refuses ResolveMerge.
	require.Equal(t, 1, cv.ConflictCount())
	assert.Equal(t, "app/bin", cv.BasePathText())
	test.Tap(cv.RevealButton())
	assert.Contains(t, cv.LocalDiffText(), "binary secret")
	assert.True(t, cv.MergeEditButton().Disabled(), "binary conflicts must disable text merge")
	require.Error(t, cv.ResolveMerge(t.Context(), "text"))

	// Wipe dismisses active confirm modal fail-closed.
	test.Tap(cv.KeepLocalButton())
	require.NotNil(t, cv.ActiveConfirmModal())
	cv.Wipe()
	assert.Nil(t, cv.ActiveConfirmModal())
	assert.True(t, store.Exists(t.Context(), "app/bin.conflict-4444444"), "Wipe must dismiss confirm modal fail-closed")
}

func TestMainWindowConflictsButtonAndLockWipe(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	store.secrets["work/api"] = &controller.SecretView{
		Path: "work/api",
		Raw:  []byte("local-pw\n"),
	}
	store.secrets["work/api.conflict-abcdef0"] = &controller.SecretView{
		Path: "work/api.conflict-abcdef0",
		Raw:  []byte("remote-pw\n"),
	}
	store.conflicts = []controller.ConflictInfo{
		{BasePath: "work/api", ConflictPath: "work/api.conflict-abcdef0", ShortSHA: "abcdef0"},
	}

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      store,
		ClipWriter: clipWriter,
		Title:      "gopass",
	})
	defer mw.Close()

	dismissCalled := 0
	mw.OnLockDismissModals = func() {
		dismissCalled++
	}

	assert.False(t, mw.ConflictsButton().Visible())

	require.NoError(t, mw.Sync().SyncAll(t.Context()))
	assert.True(t, mw.ConflictsButton().Visible())
	assert.Equal(t, "Conflicts (1)", mw.ConflictsButton().Text)

	test.Tap(mw.ConflictsButton())
	assert.True(t, mw.ConflictsVisible())
	assert.Equal(t, "work/api", mw.Conflicts().BasePathText())

	// Locking vault wipes ConflictView, hides Conflicts button, and invokes modal dismiss hook.
	mw.LockNow(controller.LockReasonManual)
	assert.Equal(t, 1, dismissCalled)
	assert.False(t, mw.ConflictsVisible())
	assert.False(t, mw.ConflictsButton().Visible())
	assert.Empty(t, mw.Conflicts().BasePathText())
	assert.Empty(t, mw.Conflicts().LocalDiffText())
}

func TestMainWindowRecipientPinMismatchModalFailClosedOnLock(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}
	store.syncErr = &controller.RecipientPinMismatchError{
		Mount: "work\u202e",
		Statuses: []controller.RecipientPinStatus{
			{
				Mount:       "work\u202e",
				RelPath:     ".age-recipients",
				Backend:     "age",
				ExpectedPin: "sha256:old",
				ActualPin:   "sha256:new",
				Added:       []string{"age1attacker\u202e"},
				NeedsAck:    true,
			},
		},
	}

	mw := NewMainWindow(MainWindowConfig{
		App:        app,
		Store:      store,
		ClipWriter: clipWriter,
		Title:      "gopass",
	})
	defer mw.Close()

	err := mw.Sync().SyncAll(t.Context())
	require.ErrorIs(t, err, controller.ErrRecipientPinMismatch)
	require.NotNil(t, mw.Window().Canvas().Overlays().Top(), "pin mismatch must present explicit TOFU modal")

	// Locking vault must dismiss TOFU modal fail-closed without calling AckRecipients.
	mw.LockNow(controller.LockReasonManual)
	assert.Nil(t, mw.Window().Canvas().Overlays().Top(), "lock must dismiss open TOFU modal")

	store.mu.RLock()
	ackCalls := store.ackCalls
	store.mu.RUnlock()
	assert.Equal(t, 0, ackCalls, "dismissed TOFU modal must never call AckRecipients")
}

package views

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestSelectableTextPartialSelectionAndConcealedCopy(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	var copied []string
	activityCalls := 0

	st := NewSelectableText(
		func(selected string) {
			copied = append(copied, selected)
		},
		func() {
			activityCalls++
		},
	)
	win.SetContent(st)
	win.Resize(fyne.NewSize(500, 300))

	const sample = "Recovery: ABCD-1234\nPIN: 9876"
	st.SetContent(sample)
	win.Canvas().Focus(st)

	// Move cursor to column 10 ("ABCD-1234") and select 9 runes with Shift+Right.
	for range 10 {
		st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyRight})
	}

	st.KeyDown(&fyne.KeyEvent{Name: desktop.KeyShiftLeft})
	for range 9 {
		st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyRight})
	}
	st.KeyUp(&fyne.KeyEvent{Name: desktop.KeyShiftLeft})

	assert.Equal(t, "ABCD-1234", st.SelectedText())

	// Ctrl+C / Cmd+C routes through onCopy and NEVER writes to Fyne's clipboard.
	st.TypedShortcut(&fyne.ShortcutCopy{Clipboard: app.Clipboard()})
	require.Equal(t, []string{"ABCD-1234"}, copied)
	assert.Empty(t, app.Clipboard().Content(), "Fyne clipboard must never receive secret notes")
	assert.Positive(t, activityCalls)

	// Ctrl+A selects all and Ctrl+C copies the full notes via onCopy.
	st.TypedShortcut(&fyne.ShortcutSelectAll{})
	assert.Equal(t, sample, st.SelectedText())
	st.TypedShortcut(&fyne.ShortcutCopy{Clipboard: app.Clipboard()})
	require.Equal(t, []string{"ABCD-1234", sample}, copied)
	assert.Empty(t, app.Clipboard().Content())
}

func TestSelectableTextReadOnlyBlocksAllMutations(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	var copied []string
	st := NewSelectableText(func(selected string) {
		copied = append(copied, selected)
	}, nil)
	win.SetContent(st)
	win.Resize(fyne.NewSize(500, 300))

	const original = "Line one\nLine two"
	st.SetContent(original)
	win.Canvas().Focus(st)

	assert.False(t, st.AcceptsTab())

	// Select all before attempting destructive keys/shortcuts.
	st.SelectAll()
	require.Equal(t, original, st.SelectedText())

	st.TypedRune('Z')
	st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyBackspace})
	st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyDelete})
	st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
	st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyEnter})
	st.TypedKey(&fyne.KeyEvent{Name: fyne.KeyTab})

	// Put external text in Fyne's clipboard and verify Paste cannot inject it,
	// and Cut cannot overwrite it or mutate the widget.
	app.Clipboard().SetContent("EXTERNAL_CLIP")
	st.TypedShortcut(&fyne.ShortcutPaste{Clipboard: app.Clipboard()})
	st.TypedShortcut(&fyne.ShortcutCut{Clipboard: app.Clipboard()})
	st.TypedShortcut(&fyne.ShortcutUndo{})
	st.TypedShortcut(&fyne.ShortcutRedo{})
	st.TypedShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyBackspace, Modifier: fyne.KeyModifierShortcutDefault})
	st.TypedShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyDelete, Modifier: fyne.KeyModifierShortcutDefault})

	st.Append("appended")
	st.Undo()
	st.Redo()

	assert.Equal(t, original, st.Text, "read-only notes widget must never be mutated")
	assert.Equal(t, "EXTERNAL_CLIP", app.Clipboard().Content(), "Cut must not overwrite Fyne clipboard")
	assert.Empty(t, copied, "Cut must not trigger copy callback")
}

func TestSelectableTextContextMenuAndClear(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	var copied []string
	st := NewSelectableText(func(selected string) {
		copied = append(copied, selected)
	}, nil)
	win.SetContent(st)
	win.Resize(fyne.NewSize(500, 300))

	st.SetContent("token=xyz-789")

	// Right-click with no selection shows only Copy (disabled) and Select All.
	st.TappedSecondary(&fyne.PointEvent{Position: fyne.NewPos(10, 10)})
	pop := st.PopUpMenu()
	menu := st.ContextMenu()
	require.NotNil(t, pop)
	require.NotNil(t, menu)
	require.Len(t, menu.Items, 2)
	assert.Equal(t, "Copy", menu.Items[0].Label)
	assert.True(t, menu.Items[0].Disabled, "Copy item must be disabled when nothing is selected")
	assert.Equal(t, "Select All", menu.Items[1].Label)
	assert.False(t, menu.Items[1].Disabled)

	// Tap Select All directly on the rendered popup menu item.
	selectAllItem, ok := pop.Items[1].(fyne.Tappable)
	require.True(t, ok)
	test.Tap(selectAllItem)
	assert.Equal(t, "token=xyz-789", st.SelectedText())

	// Right-click with selection enables Copy and routes exclusively through onCopy.
	st.TappedSecondary(&fyne.PointEvent{Position: fyne.NewPos(10, 10)})
	pop = st.PopUpMenu()
	menu = st.ContextMenu()
	require.NotNil(t, pop)
	require.NotNil(t, menu)
	require.Len(t, menu.Items, 2)
	assert.False(t, menu.Items[0].Disabled, "Copy item must be enabled when text is selected")

	copyItem, ok := pop.Items[0].(fyne.Tappable)
	require.True(t, ok)
	test.Tap(copyItem)

	assert.Equal(t, []string{"token=xyz-789"}, copied)
	assert.Empty(t, app.Clipboard().Content(), "Context menu Copy must never use Fyne clipboard")

	// Clear wipes text, resets selection, and dismisses any open popup menu.
	st.TappedSecondary(&fyne.PointEvent{Position: fyne.NewPos(10, 10)})
	require.NotNil(t, st.PopUpMenu())
	st.Clear()
	assert.Empty(t, st.Text)
	assert.Empty(t, st.SelectedText())
	assert.Nil(t, st.PopUpMenu())
	assert.Nil(t, st.ContextMenu())
}

func TestDetailViewSelectableNotesCopyAndLockForwarding(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	clipWriter := &viewMockClipboard{}

	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
	}
	store.secrets["ops/server"] = &controller.SecretView{
		Path:     "ops/server",
		Password: "pw-1",
		Body:     "Host: 10.0.0.5\nRecovery: REC-9988\nPort: 2222",
	}
	store.secrets["ops/other"] = &controller.SecretView{
		Path:     "ops/other",
		Password: "pw-2",
		Body:     "Second secret notes",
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
	require.NoError(t, mw.Detail().SelectSecret(t.Context(), "ops/server", ""))

	notes := mw.Detail().NotesWidget()
	require.NotNil(t, notes)
	assert.False(t, mw.Detail().CopyNotesButton().Disabled())

	// 1. Copy button with no selection copies full notes via ClipboardWriter.
	test.Tap(mw.Detail().CopyNotesButton())
	snap := clipWriter.Snapshot()
	assert.Equal(t, 1, snap.copies)
	assert.Equal(t, "ops/server", snap.name)
	assert.Equal(t, "Host: 10.0.0.5\nRecovery: REC-9988\nPort: 2222", snap.content)
	assert.Empty(t, app.Clipboard().Content())

	// 2. Select only "10.0.0.5" on the first line and copy via Ctrl+C.
	mw.Window().Canvas().Focus(notes)
	for range 6 {
		notes.TypedKey(&fyne.KeyEvent{Name: fyne.KeyRight})
	}
	notes.KeyDown(&fyne.KeyEvent{Name: desktop.KeyShiftLeft})
	for range 8 {
		notes.TypedKey(&fyne.KeyEvent{Name: fyne.KeyRight})
	}
	notes.KeyUp(&fyne.KeyEvent{Name: desktop.KeyShiftLeft})
	require.Equal(t, "10.0.0.5", notes.SelectedText())

	notes.TypedShortcut(&fyne.ShortcutCopy{Clipboard: app.Clipboard()})
	snap = clipWriter.Snapshot()
	assert.Equal(t, 2, snap.copies)
	assert.Equal(t, "10.0.0.5", snap.content)
	assert.Empty(t, app.Clipboard().Content())

	// 3. Copy button with active selection copies only the selected substring.
	test.Tap(mw.Detail().CopyNotesButton())
	snap = clipWriter.Snapshot()
	assert.Equal(t, 3, snap.copies)
	assert.Equal(t, "10.0.0.5", snap.content)
	assert.Empty(t, app.Clipboard().Content())

	// 4. Switching secrets via RenderLoaded clears any stale selection.
	mw.Detail().RenderLoaded(store.secrets["ops/other"], controller.EffectivePolicy{ClipTimeoutSec: 30}, nil, nil)
	assert.Equal(t, "Second secret notes", mw.Detail().NotesText())
	assert.Empty(t, notes.SelectedText(), "switching secrets must clear prior notes selection")

	// 5. While notes widget is focused, Ctrl+K forwards to canvas and focuses search.
	mw.Window().Canvas().Focus(notes)
	notes.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyK,
		Modifier: fyne.KeyModifierShortcutDefault,
	})
	assert.Equal(t, mw.Tree().SearchEntry(), mw.Window().Canvas().Focused())

	// 6. While notes widget is focused, Ctrl+L forwards to canvas, locks vault, and wipes notes.
	mw.Window().Canvas().Focus(notes)
	notes.SelectAll()
	require.Equal(t, "Second secret notes", notes.SelectedText())

	notes.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyL,
		Modifier: fyne.KeyModifierShortcutDefault,
	})
	assert.True(t, mw.IsLocked(), "Ctrl+L while notes focused must lock vault")
	assert.Empty(t, mw.Detail().NotesText())
	assert.Empty(t, notes.SelectedText())
	assert.True(t, mw.Detail().CopyNotesButton().Disabled())
	assert.GreaterOrEqual(t, clipWriter.Snapshot().clears, 1)
}

func TestEstimateSelectableRows(t *testing.T) {
	t.Parallel()

	assert.Equal(t, minSelectableRows, estimateSelectableRows(""))
	assert.Equal(t, minSelectableRows, estimateSelectableRows("short"))
	assert.Equal(t, 5, estimateSelectableRows("a\nb\nc\nd"))
	assert.Equal(t, maxSelectableRows, estimateSelectableRows(strings.Repeat("line\n", 40)))
	// Verify long unwrapped line accounts for word wrapping.
	assert.Greater(t, estimateSelectableRows(strings.Repeat("x", notesWrapColumns*3)), 3)
}

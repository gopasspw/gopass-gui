package views

import (
	"strings"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"
)

const (
	minSelectableRows = 2
	maxSelectableRows = 14
	notesWrapColumns  = 64
)

// SelectableText is a strictly read-only multi-line text widget that supports
// full desktop text selection (mouse drag, double/triple click, Shift+Arrow,
// word navigation, Ctrl+A/Cmd+A) while routing every copy action (Ctrl+C/Cmd+C
// and right-click context menu) exclusively through a caller-provided concealed
// clipboard callback instead of Fyne's built-in clipboard.
type SelectableText struct {
	widget.Entry

	onCopy     func(selected string)
	onActivity func()
	onShortcut func(fyne.Shortcut) bool
	popUp      *widget.PopUpMenu
	popUpMenu  *fyne.Menu
}

// NewSelectableText constructs a read-only selectable multi-line text widget.
// onCopy receives the selected substring whenever the user copies text and MUST
// route through controller.ClipboardController (never Fyne's Clipboard).
func NewSelectableText(onCopy func(selected string), onActivity func()) *SelectableText {
	s := &SelectableText{
		onCopy:     onCopy,
		onActivity: onActivity,
	}
	s.MultiLine = true
	s.Wrapping = fyne.TextWrapWord
	s.ExtendBaseWidget(s)
	s.SetMinRowsVisible(minSelectableRows)

	return s
}

// SetOnShortcut registers a handler for unhandled window-level custom shortcuts
// (such as Ctrl+K or Ctrl+L) while the widget has focus. Returning true marks
// the shortcut as handled; returning false falls back to the canvas.
func (s *SelectableText) SetOnShortcut(fn func(fyne.Shortcut) bool) {
	s.onShortcut = fn
}

// SetContent replaces the displayed text, clears any prior selection or popup
// menu, and adjusts the visible row height to fit the content cleanly.
func (s *SelectableText) SetContent(text string) {
	s.dismissPopUp()
	// Reset cursor and selection before applying new content so a selection in
	// a previously viewed secret never carries over to the next secret.
	s.CursorRow = 0
	s.CursorColumn = 0
	if s.Text != "" {
		s.SetText("")
	}

	s.SetMinRowsVisible(estimateSelectableRows(text))
	s.SetText(text)
}

// Clear wipes the widget text buffer, resets cursor/selection state, and
// dismisses any open context menu popup.
func (s *SelectableText) Clear() {
	s.dismissPopUp()
	s.CursorRow = 0
	s.CursorColumn = 0
	s.SetText("")
	s.SetMinRowsVisible(minSelectableRows)
}

// SelectAll selects the entire text content of the widget.
func (s *SelectableText) SelectAll() {
	if s.Text == "" {
		return
	}

	s.touchActivity()
	s.Entry.TypedShortcut(&fyne.ShortcutSelectAll{})
}

// CopySelection copies the currently selected text via onCopy and reports
// whether a non-empty selection was copied. It never writes to Fyne's clipboard.
func (s *SelectableText) CopySelection() bool {
	selected := s.SelectedText()
	if selected == "" {
		return false
	}

	s.touchActivity()
	if s.onCopy != nil {
		s.onCopy(selected)
	}

	return true
}

// AcceptsTab returns false so Tab navigates focus out of the read-only widget.
func (s *SelectableText) AcceptsTab() bool {
	return false
}

// TypedRune is a no-op to enforce strictly read-only behavior.
func (s *SelectableText) TypedRune(rune) {}

// Append is a no-op to enforce strictly read-only behavior.
func (s *SelectableText) Append(string) {}

// Undo is a no-op to enforce strictly read-only behavior.
func (s *SelectableText) Undo() {}

// Redo is a no-op to enforce strictly read-only behavior.
func (s *SelectableText) Redo() {}

// TypedKey forwards only read-only cursor navigation and Shift-selection keys,
// ignoring all mutating keys (Backspace, Delete, Enter, Tab, etc.).
func (s *SelectableText) TypedKey(key *fyne.KeyEvent) {
	if key == nil {
		return
	}

	if isSelectableNavKey(key.Name) {
		s.touchActivity()
		s.Entry.TypedKey(key)
	}
}

func isSelectableNavKey(name fyne.KeyName) bool {
	return name == fyne.KeyUp ||
		name == fyne.KeyDown ||
		name == fyne.KeyLeft ||
		name == fyne.KeyRight ||
		name == fyne.KeyHome ||
		name == fyne.KeyEnd ||
		name == fyne.KeyPageUp ||
		name == fyne.KeyPageDown
}

// TypedShortcut handles Copy (routed exclusively through onCopy), SelectAll,
// and read-only word navigation while blocking mutating shortcuts (Cut, Paste,
// Undo, Redo, word deletion) and forwarding app-level shortcuts to the canvas.
func (s *SelectableText) TypedShortcut(shortcut fyne.Shortcut) {
	switch sc := shortcut.(type) {
	case *fyne.ShortcutCopy:
		s.CopySelection()
	case *fyne.ShortcutSelectAll:
		s.SelectAll()
	case *fyne.ShortcutCut, *fyne.ShortcutPaste, *fyne.ShortcutUndo, *fyne.ShortcutRedo:
		// Read-only: block mutating shortcuts and never touch Fyne's clipboard.
		return
	case *desktop.CustomShortcut:
		if sc.KeyName == fyne.KeyLeft || sc.KeyName == fyne.KeyRight {
			s.touchActivity()
			s.Entry.TypedShortcut(shortcut)

			return
		}

		if sc.KeyName == fyne.KeyBackspace || sc.KeyName == fyne.KeyDelete {
			// Read-only: block word-deletion shortcuts.
			return
		}

		s.forwardShortcutToCanvas(shortcut)
	default:
		// Ignore unknown shortcuts.
	}
}

// MouseDown records user activity and delegates pointer placement / selection.
func (s *SelectableText) MouseDown(m *desktop.MouseEvent) {
	s.touchActivity()
	s.Entry.MouseDown(m)
}

// DoubleTapped records user activity and delegates word selection.
func (s *SelectableText) DoubleTapped(pe *fyne.PointEvent) {
	s.touchActivity()
	s.Entry.DoubleTapped(pe)
}

// TappedSecondary opens a read-only context menu with only Copy (via onCopy)
// and Select All, never exposing Cut/Paste or writing to Fyne's clipboard.
func (s *SelectableText) TappedSecondary(pe *fyne.PointEvent) {
	if s.Text == "" {
		return
	}

	s.touchActivity()

	app := fyne.CurrentApp()
	if app == nil {
		return
	}

	driver := app.Driver()
	if driver == nil {
		return
	}

	c := driver.CanvasForObject(s)
	if c == nil {
		return
	}

	c.Focus(s)
	s.dismissPopUp()

	copyItem := fyne.NewMenuItem("Copy", func() {
		s.CopySelection()
	})
	copyItem.Disabled = s.SelectedText() == ""

	selectAllItem := fyne.NewMenuItem("Select All", func() {
		s.SelectAll()
	})

	menu := fyne.NewMenu("", copyItem, selectAllItem)
	entryPos := driver.AbsolutePositionForObject(s)
	popUpPos := entryPos
	if pe != nil {
		popUpPos = entryPos.Add(pe.Position)
	}

	s.popUpMenu = menu
	s.popUp = widget.NewPopUpMenu(menu, c)
	s.popUp.ShowAtPosition(popUpPos)
}

// Hide dismisses any open context menu before hiding the widget.
func (s *SelectableText) Hide() {
	s.dismissPopUp()
	s.Entry.Hide()
}

// PopUpMenu returns the currently open context menu popup, if any (for testing).
func (s *SelectableText) PopUpMenu() *widget.PopUpMenu {
	return s.popUp
}

// ContextMenu returns the menu model backing the open context menu, if any (for testing).
func (s *SelectableText) ContextMenu() *fyne.Menu {
	return s.popUpMenu
}

func (s *SelectableText) dismissPopUp() {
	if s.popUp != nil {
		s.popUp.Hide()
		s.popUp = nil
	}

	s.popUpMenu = nil
}

func (s *SelectableText) touchActivity() {
	if s.onActivity != nil {
		s.onActivity()
	}
}

func (s *SelectableText) forwardShortcutToCanvas(shortcut fyne.Shortcut) {
	if s.onShortcut != nil && s.onShortcut(shortcut) {
		return
	}

	app := fyne.CurrentApp()
	if app == nil {
		return
	}

	driver := app.Driver()
	if driver == nil {
		return
	}

	if c := driver.CanvasForObject(s); c != nil {
		if sc, ok := c.(fyne.Shortcutable); ok {
			sc.TypedShortcut(shortcut)
		}
	}
}

func estimateSelectableRows(text string) int {
	if text == "" {
		return minSelectableRows
	}

	rows := 0
	for line := range strings.SplitSeq(text, "\n") {
		runeCount := utf8.RuneCountInString(line)
		if runeCount == 0 {
			rows++

			continue
		}

		rows += (runeCount + notesWrapColumns - 1) / notesWrapColumns
	}

	// Add one row of slack for multi-line spacing/borders so short notes render
	// without an unnecessary inner scrollbar.
	rows++

	return min(max(rows, minSelectableRows), maxSelectableRows)
}

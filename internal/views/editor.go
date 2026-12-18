package views

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const editorOpTimeout = 10 * time.Second

// EditorMode selects between the structured secret form and raw YAML editing.
type EditorMode int

const (
	// EditorModeStructured edits password, KV pairs, and notes as discrete fields.
	EditorModeStructured EditorMode = iota
	// EditorModeRawYAML edits the raw decrypted secret payload directly.
	EditorModeRawYAML
)

type editorKVRow struct {
	keyEntry  *widget.Entry
	valEntry  *widget.Entry
	removeBtn *widget.Button
	container *fyne.Container
}

// SecretEditor implements the secret create/edit view with structured form mode,
// raw YAML mode toggle, inline PasswordGeneratorView, unsaved-changes dirty
// guard, monotonic core.readonly lock-out, and immediate buffer wiping on cancel
// or vault lock.
type SecretEditor struct {
	store    controller.StoreClient
	vault    *controller.VaultController
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnSaved              func(path string)
	OnCancel             func()
	OnStatus             func(msg string)
	ConfirmDiscardFunc   func(onResult func(discard bool))
	ConfirmOverwriteFunc func(path string, onResult func(overwrite bool))

	root           *fyne.Container
	headingLabel   *widget.Label
	roBanner       *widget.Label
	errorLabel     *widget.Label
	toggleModeBtn  *widget.Button
	saveBtn        *widget.Button
	cancelBtn      *widget.Button
	pathEntry      *widget.Entry
	pathErrorLabel *widget.Label

	structuredBox *fyne.Container
	passwordEntry *widget.Entry
	showPwBtn     *widget.Button
	togglePwGen   *widget.Button
	pwGen         *PasswordGeneratorView
	pwGenBox      *fyne.Container
	kvBox         *fyne.Container
	addKVBtn      *widget.Button
	notesEntry    *widget.Entry

	rawBox   *fyne.Container
	rawEntry *widget.Entry

	kvRows []*editorKVRow

	mode                EditorMode
	open                bool
	isEdit              bool
	dirty               bool
	useYAML             bool
	updating            bool
	policy              controller.EffectivePolicy
	mount               string
	activeDialog        dialog.Dialog
	pendingOverwriteRaw []byte
}

// NewSecretEditor creates a SecretEditor bound to store, vault, autoLock, and window.
func NewSecretEditor(
	store controller.StoreClient,
	vault *controller.VaultController,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *SecretEditor {
	e := &SecretEditor{
		store:    store,
		vault:    vault,
		autoLock: autoLock,
		window:   window,
		mode:     EditorModeStructured,
	}

	e.headingLabel = widget.NewLabelWithStyle("New Secret", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	e.toggleModeBtn = widget.NewButton("Raw YAML", func() {
		_ = e.ToggleMode()
	})
	e.cancelBtn = widget.NewButtonWithIcon("Cancel", theme.CancelIcon(), e.Cancel)
	e.saveBtn = widget.NewButtonWithIcon("Save", theme.DocumentSaveIcon(), e.handleSaveClicked)
	e.saveBtn.Importance = widget.HighImportance

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		e.headingLabel,
		container.NewHBox(e.toggleModeBtn, e.cancelBtn, e.saveBtn),
	)

	e.roBanner = widget.NewLabel("")
	e.roBanner.Wrapping = fyne.TextWrapWord
	e.roBanner.Hide()

	e.errorLabel = widget.NewLabel("")
	e.errorLabel.Wrapping = fyne.TextWrapWord
	e.errorLabel.Hide()

	e.pathEntry = widget.NewEntry()
	e.pathEntry.SetPlaceHolder("e.g. work/github.com")
	e.pathEntry.OnChanged = e.handlePathChanged

	e.pathErrorLabel = widget.NewLabel("")
	e.pathErrorLabel.Wrapping = fyne.TextWrapWord
	e.pathErrorLabel.Hide()

	pathSection := container.NewVBox(
		widget.NewLabelWithStyle("Secret Path", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		e.pathEntry,
		e.pathErrorLabel,
	)

	// Password entry with show/hide toggle + inline generator trigger.
	e.passwordEntry = widget.NewPasswordEntry()
	e.passwordEntry.SetPlaceHolder("Enter or generate password")
	e.passwordEntry.OnChanged = e.handleFieldEdited

	e.showPwBtn = widget.NewButtonWithIcon("Show", theme.VisibilityIcon(), e.handleTogglePasswordVisibility)
	e.togglePwGen = widget.NewButtonWithIcon("Generate", theme.ViewRefreshIcon(), e.handleToggleGenerator)

	e.pwGen = NewPasswordGeneratorView(store, autoLock, e.handleGeneratedPasswordInserted, func(msg string) {
		e.notifyStatus(msg)
	})
	e.pwGenBox = container.NewVBox(e.pwGen.CanvasObject())
	e.pwGenBox.Hide()

	pwSection := container.NewVBox(
		widget.NewLabelWithStyle("Password", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, nil, container.NewHBox(e.showPwBtn, e.togglePwGen), e.passwordEntry),
		e.pwGenBox,
	)

	// Structured KV pairs section.
	e.kvBox = container.NewVBox()
	e.addKVBtn = widget.NewButtonWithIcon("Add Field", theme.ContentAddIcon(), func() {
		e.AddKVRow("", "")
	})
	kvSection := container.NewVBox(
		widget.NewSeparator(),
		container.NewBorder(
			nil,
			nil,
			widget.NewLabelWithStyle("Fields (Key / Value)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
			e.addKVBtn,
		),
		e.kvBox,
	)

	// Multi-line notes section.
	e.notesEntry = widget.NewMultiLineEntry()
	e.notesEntry.SetPlaceHolder("Optional multi-line notes")
	e.notesEntry.SetMinRowsVisible(5)
	e.notesEntry.OnChanged = e.handleFieldEdited

	notesSection := container.NewVBox(
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Notes", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		e.notesEntry,
	)

	e.structuredBox = container.NewVBox(
		pwSection,
		kvSection,
		notesSection,
	)

	// Raw YAML / AKV editor mode.
	e.rawEntry = widget.NewMultiLineEntry()
	e.rawEntry.TextStyle = fyne.TextStyle{Monospace: true}
	e.rawEntry.SetPlaceHolder("Password on first line, followed by key: value pairs or --- YAML block")
	e.rawEntry.SetMinRowsVisible(14)
	e.rawEntry.OnChanged = e.handleFieldEdited

	e.rawBox = container.NewVBox(
		widget.NewLabelWithStyle("Raw Secret (AKV / YAML)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		e.rawEntry,
	)
	e.rawBox.Hide()

	body := container.NewVBox(
		e.roBanner,
		e.errorLabel,
		pathSection,
		e.structuredBox,
		e.rawBox,
	)

	e.root = container.NewPadded(container.NewBorder(header, nil, nil, nil, container.NewVScroll(body)))

	return e
}

// CanvasObject returns the root Fyne widget for layout embedding.
func (e *SecretEditor) CanvasObject() fyne.CanvasObject { return e.root }

// IsOpen reports whether the editor is currently active.
func (e *SecretEditor) IsOpen() bool { return e.open }

// IsDirty reports whether the editor has unsaved user edits.
func (e *SecretEditor) IsDirty() bool { return e.dirty }

// Mode returns the current editing mode (structured or raw YAML).
func (e *SecretEditor) Mode() EditorMode { return e.mode }

// IsReadOnly reports whether the active target mount/path policy is read-only.
func (e *SecretEditor) IsReadOnly() bool { return e.policy.ReadOnly }

// Test inspection helpers.

// PathEntry returns the secret path entry widget.
func (e *SecretEditor) PathEntry() *widget.Entry { return e.pathEntry }

// PasswordEntry returns the secret password entry widget.
func (e *SecretEditor) PasswordEntry() *widget.Entry { return e.passwordEntry }

// ShowPasswordButton returns the password visibility toggle button.
func (e *SecretEditor) ShowPasswordButton() *widget.Button { return e.showPwBtn }

// ToggleGeneratorButton returns the inline password generator toggle button.
func (e *SecretEditor) ToggleGeneratorButton() *widget.Button { return e.togglePwGen }

// Generator returns the embedded inline PasswordGeneratorView.
func (e *SecretEditor) Generator() *PasswordGeneratorView { return e.pwGen }

// GeneratorVisible reports whether the inline password generator panel is shown.
func (e *SecretEditor) GeneratorVisible() bool { return e.pwGenBox.Visible() }

// AddKVButton returns the Add Field button widget.
func (e *SecretEditor) AddKVButton() *widget.Button { return e.addKVBtn }

// KVRowCount returns the number of structured KV field rows currently in the form.
func (e *SecretEditor) KVRowCount() int { return len(e.kvRows) }

// KVRowEntries returns the key entry, value entry, and remove button for row idx.
func (e *SecretEditor) KVRowEntries(idx int) (*widget.Entry, *widget.Entry, *widget.Button) {
	if idx < 0 || idx >= len(e.kvRows) {
		return nil, nil, nil
	}

	r := e.kvRows[idx]

	return r.keyEntry, r.valEntry, r.removeBtn
}

// NotesEntry returns the multi-line notes entry widget.
func (e *SecretEditor) NotesEntry() *widget.Entry { return e.notesEntry }

// RawEntry returns the raw YAML multi-line entry widget.
func (e *SecretEditor) RawEntry() *widget.Entry { return e.rawEntry }

// ToggleModeButton returns the Structured / Raw YAML toggle button.
func (e *SecretEditor) ToggleModeButton() *widget.Button { return e.toggleModeBtn }

// SaveButton returns the Save button widget.
func (e *SecretEditor) SaveButton() *widget.Button { return e.saveBtn }

// CancelButton returns the Cancel button widget.
func (e *SecretEditor) CancelButton() *widget.Button { return e.cancelBtn }

// ErrorText returns the currently displayed validation/save error text.
func (e *SecretEditor) ErrorText() string { return e.errorLabel.Text }

// PathErrorText returns the currently displayed path validation error text.
func (e *SecretEditor) PathErrorText() string { return e.pathErrorLabel.Text }

// OpenNew initializes the editor in create mode, optionally pre-filling
// initialMount as a path prefix. If the target mount's EffectivePolicy.ReadOnly
// is true, all edit/save controls are hard-disabled and controller.ErrReadOnly
// is returned.
func (e *SecretEditor) OpenNew(ctx context.Context, initialMount string) error {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	e.Wipe()

	if e.vault != nil && e.vault.IsLocked() {
		return controller.ErrLocked
	}

	target := initialMount
	if target == "" {
		target = controller.RootMountFilter
	}

	pol, err := e.resolvePolicy(ctx, target)
	if err != nil {
		return err
	}

	e.updating = true
	e.open = true
	e.isEdit = false
	e.dirty = false
	e.useYAML = false
	e.headingLabel.SetText("New Secret")
	e.setViewModeLocked(EditorModeStructured)

	mountAlias := strings.Trim(initialMount, "/")
	if mountAlias != "" && mountAlias != controller.RootMountFilter {
		e.pathEntry.SetText(mountAlias + "/")
	} else {
		mountAlias = ""
	}
	e.updating = false

	e.applyPolicy(mountAlias, pol)
	if pol.ReadOnly {
		return fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(target))
	}

	return nil
}

// OpenEdit loads the existing secret at path into the editor. If the secret's
// mount has EffectivePolicy.ReadOnly == true, controls are hard-disabled and
// controller.ErrReadOnly is returned without loading plaintext into widgets.
func (e *SecretEditor) OpenEdit(ctx context.Context, path string) error {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	e.Wipe()

	if e.vault != nil && e.vault.IsLocked() {
		return controller.ErrLocked
	}

	pol, err := e.resolvePolicy(ctx, path)
	if err != nil {
		return err
	}

	mount := e.resolveMount(path)
	if pol.ReadOnly {
		e.updating = true
		e.open = false
		e.isEdit = true
		e.headingLabel.SetText("Edit Secret (Read-Only)")
		e.updating = false
		e.applyPolicy(mount, pol)

		return fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(path))
	}

	structured, err := e.loadStructuredSecret(ctx, path)
	if err != nil {
		return err
	}
	defer structured.Wipe()

	e.updating = true
	e.open = true
	e.isEdit = true
	e.dirty = false
	e.useYAML = structured.UseYAML
	e.headingLabel.SetText("Edit: " + sanitize.Truncated(path, 64))
	e.setViewModeLocked(EditorModeStructured)
	e.pathEntry.SetText(path)
	e.pathEntry.Disable()
	e.populateStructuredFieldsLocked(structured)
	e.updating = false

	e.applyPolicy(mount, pol)

	return nil
}

// AddKVRow appends a new structured key/value pair row to the editor.
// Ignored when EffectivePolicy.ReadOnly is true.
func (e *SecretEditor) AddKVRow(key, value string) {
	if e.policy.ReadOnly {
		return
	}

	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	wasUpdating := e.updating
	e.appendKVRowLocked(key, value, !wasUpdating)
	if !wasUpdating {
		e.dirty = true
	}
}

// ToggleMode switches between Structured Form mode and Raw YAML mode while
// round-tripping the current editor content. If raw YAML syntax is invalid when
// switching back to Structured mode, the editor stays in Raw YAML mode and
// displays a sanitized error message without losing edits.
func (e *SecretEditor) ToggleMode() error {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	if e.policy.ReadOnly {
		return controller.ErrReadOnly
	}

	e.clearError()

	if e.mode == EditorModeStructured {
		sec := e.collectStructuredSecret()
		defer sec.Wipe()

		raw, err := SerializeStructuredSecret(sec)
		if err != nil {
			e.setError(err.Error())

			return err
		}
		defer clear(raw)

		e.updating = true
		e.rawEntry.SetText(string(raw))
		e.setViewModeLocked(EditorModeRawYAML)
		e.updating = false

		return nil
	}

	rawBytes := []byte(e.rawEntry.Text)
	defer clear(rawBytes)

	parsed, err := ParseRawSecret(rawBytes)
	if err != nil {
		e.setError(err.Error())

		return err
	}
	defer parsed.Wipe()

	e.updating = true
	e.useYAML = parsed.UseYAML
	e.populateStructuredFieldsLocked(parsed)
	e.setViewModeLocked(EditorModeStructured)
	e.updating = false

	return nil
}

// Save validates the secret path, enforces EffectivePolicy.ReadOnly, checks for
// overwrite confirmation in create mode, and persists the secret via
// VaultController.Save.
func (e *SecretEditor) Save(ctx context.Context) error {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	if e.vault != nil && e.vault.IsLocked() {
		return controller.ErrLocked
	}

	e.clearError()

	path := e.pathEntry.Text
	if err := ValidateSecretPath(path); err != nil {
		e.setPathError(err.Error())
		e.setError(err.Error())

		return err
	}

	pol, err := e.resolvePolicy(ctx, path)
	if err != nil {
		e.setError(err.Error())

		return err
	}

	mount := e.resolveMount(path)
	e.applyPolicy(mount, pol)
	if pol.ReadOnly {
		err := fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(path))
		e.setError(err.Error())

		return err
	}

	raw, err := e.buildRawPayload()
	if err != nil {
		e.setError(err.Error())

		return err
	}
	defer clear(raw)

	if !e.isEdit && e.store != nil && e.store.Exists(ctx, path) {
		return e.confirmOverwriteAndSave(path, raw)
	}

	return e.commitSave(ctx, path, raw)
}

// Cancel attempts to close the editor, enforcing the unsaved-changes dirty
// guard before discarding edits.
func (e *SecretEditor) Cancel() {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	e.RequestDiscard(func() {
		if e.OnCancel != nil {
			e.OnCancel()
		}
	})
}

// RequestDiscard checks whether unsaved edits exist. When dirty, it prompts an
// explicit fail-closed confirmation before wiping buffers and invoking
// onDiscard. When clean or closed, it wipes immediately and invokes onDiscard.
func (e *SecretEditor) RequestDiscard(onDiscard func()) {
	if !e.open || !e.dirty {
		e.Wipe()
		if onDiscard != nil {
			onDiscard()
		}

		return
	}

	handleDecision := func(discard bool) {
		e.activeDialog = nil
		if !discard {
			return
		}

		e.Wipe()
		if onDiscard != nil {
			onDiscard()
		}
	}

	if e.ConfirmDiscardFunc != nil {
		e.ConfirmDiscardFunc(handleDecision)

		return
	}

	if e.window == nil || e.window.Canvas() == nil {
		// Fail closed when no confirmation dialog can be presented.
		return
	}

	confirm := modals.NewConfirmModal(e.window, modals.ConfirmOptions{
		Title:        "Discard Unsaved Changes?",
		Message:      "You have unsaved edits to this secret.\n\nDiscard changes and clear editor buffers?",
		ConfirmLabel: "Discard",
		CancelLabel:  "Keep Editing",
		Destructive:  true,
	}, handleDecision)
	e.activeDialog = confirm.Dialog()
	confirm.Show()
}

// Wipe immediately dismisses open dialogs, wipes the embedded password
// generator, zeroes internal buffers, and overwrites every Fyne Entry buffer
// with "". Safe to invoke unconditionally on cancel or vault lock.
func (e *SecretEditor) Wipe() {
	if dlg := e.activeDialog; dlg != nil {
		e.activeDialog = nil
		dlg.Hide()
	}

	if e.pendingOverwriteRaw != nil {
		clear(e.pendingOverwriteRaw)
		e.pendingOverwriteRaw = nil
	}

	if e.pwGen != nil {
		e.pwGen.Wipe()
	}

	e.pwGenBox.Hide()

	e.updating = true
	defer func() { e.updating = false }()

	e.pathEntry.SetText("")
	e.pathEntry.Enable()
	e.passwordEntry.SetText("")
	e.passwordEntry.Password = true
	e.passwordEntry.Refresh()
	e.showPwBtn.SetText("Show")
	e.showPwBtn.SetIcon(theme.VisibilityIcon())

	e.wipeKVRowsLocked()

	e.notesEntry.SetText("")
	e.rawEntry.SetText("")

	e.clearError()
	e.clearPathError()
	e.roBanner.SetText("")
	e.roBanner.Hide()

	e.open = false
	e.isEdit = false
	e.dirty = false
	e.useYAML = false
	e.mount = ""
	e.policy = controller.EffectivePolicy{}
	e.setViewModeLocked(EditorModeStructured)
}

func (e *SecretEditor) loadStructuredSecret(ctx context.Context, path string) (StructuredSecret, error) {
	if e.store == nil {
		return StructuredSecret{}, errors.New("store client not configured")
	}

	raw, rawErr := e.store.RawGet(ctx, path)
	if rawErr == nil && len(raw) > 0 {
		defer clear(raw)

		return ParseRawSecret(raw)
	}

	sec, err := e.store.Get(ctx, path, "")
	if err != nil {
		return StructuredSecret{}, fmt.Errorf("load secret: %w", err)
	}
	defer sec.Wipe()

	if len(sec.Raw) > 0 {
		return ParseRawSecret(sec.Raw)
	}

	kvs := make([]controller.KVEntry, len(sec.Keys))
	for i, kv := range sec.Keys {
		kvs[i] = controller.KVEntry{
			Key:    kv.Key,
			Values: slices.Clone(kv.Values),
		}
	}

	return StructuredSecret{
		Password: sec.Password,
		Keys:     kvs,
		Notes:    strings.TrimSuffix(normalizeLineEndings(sec.Body), "\n"),
	}, nil
}

func (e *SecretEditor) populateStructuredFieldsLocked(sec StructuredSecret) {
	e.passwordEntry.SetText(sec.Password)
	e.passwordEntry.Password = true
	e.passwordEntry.Refresh()
	e.showPwBtn.SetText("Show")
	e.showPwBtn.SetIcon(theme.VisibilityIcon())

	e.wipeKVRowsLocked()
	for _, kv := range sec.Keys {
		if len(kv.Values) == 0 {
			e.appendKVRowLocked(kv.Key, "", false)

			continue
		}

		for _, v := range kv.Values {
			e.appendKVRowLocked(kv.Key, v, false)
		}
	}

	e.notesEntry.SetText(sec.Notes)
}

func (e *SecretEditor) appendKVRowLocked(key, value string, refreshContainer bool) {
	keyEntry := widget.NewEntry()
	keyEntry.SetPlaceHolder("key")
	keyEntry.SetText(key)
	keyEntry.OnChanged = e.handleFieldEdited

	valEntry := widget.NewEntry()
	valEntry.SetPlaceHolder("value")
	valEntry.SetText(value)
	valEntry.OnChanged = e.handleFieldEdited

	row := &editorKVRow{
		keyEntry: keyEntry,
		valEntry: valEntry,
	}

	row.removeBtn = widget.NewButtonWithIcon("", theme.DeleteIcon(), func() {
		e.removeKVRow(row)
	})

	fields := container.NewGridWithColumns(2, keyEntry, valEntry)
	row.container = container.NewBorder(nil, nil, nil, row.removeBtn, fields)

	if e.policy.ReadOnly {
		keyEntry.Disable()
		valEntry.Disable()
		row.removeBtn.Disable()
	}

	e.kvRows = append(e.kvRows, row)
	e.kvBox.Add(row.container)
	if refreshContainer {
		e.kvBox.Refresh()
	}
}

func (e *SecretEditor) removeKVRow(target *editorKVRow) {
	if e.policy.ReadOnly {
		return
	}

	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	e.updating = true
	target.keyEntry.SetText("")
	target.valEntry.SetText("")
	e.updating = false

	e.kvRows = slices.DeleteFunc(e.kvRows, func(r *editorKVRow) bool {
		return r == target
	})
	e.kvBox.Remove(target.container)
	e.kvBox.Refresh()
	e.dirty = true
}

func (e *SecretEditor) wipeKVRowsLocked() {
	for _, r := range e.kvRows {
		r.keyEntry.SetText("")
		r.valEntry.SetText("")
	}

	e.kvRows = nil
	e.kvBox.RemoveAll()
}

func (e *SecretEditor) collectStructuredSecret() StructuredSecret {
	kvs := make([]controller.KVEntry, 0, len(e.kvRows))
	for _, r := range e.kvRows {
		kvs = append(kvs, controller.KVEntry{
			Key:    r.keyEntry.Text,
			Values: []string{r.valEntry.Text},
		})
	}

	return StructuredSecret{
		Password: e.passwordEntry.Text,
		Keys:     kvs,
		Notes:    e.notesEntry.Text,
		UseYAML:  e.useYAML,
	}
}

func (e *SecretEditor) buildRawPayload() ([]byte, error) {
	if e.mode == EditorModeRawYAML {
		rawText := normalizeLineEndings(e.rawEntry.Text)
		raw := []byte(rawText)
		if hasStandaloneYAMLMarker(raw) {
			if _, err := ParseRawSecret(raw); err != nil {
				clear(raw)

				return nil, err
			}
		}

		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			raw = append(raw, '\n')
		}

		return raw, nil
	}

	sec := e.collectStructuredSecret()
	defer sec.Wipe()

	return SerializeStructuredSecret(sec)
}

func (e *SecretEditor) confirmOverwriteAndSave(path string, raw []byte) error {
	rawCopy := slices.Clone(raw)
	e.pendingOverwriteRaw = rawCopy

	handleDecision := func(overwrite bool) {
		e.activeDialog = nil
		payload := e.pendingOverwriteRaw
		e.pendingOverwriteRaw = nil
		defer clear(payload)

		if !overwrite {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), editorOpTimeout)
		defer cancel()

		_ = e.commitSave(ctx, path, payload)
	}

	if e.ConfirmOverwriteFunc != nil {
		e.ConfirmOverwriteFunc(path, handleDecision)

		return nil
	}

	if e.window == nil || e.window.Canvas() == nil {
		clear(e.pendingOverwriteRaw)
		e.pendingOverwriteRaw = nil

		return controller.ErrDeclined
	}

	confirm := modals.NewOverwriteConfirmModal(e.window, path, handleDecision)
	e.activeDialog = confirm.Dialog()
	confirm.Show()

	return nil
}

func (e *SecretEditor) commitSave(ctx context.Context, path string, raw []byte) error {
	if e.vault == nil {
		return errors.New("vault controller not configured")
	}

	if err := e.vault.Save(ctx, path, raw); err != nil {
		e.setError(err.Error())

		return err
	}

	e.Wipe()
	e.notifyStatus("Saved " + sanitize.Untrusted(path))
	if e.OnSaved != nil {
		e.OnSaved(path)
	}

	return nil
}

func (e *SecretEditor) handleSaveClicked() {
	ctx, cancel := context.WithTimeout(context.Background(), editorOpTimeout)
	defer cancel()

	_ = e.Save(ctx)
}

func (e *SecretEditor) handlePathChanged(text string) {
	if e.updating {
		return
	}

	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	e.dirty = true

	if text == "" {
		e.clearPathError()
	} else if err := ValidateSecretPath(text); err != nil {
		e.setPathError(err.Error())
	} else {
		e.clearPathError()
	}

	if e.isEdit || e.store == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), policyInspectTimeout)
	defer cancel()

	target := text
	if target == "" {
		target = controller.RootMountFilter
	}

	pol, err := e.resolvePolicy(ctx, target)
	if err != nil {
		return
	}

	e.applyPolicy(e.resolveMount(text), pol)
}

func (e *SecretEditor) handleFieldEdited(_ string) {
	if e.updating {
		return
	}

	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	e.dirty = true
}

func (e *SecretEditor) handleTogglePasswordVisibility() {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	if e.policy.ReadOnly {
		return
	}

	e.passwordEntry.Password = !e.passwordEntry.Password
	e.passwordEntry.Refresh()

	if e.passwordEntry.Password {
		e.showPwBtn.SetText("Show")
		e.showPwBtn.SetIcon(theme.VisibilityIcon())
	} else {
		e.showPwBtn.SetText("Hide")
		e.showPwBtn.SetIcon(theme.VisibilityOffIcon())
	}
}

func (e *SecretEditor) handleToggleGenerator() {
	if e.autoLock != nil {
		e.autoLock.Touch()
	}

	if e.policy.ReadOnly {
		return
	}

	if e.pwGenBox.Visible() {
		e.pwGen.Wipe()
		e.pwGenBox.Hide()

		return
	}

	e.pwGen.SetPolicy(e.mount, e.policy)
	e.pwGenBox.Show()
}

func (e *SecretEditor) handleGeneratedPasswordInserted(pw string) {
	if e.policy.ReadOnly || pw == "" {
		return
	}

	e.updating = true
	e.passwordEntry.SetText(pw)
	e.updating = false
	e.dirty = true
	e.pwGenBox.Hide()
}

func (e *SecretEditor) setViewModeLocked(mode EditorMode) {
	e.mode = mode
	if mode == EditorModeRawYAML {
		e.structuredBox.Hide()
		e.rawBox.Show()
		e.toggleModeBtn.SetText("Structured Form")
	} else {
		e.rawBox.Hide()
		e.structuredBox.Show()
		e.toggleModeBtn.SetText("Raw YAML")
	}
}

func (e *SecretEditor) applyPolicy(mount string, pol controller.EffectivePolicy) {
	e.mount = mount
	e.policy = pol.Clone()
	e.pwGen.SetPolicy(mount, e.policy)

	if pol.ReadOnly {
		mountDisplay := sanitize.Untrusted(mount)
		if mountDisplay == "" {
			mountDisplay = controller.RootMountFilter
		}

		e.roBanner.SetText(fmt.Sprintf("Mount %s is read-only (core.readonly) — editing and saving are disabled.", mountDisplay))
		e.roBanner.Show()

		e.saveBtn.Disable()
		e.toggleModeBtn.Disable()
		e.passwordEntry.Disable()
		e.showPwBtn.Disable()
		e.togglePwGen.Disable()
		e.pwGen.Wipe()
		e.pwGenBox.Hide()
		e.addKVBtn.Disable()
		e.notesEntry.Disable()
		e.rawEntry.Disable()

		for _, r := range e.kvRows {
			r.keyEntry.Disable()
			r.valEntry.Disable()
			r.removeBtn.Disable()
		}

		if e.isEdit {
			e.pathEntry.Disable()
		}

		return
	}

	e.roBanner.SetText("")
	e.roBanner.Hide()

	e.saveBtn.Enable()
	e.toggleModeBtn.Enable()
	e.passwordEntry.Enable()
	e.showPwBtn.Enable()
	e.togglePwGen.Enable()
	e.addKVBtn.Enable()
	e.notesEntry.Enable()
	e.rawEntry.Enable()

	for _, r := range e.kvRows {
		r.keyEntry.Enable()
		r.valEntry.Enable()
		r.removeBtn.Enable()
	}

	if e.isEdit {
		e.pathEntry.Disable()
	} else {
		e.pathEntry.Enable()
	}
}

func (e *SecretEditor) resolvePolicy(ctx context.Context, pathOrMount string) (controller.EffectivePolicy, error) {
	if e.store == nil {
		return controller.EffectivePolicy{}, errors.New("store client not configured")
	}

	return e.store.EffectivePolicy(ctx, pathOrMount)
}

func (e *SecretEditor) resolveMount(path string) string {
	if e.vault == nil || path == "" {
		return ""
	}

	return e.vault.MountForPath(path)
}

func (e *SecretEditor) setError(msg string) {
	e.errorLabel.SetText(sanitize.Untrusted(msg))
	e.errorLabel.Show()
}

func (e *SecretEditor) clearError() {
	e.errorLabel.SetText("")
	e.errorLabel.Hide()
}

func (e *SecretEditor) setPathError(msg string) {
	e.pathErrorLabel.SetText(sanitize.Untrusted(msg))
	e.pathErrorLabel.Show()
}

func (e *SecretEditor) clearPathError() {
	e.pathErrorLabel.SetText("")
	e.pathErrorLabel.Hide()
}

func (e *SecretEditor) notifyStatus(msg string) {
	if e.OnStatus != nil {
		e.OnStatus(msg)
	}
}

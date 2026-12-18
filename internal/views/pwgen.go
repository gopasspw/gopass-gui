package views

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	pwgenModeLabelStandard  = "Standard"
	pwgenModeLabelMemorable = "Memorable"
	pwgenModeLabelXKCD      = "XKCD"

	defaultStandardPwLen = 24
	minStandardPwLen     = 4
	maxStandardPwLen     = 128

	defaultXKCDWords = 4
	minXKCDWords     = 2
	maxXKCDWords     = 16
	defaultXKCDSep   = "-"

	pwgenOpTimeout = 10 * time.Second
)

// PasswordGeneratorView renders an inline password generator panel backed by
// StoreClient.GeneratePassword (standard, memorable, and xkcd modes).
// It enforces monotonic store policy floors (minimum length, minimum XKCD word
// count, mandatory symbols/strict flags, and core.readonly lock-out) and inserts
// generated passwords directly into the SecretEditor password field without ever
// touching the Fyne clipboard.
type PasswordGeneratorView struct {
	store    controller.StoreClient
	autoLock *controller.AutoLockController
	onInsert func(password string)
	onStatus func(msg string)

	root            *fyne.Container
	modeSelect      *widget.Select
	lengthLabel     *widget.Label
	lengthSlider    *widget.Slider
	lengthEntry     *widget.Entry
	symbolsCheck    *widget.Check
	strictCheck     *widget.Check
	separatorEntry  *widget.Entry
	crypticOptsRow  *fyne.Container
	xkcdOptsRow     *fyne.Container
	policyHintLabel *widget.Label
	previewEntry    *widget.Entry
	generateBtn     *widget.Button
	insertBtn       *widget.Button
	errorLabel      *widget.Label

	mount     string
	policy    controller.EffectivePolicy
	mode      controller.PasswordGenMode
	length    int
	words     int
	symbols   bool
	strict    bool
	separator string
	generated string
	updating  bool
}

// NewPasswordGeneratorView creates an inline password generator panel bound to
// store, autoLock, onInsert, and onStatus.
func NewPasswordGeneratorView(
	store controller.StoreClient,
	autoLock *controller.AutoLockController,
	onInsert func(password string),
	onStatus func(msg string),
) *PasswordGeneratorView {
	p := &PasswordGeneratorView{
		store:     store,
		autoLock:  autoLock,
		onInsert:  onInsert,
		onStatus:  onStatus,
		mode:      controller.PasswordGenModeStandard,
		length:    defaultStandardPwLen,
		words:     defaultXKCDWords,
		symbols:   false,
		strict:    false,
		separator: defaultXKCDSep,
	}

	p.modeSelect = widget.NewSelect(
		[]string{pwgenModeLabelStandard, pwgenModeLabelMemorable, pwgenModeLabelXKCD},
		p.handleModeChanged,
	)
	p.modeSelect.Selected = pwgenModeLabelStandard

	p.lengthLabel = widget.NewLabel("")
	p.lengthSlider = widget.NewSlider(float64(minStandardPwLen), float64(maxStandardPwLen))
	p.lengthSlider.Step = 1
	p.lengthSlider.Value = float64(p.length)
	p.lengthSlider.OnChanged = p.handleLengthSliderChanged

	p.lengthEntry = widget.NewEntry()
	p.lengthEntry.SetText(strconv.Itoa(p.length))
	p.lengthEntry.OnChanged = p.handleLengthEntryChanged

	p.symbolsCheck = widget.NewCheck("Include symbols", p.handleSymbolsChanged)
	p.strictCheck = widget.NewCheck("Strict (all character classes)", p.handleStrictChanged)
	p.crypticOptsRow = container.NewHBox(p.symbolsCheck, p.strictCheck)

	p.separatorEntry = widget.NewEntry()
	p.separatorEntry.SetPlaceHolder("Separator (e.g. -)")
	p.separatorEntry.SetText(p.separator)
	p.separatorEntry.OnChanged = p.handleSeparatorChanged
	p.xkcdOptsRow = container.NewBorder(nil, nil, widget.NewLabel("Separator:"), nil, p.separatorEntry)
	p.xkcdOptsRow.Hide()

	p.policyHintLabel = widget.NewLabel("")
	p.policyHintLabel.Wrapping = fyne.TextWrapWord
	p.policyHintLabel.Hide()

	p.previewEntry = widget.NewEntry()
	p.previewEntry.TextStyle = fyne.TextStyle{Monospace: true}
	p.previewEntry.SetPlaceHolder("Generated password preview")
	p.previewEntry.Disable()

	p.generateBtn = widget.NewButtonWithIcon("Generate", theme.ViewRefreshIcon(), p.handleGenerateClicked)
	p.insertBtn = widget.NewButtonWithIcon("Use Password", theme.ConfirmIcon(), p.handleInsertClicked)
	p.insertBtn.Importance = widget.HighImportance
	p.insertBtn.Disable()

	p.errorLabel = widget.NewLabel("")
	p.errorLabel.Wrapping = fyne.TextWrapWord
	p.errorLabel.Hide()

	heading := widget.NewLabelWithStyle("Password Generator", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	modeRow := container.NewBorder(nil, nil, widget.NewLabel("Mode:"), nil, p.modeSelect)
	lengthRow := container.NewBorder(nil, nil, p.lengthLabel, p.lengthEntry, p.lengthSlider)
	previewRow := container.NewBorder(nil, nil, nil, container.NewHBox(p.generateBtn, p.insertBtn), p.previewEntry)

	p.root = container.NewVBox(
		widget.NewSeparator(),
		heading,
		modeRow,
		lengthRow,
		p.crypticOptsRow,
		p.xkcdOptsRow,
		p.policyHintLabel,
		previewRow,
		p.errorLabel,
		widget.NewSeparator(),
	)

	p.applyPolicyToControls()

	return p
}

// CanvasObject returns the root Fyne widget for embedding in SecretEditor.
func (p *PasswordGeneratorView) CanvasObject() fyne.CanvasObject { return p.root }

// ModeSelect returns the password generation mode selector widget.
func (p *PasswordGeneratorView) ModeSelect() *widget.Select { return p.modeSelect }

// LengthSlider returns the length/word-count slider widget.
func (p *PasswordGeneratorView) LengthSlider() *widget.Slider { return p.lengthSlider }

// LengthEntry returns the numeric length/word-count entry widget.
func (p *PasswordGeneratorView) LengthEntry() *widget.Entry { return p.lengthEntry }

// SymbolsCheck returns the symbols checkbox widget.
func (p *PasswordGeneratorView) SymbolsCheck() *widget.Check { return p.symbolsCheck }

// StrictCheck returns the strict character-class checkbox widget.
func (p *PasswordGeneratorView) StrictCheck() *widget.Check { return p.strictCheck }

// SeparatorEntry returns the XKCD word separator entry widget.
func (p *PasswordGeneratorView) SeparatorEntry() *widget.Entry { return p.separatorEntry }

// GenerateButton returns the Generate button widget.
func (p *PasswordGeneratorView) GenerateButton() *widget.Button { return p.generateBtn }

// InsertButton returns the Use Password button widget.
func (p *PasswordGeneratorView) InsertButton() *widget.Button { return p.insertBtn }

// PreviewText returns the current generated password preview text.
func (p *PasswordGeneratorView) PreviewText() string { return p.previewEntry.Text }

// PolicyHintText returns the current monotonic policy hint text.
func (p *PasswordGeneratorView) PolicyHintText() string { return p.policyHintLabel.Text }

// Mode returns the currently selected password generation mode.
func (p *PasswordGeneratorView) Mode() controller.PasswordGenMode { return p.mode }

// SetPolicy updates the target mount and monotonic EffectivePolicy bounds.
// Lower-bound floors (GenerateLength, XKCDLength, GenerateSymbols, GenerateStrict)
// and core.readonly lock-out are applied immediately.
func (p *PasswordGeneratorView) SetPolicy(mount string, policy controller.EffectivePolicy) {
	p.mount = strings.Trim(mount, "/")
	p.policy = policy.Clone()

	if p.length < p.minCrypticLength() {
		p.length = p.minCrypticLength()
	}

	if p.words < p.minXKCDWords() {
		p.words = p.minXKCDWords()
	}

	if p.policy.GenerateSymbols {
		p.symbols = true
	}

	if p.policy.GenerateStrict {
		p.strict = true
	}

	if p.policy.ReadOnly {
		p.Wipe()
	}

	p.applyPolicyToControls()
}

// EffectiveOptions returns the policy-clamped GeneratePasswordOpts that will be
// sent to StoreClient.GeneratePassword. Callers can only tighten, never weaken,
// store policy bounds.
func (p *PasswordGeneratorView) EffectiveOptions() controller.GeneratePasswordOpts {
	mount := p.mount
	if mount == "" {
		mount = controller.RootMountFilter
	}

	switch p.mode {
	case controller.PasswordGenModeXKCD:
		words := max(p.words, p.minXKCDWords())
		sep := p.separator
		if sep == "" {
			sep = " "
		}

		return controller.GeneratePasswordOpts{
			Mount:     mount,
			Mode:      controller.PasswordGenModeXKCD,
			Length:    words,
			Memorable: true,
			Words:     words,
			Separator: sep,
		}
	case controller.PasswordGenModeMemorable:
		length := max(p.length, p.minCrypticLength())

		return controller.GeneratePasswordOpts{
			Mount:     mount,
			Mode:      controller.PasswordGenModeMemorable,
			Length:    length,
			Symbols:   p.symbols || p.policy.GenerateSymbols,
			Strict:    p.strict || p.policy.GenerateStrict,
			Memorable: true,
		}
	case controller.PasswordGenModeStandard:
		length := max(p.length, p.minCrypticLength())

		return controller.GeneratePasswordOpts{
			Mount:     mount,
			Mode:      controller.PasswordGenModeStandard,
			Length:    length,
			Symbols:   p.symbols || p.policy.GenerateSymbols,
			Strict:    p.strict || p.policy.GenerateStrict,
			Memorable: false,
		}
	default:
		length := max(p.length, p.minCrypticLength())

		return controller.GeneratePasswordOpts{
			Mount:   mount,
			Mode:    controller.PasswordGenModeStandard,
			Length:  length,
			Symbols: p.symbols || p.policy.GenerateSymbols,
			Strict:  p.strict || p.policy.GenerateStrict,
		}
	}
}

// Generate calls StoreClient.GeneratePassword with the current policy-clamped
// options and populates the preview entry. Refuses when store is read-only.
func (p *PasswordGeneratorView) Generate(ctx context.Context) (string, error) {
	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	if p.policy.ReadOnly {
		p.setError("Store is read-only.")

		return "", controller.ErrReadOnly
	}

	if p.store == nil {
		p.setError("Store client not configured.")

		return "", fmt.Errorf("store client not configured")
	}

	// Ensure any edited numeric value is clamped up to policy bounds before generation.
	p.clampCurrentInputToPolicy()

	opts := p.EffectiveOptions()
	pw, err := p.store.GeneratePassword(ctx, opts)
	if err != nil {
		msg := "Password generation failed: " + sanitize.Untrusted(err.Error())
		p.setError(msg)
		if p.onStatus != nil {
			p.onStatus(msg)
		}

		return "", err
	}

	p.clearError()
	p.generated = pw
	p.previewEntry.SetText(sanitize.Untrusted(pw))
	if !p.policy.ReadOnly && pw != "" {
		p.insertBtn.Enable()
	}

	return pw, nil
}

// Wipe clears any generated password from memory and Fyne widget buffers.
func (p *PasswordGeneratorView) Wipe() {
	p.generated = ""
	p.previewEntry.SetText("")
	p.insertBtn.Disable()
	p.clearError()
}

func (p *PasswordGeneratorView) minCrypticLength() int {
	return max(minStandardPwLen, p.policy.GenerateLength)
}

func (p *PasswordGeneratorView) maxCrypticLength() int {
	return max(maxStandardPwLen, p.minCrypticLength())
}

func (p *PasswordGeneratorView) minXKCDWords() int {
	return max(minXKCDWords, p.policy.XKCDLength)
}

func (p *PasswordGeneratorView) maxXKCDWords() int {
	return max(maxXKCDWords, p.minXKCDWords())
}

func (p *PasswordGeneratorView) handleModeChanged(selected string) {
	if p.updating {
		return
	}

	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	switch selected {
	case pwgenModeLabelMemorable:
		p.mode = controller.PasswordGenModeMemorable
	case pwgenModeLabelXKCD:
		p.mode = controller.PasswordGenModeXKCD
	default:
		p.mode = controller.PasswordGenModeStandard
	}

	p.applyPolicyToControls()
}

func (p *PasswordGeneratorView) handleLengthSliderChanged(val float64) {
	if p.updating {
		return
	}

	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	rounded := int(math.Round(val))
	if p.mode == controller.PasswordGenModeXKCD {
		rounded = clampInt(rounded, p.minXKCDWords(), p.maxXKCDWords())
		p.words = rounded
	} else {
		rounded = clampInt(rounded, p.minCrypticLength(), p.maxCrypticLength())
		p.length = rounded
	}

	p.updating = true
	p.lengthEntry.SetText(strconv.Itoa(rounded))
	p.lengthSlider.SetValue(float64(rounded))
	p.updating = false
	p.refreshLengthLabel()
}

func (p *PasswordGeneratorView) handleLengthEntryChanged(text string) {
	if p.updating {
		return
	}

	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return
	}

	parsed, err := strconv.Atoi(trimmed)
	if err != nil {
		return
	}

	if p.mode == controller.PasswordGenModeXKCD {
		clamped := clampInt(parsed, p.minXKCDWords(), p.maxXKCDWords())
		p.words = clamped
		p.updating = true
		p.lengthSlider.SetValue(float64(clamped))
		p.updating = false
	} else {
		clamped := clampInt(parsed, p.minCrypticLength(), p.maxCrypticLength())
		p.length = clamped
		p.updating = true
		p.lengthSlider.SetValue(float64(clamped))
		p.updating = false
	}

	p.refreshLengthLabel()
}

func (p *PasswordGeneratorView) clampCurrentInputToPolicy() {
	var clamped int
	if p.mode == controller.PasswordGenModeXKCD {
		clamped = clampInt(p.words, p.minXKCDWords(), p.maxXKCDWords())
		p.words = clamped
	} else {
		clamped = clampInt(p.length, p.minCrypticLength(), p.maxCrypticLength())
		p.length = clamped
	}

	p.updating = true
	p.lengthEntry.SetText(strconv.Itoa(clamped))
	p.lengthSlider.SetValue(float64(clamped))
	p.updating = false
	p.refreshLengthLabel()
}

func (p *PasswordGeneratorView) handleSymbolsChanged(checked bool) {
	if p.updating {
		return
	}

	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	if p.policy.GenerateSymbols && !checked {
		p.updating = true
		p.symbolsCheck.SetChecked(true)
		p.updating = false
		p.symbols = true

		return
	}

	p.symbols = checked
}

func (p *PasswordGeneratorView) handleStrictChanged(checked bool) {
	if p.updating {
		return
	}

	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	if p.policy.GenerateStrict && !checked {
		p.updating = true
		p.strictCheck.SetChecked(true)
		p.updating = false
		p.strict = true

		return
	}

	p.strict = checked
}

func (p *PasswordGeneratorView) handleSeparatorChanged(text string) {
	if p.updating {
		return
	}

	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	p.separator = sanitize.Untrusted(text)
}

func (p *PasswordGeneratorView) handleGenerateClicked() {
	ctx, cancel := context.WithTimeout(context.Background(), pwgenOpTimeout)
	defer cancel()

	_, _ = p.Generate(ctx)
}

func (p *PasswordGeneratorView) handleInsertClicked() {
	if p.autoLock != nil {
		p.autoLock.Touch()
	}

	if p.policy.ReadOnly || p.generated == "" {
		return
	}

	pw := p.generated
	p.Wipe()

	if p.onInsert != nil {
		p.onInsert(pw)
	}
}

func (p *PasswordGeneratorView) applyPolicyToControls() {
	p.updating = true
	defer func() { p.updating = false }()

	isXKCD := p.mode == controller.PasswordGenModeXKCD
	if isXKCD {
		p.crypticOptsRow.Hide()
		p.xkcdOptsRow.Show()
		p.lengthSlider.Min = float64(p.minXKCDWords())
		p.lengthSlider.Max = float64(p.maxXKCDWords())
		p.words = clampInt(p.words, p.minXKCDWords(), p.maxXKCDWords())
		p.lengthSlider.SetValue(float64(p.words))
		p.lengthEntry.SetText(strconv.Itoa(p.words))
	} else {
		p.xkcdOptsRow.Hide()
		p.crypticOptsRow.Show()
		p.lengthSlider.Min = float64(p.minCrypticLength())
		p.lengthSlider.Max = float64(p.maxCrypticLength())
		p.length = clampInt(p.length, p.minCrypticLength(), p.maxCrypticLength())
		p.lengthSlider.SetValue(float64(p.length))
		p.lengthEntry.SetText(strconv.Itoa(p.length))
	}

	p.symbolsCheck.SetChecked(p.symbols || p.policy.GenerateSymbols)
	p.strictCheck.SetChecked(p.strict || p.policy.GenerateStrict)

	p.refreshLengthLabel()
	p.refreshPolicyHint()

	if p.policy.ReadOnly {
		p.modeSelect.Disable()
		p.lengthEntry.Disable()
		p.symbolsCheck.Disable()
		p.strictCheck.Disable()
		p.separatorEntry.Disable()
		p.generateBtn.Disable()
		p.insertBtn.Disable()

		return
	}

	p.modeSelect.Enable()
	p.lengthEntry.Enable()
	p.separatorEntry.Enable()
	p.generateBtn.Enable()

	if p.policy.GenerateSymbols {
		p.symbolsCheck.Disable()
	} else {
		p.symbolsCheck.Enable()
	}

	if p.policy.GenerateStrict {
		p.strictCheck.Disable()
	} else {
		p.strictCheck.Enable()
	}

	if p.generated != "" {
		p.insertBtn.Enable()
	} else {
		p.insertBtn.Disable()
	}
}

func (p *PasswordGeneratorView) refreshLengthLabel() {
	if p.mode == controller.PasswordGenModeXKCD {
		if p.policy.XKCDLength > 0 {
			p.lengthLabel.SetText(fmt.Sprintf("Words (min %d):", p.minXKCDWords()))
		} else {
			p.lengthLabel.SetText("Words:")
		}

		return
	}

	if p.policy.GenerateLength > 0 {
		p.lengthLabel.SetText(fmt.Sprintf("Length (min %d):", p.minCrypticLength()))
	} else {
		p.lengthLabel.SetText("Length:")
	}
}

func (p *PasswordGeneratorView) refreshPolicyHint() {
	reqs := p.policyHintRequirements()
	if len(reqs) == 0 {
		p.policyHintLabel.SetText("")
		p.policyHintLabel.Hide()

		return
	}

	p.policyHintLabel.SetText("Store policy enforces: " + strings.Join(reqs, ", "))
	p.policyHintLabel.Show()
}

func (p *PasswordGeneratorView) policyHintRequirements() []string {
	var reqs []string
	if p.policy.ReadOnly {
		reqs = append(reqs, "read-only store")
	}

	if p.mode == controller.PasswordGenModeXKCD {
		if p.policy.XKCDLength > 0 {
			reqs = append(reqs, fmt.Sprintf("min %d words", p.policy.XKCDLength))
		}

		return reqs
	}

	if p.policy.GenerateLength > 0 {
		reqs = append(reqs, fmt.Sprintf("min length %d", p.policy.GenerateLength))
	}

	if p.policy.GenerateSymbols {
		reqs = append(reqs, "symbols required")
	}

	if p.policy.GenerateStrict {
		reqs = append(reqs, "strict classes required")
	}

	return reqs
}

func (p *PasswordGeneratorView) setError(msg string) {
	p.errorLabel.SetText(sanitize.Untrusted(msg))
	p.errorLabel.Show()
}

func (p *PasswordGeneratorView) clearError() {
	p.errorLabel.SetText("")
	p.errorLabel.Hide()
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}

	if v > hi {
		return hi
	}

	return v
}

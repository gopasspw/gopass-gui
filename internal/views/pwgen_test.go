package views

import (
	"errors"
	"strings"
	"testing"

	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestPasswordGeneratorModesAndDirectInsertion(t *testing.T) {
	app := test.NewTempApp(t)

	store := newViewMockStore()
	store.genFn = func(opts controller.GeneratePasswordOpts) (string, error) {
		switch opts.Mode {
		case controller.PasswordGenModeStandard:
			return strings.Repeat("A", opts.Length), nil
		case controller.PasswordGenModeMemorable:
			return "memorable-" + strings.Repeat("b", max(1, opts.Length-10)), nil
		case controller.PasswordGenModeXKCD:
			words := make([]string, opts.Words)
			for i := range words {
				words[i] = "word"
			}

			return strings.Join(words, opts.Separator), nil
		default:
			return "fallback", nil
		}
	}

	var inserted string
	pg := NewPasswordGeneratorView(store, nil, func(pw string) {
		inserted = pw
	}, nil)

	// 1. Standard mode generation & direct insertion.
	pg.LengthEntry().SetText("32")
	pg.SymbolsCheck().SetChecked(true)
	pg.StrictCheck().SetChecked(true)
	test.Tap(pg.GenerateButton())

	opts, calls := store.LastGenOpts()
	assert.Equal(t, 1, calls)
	assert.Equal(t, controller.PasswordGenModeStandard, opts.Mode)
	assert.Equal(t, 32, opts.Length)
	assert.True(t, opts.Symbols)
	assert.True(t, opts.Strict)
	assert.Len(t, pg.PreviewText(), 32)
	assert.False(t, pg.InsertButton().Disabled())

	test.Tap(pg.InsertButton())
	assert.Equal(t, strings.Repeat("A", 32), inserted)
	assert.Empty(t, pg.PreviewText(), "inserting generated password must immediately wipe preview buffer")
	assert.True(t, pg.InsertButton().Disabled())
	assert.Empty(t, app.Clipboard().Content(), "password generator must never write to Fyne clipboard")

	// 2. Memorable mode generation.
	pg.ModeSelect().SetSelected(pwgenModeLabelMemorable)
	assert.Equal(t, controller.PasswordGenModeMemorable, pg.Mode())
	pg.LengthEntry().SetText("20")
	test.Tap(pg.GenerateButton())

	opts, calls = store.LastGenOpts()
	assert.Equal(t, 2, calls)
	assert.Equal(t, controller.PasswordGenModeMemorable, opts.Mode)
	assert.True(t, opts.Memorable)
	assert.Equal(t, 20, opts.Length)
	assert.True(t, strings.HasPrefix(pg.PreviewText(), "memorable-"))

	// 3. XKCD mode generation with custom separator & word count.
	pg.ModeSelect().SetSelected(pwgenModeLabelXKCD)
	assert.Equal(t, controller.PasswordGenModeXKCD, pg.Mode())
	pg.LengthEntry().SetText("5")
	pg.SeparatorEntry().SetText("_")
	test.Tap(pg.GenerateButton())

	opts, calls = store.LastGenOpts()
	assert.Equal(t, 3, calls)
	assert.Equal(t, controller.PasswordGenModeXKCD, opts.Mode)
	assert.Equal(t, 5, opts.Words)
	assert.Equal(t, "_", opts.Separator)
	assert.Equal(t, "word_word_word_word_word", pg.PreviewText())

	// 4. Wipe clears preview and disables insert button.
	pg.Wipe()
	assert.Empty(t, pg.PreviewText())
	assert.True(t, pg.InsertButton().Disabled())
}

func TestPasswordGeneratorMonotonicPolicyBoundsAndReadOnly(t *testing.T) {
	_ = test.NewTempApp(t)

	store := newViewMockStore()
	store.genFn = func(opts controller.GeneratePasswordOpts) (string, error) {
		return "generated-ok", nil
	}

	pg := NewPasswordGeneratorView(store, nil, nil, nil)

	// Apply strict monotonic store policy floors.
	pg.SetPolicy("corp", controller.EffectivePolicy{
		GenerateLength:  28,
		GenerateSymbols: true,
		GenerateStrict:  true,
		XKCDLength:      6,
	})

	assert.InDelta(t, 28.0, pg.LengthSlider().Min, 0.001)
	assert.Equal(t, "28", pg.LengthEntry().Text)
	assert.True(t, pg.SymbolsCheck().Checked)
	assert.True(t, pg.SymbolsCheck().Disabled(), "mandatory symbols policy must disable unchecking")
	assert.True(t, pg.StrictCheck().Checked)
	assert.True(t, pg.StrictCheck().Disabled(), "mandatory strict policy must disable unchecking")
	assert.Contains(t, pg.PolicyHintText(), "min length 28")

	// Attempting to weaken length below floor clamps back up to 28.
	pg.LengthEntry().SetText("8")
	pg.LengthSlider().SetValue(6)
	pg.SymbolsCheck().SetChecked(false)
	pg.StrictCheck().SetChecked(false)

	eff := pg.EffectiveOptions()
	assert.Equal(t, "corp", eff.Mount)
	assert.Equal(t, 28, eff.Length, "length must never drop below policy floor")
	assert.True(t, eff.Symbols, "symbols must never weaken below policy floor")
	assert.True(t, eff.Strict, "strict must never weaken below policy floor")

	// Generation passes clamped bounds to StoreClient and updates entry text to clamped value.
	_, err := pg.Generate(t.Context())
	require.NoError(t, err)
	opts, _ := store.LastGenOpts()
	assert.Equal(t, 28, opts.Length)
	assert.True(t, opts.Symbols)
	assert.True(t, opts.Strict)
	assert.Equal(t, "28", pg.LengthEntry().Text)

	// Tightening above policy floor (e.g. 40) is permitted.
	pg.LengthEntry().SetText("40")
	eff = pg.EffectiveOptions()
	assert.Equal(t, 40, eff.Length)

	// XKCD mode enforces monotonic XKCDLength floor.
	pg.ModeSelect().SetSelected(pwgenModeLabelXKCD)
	assert.InDelta(t, 6.0, pg.LengthSlider().Min, 0.001)
	pg.LengthEntry().SetText("2")
	eff = pg.EffectiveOptions()
	assert.Equal(t, 6, eff.Words, "XKCD word count must never drop below policy floor")

	// Read-only policy hard-disables controls, wipes preview, and refuses Generate().
	pg.SetPolicy("ro", controller.EffectivePolicy{ReadOnly: true})
	assert.Empty(t, pg.PreviewText(), "switching to read-only must wipe generated preview")
	assert.True(t, pg.GenerateButton().Disabled())
	assert.True(t, pg.InsertButton().Disabled())
	assert.True(t, pg.ModeSelect().Disabled())
	assert.True(t, pg.LengthEntry().Disabled())

	_, err = pg.Generate(t.Context())
	require.ErrorIs(t, err, controller.ErrReadOnly)
}

func TestPasswordGeneratorSanitizesUntrustedErrors(t *testing.T) {
	_ = test.NewTempApp(t)

	store := newViewMockStore()
	store.genFn = func(_ controller.GeneratePasswordOpts) (string, error) {
		return "", errors.New("backend\u202e\x1b[31m failed")
	}

	var statusMsg string
	pg := NewPasswordGeneratorView(store, nil, nil, func(msg string) {
		statusMsg = msg
	})

	_, err := pg.Generate(t.Context())
	require.Error(t, err)
	assert.NotContains(t, statusMsg, "\u202e")
	assert.NotContains(t, statusMsg, "\x1b")
	assert.Contains(t, statusMsg, "backend[31m failed")
}

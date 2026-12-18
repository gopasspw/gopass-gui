package uitheme

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestThemeModesFontsSizesAndPreferences(t *testing.T) {
	app := test.NewTempApp(t)
	prefs := app.Preferences()

	// Default configuration uses Auto mode, Go fonts, and default 14pt text.
	defCfg := LoadConfig(prefs)
	assert.Equal(t, ModeAuto, defCfg.Mode)
	assert.Equal(t, FontGo, defCfg.Font)
	assert.Equal(t, FontSizeDefault, defCfg.FontSize)

	// Persist and reload custom non-secret preferences.
	custom := Config{
		Mode:     ModeLight,
		Font:     FontNoto,
		FontSize: FontSizeComfortable,
	}
	SaveConfig(prefs, custom)
	assert.Equal(t, custom, LoadConfig(prefs))

	// Auto mode tracks the system variant dynamically.
	autoTheme := New(Config{Mode: ModeAuto, Font: FontGo, FontSize: FontSizeDefault})
	assert.Equal(t, theme.VariantLight, autoTheme.EffectiveVariant(theme.VariantLight))
	assert.Equal(t, theme.VariantDark, autoTheme.EffectiveVariant(theme.VariantDark))
	assert.NotEqual(t,
		autoTheme.Color(theme.ColorNameBackground, theme.VariantLight),
		autoTheme.Color(theme.ColorNameBackground, theme.VariantDark),
	)

	// Light and Dark modes force their respective variants regardless of OS setting.
	lightTheme := New(Config{Mode: ModeLight, Font: FontGo, FontSize: FontSizeCompact})
	assert.Equal(t, theme.VariantLight, lightTheme.EffectiveVariant(theme.VariantDark))
	assert.Equal(t, lightPalette[theme.ColorNameBackground], lightTheme.Color(theme.ColorNameBackground, theme.VariantDark))
	assert.Equal(t, lightPalette[ColorNameCardBackground], lightTheme.Color(ColorNameCardBackground, theme.VariantDark))
	assert.InDelta(t, float32(13), lightTheme.Size(theme.SizeNameText), 0.001)

	darkTheme := New(Config{Mode: ModeDark, Font: FontGo, FontSize: FontSizeLarge})
	assert.Equal(t, theme.VariantDark, darkTheme.EffectiveVariant(theme.VariantLight))
	assert.Equal(t, darkPalette[theme.ColorNameBackground], darkTheme.Color(theme.ColorNameBackground, theme.VariantLight))
	assert.Equal(t, darkPalette[ColorNameCardBackground], darkTheme.Color(ColorNameCardBackground, theme.VariantLight))
	assert.InDelta(t, float32(16), darkTheme.Size(theme.SizeNameText), 0.001)

	// Go font faces resolve distinctly for regular, bold, italic, and monospace.
	assert.Equal(t, "Go-Regular.ttf", autoTheme.Font(fyne.TextStyle{}).Name())
	assert.Equal(t, "Go-Bold.ttf", autoTheme.Font(fyne.TextStyle{Bold: true}).Name())
	assert.Equal(t, "Go-Italic.ttf", autoTheme.Font(fyne.TextStyle{Italic: true}).Name())
	assert.Equal(t, "Go-BoldItalic.ttf", autoTheme.Font(fyne.TextStyle{Bold: true, Italic: true}).Name())
	assert.Equal(t, "Go-Mono.ttf", autoTheme.Font(fyne.TextStyle{Monospace: true}).Name())
	assert.Equal(t, "Go-Mono-Bold.ttf", autoTheme.Font(fyne.TextStyle{Monospace: true, Bold: true}).Name())

	// Noto mode falls back to Fyne's built-in Noto/DejaVu fonts.
	notoTheme := New(Config{Mode: ModeAuto, Font: FontNoto, FontSize: FontSizeDefault})
	assert.NotEqual(t, "Go-Regular.ttf", notoTheme.Font(fyne.TextStyle{}).Name())

	// NextMode cycles cleanly.
	assert.Equal(t, ModeLight, NextMode(ModeAuto))
	assert.Equal(t, ModeDark, NextMode(ModeLight))
	assert.Equal(t, ModeAuto, NextMode(ModeDark))

	// Label round-trips.
	for _, m := range []Mode{ModeAuto, ModeLight, ModeDark} {
		assert.Equal(t, m, ModeFromLabel(ModeLabel(m)))
	}

	for _, f := range []FontFamily{FontGo, FontNoto} {
		assert.Equal(t, f, FontFamilyFromLabel(FontFamilyLabel(f)))
	}

	for _, sz := range []FontSize{FontSizeCompact, FontSizeDefault, FontSizeComfortable, FontSizeLarge} {
		assert.Equal(t, sz, FontSizeFromLabel(FontSizeLabel(sz)))
	}

	// Clone produces a distinct pointer with identical config for cache invalidation.
	cloned := autoTheme.Clone()
	require.NotNil(t, cloned)
	assert.NotSame(t, autoTheme, cloned)
	assert.Equal(t, autoTheme.Config(), cloned.Config())

	// ColorFor resolves against active app theme.
	app.Settings().SetTheme(lightTheme)
	assert.Equal(t, lightPalette[ColorNameCardBackground], ColorFor(ColorNameCardBackground))
	app.Settings().SetTheme(darkTheme)
	assert.Equal(t, darkPalette[ColorNameCardBackground], ColorFor(ColorNameCardBackground))
}

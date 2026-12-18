// Package uitheme provides the custom gopass Light/Dark/Auto Fyne theme,
// typography configuration, non-secret preference persistence, and Linux Wayland
// fractional-scale font-cache settle helpers.
package uitheme

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

const (
	// PrefThemeMode is the non-secret preference key storing "auto", "light", or "dark".
	PrefThemeMode = "gui.theme"

	// PrefFontFamily is the non-secret preference key storing "go" or "noto".
	PrefFontFamily = "gui.font"

	// PrefFontSize is the non-secret preference key storing the UI text scale preset.
	PrefFontSize = "gui.font-size"
)

// Custom semantic theme color names resolved by Theme.Color for polished
// elevated cards, navigation rail surfaces, and badges.
const (
	ColorNameCardBackground         fyne.ThemeColorName = "gopassCardBackground"
	ColorNameCardBorder             fyne.ThemeColorName = "gopassCardBorder"
	ColorNameSidebarBackground      fyne.ThemeColorName = "gopassSidebarBackground"
	ColorNameMutedForeground        fyne.ThemeColorName = "gopassMutedForeground"
	ColorNameBadgeBackground        fyne.ThemeColorName = "gopassBadgeBackground"
	ColorNameAccentBadgeBackground  fyne.ThemeColorName = "gopassAccentBadgeBackground"
	ColorNameWarningBadgeBackground fyne.ThemeColorName = "gopassWarningBadgeBackground"
	ColorNameDangerBadgeBackground  fyne.ThemeColorName = "gopassDangerBadgeBackground"
)

// Mode controls whether gopass-gui follows the OS appearance or forces Light/Dark.
type Mode string

const (
	// ModeAuto follows the operating system's light/dark appearance (default).
	ModeAuto Mode = "auto"

	// ModeLight forces the gopass Light palette.
	ModeLight Mode = "light"

	// ModeDark forces the gopass Dark palette.
	ModeDark Mode = "dark"
)

const (
	modeLabelAuto  = "Auto (System)"
	modeLabelLight = "Light"
	modeLabelDark  = "Dark"
)

// ParseMode normalizes a stored preference string into a valid Mode (default Auto).
func ParseMode(raw string) Mode {
	switch Mode(raw) {
	case ModeLight:
		return ModeLight
	case ModeDark:
		return ModeDark
	case ModeAuto:
		return ModeAuto
	default:
		return ModeAuto
	}
}

// ModeOptions returns display labels for the Settings theme mode selector.
func ModeOptions() []string {
	return []string{modeLabelAuto, modeLabelLight, modeLabelDark}
}

// ModeLabel returns the human-readable label for m.
func ModeLabel(m Mode) string {
	switch m {
	case ModeLight:
		return modeLabelLight
	case ModeDark:
		return modeLabelDark
	case ModeAuto:
		return modeLabelAuto
	default:
		return modeLabelAuto
	}
}

// ModeFromLabel maps a Settings dropdown label back to a Mode.
func ModeFromLabel(label string) Mode {
	switch label {
	case modeLabelLight:
		return ModeLight
	case modeLabelDark:
		return ModeDark
	case modeLabelAuto:
		return ModeAuto
	default:
		return ModeAuto
	}
}

// NextMode cycles through Auto -> Light -> Dark -> Auto for quick toggles.
func NextMode(m Mode) Mode {
	switch m {
	case ModeAuto:
		return ModeLight
	case ModeLight:
		return ModeDark
	case ModeDark:
		return ModeAuto
	default:
		return ModeLight
	}
}

// Config holds strictly non-secret UI appearance settings.
type Config struct {
	Mode     Mode
	Font     FontFamily
	FontSize FontSize
}

// DefaultConfig returns the default gopass-gui theme configuration (Auto mode,
// crisp Go Sans/Mono typography, default 14pt scale).
func DefaultConfig() Config {
	return Config{
		Mode:     ModeAuto,
		Font:     FontGo,
		FontSize: FontSizeDefault,
	}
}

// LoadConfig reads non-secret appearance settings from prefs, falling back to
// DefaultConfig when prefs is nil or unset.
func LoadConfig(prefs fyne.Preferences) Config {
	if prefs == nil {
		return DefaultConfig()
	}

	return Config{
		Mode:     ParseMode(prefs.StringWithFallback(PrefThemeMode, string(ModeAuto))),
		Font:     ParseFontFamily(prefs.StringWithFallback(PrefFontFamily, string(FontGo))),
		FontSize: ParseFontSize(prefs.StringWithFallback(PrefFontSize, string(FontSizeDefault))),
	}
}

// SaveConfig persists non-secret appearance settings to prefs.
func SaveConfig(prefs fyne.Preferences, cfg Config) {
	if prefs == nil {
		return
	}

	prefs.SetString(PrefThemeMode, string(ParseMode(string(cfg.Mode))))
	prefs.SetString(PrefFontFamily, string(ParseFontFamily(string(cfg.Font))))
	prefs.SetString(PrefFontSize, string(ParseFontSize(string(cfg.FontSize))))
}

// Theme implements fyne.Theme with refined gopass Light & Dark palettes,
// explicit Auto/Light/Dark mode resolution, and configurable typography.
type Theme struct {
	base fyne.Theme
	cfg  Config
}

// Compile-time check that *Theme satisfies fyne.Theme.
var _ fyne.Theme = (*Theme)(nil)

// New constructs a gopass Theme with the provided configuration.
func New(cfg Config) *Theme {
	cfg.Mode = ParseMode(string(cfg.Mode))
	cfg.Font = ParseFontFamily(string(cfg.Font))
	cfg.FontSize = ParseFontSize(string(cfg.FontSize))

	return &Theme{
		base: theme.DefaultTheme(),
		cfg:  cfg,
	}
}

// Clone returns a fresh *Theme instance with identical configuration, useful
// when forcing Fyne's settings listener to flush cached font textures.
func (t *Theme) Clone() *Theme {
	if t == nil {
		return New(DefaultConfig())
	}

	return New(t.cfg)
}

// Config returns the active appearance configuration.
func (t *Theme) Config() Config {
	if t == nil {
		return DefaultConfig()
	}

	return t.cfg
}

// EffectiveVariant resolves the Light/Dark variant taking the user's mode
// override into account.
func (t *Theme) EffectiveVariant(systemVariant fyne.ThemeVariant) fyne.ThemeVariant {
	if t == nil {
		return systemVariant
	}

	switch t.cfg.Mode {
	case ModeLight:
		return theme.VariantLight
	case ModeDark:
		return theme.VariantDark
	case ModeAuto:
		return systemVariant
	default:
		return systemVariant
	}
}

// Color resolves a named theme color for the effective Light or Dark variant.
func (t *Theme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	eff := t.EffectiveVariant(variant)
	if eff == theme.VariantLight {
		if c, ok := lightPalette[name]; ok {
			return c
		}
	} else {
		if c, ok := darkPalette[name]; ok {
			return c
		}
	}

	return t.base.Color(name, eff)
}

// Font resolves UI and monospace font resources according to the configured FontFamily.
func (t *Theme) Font(style fyne.TextStyle) fyne.Resource {
	if t != nil && t.cfg.Font == FontGo {
		return resolveGoFont(style)
	}

	return t.base.Font(style)
}

// Icon delegates standard Fyne icons to the built-in theme.
func (t *Theme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return t.base.Icon(name)
}

// Size resolves typography, spacing, and modern rounded corner metrics.
func (t *Theme) Size(name fyne.ThemeSizeName) float32 {
	baseText := baseTextSize(t.cfg.FontSize)
	scaleDelta := baseText - 14

	switch name {
	case theme.SizeNameText:
		return baseText
	case theme.SizeNameHeadingText:
		return 22 + scaleDelta
	case theme.SizeNameSubHeadingText:
		return 16 + scaleDelta
	case theme.SizeNameCaptionText:
		return 11.5 + scaleDelta*0.5
	case theme.SizeNamePadding:
		return 6
	case theme.SizeNameInnerPadding:
		return 9
	case theme.SizeNameInputRadius:
		return 6
	case theme.SizeNameButtonRadius:
		return 6
	case theme.SizeNameSelectionRadius:
		return 6
	case theme.SizeNameCardRadius:
		return 8
	case theme.SizeNameDialogRadius:
		return 10
	case theme.SizeNamePopupRadius:
		return 8
	case theme.SizeNameMenuRadius:
		return 8
	case theme.SizeNameSeparatorThickness:
		return 1
	default:
		return t.base.Size(name)
	}
}

// ColorFor resolves a semantic uitheme color against the current Fyne app's
// active theme and variant (with safe fallback when running under unit tests
// using Fyne's default theme).
func ColorFor(name fyne.ThemeColorName) color.Color {
	cur := theme.Current()
	variant := theme.VariantLight
	if a := fyne.CurrentApp(); a != nil && a.Settings() != nil {
		variant = a.Settings().ThemeVariant()
	}

	if gt, ok := cur.(*Theme); ok {
		return gt.Color(name, variant)
	}

	if variant == theme.VariantLight {
		if c, ok := lightPalette[name]; ok {
			return c
		}
	} else {
		if c, ok := darkPalette[name]; ok {
			return c
		}
	}

	return cur.Color(name, variant)
}

var lightPalette = map[fyne.ThemeColorName]color.Color{
	theme.ColorNameBackground:          color.NRGBA{R: 0xF3, G: 0xF6, B: 0xFA, A: 0xFF},
	theme.ColorNameOverlayBackground:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameMenuBackground:      color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameHeaderBackground:    color.NRGBA{R: 0xEB, G: 0xF0, B: 0xF6, A: 0xFF},
	theme.ColorNameInputBackground:     color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameInputBorder:         color.NRGBA{R: 0xC8, G: 0xD3, B: 0xE1, A: 0xFF},
	theme.ColorNameSeparator:           color.NRGBA{R: 0xDC, G: 0xE3, B: 0xEE, A: 0xFF},
	theme.ColorNameButton:              color.NRGBA{R: 0xE8, G: 0xEE, B: 0xF5, A: 0xFF},
	theme.ColorNameHover:               color.NRGBA{R: 0xDD, G: 0xE7, B: 0xF2, A: 0xFF},
	theme.ColorNamePressed:             color.NRGBA{R: 0xCE, G: 0xDC, B: 0xEB, A: 0xFF},
	theme.ColorNameFocus:               color.NRGBA{R: 0x0E, G: 0x8F, B: 0xA3, A: 0xFF},
	theme.ColorNamePrimary:             color.NRGBA{R: 0x0E, G: 0x8F, B: 0xA3, A: 0xFF},
	theme.ColorNameHyperlink:           color.NRGBA{R: 0x0A, G: 0x76, B: 0x88, A: 0xFF},
	theme.ColorNameSelection:           color.NRGBA{R: 0x0E, G: 0x8F, B: 0xA3, A: 0x2B},
	theme.ColorNameForeground:          color.NRGBA{R: 0x13, G: 0x1B, B: 0x26, A: 0xFF},
	theme.ColorNameForegroundOnPrimary: color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameForegroundOnError:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameForegroundOnSuccess: color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameForegroundOnWarning: color.NRGBA{R: 0x13, G: 0x1B, B: 0x26, A: 0xFF},
	theme.ColorNamePlaceHolder:         color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
	theme.ColorNameDisabled:            color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	theme.ColorNameDisabledButton:      color.NRGBA{R: 0xE3, G: 0xE8, B: 0xF0, A: 0xFF},
	theme.ColorNameWarning:             color.NRGBA{R: 0xE0, G: 0x9F, B: 0x00, A: 0xFF},
	theme.ColorNameError:               color.NRGBA{R: 0xD9, G: 0x2D, B: 0x20, A: 0xFF},
	theme.ColorNameSuccess:             color.NRGBA{R: 0x15, G: 0x80, B: 0x3D, A: 0xFF},
	theme.ColorNameShadow:              color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x1A},
	ColorNameCardBackground:            color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	ColorNameCardBorder:                color.NRGBA{R: 0xDC, G: 0xE3, B: 0xEE, A: 0xFF},
	ColorNameSidebarBackground:         color.NRGBA{R: 0xEA, G: 0xEF, B: 0xF6, A: 0xFF},
	ColorNameMutedForeground:           color.NRGBA{R: 0x52, G: 0x60, B: 0x75, A: 0xFF},
	ColorNameBadgeBackground:           color.NRGBA{R: 0xE4, G: 0xEC, B: 0xF5, A: 0xFF},
	ColorNameAccentBadgeBackground:     color.NRGBA{R: 0xD8, G: 0xF3, B: 0xF7, A: 0xFF},
	ColorNameWarningBadgeBackground:    color.NRGBA{R: 0xFE, G: 0xF3, B: 0xC7, A: 0xFF},
	ColorNameDangerBadgeBackground:     color.NRGBA{R: 0xFE, G: 0xE2, B: 0xE2, A: 0xFF},
}

var darkPalette = map[fyne.ThemeColorName]color.Color{
	theme.ColorNameBackground:          color.NRGBA{R: 0x14, G: 0x1A, B: 0x23, A: 0xFF},
	theme.ColorNameOverlayBackground:   color.NRGBA{R: 0x1C, G: 0x24, B: 0x30, A: 0xFF},
	theme.ColorNameMenuBackground:      color.NRGBA{R: 0x1C, G: 0x24, B: 0x30, A: 0xFF},
	theme.ColorNameHeaderBackground:    color.NRGBA{R: 0x10, G: 0x15, B: 0x1D, A: 0xFF},
	theme.ColorNameInputBackground:     color.NRGBA{R: 0x0F, G: 0x14, B: 0x1C, A: 0xFF},
	theme.ColorNameInputBorder:         color.NRGBA{R: 0x30, G: 0x3C, B: 0x4F, A: 0xFF},
	theme.ColorNameSeparator:           color.NRGBA{R: 0x26, G: 0x31, B: 0x42, A: 0xFF},
	theme.ColorNameButton:              color.NRGBA{R: 0x23, G: 0x2D, B: 0x3D, A: 0xFF},
	theme.ColorNameHover:               color.NRGBA{R: 0x2C, G: 0x38, B: 0x4B, A: 0xFF},
	theme.ColorNamePressed:             color.NRGBA{R: 0x35, G: 0x44, B: 0x5B, A: 0xFF},
	theme.ColorNameFocus:               color.NRGBA{R: 0x2D, G: 0xC5, B: 0xDC, A: 0xFF},
	theme.ColorNamePrimary:             color.NRGBA{R: 0x1A, G: 0xA6, B: 0xBC, A: 0xFF},
	theme.ColorNameHyperlink:           color.NRGBA{R: 0x4F, G: 0xD6, B: 0xEB, A: 0xFF},
	theme.ColorNameSelection:           color.NRGBA{R: 0x2D, G: 0xC5, B: 0xDC, A: 0x38},
	theme.ColorNameForeground:          color.NRGBA{R: 0xEE, G: 0xF2, B: 0xF7, A: 0xFF},
	theme.ColorNameForegroundOnPrimary: color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameForegroundOnError:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
	theme.ColorNameForegroundOnSuccess: color.NRGBA{R: 0x0B, G: 0x17, B: 0x0F, A: 0xFF},
	theme.ColorNameForegroundOnWarning: color.NRGBA{R: 0x13, G: 0x1B, B: 0x26, A: 0xFF},
	theme.ColorNamePlaceHolder:         color.NRGBA{R: 0x7F, G: 0x8F, B: 0xA6, A: 0xFF},
	theme.ColorNameDisabled:            color.NRGBA{R: 0x5C, G: 0x6B, B: 0x80, A: 0xFF},
	theme.ColorNameDisabledButton:      color.NRGBA{R: 0x1C, G: 0x23, B: 0x2F, A: 0xFF},
	theme.ColorNameWarning:             color.NRGBA{R: 0xF5, G: 0xB8, B: 0x00, A: 0xFF},
	theme.ColorNameError:               color.NRGBA{R: 0xF0, G: 0x52, B: 0x52, A: 0xFF},
	theme.ColorNameSuccess:             color.NRGBA{R: 0x4A, G: 0xDE, B: 0x80, A: 0xFF},
	theme.ColorNameShadow:              color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0x59},
	ColorNameCardBackground:            color.NRGBA{R: 0x1B, G: 0x23, B: 0x2F, A: 0xFF},
	ColorNameCardBorder:                color.NRGBA{R: 0x2B, G: 0x36, B: 0x48, A: 0xFF},
	ColorNameSidebarBackground:         color.NRGBA{R: 0x10, G: 0x15, B: 0x1D, A: 0xFF},
	ColorNameMutedForeground:           color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xFF},
	ColorNameBadgeBackground:           color.NRGBA{R: 0x23, G: 0x2E, B: 0x3F, A: 0xFF},
	ColorNameAccentBadgeBackground:     color.NRGBA{R: 0x12, G: 0x38, B: 0x42, A: 0xFF},
	ColorNameWarningBadgeBackground:    color.NRGBA{R: 0x3D, G: 0x2F, B: 0x0F, A: 0xFF},
	ColorNameDangerBadgeBackground:     color.NRGBA{R: 0x3D, G: 0x1B, B: 0x22, A: 0xFF},
}

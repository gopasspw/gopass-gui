package uitheme

import (
	"os"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gobolditalic"
	"golang.org/x/image/font/gofont/goitalic"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/gomonobold"
	"golang.org/x/image/font/gofont/gomonobolditalic"
	"golang.org/x/image/font/gofont/gomonoitalic"
	"golang.org/x/image/font/gofont/goregular"
)

// FontFamily selects the UI and monospace font pairing used by gopass-gui.
type FontFamily string

const (
	// FontGo uses Bigelow & Holmes' Go Sans + Go Mono (BSD-3-Clause, bundled via
	// golang.org/x/image) for crisp unhinted rendering and unambiguous password glyphs.
	FontGo FontFamily = "go"

	// FontNoto uses Fyne's built-in Noto Sans + DejaVu Sans Mono fallback fonts.
	FontNoto FontFamily = "noto"
)

const (
	fontLabelGo   = "Go Sans & Go Mono (Crisp)"
	fontLabelNoto = "Fyne Default (Noto Sans)"
)

var (
	goRegularRes    = fyne.NewStaticResource("Go-Regular.ttf", goregular.TTF)
	goBoldRes       = fyne.NewStaticResource("Go-Bold.ttf", gobold.TTF)
	goItalicRes     = fyne.NewStaticResource("Go-Italic.ttf", goitalic.TTF)
	goBoldItalicRes = fyne.NewStaticResource("Go-BoldItalic.ttf", gobolditalic.TTF)
	goMonoRes       = fyne.NewStaticResource("Go-Mono.ttf", gomono.TTF)
	goMonoBoldRes   = fyne.NewStaticResource("Go-Mono-Bold.ttf", gomonobold.TTF)
	goMonoItalicRes = fyne.NewStaticResource("Go-Mono-Italic.ttf", gomonoitalic.TTF)
	goMonoBIRec     = fyne.NewStaticResource("Go-Mono-BoldItalic.ttf", gomonobolditalic.TTF)
)

// ParseFontFamily normalizes a stored preference string into a valid FontFamily.
func ParseFontFamily(raw string) FontFamily {
	switch FontFamily(raw) {
	case FontGo:
		return FontGo
	case FontNoto:
		return FontNoto
	default:
		return FontGo
	}
}

// FontFamilyOptions returns human-readable labels for the Settings font selector.
func FontFamilyOptions() []string {
	return []string{fontLabelGo, fontLabelNoto}
}

// FontFamilyLabel returns the display label corresponding to family.
func FontFamilyLabel(family FontFamily) string {
	switch family {
	case FontNoto:
		return fontLabelNoto
	case FontGo:
		return fontLabelGo
	default:
		return fontLabelGo
	}
}

// FontFamilyFromLabel maps a Settings dropdown label back to a FontFamily.
func FontFamilyFromLabel(label string) FontFamily {
	switch label {
	case fontLabelNoto:
		return FontNoto
	case fontLabelGo:
		return FontGo
	default:
		return FontGo
	}
}

// FontSize selects the base UI text scale.
type FontSize string

const (
	// FontSizeCompact renders slightly denser 13pt body text.
	FontSizeCompact FontSize = "compact"

	// FontSizeDefault renders standard 14pt body text.
	FontSizeDefault FontSize = "default"

	// FontSizeComfortable renders slightly larger 15pt body text.
	FontSizeComfortable FontSize = "comfortable"

	// FontSizeLarge renders 16pt body text for high-DPI or accessibility comfort.
	FontSizeLarge FontSize = "large"
)

const (
	fontSizeLabelCompact     = "Compact (13pt)"
	fontSizeLabelDefault     = "Default (14pt)"
	fontSizeLabelComfortable = "Comfortable (15pt)"
	fontSizeLabelLarge       = "Large (16pt)"
)

// ParseFontSize normalizes a stored preference string into a valid FontSize.
func ParseFontSize(raw string) FontSize {
	switch FontSize(raw) {
	case FontSizeCompact:
		return FontSizeCompact
	case FontSizeDefault:
		return FontSizeDefault
	case FontSizeComfortable:
		return FontSizeComfortable
	case FontSizeLarge:
		return FontSizeLarge
	default:
		return FontSizeDefault
	}
}

// FontSizeOptions returns human-readable labels for the Settings font size selector.
func FontSizeOptions() []string {
	return []string{
		fontSizeLabelCompact,
		fontSizeLabelDefault,
		fontSizeLabelComfortable,
		fontSizeLabelLarge,
	}
}

// FontSizeLabel returns the display label corresponding to sz.
func FontSizeLabel(sz FontSize) string {
	switch sz {
	case FontSizeCompact:
		return fontSizeLabelCompact
	case FontSizeComfortable:
		return fontSizeLabelComfortable
	case FontSizeLarge:
		return fontSizeLabelLarge
	case FontSizeDefault:
		return fontSizeLabelDefault
	default:
		return fontSizeLabelDefault
	}
}

// FontSizeFromLabel maps a Settings dropdown label back to a FontSize.
func FontSizeFromLabel(label string) FontSize {
	switch label {
	case fontSizeLabelCompact:
		return FontSizeCompact
	case fontSizeLabelComfortable:
		return FontSizeComfortable
	case fontSizeLabelLarge:
		return FontSizeLarge
	case fontSizeLabelDefault:
		return FontSizeDefault
	default:
		return FontSizeDefault
	}
}

func baseTextSize(sz FontSize) float32 {
	switch sz {
	case FontSizeCompact:
		return 13
	case FontSizeComfortable:
		return 15
	case FontSizeLarge:
		return 16
	case FontSizeDefault:
		return 14
	default:
		return 14
	}
}

func resolveGoFont(style fyne.TextStyle) fyne.Resource {
	if style.Symbol {
		return theme.DefaultTheme().Font(style)
	}

	// Respect explicit user FYNE_FONT overrides when set in the environment.
	if style.Monospace {
		if os.Getenv("FYNE_FONT_MONOSPACE") != "" {
			return theme.DefaultTheme().Font(style)
		}

		switch {
		case style.Bold && style.Italic:
			return goMonoBIRec
		case style.Bold:
			return goMonoBoldRes
		case style.Italic:
			return goMonoItalicRes
		default:
			return goMonoRes
		}
	}

	if os.Getenv("FYNE_FONT") != "" {
		return theme.DefaultTheme().Font(style)
	}

	switch {
	case style.Bold && style.Italic:
		return goBoldItalicRes
	case style.Bold:
		return goBoldRes
	case style.Italic:
		return goItalicRes
	default:
		return goRegularRes
	}
}

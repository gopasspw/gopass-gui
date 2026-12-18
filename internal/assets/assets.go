// Package assets embeds static visual branding resources (the gopass logo and
// square application icon) directly into the gopass-gui binary.
package assets

import (
	_ "embed"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
)

//go:embed logo.png
var logoPNG []byte

//go:embed icon.png
var iconPNG []byte

var (
	logoResource = fyne.NewStaticResource("gopass-logo.png", logoPNG)
	iconResource = fyne.NewStaticResource("gopass-icon.png", iconPNG)
)

// Logo returns the embedded full gopass mascot logo PNG resource.
func Logo() fyne.Resource {
	return logoResource
}

// AppIcon returns the embedded 512x512 square gopass application icon resource.
func AppIcon() fyne.Resource {
	return iconResource
}

// NewLogoImage creates a smoothly scaled, aspect-preserving gopass logo image
// bounded to at least minWidth x minHeight.
func NewLogoImage(minWidth, minHeight float32) *canvas.Image {
	img := canvas.NewImageFromResource(logoResource)
	img.FillMode = canvas.ImageFillContain
	img.ScaleMode = canvas.ImageScaleSmooth
	img.SetMinSize(fyne.NewSize(minWidth, minHeight))

	return img
}

// NewIconImage creates a smoothly scaled, aspect-preserving square gopass icon
// image bounded to at least size x size.
func NewIconImage(size float32) *canvas.Image {
	img := canvas.NewImageFromResource(iconResource)
	img.FillMode = canvas.ImageFillContain
	img.ScaleMode = canvas.ImageScaleSmooth
	img.SetMinSize(fyne.NewSize(size, size))

	return img
}

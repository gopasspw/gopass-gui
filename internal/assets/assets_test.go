package assets

import (
	"bytes"
	"image/png"
	"testing"

	"fyne.io/fyne/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEmbeddedResourcesDecodeAsValidPNGs(t *testing.T) {
	t.Parallel()

	logo := Logo()
	require.NotNil(t, logo)
	assert.Equal(t, "gopass-logo.png", logo.Name())
	logoImg, err := png.Decode(bytes.NewReader(logo.Content()))
	require.NoError(t, err)
	assert.Positive(t, logoImg.Bounds().Dx())
	assert.Positive(t, logoImg.Bounds().Dy())

	icon := AppIcon()
	require.NotNil(t, icon)
	assert.Equal(t, "gopass-icon.png", icon.Name())
	iconImg, err := png.Decode(bytes.NewReader(icon.Content()))
	require.NoError(t, err)
	assert.Equal(t, iconImg.Bounds().Dx(), iconImg.Bounds().Dy(), "app icon should be square")

	logoCanvas := NewLogoImage(96, 148)
	assert.Equal(t, fyne.NewSize(96, 148), logoCanvas.MinSize())

	iconCanvas := NewIconImage(28)
	assert.Equal(t, fyne.NewSize(28, 28), iconCanvas.MinSize())
}

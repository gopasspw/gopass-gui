package views

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const (
	defaultCardPadding   float32 = 14
	defaultCardRadius    float32 = 8
	defaultPillPadH      float32 = 8
	defaultPillPadV      float32 = 3
	defaultPillRadius    float32 = 10
	defaultPillTextScale float32 = 0.86
)

// SurfaceCard renders content inside a rounded, subtly bordered surface whose
// fill and stroke colors adapt automatically to Light, Dark, and Auto themes.
type SurfaceCard struct {
	widget.BaseWidget

	content fyne.CanvasObject
	padding float32
	radius  float32
}

// NewSurfaceCard wraps content in a theme-reactive rounded card with standard padding.
func NewSurfaceCard(content fyne.CanvasObject) *SurfaceCard {
	return NewSurfaceCardWithPadding(content, defaultCardPadding)
}

// NewSurfaceCardWithPadding wraps content in a theme-reactive rounded card with custom padding.
func NewSurfaceCardWithPadding(content fyne.CanvasObject, padding float32) *SurfaceCard {
	c := &SurfaceCard{
		content: content,
		padding: padding,
		radius:  defaultCardRadius,
	}
	c.ExtendBaseWidget(c)

	return c
}

// CreateRenderer implements fyne.Widget.
func (c *SurfaceCard) CreateRenderer() fyne.WidgetRenderer {
	bg := canvas.NewRectangle(uitheme.ColorFor(uitheme.ColorNameCardBackground))
	bg.CornerRadius = c.radius
	bg.StrokeColor = uitheme.ColorFor(uitheme.ColorNameCardBorder)
	bg.StrokeWidth = 1

	objs := []fyne.CanvasObject{bg}
	if c.content != nil {
		objs = append(objs, c.content)
	}

	return &surfaceCardRenderer{
		card: c,
		bg:   bg,
		objs: objs,
	}
}

type surfaceCardRenderer struct {
	card *SurfaceCard
	bg   *canvas.Rectangle
	objs []fyne.CanvasObject
}

func (r *surfaceCardRenderer) Layout(size fyne.Size) {
	r.bg.Resize(size)
	r.bg.Move(fyne.NewPos(0, 0))

	if r.card.content != nil {
		pad := r.card.padding
		innerW := max(size.Width-2*pad, 0)
		innerH := max(size.Height-2*pad, 0)
		r.card.content.Move(fyne.NewPos(pad, pad))
		r.card.content.Resize(fyne.NewSize(innerW, innerH))
	}
}

func (r *surfaceCardRenderer) MinSize() fyne.Size {
	pad := r.card.padding
	if r.card.content == nil {
		return fyne.NewSize(2*pad, 2*pad)
	}

	inner := r.card.content.MinSize()

	return fyne.NewSize(inner.Width+2*pad, inner.Height+2*pad)
}

func (r *surfaceCardRenderer) Refresh() {
	r.bg.FillColor = uitheme.ColorFor(uitheme.ColorNameCardBackground)
	r.bg.StrokeColor = uitheme.ColorFor(uitheme.ColorNameCardBorder)
	r.bg.CornerRadius = r.card.radius
	r.bg.Refresh()
	if r.card.content != nil {
		r.card.content.Refresh()
	}
}

func (r *surfaceCardRenderer) Objects() []fyne.CanvasObject { return r.objs }
func (r *surfaceCardRenderer) Destroy()                     {}

// SurfacePanel renders content on a theme-reactive background surface (such as
// the left navigation rail or status strip).
type SurfacePanel struct {
	widget.BaseWidget

	bgColor fyne.ThemeColorName
	padding float32
	content fyne.CanvasObject
}

// NewSurfacePanel wraps content inside a padded, theme-reactive panel.
func NewSurfacePanel(bgColor fyne.ThemeColorName, padding float32, content fyne.CanvasObject) *SurfacePanel {
	p := &SurfacePanel{
		bgColor: bgColor,
		padding: padding,
		content: content,
	}
	p.ExtendBaseWidget(p)

	return p
}

// CreateRenderer implements fyne.Widget.
func (p *SurfacePanel) CreateRenderer() fyne.WidgetRenderer {
	bg := canvas.NewRectangle(uitheme.ColorFor(p.bgColor))
	objs := []fyne.CanvasObject{bg}
	if p.content != nil {
		objs = append(objs, p.content)
	}

	return &surfacePanelRenderer{
		panel: p,
		bg:    bg,
		objs:  objs,
	}
}

type surfacePanelRenderer struct {
	panel *SurfacePanel
	bg    *canvas.Rectangle
	objs  []fyne.CanvasObject
}

func (r *surfacePanelRenderer) Layout(size fyne.Size) {
	r.bg.Resize(size)
	r.bg.Move(fyne.NewPos(0, 0))

	if r.panel.content != nil {
		pad := r.panel.padding
		innerW := max(size.Width-2*pad, 0)
		innerH := max(size.Height-2*pad, 0)
		r.panel.content.Move(fyne.NewPos(pad, pad))
		r.panel.content.Resize(fyne.NewSize(innerW, innerH))
	}
}

func (r *surfacePanelRenderer) MinSize() fyne.Size {
	pad := r.panel.padding
	if r.panel.content == nil {
		return fyne.NewSize(2*pad, 2*pad)
	}

	inner := r.panel.content.MinSize()

	return fyne.NewSize(inner.Width+2*pad, inner.Height+2*pad)
}

func (r *surfacePanelRenderer) Refresh() {
	r.bg.FillColor = uitheme.ColorFor(r.panel.bgColor)
	r.bg.Refresh()
	if r.panel.content != nil {
		r.panel.content.Refresh()
	}
}

func (r *surfacePanelRenderer) Objects() []fyne.CanvasObject { return r.objs }
func (r *surfacePanelRenderer) Destroy()                     {}

// PillTone selects the semantic color styling for StatusPill badges.
type PillTone int

const (
	// PillNeutral renders a subtle neutral pill badge.
	PillNeutral PillTone = iota
	// PillAccent renders a gopass cyan-accented pill badge.
	PillAccent
	// PillWarning renders a warm amber warning pill badge.
	PillWarning
	// PillDanger renders a high-visibility danger/read-only pill badge.
	PillDanger
)

// StatusPill renders a compact rounded theme-reactive status badge.
type StatusPill struct {
	widget.BaseWidget

	text string
	tone PillTone
}

// NewStatusPill constructs a compact rounded badge displaying sanitized text.
func NewStatusPill(text string, tone PillTone) *StatusPill {
	p := &StatusPill{
		text: sanitize.Untrusted(text),
		tone: tone,
	}
	p.ExtendBaseWidget(p)

	return p
}

// Set updates the badge's sanitized text and semantic tone.
func (p *StatusPill) Set(text string, tone PillTone) {
	p.text = sanitize.Untrusted(text)
	p.tone = tone
	p.Refresh()
}

// Text returns the sanitized badge text.
func (p *StatusPill) Text() string { return p.text }

// CreateRenderer implements fyne.Widget.
func (p *StatusPill) CreateRenderer() fyne.WidgetRenderer {
	bg := canvas.NewRectangle(p.fillColor())
	bg.CornerRadius = defaultPillRadius

	txt := canvas.NewText(p.text, p.textColor())
	txt.TextStyle = fyne.TextStyle{Bold: true}
	txt.TextSize = theme.Size(theme.SizeNameText) * defaultPillTextScale
	txt.Alignment = fyne.TextAlignCenter

	return &statusPillRenderer{
		pill: p,
		bg:   bg,
		txt:  txt,
		objs: []fyne.CanvasObject{bg, txt},
	}
}

func (p *StatusPill) fillColor() color.Color {
	switch p.tone {
	case PillAccent:
		return uitheme.ColorFor(uitheme.ColorNameAccentBadgeBackground)
	case PillWarning:
		return uitheme.ColorFor(uitheme.ColorNameWarningBadgeBackground)
	case PillDanger:
		return uitheme.ColorFor(uitheme.ColorNameDangerBadgeBackground)
	case PillNeutral:
		return uitheme.ColorFor(uitheme.ColorNameBadgeBackground)
	default:
		return uitheme.ColorFor(uitheme.ColorNameBadgeBackground)
	}
}

func (p *StatusPill) textColor() color.Color {
	switch p.tone {
	case PillAccent:
		return uitheme.ColorFor(theme.ColorNameHyperlink)
	case PillWarning:
		return uitheme.ColorFor(theme.ColorNameForeground)
	case PillDanger:
		return uitheme.ColorFor(theme.ColorNameError)
	case PillNeutral:
		return uitheme.ColorFor(uitheme.ColorNameMutedForeground)
	default:
		return uitheme.ColorFor(uitheme.ColorNameMutedForeground)
	}
}

type statusPillRenderer struct {
	pill *StatusPill
	bg   *canvas.Rectangle
	txt  *canvas.Text
	objs []fyne.CanvasObject
}

func (r *statusPillRenderer) Layout(size fyne.Size) {
	r.bg.Resize(size)
	r.bg.Move(fyne.NewPos(0, 0))

	txtMin := r.txt.MinSize()
	x := max((size.Width-txtMin.Width)/2, 0)
	y := max((size.Height-txtMin.Height)/2, 0)
	r.txt.Move(fyne.NewPos(x, y))
	r.txt.Resize(txtMin)
}

func (r *statusPillRenderer) MinSize() fyne.Size {
	txtMin := r.txt.MinSize()

	return fyne.NewSize(txtMin.Width+2*defaultPillPadH, txtMin.Height+2*defaultPillPadV)
}

func (r *statusPillRenderer) Refresh() {
	r.bg.FillColor = r.pill.fillColor()
	r.bg.Refresh()

	r.txt.Text = r.pill.text
	r.txt.Color = r.pill.textColor()
	r.txt.TextSize = theme.Size(theme.SizeNameText) * defaultPillTextScale
	r.txt.Refresh()
}

func (r *statusPillRenderer) Objects() []fyne.CanvasObject { return r.objs }
func (r *statusPillRenderer) Destroy()                     {}

// ThemedText renders a single-line styled canvas.Text whose color and scaled
// size automatically refresh when the active theme or font size changes.
type ThemedText struct {
	widget.BaseWidget

	text      string
	colorName fyne.ThemeColorName
	sizeName  fyne.ThemeSizeName
	style     fyne.TextStyle
	align     fyne.TextAlign
}

// NewThemedText creates a theme-reactive text element.
func NewThemedText(
	text string,
	colorName fyne.ThemeColorName,
	sizeName fyne.ThemeSizeName,
	style fyne.TextStyle,
	align fyne.TextAlign,
) *ThemedText {
	t := &ThemedText{
		text:      sanitize.Untrusted(text),
		colorName: colorName,
		sizeName:  sizeName,
		style:     style,
		align:     align,
	}
	t.ExtendBaseWidget(t)

	return t
}

// SetText updates the sanitized text and triggers a refresh.
func (t *ThemedText) SetText(text string) {
	t.text = sanitize.Untrusted(text)
	t.Refresh()
}

// Text returns the current sanitized text.
func (t *ThemedText) Text() string { return t.text }

// CreateRenderer implements fyne.Widget.
func (t *ThemedText) CreateRenderer() fyne.WidgetRenderer {
	txt := canvas.NewText(t.text, uitheme.ColorFor(t.colorName))
	txt.TextSize = theme.Size(t.sizeName)
	txt.TextStyle = t.style
	txt.Alignment = t.align

	return &themedTextRenderer{
		owner: t,
		txt:   txt,
		objs:  []fyne.CanvasObject{txt},
	}
}

type themedTextRenderer struct {
	owner *ThemedText
	txt   *canvas.Text
	objs  []fyne.CanvasObject
}

func (r *themedTextRenderer) Layout(size fyne.Size) {
	r.txt.Move(fyne.NewPos(0, 0))
	r.txt.Resize(size)
}

func (r *themedTextRenderer) MinSize() fyne.Size {
	return r.txt.MinSize()
}

func (r *themedTextRenderer) Refresh() {
	r.txt.Text = r.owner.text
	r.txt.Color = uitheme.ColorFor(r.owner.colorName)
	r.txt.TextSize = theme.Size(r.owner.sizeName)
	r.txt.TextStyle = r.owner.style
	r.txt.Alignment = r.owner.align
	r.txt.Refresh()
}

func (r *themedTextRenderer) Objects() []fyne.CanvasObject { return r.objs }
func (r *themedTextRenderer) Destroy()                     {}

// SwapContainer hosts only a single active CanvasObject at a time so hidden
// sibling views are never measured or laid out during window resize.
type SwapContainer struct {
	root   *fyne.Container
	active fyne.CanvasObject
}

// NewSwapContainer constructs a SwapContainer initially displaying initial (if non-nil).
func NewSwapContainer(initial fyne.CanvasObject) *SwapContainer {
	sc := &SwapContainer{
		root: container.NewStack(),
	}
	if initial != nil {
		sc.SetActive(initial)
	}

	return sc
}

// CanvasObject returns the underlying container for embedding.
func (s *SwapContainer) CanvasObject() fyne.CanvasObject { return s.root }

// Active returns the currently mounted child object.
func (s *SwapContainer) Active() fyne.CanvasObject { return s.active }

// SetActive replaces the mounted child with obj, hiding the previous child and
// showing obj so Fyne only lays out the active subtree on resize.
func (s *SwapContainer) SetActive(obj fyne.CanvasObject) {
	if s.active == obj && len(s.root.Objects) == 1 && s.root.Objects[0] == obj {
		if obj != nil {
			obj.Show()
		}

		return
	}

	if s.active != nil && s.active != obj {
		s.active.Hide()
	}

	s.active = obj
	if obj == nil {
		s.root.Objects = nil
	} else {
		obj.Show()
		s.root.Objects = []fyne.CanvasObject{obj}
	}

	s.root.Refresh()
}

type fixedWidthLayout struct {
	width float32
}

func (l fixedWidthLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	var h float32
	for _, o := range objects {
		if !o.Visible() {
			continue
		}

		h = max(h, o.MinSize().Height)
	}

	return fyne.NewSize(l.width, h)
}

func (l fixedWidthLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	for _, o := range objects {
		o.Move(fyne.NewPos(0, 0))
		o.Resize(fyne.NewSize(l.width, size.Height))
	}
}

// NewFixedWidth wraps child inside a container with a stable horizontal width.
func NewFixedWidth(width float32, child fyne.CanvasObject) *fyne.Container {
	return container.New(fixedWidthLayout{width: width}, child)
}

// NewVSpacer creates an invisible vertical spacer of height px.
func NewVSpacer(height float32) fyne.CanvasObject {
	r := canvas.NewRectangle(color.Transparent)
	r.SetMinSize(fyne.NewSize(0, height))

	return r
}

// NewHSpacer creates an invisible horizontal spacer of width px.
func NewHSpacer(width float32) fyne.CanvasObject {
	r := canvas.NewRectangle(color.Transparent)
	r.SetMinSize(fyne.NewSize(width, 0))

	return r
}

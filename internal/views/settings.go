package views

import (
	"fmt"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/tray"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const (
	prefLockOnStartup   = "gui.lock-on-startup"
	settingsDialogWidth = 500
)

func (m *MainWindow) handleOpenSettings() {
	if m.IsLocked() {
		return
	}

	m.autoLock.Touch()

	curMinutes := int(m.autoLock.IdleTimeout() / time.Minute)
	idleEntry := widget.NewEntry()
	idleEntry.SetText(strconv.Itoa(curMinutes))

	clearOnLock := true
	trayEnabled := false
	startupMode := controller.LockOnStartupAuto
	themeCfg := m.ThemeConfig()
	if prefs := m.fyneApp.Preferences(); prefs != nil {
		clearOnLock = prefs.BoolWithFallback(prefClearClipOnLock, true)
		trayEnabled = tray.IsEnabled(prefs)
		startupMode = controller.ParseLockOnStartupMode(prefs.StringWithFallback(prefLockOnStartup, string(controller.LockOnStartupAuto)))
	}

	themeSelect := widget.NewSelect(uitheme.ModeOptions(), nil)
	themeSelect.SetSelected(uitheme.ModeLabel(themeCfg.Mode))

	fontSelect := widget.NewSelect(uitheme.FontFamilyOptions(), nil)
	fontSelect.SetSelected(uitheme.FontFamilyLabel(themeCfg.Font))

	fontSizeSelect := widget.NewSelect(uitheme.FontSizeOptions(), nil)
	fontSizeSelect.SetSelected(uitheme.FontSizeLabel(themeCfg.FontSize))

	startupSelect := widget.NewSelect(controller.LockOnStartupOptions(), nil)
	startupSelect.SetSelected(controller.LockOnStartupLabel(startupMode))

	clearCheck := widget.NewCheck("Clear clipboard on vault lock", nil)
	clearCheck.SetChecked(clearOnLock)

	trayCheck := widget.NewCheck("Enable opt-in system tray (gui.tray)", nil)
	trayCheck.SetChecked(trayEnabled)

	items := []*widget.FormItem{
		widget.NewFormItem("Theme", themeSelect),
		widget.NewFormItem("Font", fontSelect),
		widget.NewFormItem("Text size", fontSizeSelect),
		widget.NewFormItem("Startup lock", startupSelect),
		widget.NewFormItem("Auto-lock idle minutes (0 = off)", idleEntry),
		widget.NewFormItem("Clipboard hygiene", clearCheck),
		widget.NewFormItem("System tray", trayCheck),
	}

	dlg := dialog.NewForm("Settings", "Save", "Cancel", items, func(saved bool) {
		m.clearActiveDialog()
		if !saved {
			return
		}

		parsed, err := strconv.Atoi(idleEntry.Text)
		if err != nil || parsed < 0 {
			m.setStatusMessage("Invalid auto-lock minutes value.")

			return
		}

		if parsed > maxAutoLockMinutesOpt {
			parsed = maxAutoLockMinutesOpt
		}

		newThemeCfg := uitheme.Config{
			Mode:     uitheme.ModeFromLabel(themeSelect.Selected),
			Font:     uitheme.FontFamilyFromLabel(fontSelect.Selected),
			FontSize: uitheme.FontSizeFromLabel(fontSizeSelect.Selected),
		}
		newStartupMode := controller.LockOnStartupFromLabel(startupSelect.Selected)

		m.autoLock.SetIdleMinutes(parsed)
		m.clipCtrl.SetClearOnLock(clearCheck.Checked)

		// Store strictly non-secret UI preferences only (never secrets).
		if prefs := m.fyneApp.Preferences(); prefs != nil {
			prefs.SetInt(prefAutoLockMinutes, parsed)
			prefs.SetBool(prefClearClipOnLock, clearCheck.Checked)
			prefs.SetString(prefLockOnStartup, string(newStartupMode))
			tray.SetEnabled(prefs, trayCheck.Checked)
			uitheme.SaveConfig(prefs, newThemeCfg)
		}

		m.ApplyThemeConfig(newThemeCfg)

		m.uiMu.Lock()
		onTrayChanged := m.OnTraySettingChanged
		m.uiMu.Unlock()
		if onTrayChanged != nil {
			onTrayChanged(trayCheck.Checked)
		}

		m.setStatusMessage(fmt.Sprintf(
			"Settings saved (theme: %s, auto-lock: %dm)",
			uitheme.ModeLabel(newThemeCfg.Mode),
			parsed,
		))
	}, m.window)

	dlg.Resize(fyne.NewSize(settingsDialogWidth, dlg.MinSize().Height))
	m.setActiveDialog(dlg, nil)
	dlg.Show()
}

// Package tray implements opt-in desktop system tray integration for
// gopass-gui governed strictly by the user-only "gui.tray" preference
// (disabled by default).
package tray

import (
	"context"
	"fmt"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	// PrefKey is the user-only Fyne preference key enabling the system tray.
	// It is disabled by default and is never sourced from repository config.
	PrefKey = "gui.tray"

	defaultMenuTitle = "gopass"
)

// SecretServiceState represents the availability of the optional Linux
// FreeDesktop Secret Service (org.freedesktop.secrets) indicator.
type SecretServiceState int

const (
	// SecretServiceUnsupported omits the Linux secret-service indicator
	// (non-Linux platforms or environments without a session D-Bus).
	SecretServiceUnsupported SecretServiceState = iota

	// SecretServiceInactive indicates session D-Bus is reachable but no
	// org.freedesktop.secrets provider is currently registered.
	SecretServiceInactive

	// SecretServiceActive indicates a Secret Service provider owns
	// org.freedesktop.secrets on the user's session D-Bus.
	SecretServiceActive
)

// SecretServiceStatus describes the optional Linux secret-service tray status.
type SecretServiceStatus struct {
	State  SecretServiceState
	Detail string
}

// Host is the subset of fyne.io/fyne/v2/driver/desktop.App used for system
// tray registration. Real desktop Fyne apps satisfy Host automatically.
type Host interface {
	SetSystemTrayMenu(menu *fyne.Menu)
	SetSystemTrayIcon(icon fyne.Resource)
}

type windowHost interface {
	SetSystemTrayWindow(fyne.Window)
}

// Config configures the opt-in system tray controller.
type Config struct {
	App                fyne.App
	Host               Host
	Window             fyne.Window
	Enabled            bool
	Title              string
	Icon               fyne.Resource
	OnQuickSearch      func()
	OnOpenVault        func()
	OnSyncAll          func()
	OnLockNow          func()
	OnQuit             func()
	SecretServiceProbe func(ctx context.Context) SecretServiceStatus
}

// Controller manages the opt-in system tray menu, lock state updates, and the
// optional Linux secret-service status indicator.
type Controller struct {
	host    Host
	app     fyne.App
	title   string
	probe   func(ctx context.Context) SecretServiceStatus
	onQuick func()
	onOpen  func()
	onSync  func()
	onLock  func()
	onQuit  func()

	mu            sync.Mutex
	active        bool
	locked        bool
	secretService SecretServiceStatus
	menu          *fyne.Menu
	quickItem     *fyne.MenuItem
	openItem      *fyne.MenuItem
	syncItem      *fyne.MenuItem
	lockItem      *fyne.MenuItem
	ssItem        *fyne.MenuItem
	quitItem      *fyne.MenuItem
}

// IsEnabled reports whether the user-only gui.tray preference is enabled.
// It returns false by default when prefs is nil or the key is unset.
func IsEnabled(prefs fyne.Preferences) bool {
	if prefs == nil {
		return false
	}

	return prefs.BoolWithFallback(PrefKey, false)
}

// SetEnabled persists the non-secret user-only gui.tray preference.
func SetEnabled(prefs fyne.Preferences, enabled bool) {
	if prefs == nil {
		return
	}

	prefs.SetBool(PrefKey, enabled)
}

// New constructs a tray Controller. When cfg.Enabled is false (the default),
// no system tray menu or icon is registered and Active() returns false.
func New(cfg Config) *Controller {
	title := sanitize.Untrusted(cfg.Title)
	if title == "" {
		title = defaultMenuTitle
	}

	probe := cfg.SecretServiceProbe
	if probe == nil {
		probe = defaultSecretServiceProbe
	}

	c := &Controller{
		app:           cfg.App,
		title:         title,
		probe:         probe,
		onQuick:       cfg.OnQuickSearch,
		onOpen:        cfg.OnOpenVault,
		onSync:        cfg.OnSyncAll,
		onLock:        cfg.OnLockNow,
		onQuit:        cfg.OnQuit,
		secretService: SecretServiceStatus{State: SecretServiceUnsupported},
	}

	if !cfg.Enabled {
		return c
	}

	host := cfg.Host
	if host == nil && cfg.App != nil {
		if desk, ok := cfg.App.(desktop.App); ok {
			host = desk
		}
	}

	if host == nil {
		return c
	}

	c.host = host
	c.active = true
	c.rebuildMenuLocked()

	host.SetSystemTrayMenu(c.menu)

	icon := cfg.Icon
	if icon == nil {
		icon = theme.VisibilityOffIcon()
	}

	if icon != nil {
		host.SetSystemTrayIcon(icon)
	}

	if cfg.Window != nil {
		if wh, ok := host.(windowHost); ok {
			wh.SetSystemTrayWindow(cfg.Window)
		}
	}

	return c
}

// Active reports whether the system tray was opted-in and registered on a
// supported desktop host.
func (c *Controller) Active() bool {
	if c == nil {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.active
}

// Menu returns the current fyne.Menu registered with the desktop host, or nil
// when the tray is inactive.
func (c *Controller) Menu() *fyne.Menu {
	if c == nil {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.menu
}

// IsLocked reports whether the tray currently reflects the locked vault state.
func (c *Controller) IsLocked() bool {
	if c == nil {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.locked
}

// SetLocked updates tray menu actions to reflect whether the vault is locked.
func (c *Controller) SetLocked(locked bool) {
	if c == nil {
		return
	}

	c.mu.Lock()
	if !c.active || c.locked == locked {
		c.mu.Unlock()

		return
	}

	c.locked = locked
	c.applyLockStateLocked()
	menu := c.menu
	c.mu.Unlock()

	if menu != nil {
		menu.Refresh()
	}
}

// SetSecretServiceStatus updates the optional Linux secret-service indicator
// item and refreshes the tray menu when active.
func (c *Controller) SetSecretServiceStatus(status SecretServiceStatus) {
	if c == nil {
		return
	}

	c.mu.Lock()
	if !c.active {
		c.mu.Unlock()

		return
	}

	prevState := c.secretService.State
	c.secretService = status

	if prevState == status.State && c.ssItem != nil {
		c.ssItem.Label = formatSecretServiceLabel(status)
		menu := c.menu
		c.mu.Unlock()

		if menu != nil {
			menu.Refresh()
		}

		return
	}

	c.rebuildMenuLocked()
	menu := c.menu
	host := c.host
	c.mu.Unlock()

	if host != nil && menu != nil {
		host.SetSystemTrayMenu(menu)
	}
}

// ProbeSecretService executes the read-only secret-service status probe
// without mutating any Fyne menu state, making it safe to run off the UI thread.
func (c *Controller) ProbeSecretService(ctx context.Context) SecretServiceStatus {
	if c == nil {
		return SecretServiceStatus{State: SecretServiceUnsupported}
	}

	c.mu.Lock()
	active := c.active
	probe := c.probe
	c.mu.Unlock()

	if !active || probe == nil {
		return SecretServiceStatus{State: SecretServiceUnsupported}
	}

	if ctx == nil {
		ctx = context.Background()
	}

	return probe(ctx)
}

// RefreshSecretService executes the read-only secret-service status probe and
// updates the tray menu indicator if the tray is active.
func (c *Controller) RefreshSecretService(ctx context.Context) SecretServiceStatus {
	status := c.ProbeSecretService(ctx)
	c.SetSecretServiceStatus(status)

	return status
}

func (c *Controller) rebuildMenuLocked() {
	c.quickItem = fyne.NewMenuItem("Quick Search", func() {
		if c.onQuick != nil {
			c.onQuick()
		}
	})
	c.openItem = fyne.NewMenuItem("Open Vault", func() {
		if c.onOpen != nil {
			c.onOpen()
		}
	})
	c.syncItem = fyne.NewMenuItem("Sync All", func() {
		if c.onSync != nil {
			c.onSync()
		}
	})
	c.lockItem = fyne.NewMenuItem("Lock Now", func() {
		if c.onLock != nil {
			c.onLock()
		}
	})
	c.quitItem = fyne.NewMenuItem("Quit", func() {
		if c.onQuit != nil {
			c.onQuit()

			return
		}

		if c.app != nil {
			c.app.Quit()
		}
	})
	c.quitItem.IsQuit = true

	items := []*fyne.MenuItem{
		c.quickItem,
		c.openItem,
		fyne.NewMenuItemSeparator(),
		c.syncItem,
		c.lockItem,
	}

	if c.secretService.State != SecretServiceUnsupported {
		c.ssItem = fyne.NewMenuItem(formatSecretServiceLabel(c.secretService), nil)
		c.ssItem.Disabled = true
		items = append(items, fyne.NewMenuItemSeparator(), c.ssItem)
	} else {
		c.ssItem = nil
	}

	items = append(items, fyne.NewMenuItemSeparator(), c.quitItem)

	c.applyLockStateLocked()
	c.menu = fyne.NewMenu(c.title, items...)
}

func (c *Controller) applyLockStateLocked() {
	if c.syncItem != nil {
		c.syncItem.Disabled = c.locked
	}

	if c.lockItem != nil {
		if c.locked {
			c.lockItem.Label = "Vault Locked"
			c.lockItem.Disabled = true
		} else {
			c.lockItem.Label = "Lock Now"
			c.lockItem.Disabled = false
		}
	}
}

func formatSecretServiceLabel(status SecretServiceStatus) string {
	detail := sanitize.Truncated(status.Detail, 36)

	switch status.State {
	case SecretServiceActive:
		if detail != "" {
			return fmt.Sprintf("Secret Service: Active (%s)", detail)
		}

		return "Secret Service: Active"
	case SecretServiceInactive:
		return "Secret Service: Inactive"
	case SecretServiceUnsupported:
		return ""
	default:
		return ""
	}
}

package tray

import (
	"context"
	"sync"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockTrayHost struct {
	mu        sync.Mutex
	menuCalls int
	iconCalls int
	winCalls  int
	menu      *fyne.Menu
	icon      fyne.Resource
	window    fyne.Window
}

func (m *mockTrayHost) SetSystemTrayMenu(menu *fyne.Menu) {
	m.mu.Lock()
	m.menuCalls++
	m.menu = menu
	m.mu.Unlock()
}

func (m *mockTrayHost) SetSystemTrayIcon(icon fyne.Resource) {
	m.mu.Lock()
	m.iconCalls++
	m.icon = icon
	m.mu.Unlock()
}

func (m *mockTrayHost) SetSystemTrayWindow(win fyne.Window) {
	m.mu.Lock()
	m.winCalls++
	m.window = win
	m.mu.Unlock()
}

func (m *mockTrayHost) Snapshot() (int, int, int, *fyne.Menu) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.menuCalls, m.iconCalls, m.winCalls, m.menu
}

func findMenuItem(menu *fyne.Menu, label string) *fyne.MenuItem {
	if menu == nil {
		return nil
	}

	for _, item := range menu.Items {
		if item.Label == label {
			return item
		}
	}

	return nil
}

func TestTrayDisabledByDefaultAndOptInPreference(t *testing.T) {
	app := test.NewTempApp(t)

	assert.False(t, IsEnabled(nil), "nil preferences must default to tray disabled")
	assert.False(t, IsEnabled(app.Preferences()), "gui.tray must be disabled by default")

	host := &mockTrayHost{}
	ctrl := New(Config{
		App:     app,
		Host:    host,
		Enabled: IsEnabled(app.Preferences()),
	})

	assert.False(t, ctrl.Active())
	assert.Nil(t, ctrl.Menu())

	menuCalls, iconCalls, winCalls, _ := host.Snapshot()
	assert.Equal(t, 0, menuCalls, "disabled tray must never register a system tray menu")
	assert.Equal(t, 0, iconCalls, "disabled tray must never set a system tray icon")
	assert.Equal(t, 0, winCalls)

	SetEnabled(app.Preferences(), true)
	assert.True(t, IsEnabled(app.Preferences()))

	SetEnabled(app.Preferences(), false)
	assert.False(t, IsEnabled(app.Preferences()))
}

func TestTrayEnabledMenuActionsAndLockState(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("gopass")
	defer win.Close()

	host := &mockTrayHost{}
	var quickCalls, openCalls, syncCalls, lockCalls, quitCalls int

	ctrl := New(Config{
		App:           app,
		Host:          host,
		Window:        win,
		Enabled:       true,
		Title:         "gopass\u202e\x07",
		OnQuickSearch: func() { quickCalls++ },
		OnOpenVault:   func() { openCalls++ },
		OnSyncAll:     func() { syncCalls++ },
		OnLockNow:     func() { lockCalls++ },
		OnQuit:        func() { quitCalls++ },
		SecretServiceProbe: func(context.Context) SecretServiceStatus {
			return SecretServiceStatus{State: SecretServiceUnsupported}
		},
	})

	require.True(t, ctrl.Active())
	menuCalls, iconCalls, winCalls, menu := host.Snapshot()
	assert.Equal(t, 1, menuCalls)
	assert.Equal(t, 1, iconCalls)
	assert.Equal(t, 1, winCalls)
	require.NotNil(t, menu)
	assert.Equal(t, "gopass", menu.Label, "menu title must strip Bidi/control characters")

	quickItem := findMenuItem(menu, "Quick Search")
	openItem := findMenuItem(menu, "Open Vault")
	syncItem := findMenuItem(menu, "Sync All")
	lockItem := findMenuItem(menu, "Lock Now")
	quitItem := findMenuItem(menu, "Quit")

	require.NotNil(t, quickItem)
	require.NotNil(t, openItem)
	require.NotNil(t, syncItem)
	require.NotNil(t, lockItem)
	require.NotNil(t, quitItem)
	assert.True(t, quitItem.IsQuit, "Quit item must set IsQuit so Fyne does not duplicate it")

	quickItem.Action()
	openItem.Action()
	syncItem.Action()
	lockItem.Action()
	quitItem.Action()

	assert.Equal(t, 1, quickCalls)
	assert.Equal(t, 1, openCalls)
	assert.Equal(t, 1, syncCalls)
	assert.Equal(t, 1, lockCalls)
	assert.Equal(t, 1, quitCalls)

	// Locking disables Sync All and updates Lock Now -> Vault Locked.
	ctrl.SetLocked(true)
	assert.True(t, syncItem.Disabled)
	assert.True(t, lockItem.Disabled)
	assert.Equal(t, "Vault Locked", lockItem.Label)

	// Unlocking restores Sync All and Lock Now.
	ctrl.SetLocked(false)
	assert.False(t, syncItem.Disabled)
	assert.False(t, lockItem.Disabled)
	assert.Equal(t, "Lock Now", lockItem.Label)
}

func TestTraySecretServiceIndicatorSanitizationAndConcurrency(t *testing.T) {
	app := test.NewTempApp(t)
	host := &mockTrayHost{}

	ctrl := New(Config{
		App:     app,
		Host:    host,
		Enabled: true,
		SecretServiceProbe: func(context.Context) SecretServiceStatus {
			return SecretServiceStatus{
				State:  SecretServiceActive,
				Detail: "org.freedesktop.secrets\u202e\x1b[31m",
			}
		},
	})
	require.True(t, ctrl.Active())

	// Initially Unsupported -> no Secret Service menu item.
	assert.Nil(t, findMenuItem(ctrl.Menu(), "Secret Service: Active"))
	assert.Nil(t, findMenuItem(ctrl.Menu(), "Secret Service: Inactive"))

	// Probe returns Active with untrusted Bidi/control chars -> sanitized disabled item appears.
	st := ctrl.RefreshSecretService(t.Context())
	assert.Equal(t, SecretServiceActive, st.State)

	item := findMenuItem(ctrl.Menu(), "Secret Service: Active (org.freedesktop.secrets[31m)")
	require.NotNil(t, item)
	assert.True(t, item.Disabled, "secret-service indicator must be read-only")
	assert.NotContains(t, item.Label, "\u202e")
	assert.NotContains(t, item.Label, "\x1b")

	// Transition to Inactive updates the indicator cleanly.
	ctrl.SetSecretServiceStatus(SecretServiceStatus{State: SecretServiceInactive})
	inactiveItem := findMenuItem(ctrl.Menu(), "Secret Service: Inactive")
	require.NotNil(t, inactiveItem)
	assert.True(t, inactiveItem.Disabled)

	// Transition back to Unsupported omits the optional indicator.
	ctrl.SetSecretServiceStatus(SecretServiceStatus{State: SecretServiceUnsupported})
	assert.Nil(t, findMenuItem(ctrl.Menu(), "Secret Service: Inactive"))

	// Concurrent lock + status updates must remain race-free.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctrl.SetLocked(idx%2 == 0)
			ctrl.SetSecretServiceStatus(SecretServiceStatus{
				State:  SecretServiceActive,
				Detail: "org.freedesktop.secrets",
			})
		}(i)
	}
	wg.Wait()
}

func TestTrayGracefulNoopOnNonDesktopApp(t *testing.T) {
	app := test.NewTempApp(t)

	// test.NewTempApp does not implement desktop.App; tray must stay inactive cleanly.
	ctrl := New(Config{
		App:     app,
		Enabled: true,
	})
	assert.False(t, ctrl.Active())
	assert.Nil(t, ctrl.Menu())

	// Methods on inactive or nil controllers must be safe no-ops.
	ctrl.SetLocked(true)
	ctrl.SetSecretServiceStatus(SecretServiceStatus{State: SecretServiceActive})
	assert.Equal(t, SecretServiceUnsupported, ctrl.RefreshSecretService(t.Context()).State)

	var nilCtrl *Controller
	assert.False(t, nilCtrl.Active())
	assert.Nil(t, nilCtrl.Menu())
	nilCtrl.SetLocked(true)
	nilCtrl.SetSecretServiceStatus(SecretServiceStatus{State: SecretServiceActive})
	assert.Equal(t, SecretServiceUnsupported, nilCtrl.RefreshSecretService(t.Context()).State)
}

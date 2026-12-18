package views

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/gopasspw/gopass/pkg/appdir"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	mountModeCreateLabel   = "Create new mount"
	mountModeExistingLabel = "Mount existing directory"

	mountBackendAutoLabel = "Auto-detect"

	mountCryptoAgeLabel     = "age — Modern pure-Go encryption (Recommended)"
	mountCryptoOpenPGPLabel = "openpgp — Pure-Go OpenPGP (.gpg compatible)"
	mountCryptoGPGCLILabel  = "gpgcli — System GnuPG CLI"

	mountStorageGitFSLabel = "gitfs — Git CLI (Recommended)"
	mountStorageGoGitLabel = "gogit — Pure-Go Git (built-in)"
	mountStorageFSLabel    = "fs — Local filesystem only (no Git)"
)

func (m *MountsView) buildAddForm() {
	m.addTitleLabel = widget.NewLabelWithStyle("Add Mount", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})

	m.addModeRadio = widget.NewRadioGroup([]string{mountModeCreateLabel, mountModeExistingLabel}, func(selected string) {
		m.touchAutoLock()
		m.clearError()
		m.addCreateMode = selected != mountModeExistingLabel
		m.syncAddModeUI(true)
	})
	m.addModeRadio.Horizontal = true
	m.addModeRadio.Selected = mountModeCreateLabel

	m.addAliasEntry = widget.NewEntry()
	m.addAliasEntry.SetPlaceHolder("Mount alias (e.g. work or team/prod)")
	m.addAliasEntry.OnChanged = func(val string) {
		m.touchAutoLock()
		m.syncAutoMountPath(val)
	}

	m.addPathEntry = widget.NewEntry()
	m.addPathEntry.SetPlaceHolder("Auto-filled from alias (e.g. ~/.local/share/gopass/stores/<alias>)")
	m.addPathEntry.OnChanged = func(val string) {
		if m.updatingAutoPath {
			return
		}

		m.touchAutoLock()
		trimmed := strings.TrimSpace(val)
		autoPath := m.defaultMountPath(m.addAliasEntry.Text)
		m.addPathCustomized = trimmed != "" && trimmed != autoPath
	}

	m.addStorageSelect = widget.NewSelect(nil, func(selected string) {
		if m.updatingBackends {
			return
		}

		m.touchAutoLock()
		m.addSelectedStore = mountStorageFromLabel(selected)
	})

	m.addCryptoSelect = widget.NewSelect(nil, func(selected string) {
		if m.updatingBackends {
			return
		}

		m.touchAutoLock()
		m.clearError()
		m.addSelectedCrypto = mountCryptoFromLabel(selected)
		if m.addCreateMode {
			m.refreshIdentitiesForSelectedCrypto(false)
		}
	})

	m.addKeySelect = widget.NewSelect(nil, func(selected string) {
		m.touchAutoLock()
		m.addSelectedKeyID = m.addIdentityLabels[selected]
	})
	m.addKeySelect.PlaceHolder = "Select an existing private key"

	m.addKeyRefreshBtn = widget.NewButtonWithIcon("Load Keys", theme.ViewRefreshIcon(), func() {
		m.touchAutoLock()
		m.clearError()
		m.refreshIdentitiesForSelectedCrypto(true)
	})

	m.addKeyHintLabel = widget.NewLabel("")
	m.addKeyHintLabel.Wrapping = fyne.TextWrapWord

	keyRow := container.NewBorder(nil, nil, nil, m.addKeyRefreshBtn, m.addKeySelect)
	m.addKeySection = container.NewVBox(
		widget.NewForm(widget.NewFormItem("Encryption Key", keyRow)),
		m.addKeyHintLabel,
	)

	m.addSubmitBtn = widget.NewButtonWithIcon("Create Mount", theme.ConfirmIcon(), m.handleAddSubmit)
	m.addSubmitBtn.Importance = widget.HighImportance
	m.addCancelBtn = widget.NewButtonWithIcon("Cancel", theme.CancelIcon(), m.hideForms)

	m.addSection = container.NewVBox(
		m.addTitleLabel,
		m.addModeRadio,
		widget.NewForm(
			widget.NewFormItem("Alias", m.addAliasEntry),
			widget.NewFormItem("Path", m.addPathEntry),
			widget.NewFormItem("Storage Backend", m.addStorageSelect),
			widget.NewFormItem("Crypto Backend", m.addCryptoSelect),
		),
		m.addKeySection,
		container.NewHBox(m.addCancelBtn, m.addSubmitBtn),
		widget.NewSeparator(),
	)
	m.addSection.Hide()

	m.populateAddBackendSelects("", "")
}

func (m *MountsView) buildCloneForm() {
	m.cloneAliasEntry = widget.NewEntry()
	m.cloneAliasEntry.SetPlaceHolder("Mount alias (e.g. work)")

	m.cloneURLEntry = widget.NewEntry()
	m.cloneURLEntry.SetPlaceHolder("Git remote URL (https://... or git@host:org/repo.git)")

	m.cloneSubmitBtn = widget.NewButtonWithIcon("Clone", theme.ConfirmIcon(), m.handleCloneSubmit)
	m.cloneSubmitBtn.Importance = widget.HighImportance
	m.cloneCancelBtn = widget.NewButtonWithIcon("Cancel", theme.CancelIcon(), m.hideForms)

	m.cloneSection = container.NewVBox(
		widget.NewLabelWithStyle("Clone Remote Store as Mount", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Alias", m.cloneAliasEntry),
			widget.NewFormItem("Remote URL", m.cloneURLEntry),
		),
		container.NewHBox(m.cloneCancelBtn, m.cloneSubmitBtn),
		widget.NewSeparator(),
	)
	m.cloneSection.Hide()
}

func (m *MountsView) handleShowAddForm() {
	m.touchAutoLock()
	m.clearError()
	m.cloneAliasEntry.SetText("")
	m.cloneURLEntry.SetText("")
	m.cloneSection.Hide()

	m.ensureMountEnvironment()

	m.addPathCustomized = false
	m.updatingAutoPath = true
	m.addAliasEntry.SetText("")
	m.addPathEntry.SetText("")
	m.updatingAutoPath = false

	m.addCreateMode = true
	m.addModeRadio.Selected = mountModeCreateLabel
	m.addModeRadio.Refresh()

	defCrypto, defStorage := controller.DefaultMountBackends(m.mountEnv, m.mounts)
	m.addSelectedCrypto = defCrypto
	m.addSelectedStore = defStorage
	m.syncAddModeUI(true)
	m.addSection.Show()
}

func (m *MountsView) handleShowCloneForm() {
	m.touchAutoLock()
	m.clearError()
	m.resetAddFormFields()
	m.addSection.Hide()
	m.cloneSection.Show()
}

func (m *MountsView) hideForms() {
	m.resetAddFormFields()
	m.addSection.Hide()
	m.cloneAliasEntry.SetText("")
	m.cloneURLEntry.SetText("")
	m.cloneSection.Hide()
}

func (m *MountsView) resetAddFormFields() {
	m.addPathCustomized = false
	m.updatingAutoPath = true
	m.addAliasEntry.SetText("")
	m.addPathEntry.SetText("")
	m.updatingAutoPath = false
	m.addSelectedKeyID = ""
	m.addIdentities = nil
	clear(m.addIdentityLabels)
	m.addKeySelect.SetOptions(nil)
	m.addKeySelect.ClearSelected()
	m.addKeyHintLabel.SetText("")
}

func (m *MountsView) ensureMountEnvironment() {
	if m.hasMountEnv {
		return
	}

	if mc, ok := m.store.(controller.MountConfigurator); ok {
		ctx, cancel := context.WithTimeout(context.Background(), mountsOpTimeout)
		env, err := mc.InspectMountBackends(ctx)
		cancel()
		if err == nil {
			m.mountEnv = env
			m.hasMountEnv = true

			return
		}
	}

	m.mountEnv = controller.FallbackMountEnvironment()
	m.hasMountEnv = true
}

func (m *MountsView) syncAddModeUI(loadKeys bool) {
	if m.addCreateMode {
		m.addTitleLabel.SetText("Create New Mount")
		m.addSubmitBtn.SetText("Create Mount")
		m.addKeySection.Show()

		defCrypto, defStorage := controller.DefaultMountBackends(m.mountEnv, m.mounts)
		cryptoChoice := m.addSelectedCrypto
		if cryptoChoice == "" || !m.mountEnv.CryptoAvailable(cryptoChoice) {
			cryptoChoice = defCrypto
		}

		storageChoice := m.addSelectedStore
		if storageChoice == "" || !m.mountEnv.StorageAvailable(storageChoice) {
			storageChoice = defStorage
		}

		m.populateAddBackendSelects(cryptoChoice, storageChoice)
		if loadKeys {
			m.refreshIdentitiesForSelectedCrypto(false)
		}

		return
	}

	m.addTitleLabel.SetText("Add Existing Local Mount")
	m.addSubmitBtn.SetText("Add Mount")
	m.addKeySection.Hide()
	m.populateAddBackendSelects("", "")
}

func (m *MountsView) populateAddBackendSelects(cryptoChoice, storageChoice string) {
	m.updatingBackends = true
	defer func() {
		m.updatingBackends = false
	}()

	storageOpts := make([]string, 0, 4)
	if !m.addCreateMode {
		storageOpts = append(storageOpts, mountBackendAutoLabel)
	}

	for _, b := range m.mountEnv.StorageBackends {
		if !b.Available {
			continue
		}

		if lbl := mountStorageLabel(b.Name); lbl != "" {
			storageOpts = append(storageOpts, lbl)
		}
	}

	if len(storageOpts) == 0 {
		storageOpts = []string{mountStorageGoGitLabel, mountStorageFSLabel}
	}

	m.addStorageSelect.SetOptions(storageOpts)
	desiredStorageLabel := mountBackendAutoLabel
	if storageChoice != "" {
		desiredStorageLabel = mountStorageLabel(storageChoice)
	}

	if !slices.Contains(storageOpts, desiredStorageLabel) {
		desiredStorageLabel = storageOpts[0]
	}

	m.addStorageSelect.SetSelected(desiredStorageLabel)
	m.addSelectedStore = mountStorageFromLabel(desiredStorageLabel)

	cryptoOpts := make([]string, 0, 4)
	if !m.addCreateMode {
		cryptoOpts = append(cryptoOpts, mountBackendAutoLabel)
	}

	for _, b := range m.mountEnv.CryptoBackends {
		if !b.Available {
			continue
		}

		if lbl := mountCryptoLabel(b.Name); lbl != "" {
			cryptoOpts = append(cryptoOpts, lbl)
		}
	}

	if len(cryptoOpts) == 0 {
		cryptoOpts = []string{mountCryptoAgeLabel, mountCryptoOpenPGPLabel}
	}

	m.addCryptoSelect.SetOptions(cryptoOpts)
	desiredCryptoLabel := mountBackendAutoLabel
	if cryptoChoice != "" {
		desiredCryptoLabel = mountCryptoLabel(cryptoChoice)
	}

	if !slices.Contains(cryptoOpts, desiredCryptoLabel) {
		desiredCryptoLabel = cryptoOpts[0]
	}

	m.addCryptoSelect.SetSelected(desiredCryptoLabel)
	m.addSelectedCrypto = mountCryptoFromLabel(desiredCryptoLabel)
}

func (m *MountsView) syncAutoMountPath(alias string) {
	if m.addPathCustomized {
		return
	}

	nextPath := m.defaultMountPath(alias)
	m.updatingAutoPath = true
	m.addPathEntry.SetText(nextPath)
	m.updatingAutoPath = false
}

func (m *MountsView) defaultMountPath(alias string) string {
	cleanAlias := strings.TrimSpace(alias)
	if cleanAlias == "" {
		return ""
	}

	if err := controller.ValidateSubmountAlias(cleanAlias); err != nil {
		return ""
	}

	if mc, ok := m.store.(controller.MountConfigurator); ok {
		if p := mc.DefaultMountPath(cleanAlias); p != "" {
			return p
		}
	}

	storesDir := filepath.Join(appdir.UserData(), "stores")

	return controller.BuildDefaultMountPath(storesDir, cleanAlias)
}

func (m *MountsView) shouldAutoLoadIdentities(cryptoBackend string) bool {
	if !m.mountEnv.KeyringLocked[cryptoBackend] {
		return true
	}

	// If a loaded mount already uses this backend, the active store instance
	// can reuse its unlocked backend without prompting.
	for _, mt := range m.mounts {
		c := strings.ToLower(strings.TrimSpace(mt.CryptoBackend))
		if c == cryptoBackend || (c == "gpg" && (cryptoBackend == "openpgp" || cryptoBackend == "gpgcli")) {
			return true
		}
	}

	return false
}

func (m *MountsView) refreshIdentitiesForSelectedCrypto(forcePrompt bool) {
	cryptoBackend := m.addSelectedCrypto
	if cryptoBackend == "" {
		return
	}

	mc, ok := m.store.(controller.MountConfigurator)
	if !ok {
		m.applyLoadedIdentities(cryptoBackend, nil, nil)

		return
	}

	if !forcePrompt && !m.shouldAutoLoadIdentities(cryptoBackend) {
		m.addIdentities = nil
		clear(m.addIdentityLabels)
		m.addSelectedKeyID = ""
		m.addKeySelect.SetOptions(nil)
		m.addKeySelect.ClearSelected()
		m.addKeyHintLabel.SetText(fmt.Sprintf(
			"The %s keyring is locked. Click Load Keys to unlock and list available private keys.",
			sanitize.Untrusted(cryptoBackend),
		))

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), mountsOpTimeout)

	m.opMu.Lock()
	if m.idCancel != nil {
		m.idCancel()
	}

	m.idGen++
	gen := m.idGen
	m.idCancel = cancel
	m.loadingKeyIDs = true
	async := m.asyncOps
	m.opMu.Unlock()

	m.addKeyRefreshBtn.Disable()
	m.addKeyHintLabel.SetText(fmt.Sprintf("Loading %s keys...", sanitize.Untrusted(cryptoBackend)))

	if !async {
		ids, err := mc.ListMountIdentities(ctx, cryptoBackend)
		cancel()
		m.finishLoadIdentitiesUI(gen, cryptoBackend, ids, err)

		return
	}

	m.opWG.Add(1)
	go func() {
		ids, err := mc.ListMountIdentities(ctx, cryptoBackend)
		cancel()

		fyne.Do(func() {
			defer m.opWG.Done()
			m.finishLoadIdentitiesUI(gen, cryptoBackend, ids, err)
		})
	}()
}

func (m *MountsView) finishLoadIdentitiesUI(gen uint64, cryptoBackend string, ids []controller.SetupIdentity, err error) {
	m.opMu.Lock()
	stale := m.idGen != gen
	if !stale {
		m.idCancel = nil
		m.loadingKeyIDs = false
	}
	m.opMu.Unlock()

	if stale {
		return
	}

	m.addKeyRefreshBtn.Enable()
	if cryptoBackend != m.addSelectedCrypto {
		return
	}

	m.applyLoadedIdentities(cryptoBackend, ids, err)
}

func (m *MountsView) applyLoadedIdentities(cryptoBackend string, ids []controller.SetupIdentity, err error) {
	m.addIdentities = slices.Clone(ids)
	clear(m.addIdentityLabels)
	m.addSelectedKeyID = ""

	if err != nil {
		m.addKeySelect.SetOptions(nil)
		m.addKeySelect.ClearSelected()
		if errors.Is(err, controller.ErrInvalidPassphrase) {
			m.addKeyHintLabel.SetText("Incorrect passphrase. Click Load Keys to try again.")
		} else {
			m.addKeyHintLabel.SetText("Could not load keys: " + sanitize.Untrusted(err.Error()))
		}

		return
	}

	if len(ids) == 0 {
		m.addKeySelect.SetOptions(nil)
		m.addKeySelect.ClearSelected()
		m.addKeyHintLabel.SetText(fmt.Sprintf(
			"No private keys found for %s. Choose another crypto backend or generate a key first.",
			sanitize.Untrusted(cryptoBackend),
		))

		return
	}

	options := make([]string, 0, len(ids))
	for _, id := range ids {
		lbl := sanitize.Untrusted(strings.TrimSpace(id.Formatted))
		if lbl == "" {
			lbl = sanitize.Untrusted(id.ID)
		}

		// Ensure unique display labels if two keys format identically.
		if _, exists := m.addIdentityLabels[lbl]; exists {
			lbl = fmt.Sprintf("%s (%s)", lbl, sanitize.Untrusted(id.ID))
		}

		m.addIdentityLabels[lbl] = id.ID
		options = append(options, lbl)
	}

	m.addKeySelect.SetOptions(options)
	m.addKeySelect.SetSelected(options[0])
	m.addSelectedKeyID = ids[0].ID
	m.addKeyHintLabel.SetText(fmt.Sprintf("%d %s private key(s) available.", len(ids), sanitize.Untrusted(cryptoBackend)))
}

func (m *MountsView) handleAddSubmit() {
	m.touchAutoLock()
	m.clearError()

	if m.store == nil {
		m.setError("store client not configured")

		return
	}

	opts := controller.AddMountOptions{
		Alias:          m.addAliasEntry.Text,
		Path:           m.addPathEntry.Text,
		Create:         m.addCreateMode,
		CryptoBackend:  m.addSelectedCrypto,
		StorageBackend: m.addSelectedStore,
	}

	if m.addCreateMode && m.addSelectedKeyID != "" {
		opts.Keys = []string{m.addSelectedKeyID}
	}

	normalized := normalizeAddMountOptions(opts)
	if err := controller.ValidateAddMountOptions(normalized); err != nil {
		m.setError(err.Error())

		return
	}

	m.runAsyncMutation(
		func(ctx context.Context) ([]controller.MountInfo, error) {
			if err := m.executeAddMount(ctx, normalized); err != nil {
				return nil, fmt.Errorf("add mount: %w", err)
			}

			mounts, _ := m.store.Mounts(ctx)

			return mounts, nil
		},
		func(mounts []controller.MountInfo, err error) {
			if err != nil {
				m.setError("Failed to add mount: " + err.Error())

				return
			}

			m.hideForms()
			if mounts != nil {
				m.applyMounts(mounts)
			}

			m.notifyMountsChanged(addMountSuccessMessage(normalized))
		},
	)
}

func (m *MountsView) handleCloneSubmit() {
	m.touchAutoLock()
	m.clearError()

	if m.store == nil {
		m.setError("store client not configured")

		return
	}

	cleanAlias := strings.TrimSpace(m.cloneAliasEntry.Text)
	if err := controller.ValidateSubmountAlias(cleanAlias); err != nil {
		m.setError(err.Error())

		return
	}

	cleanURL := strings.TrimSpace(m.cloneURLEntry.Text)
	if err := validateCloneRemoteURL(cleanURL); err != nil {
		m.setError(err.Error())

		return
	}

	m.runAsyncMutation(
		func(ctx context.Context) ([]controller.MountInfo, error) {
			if err := m.store.CloneMount(ctx, cleanURL, cleanAlias); err != nil {
				return nil, fmt.Errorf("clone mount: %w", err)
			}

			mounts, _ := m.store.Mounts(ctx)

			return mounts, nil
		},
		func(mounts []controller.MountInfo, err error) {
			if err != nil {
				m.setError("Failed to clone mount: " + err.Error())

				return
			}

			m.hideForms()
			if mounts != nil {
				m.applyMounts(mounts)
			}

			m.notifyMountsChanged("Cloned mount " + sanitize.Untrusted(cleanAlias))
		},
	)
}

func (m *MountsView) runAsyncMutation(
	work func(ctx context.Context) ([]controller.MountInfo, error),
	finish func(mounts []controller.MountInfo, err error),
) {
	ctx, cancel := context.WithTimeout(context.Background(), mountsOpTimeout)

	m.opMu.Lock()
	if m.busy {
		m.opMu.Unlock()
		cancel()

		return
	}

	m.opGen++
	gen := m.opGen
	m.busy = true
	m.activeCancel = cancel
	async := m.asyncOps
	m.opMu.Unlock()

	m.setMutationButtonsEnabled(false)

	if !async {
		mounts, err := work(ctx)
		cancel()
		m.finishMutationUI(gen, mounts, err, finish)

		return
	}

	m.opWG.Add(1)
	go func() {
		mounts, err := work(ctx)
		cancel()

		fyne.Do(func() {
			defer m.opWG.Done()
			m.finishMutationUI(gen, mounts, err, finish)
		})
	}()
}

func (m *MountsView) finishMutationUI(
	gen uint64,
	mounts []controller.MountInfo,
	err error,
	finish func(mounts []controller.MountInfo, err error),
) {
	m.opMu.Lock()
	stale := m.opGen != gen
	if !stale {
		m.busy = false
		m.activeCancel = nil
	}
	m.opMu.Unlock()

	m.setMutationButtonsEnabled(true)
	if stale {
		return
	}

	finish(mounts, err)
}

func (m *MountsView) setMutationButtonsEnabled(enabled bool) {
	if enabled {
		m.addSubmitBtn.Enable()
		m.cloneSubmitBtn.Enable()

		return
	}

	m.addSubmitBtn.Disable()
	m.cloneSubmitBtn.Disable()
}

func (m *MountsView) executeAddMount(ctx context.Context, opts controller.AddMountOptions) error {
	if mc, ok := m.store.(controller.MountConfigurator); ok {
		return mc.AddMountWithOptions(ctx, opts)
	}

	if opts.Create || opts.CryptoBackend != "" || opts.StorageBackend != "" {
		return errors.New("store client does not support mount backend configuration")
	}

	return m.store.AddMount(ctx, opts.Alias, opts.Path)
}

func normalizeAddMountOptions(opts controller.AddMountOptions) controller.AddMountOptions {
	keys := make([]string, 0, len(opts.Keys))
	for _, k := range opts.Keys {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			keys = append(keys, trimmed)
		}
	}

	return controller.AddMountOptions{
		Alias:          strings.TrimSpace(opts.Alias),
		Path:           strings.TrimSpace(opts.Path),
		Create:         opts.Create,
		CryptoBackend:  strings.ToLower(strings.TrimSpace(opts.CryptoBackend)),
		StorageBackend: strings.ToLower(strings.TrimSpace(opts.StorageBackend)),
		Keys:           keys,
	}
}

func addMountSuccessMessage(opts controller.AddMountOptions) string {
	alias := sanitize.Untrusted(opts.Alias)
	if opts.Create {
		return "Created mount " + alias
	}

	return "Added mount " + alias
}

func mountCryptoLabel(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "age":
		return mountCryptoAgeLabel
	case "openpgp":
		return mountCryptoOpenPGPLabel
	case "gpgcli", "gpg":
		return mountCryptoGPGCLILabel
	default:
		return ""
	}
}

func mountCryptoFromLabel(label string) string {
	switch label {
	case mountCryptoAgeLabel:
		return "age"
	case mountCryptoOpenPGPLabel:
		return "openpgp"
	case mountCryptoGPGCLILabel:
		return "gpgcli"
	default:
		return ""
	}
}

func mountStorageLabel(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "gitfs":
		return mountStorageGitFSLabel
	case "gogit":
		return mountStorageGoGitLabel
	case "fs":
		return mountStorageFSLabel
	default:
		return ""
	}
}

func mountStorageFromLabel(label string) string {
	switch label {
	case mountStorageGitFSLabel:
		return "gitfs"
	case mountStorageGoGitLabel:
		return "gogit"
	case mountStorageFSLabel:
		return "fs"
	default:
		return ""
	}
}

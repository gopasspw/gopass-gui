package views

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	setupModeNewLabel        = "Create a new personal vault"
	setupModeCloneLabel      = "Clone an existing vault from Git"
	setupModeCreateTeamLabel = "Create a new personal vault + Team vault"
	setupModeJoinTeamLabel   = "Join an existing Team vault"

	setupKeyGenerateLabel = "Generate a new key pair"
	setupKeyExistingLabel = "Use an existing key"

	setupCryptoAgeLabel     = "age — Modern pure-Go encryption (Recommended)"
	setupCryptoOpenPGPLabel = "openpgp — Pure-Go OpenPGP (.gpg compatible)"
	setupCryptoGPGCLILabel  = "gpgcli — System GnuPG CLI"

	setupStorageGitFSLabel = "gitfs — Git CLI (Recommended)"
	setupStorageGoGitLabel = "gogit — Pure-Go Git (built-in)"
	setupStorageFSLabel    = "fs — Local filesystem only (no Git)"
)

func (w *SetupWizard) buildStep1() fyne.CanvasObject {
	intro := widget.NewLabel("No gopass password store was found on this computer. Choose how you would like to get started:")
	intro.Wrapping = fyne.TextWrapWord

	w.modeDescLabel = widget.NewLabel(setupModeDescription(controller.SetupModeNew))
	w.modeDescLabel.Wrapping = fyne.TextWrapWord

	w.modeRadio = widget.NewRadioGroup([]string{
		setupModeNewLabel,
		setupModeCloneLabel,
		setupModeCreateTeamLabel,
		setupModeJoinTeamLabel,
	}, func(selected string) {
		mode := setupModeFromLabel(selected)
		w.mu.Lock()
		w.mode = mode
		w.mu.Unlock()

		w.clearError()
		w.modeDescLabel.SetText(setupModeDescription(mode))
		w.refreshStorageSelectOptions()
	})
	w.modeRadio.Selected = setupModeNewLabel

	descCard := NewSurfaceCardWithPadding(w.modeDescLabel, 12)

	return container.NewVBox(
		intro,
		NewVSpacer(4),
		w.modeRadio,
		NewVSpacer(8),
		descCard,
	)
}

func (w *SetupWizard) buildStep2() fyne.CanvasObject {
	w.buildCryptoAndKeySection()
	w.buildTeamSection()
	w.buildCloneSection()

	w.storageSelect = widget.NewSelect([]string{setupStorageGoGitLabel, setupStorageFSLabel}, func(selected string) {
		be := setupStorageFromLabel(selected)
		w.mu.Lock()
		w.selectedStorage = be
		w.mu.Unlock()

		w.updateStorageDesc()
		w.syncConfigFormVisibility()
	})
	w.storageDescLabel = widget.NewLabel("")
	w.storageDescLabel.Wrapping = fyne.TextWrapWord

	w.newRemoteEntry = widget.NewEntry()
	w.newRemoteEntry.SetPlaceHolder("Optional empty Git remote (e.g. git@github.com:user/passwords.git)")
	w.newRemoteRow = container.NewVBox(
		widget.NewForm(widget.NewFormItem("Git Remote (optional)", w.newRemoteEntry)),
	)

	w.authorNameEntry = widget.NewEntry()
	w.authorNameEntry.SetPlaceHolder("Your name (for Git commits and OpenPGP/GPG key)")

	w.authorEmailEntry = widget.NewEntry()
	w.authorEmailEntry.SetPlaceHolder("you@example.com")

	w.storePathEntry = widget.NewEntry()
	w.storePathEntry.SetPlaceHolder("Default gopass store directory")

	storageForm := widget.NewForm(
		widget.NewFormItem("Storage Backend", w.storageSelect),
		widget.NewFormItem("Your Name", w.authorNameEntry),
		widget.NewFormItem("Your Email", w.authorEmailEntry),
		widget.NewFormItem("Store Path", w.storePathEntry),
	)

	storageSection := container.NewVBox(
		widget.NewLabelWithStyle("Storage & Identity", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		storageForm,
		w.storageDescLabel,
		w.newRemoteRow,
	)

	w.progressBar = widget.NewProgressBarInfinite()
	w.progressBar.Stop()
	w.progressStatusLabel = widget.NewLabel("")
	w.progressStatusLabel.Alignment = fyne.TextAlignCenter
	w.progressStatusLabel.Wrapping = fyne.TextWrapWord
	w.progressBox = container.NewVBox(
		widget.NewSeparator(),
		w.progressStatusLabel,
		w.progressBar,
	)
	w.progressBox.Hide()

	return container.NewVBox(
		w.cryptoSection,
		w.cloneSection,
		w.teamSection,
		widget.NewSeparator(),
		storageSection,
		w.progressBox,
	)
}

func (w *SetupWizard) buildCryptoAndKeySection() {
	w.cryptoSelect = widget.NewSelect([]string{setupCryptoAgeLabel, setupCryptoOpenPGPLabel}, func(selected string) {
		be := setupCryptoFromLabel(selected)
		w.mu.Lock()
		w.selectedCrypto = be
		w.mu.Unlock()

		w.clearError()
		w.updateCryptoDesc()
		w.syncConfigFormVisibility()
		w.maybeLoadIdentitiesForCurrentBackend(nil)
	})
	w.cryptoDescLabel = widget.NewLabel("")
	w.cryptoDescLabel.Wrapping = fyne.TextWrapWord

	w.keySourceRadio = widget.NewRadioGroup([]string{setupKeyGenerateLabel, setupKeyExistingLabel}, func(selected string) {
		useExisting := selected == setupKeyExistingLabel
		w.mu.Lock()
		w.useExistingKey = useExisting
		w.mu.Unlock()

		w.clearError()
		w.syncKeySectionVisibility()
		if useExisting {
			w.maybeLoadIdentitiesForCurrentBackend(nil)
		}
	})
	w.keySourceRadio.Horizontal = true
	w.keySourceRadio.Selected = setupKeyGenerateLabel

	w.keyringUnlockEntry = widget.NewPasswordEntry()
	w.keyringUnlockEntry.SetPlaceHolder("Existing keyring passphrase")
	w.keyringUnlockEntry.OnSubmitted = func(_ string) {
		w.handleUnlockExistingKeyring()
	}
	w.keyringUnlockBtn = widget.NewButtonWithIcon("Unlock & Load Keys", theme.LoginIcon(), w.handleUnlockExistingKeyring)
	unlockHint := widget.NewLabel("An encrypted keyring already exists for this backend. Enter its passphrase to inspect existing keys:")
	unlockHint.Wrapping = fyne.TextWrapWord
	w.keyringUnlockBox = container.NewVBox(
		unlockHint,
		container.NewBorder(nil, nil, nil, w.keyringUnlockBtn, w.keyringUnlockEntry),
	)
	w.keyringUnlockBox.Hide()

	w.existingKeySelect = widget.NewSelect(nil, func(selected string) {
		w.mu.Lock()
		w.selectedKeyID = w.resolveIdentityIDLocked(w.selectedCrypto, selected)
		w.mu.Unlock()
	})
	w.existingKeySelect.PlaceHolder = "Select an existing private key"
	w.refreshKeysBtn = widget.NewButtonWithIcon("Refresh", theme.ViewRefreshIcon(), func() {
		w.maybeLoadIdentitiesForCurrentBackend(nil)
	})
	w.existingKeyHint = widget.NewLabel("No existing private keys found for this backend yet.")
	w.existingKeyHint.Wrapping = fyne.TextWrapWord
	w.existingKeyBox = container.NewVBox(
		container.NewBorder(nil, nil, nil, w.refreshKeysBtn, w.existingKeySelect),
		w.existingKeyHint,
	)
	w.existingKeyBox.Hide()

	w.passEntry = widget.NewPasswordEntry()
	w.passEntry.SetPlaceHolder("Passphrase to protect your new key pair")
	w.passEntry.OnChanged = func(_ string) {
		w.handleManualPassphraseEdited()
	}

	w.confirmPassEntry = widget.NewPasswordEntry()
	w.confirmPassEntry.SetPlaceHolder("Confirm passphrase")

	w.togglePassBtn = widget.NewButtonWithIcon("Show", theme.VisibilityIcon(), w.handleTogglePassVisibility)
	w.genPassBtn = widget.NewButtonWithIcon("Generate", theme.ViewRefreshIcon(), w.handleGeneratePassphrase)

	w.savedPassCheck = widget.NewCheck("I have safely written down or saved this generated passphrase", nil)
	w.savedPassCheck.Hide()

	w.keygenNoteLabel = widget.NewLabel("")
	w.keygenNoteLabel.Wrapping = fyne.TextWrapWord
	w.keygenNoteLabel.Hide()

	passRow := container.NewBorder(nil, nil, nil, container.NewHBox(w.togglePassBtn, w.genPassBtn), w.passEntry)
	w.newKeyBox = container.NewVBox(
		widget.NewForm(
			widget.NewFormItem("Key Passphrase", passRow),
			widget.NewFormItem("Confirm Passphrase", w.confirmPassEntry),
		),
		w.savedPassCheck,
		w.keygenNoteLabel,
	)

	w.cryptoSection = container.NewVBox(
		widget.NewLabelWithStyle("Encryption & Key Pair", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(widget.NewFormItem("Crypto Backend", w.cryptoSelect)),
		w.cryptoDescLabel,
		w.keySourceRadio,
		w.keyringUnlockBox,
		w.existingKeyBox,
		w.newKeyBox,
	)
}

func (w *SetupWizard) buildTeamSection() {
	w.teamAliasEntry = widget.NewEntry()
	w.teamAliasEntry.SetPlaceHolder("e.g. work or acme/infra")

	w.teamRemoteEntry = widget.NewEntry()
	w.teamRemoteEntry.SetPlaceHolder("e.g. git@github.com:org/team-passwords.git")

	w.teamCheckKeysBox = widget.NewCheck("Import .public-keys/ and export my public key if I need team access", nil)
	w.teamCheckKeysBox.SetChecked(true)

	w.teamSection = container.NewVBox(
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Team Submount", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Team Mount Name", w.teamAliasEntry),
			widget.NewFormItem("Team Git Remote", w.teamRemoteEntry),
		),
		w.teamCheckKeysBox,
	)
	w.teamSection.Hide()
}

func (w *SetupWizard) buildCloneSection() {
	w.cloneRemoteEntry = widget.NewEntry()
	w.cloneRemoteEntry.SetPlaceHolder("e.g. git@github.com:user/passwords.git or https://...")

	w.cloneCheckKeysBox = widget.NewCheck("Import .public-keys/ and verify decryption access after cloning", nil)
	w.cloneCheckKeysBox.SetChecked(true)

	tofuNote := widget.NewLabel("SSH host-key verification and .public-keys/ imports require explicit approval via security prompts.")
	tofuNote.Wrapping = fyne.TextWrapWord

	w.cloneSection = container.NewVBox(
		widget.NewLabelWithStyle("Git Repository to Clone", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Git Remote URL", w.cloneRemoteEntry),
		),
		w.cloneCheckKeysBox,
		tofuNote,
	)
	w.cloneSection.Hide()
}

func (w *SetupWizard) buildStep3() fyne.CanvasObject {
	doneTitle := widget.NewLabelWithStyle("Your vault is ready!", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	w.doneSummaryLabel = widget.NewLabel("")
	w.doneSummaryLabel.Wrapping = fyne.TextWrapWord

	w.doneKeyLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	w.doneKeyLabel.Wrapping = fyne.TextWrapBreak
	w.doneKeyLabel.Selectable = true

	w.doneKeyBox = container.NewVBox(
		widget.NewLabelWithStyle("Public Key / Recipient ID", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		NewSurfaceCardWithPadding(w.doneKeyLabel, 10),
	)
	w.doneKeyBox.Hide()

	w.doneTeamLabel = widget.NewLabel("")
	w.doneTeamLabel.Wrapping = fyne.TextWrapWord
	w.doneTeamLabel.Hide()

	w.doneWarnLabel = widget.NewLabel("")
	w.doneWarnLabel.Wrapping = fyne.TextWrapWord
	w.doneWarnLabel.Importance = widget.WarningImportance
	w.doneWarnLabel.Hide()

	return container.NewVBox(
		doneTitle,
		NewVSpacer(4),
		NewSurfaceCardWithPadding(w.doneSummaryLabel, 12),
		NewVSpacer(6),
		w.doneKeyBox,
		w.doneTeamLabel,
		w.doneWarnLabel,
	)
}

func (w *SetupWizard) refreshCryptoSelectOptions() {
	w.mu.Lock()
	env := w.env
	cur := w.selectedCrypto
	w.mu.Unlock()

	opts := make([]string, 0, 3)
	for _, b := range env.CryptoBackends {
		if !b.Available {
			continue
		}

		opts = append(opts, setupCryptoLabel(b.Name))
	}

	if len(opts) == 0 {
		opts = []string{setupCryptoAgeLabel, setupCryptoOpenPGPLabel}
	}

	w.cryptoSelect.Options = opts
	target := setupCryptoLabel(cur)
	if !slices.Contains(opts, target) {
		target = opts[0]
		w.mu.Lock()
		w.selectedCrypto = setupCryptoFromLabel(target)
		w.mu.Unlock()
	}

	w.cryptoSelect.Selected = target
	w.cryptoSelect.Refresh()
	w.updateCryptoDesc()
}

func (w *SetupWizard) refreshStorageSelectOptions() {
	w.mu.Lock()
	env := w.env
	mode := w.mode
	cur := w.selectedStorage
	w.mu.Unlock()

	requireGit := mode == controller.SetupModeClone || mode == controller.SetupModeJoinTeam
	opts := make([]string, 0, 3)
	for _, b := range env.StorageBackends {
		if !b.Available {
			continue
		}

		if requireGit && b.Name == "fs" {
			continue
		}

		opts = append(opts, setupStorageLabel(b.Name))
	}

	if len(opts) == 0 {
		opts = []string{setupStorageGoGitLabel}
	}

	w.storageSelect.Options = opts
	target := setupStorageLabel(cur)
	if !slices.Contains(opts, target) {
		target = setupStorageLabel(env.DefaultStorageBackend(requireGit))
		if !slices.Contains(opts, target) {
			target = opts[0]
		}

		w.mu.Lock()
		w.selectedStorage = setupStorageFromLabel(target)
		w.mu.Unlock()
	}

	w.storageSelect.Selected = target
	w.storageSelect.Refresh()
	w.updateStorageDesc()
}

func (w *SetupWizard) syncConfigFormVisibility() {
	w.mu.Lock()
	mode := w.mode
	storage := w.selectedStorage
	w.mu.Unlock()

	switch mode {
	case controller.SetupModeClone:
		w.cryptoSection.Hide()
		w.teamSection.Hide()
		w.cloneSection.Show()
		w.newRemoteRow.Hide()
	case controller.SetupModeCreateTeam:
		w.cryptoSection.Show()
		w.cloneSection.Hide()
		w.teamSection.Show()
		w.teamRemoteEntry.SetPlaceHolder("Optional empty Git remote (e.g. git@github.com:org/team-pass.git)")
		w.teamCheckKeysBox.Hide()
		w.newRemoteRow.Hide()
	case controller.SetupModeJoinTeam:
		w.cryptoSection.Show()
		w.cloneSection.Hide()
		w.teamSection.Show()
		w.teamRemoteEntry.SetPlaceHolder("Required Git remote (e.g. git@github.com:org/team-pass.git)")
		w.teamCheckKeysBox.Show()
		w.newRemoteRow.Hide()
	case controller.SetupModeNew:
		w.cryptoSection.Show()
		w.cloneSection.Hide()
		w.teamSection.Hide()
		if storage == "fs" {
			w.newRemoteRow.Hide()
		} else {
			w.newRemoteRow.Show()
		}
	default:
		w.cryptoSection.Show()
		w.cloneSection.Hide()
		w.teamSection.Hide()
		if storage == "fs" {
			w.newRemoteRow.Hide()
		} else {
			w.newRemoteRow.Show()
		}
	}

	w.syncKeySectionVisibility()
}

func (w *SetupWizard) syncKeySectionVisibility() {
	w.mu.Lock()
	mode := w.mode
	crypto := w.selectedCrypto
	useExisting := w.useExistingKey
	env := w.env
	unlocked := w.unlockedKeyringBE == crypto && len(w.unlockedKeyringPW) > 0
	ids := slices.Clone(w.identitiesByBE[crypto])
	w.mu.Unlock()

	if mode == controller.SetupModeClone {
		return
	}

	keyringLocked := env.KeyringExists[crypto] && env.KeyringLocked[crypto] && !unlocked && crypto == "age"

	if useExisting {
		w.newKeyBox.Hide()
		w.existingKeyBox.Show()
		if keyringLocked && len(ids) == 0 {
			w.keyringUnlockBox.Show()
		} else {
			w.keyringUnlockBox.Hide()
		}

		w.populateExistingKeyDropdown(ids)

		return
	}

	w.existingKeyBox.Hide()
	w.keyringUnlockBox.Hide()
	w.newKeyBox.Show()

	var notes []string
	if crypto == "age" && env.KeyringExists["age"] && env.KeyringLocked["age"] {
		notes = append(notes, "An encrypted age keyring already exists: enter its current passphrase to append your new key.")
	}

	if crypto == "openpgp" || crypto == "gpgcli" {
		notes = append(notes, "Name and email below are required for generating an OpenPGP/GPG key pair.")
	}

	if crypto == "gpgcli" {
		notes = append(notes, "System GnuPG key generation may take a moment.")
	}

	if len(notes) > 0 {
		w.keygenNoteLabel.SetText(strings.Join(notes, " "))
		w.keygenNoteLabel.Show()
	} else {
		w.keygenNoteLabel.SetText("")
		w.keygenNoteLabel.Hide()
	}
}

func (w *SetupWizard) populateExistingKeyDropdown(ids []controller.SetupIdentity) {
	labels := make([]string, 0, len(ids))
	for _, id := range ids {
		labels = append(labels, formatIdentityOption(id))
	}

	w.existingKeySelect.Options = labels
	if len(labels) == 0 {
		w.existingKeySelect.ClearSelected()
		w.existingKeySelect.Disable()
		w.existingKeyHint.SetText("No existing private keys loaded for this backend yet.")
		w.existingKeyHint.Show()
		w.mu.Lock()
		w.selectedKeyID = ""
		w.mu.Unlock()
	} else {
		w.existingKeySelect.Enable()
		if !slices.Contains(labels, w.existingKeySelect.Selected) {
			w.existingKeySelect.SetSelected(labels[0])
		}

		w.mu.Lock()
		w.selectedKeyID = w.resolveIdentityIDLocked(w.selectedCrypto, w.existingKeySelect.Selected)
		w.mu.Unlock()
		w.existingKeyHint.Hide()
	}

	w.existingKeySelect.Refresh()
}

func (w *SetupWizard) maybeLoadIdentitiesForCurrentBackend(passphrase []byte) {
	w.mu.Lock()
	if w.closed || w.running || w.mode == controller.SetupModeClone {
		w.mu.Unlock()

		return
	}

	backend := w.selectedCrypto
	env := w.env
	cachedPW := slices.Clone(w.unlockedKeyringPW)
	cachedBE := w.unlockedKeyringBE
	w.mu.Unlock()

	pw := slices.Clone(passphrase)
	if len(pw) == 0 && cachedBE == backend && len(cachedPW) > 0 {
		pw = cachedPW
	} else {
		clear(cachedPW)
	}

	// Never trigger an automatic locked-keyring error for age when the user has
	// not unlocked it yet — display the inline unlock row instead.
	if backend == "age" && env.KeyringExists["age"] && env.KeyringLocked["age"] && len(pw) == 0 {
		clear(pw)
		w.syncKeySectionVisibility()

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), setupKeyListTimeout)

	w.mu.Lock()
	async := w.asyncOps
	w.mu.Unlock()

	if !async {
		ids, err := w.ctrl.ListIdentities(ctx, backend, pw)
		clear(pw)
		cancel()
		w.applyLoadedIdentitiesUI(backend, ids, err, len(passphrase) > 0, passphrase)

		return
	}

	pwCopyForStore := slices.Clone(passphrase)
	w.opWG.Add(1)
	go func() {
		defer w.opWG.Done()
		defer clear(pw)
		defer cancel()

		ids, err := w.ctrl.ListIdentities(ctx, backend, pw)
		fyne.Do(func() {
			defer clear(pwCopyForStore)
			w.applyLoadedIdentitiesUI(backend, ids, err, len(pwCopyForStore) > 0, pwCopyForStore)
		})
	}()
}

func (w *SetupWizard) applyLoadedIdentitiesUI(backend string, ids []controller.SetupIdentity, err error, fromUnlock bool, unlockPW []byte) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()

		return
	}
	w.mu.Unlock()

	if err != nil {
		if fromUnlock {
			w.showError(formatSetupError(err))
		}

		return
	}

	if fromUnlock && len(unlockPW) > 0 {
		w.setUnlockedKeyringPW(backend, unlockPW)
		w.clearError()
	}

	w.mu.Lock()
	w.identitiesByBE[backend] = slices.Clone(ids)
	current := w.selectedCrypto
	w.mu.Unlock()

	if current == backend {
		w.syncKeySectionVisibility()
	}
}

func (w *SetupWizard) handleUnlockExistingKeyring() {
	raw := w.keyringUnlockEntry.Text
	if raw == "" {
		w.showError("Enter your existing keyring passphrase to load keys.")

		return
	}

	pw := []byte(raw)
	defer clear(pw)
	w.keyringUnlockEntry.SetText("")
	w.clearError()

	w.maybeLoadIdentitiesForCurrentBackend(pw)
}

func (w *SetupWizard) handleTogglePassVisibility() {
	w.mu.Lock()
	w.passShown = !w.passShown
	shown := w.passShown
	w.mu.Unlock()

	w.passEntry.Password = !shown
	w.confirmPassEntry.Password = !shown
	w.passEntry.Refresh()
	w.confirmPassEntry.Refresh()
	if shown {
		w.togglePassBtn.SetText("Hide")
	} else {
		w.togglePassBtn.SetText("Show")
	}
}

func (w *SetupWizard) handleGeneratePassphrase() {
	w.clearError()

	pw, err := w.ctrl.GeneratePassphrase(context.Background())
	if err != nil {
		w.showError("Failed to generate passphrase: " + err.Error())

		return
	}

	w.mu.Lock()
	w.suppressPassEdit = true
	w.passGenerated = true
	w.passShown = true
	w.mu.Unlock()

	w.passEntry.Password = false
	w.confirmPassEntry.Password = false
	w.passEntry.SetText(pw)
	w.confirmPassEntry.SetText(pw)
	w.passEntry.Refresh()
	w.confirmPassEntry.Refresh()
	w.togglePassBtn.SetText("Hide")
	w.savedPassCheck.SetChecked(false)
	w.savedPassCheck.Show()

	w.mu.Lock()
	w.suppressPassEdit = false
	w.mu.Unlock()
}

func (w *SetupWizard) handleManualPassphraseEdited() {
	w.mu.Lock()
	if w.suppressPassEdit || !w.passGenerated {
		w.mu.Unlock()

		return
	}

	w.passGenerated = false
	w.mu.Unlock()

	w.savedPassCheck.SetChecked(false)
	w.savedPassCheck.Hide()
}

func (w *SetupWizard) buildRequestFromForm() (controller.SetupRequest, []byte, bool, bool) {
	w.mu.Lock()
	mode := w.mode
	crypto := w.selectedCrypto
	storage := w.selectedStorage
	useExisting := w.useExistingKey
	keyID := w.selectedKeyID
	passGenerated := w.passGenerated
	unlockedBE := w.unlockedKeyringBE
	unlockedPW := slices.Clone(w.unlockedKeyringPW)
	w.mu.Unlock()

	req := controller.SetupRequest{
		Mode:           mode,
		CryptoBackend:  crypto,
		StorageBackend: storage,
		Path:           strings.TrimSpace(w.storePathEntry.Text),
		Name:           strings.TrimSpace(w.authorNameEntry.Text),
		Email:          strings.TrimSpace(w.authorEmailEntry.Text),
	}

	confirmPW := w.populateKeyRequestFromForm(&req, useExisting, keyID, unlockedBE, unlockedPW)

	switch mode {
	case controller.SetupModeNew:
		if storage != "fs" {
			req.RemoteURL = strings.TrimSpace(w.newRemoteEntry.Text)
		}
	case controller.SetupModeClone:
		req.RemoteURL = strings.TrimSpace(w.cloneRemoteEntry.Text)
		req.CheckKeys = w.cloneCheckKeysBox.Checked
	case controller.SetupModeCreateTeam:
		req.TeamAlias = strings.TrimSpace(w.teamAliasEntry.Text)
		req.RemoteURL = strings.TrimSpace(w.teamRemoteEntry.Text)
	case controller.SetupModeJoinTeam:
		req.TeamAlias = strings.TrimSpace(w.teamAliasEntry.Text)
		req.RemoteURL = strings.TrimSpace(w.teamRemoteEntry.Text)
		req.CheckKeys = w.teamCheckKeysBox.Checked
	}

	return req, confirmPW, passGenerated, w.savedPassCheck.Checked
}

func (w *SetupWizard) populateKeyRequestFromForm(
	req *controller.SetupRequest,
	useExisting bool,
	keyID string,
	unlockedBE string,
	unlockedPW []byte,
) []byte {
	if req.Mode == controller.SetupModeClone {
		clear(unlockedPW)

		return nil
	}

	if useExisting {
		req.ExistingKeyID = keyID
		if unlockedBE == req.CryptoBackend && len(unlockedPW) > 0 {
			req.Passphrase = unlockedPW
		} else {
			clear(unlockedPW)
		}

		return nil
	}

	clear(unlockedPW)
	req.GenerateKey = true
	req.Passphrase = []byte(w.passEntry.Text)

	return []byte(w.confirmPassEntry.Text)
}

func (w *SetupWizard) renderDoneSummary(res controller.SetupResult) {
	lines := []string{
		fmt.Sprintf("Store Location: %s", sanitize.Untrusted(res.StorePath)),
		fmt.Sprintf("Encryption: %s", sanitize.Untrusted(res.CryptoBackend)),
		fmt.Sprintf("Storage: %s", sanitize.Untrusted(res.StorageBackend)),
	}

	if res.TeamAlias != "" {
		lines = append(lines, fmt.Sprintf("Team Mount: %s (%s)", sanitize.Untrusted(res.TeamAlias), sanitize.Untrusted(res.TeamPath)))
	}

	w.doneSummaryLabel.SetText(strings.Join(lines, "\n"))

	pubKey := sanitize.Untrusted(res.GeneratedKeyID)
	if pubKey == "" && len(res.Recipients) > 0 {
		cleanRecps := make([]string, 0, len(res.Recipients))
		for _, r := range res.Recipients {
			cleanRecps = append(cleanRecps, sanitize.Untrusted(r))
		}

		pubKey = strings.Join(cleanRecps, "\n")
	}

	if pubKey != "" {
		w.doneKeyLabel.SetText(pubKey)
		w.doneKeyBox.Show()
	} else {
		w.doneKeyLabel.SetText("")
		w.doneKeyBox.Hide()
	}

	switch {
	case res.TeamKeyExported:
		w.doneTeamLabel.SetText("Your public key was added to .public-keys/. Ask a team owner to add you as a recipient and sync.")
		w.doneTeamLabel.Show()
	case res.TeamAlias != "" && res.TeamCanDecrypt:
		w.doneTeamLabel.SetText("Team submount is ready and you can decrypt its secrets.")
		w.doneTeamLabel.Show()
	case res.TeamCanDecrypt && w.Mode() == controller.SetupModeClone:
		w.doneTeamLabel.SetText("Decryption access verified for the cloned vault.")
		w.doneTeamLabel.Show()
	default:
		w.doneTeamLabel.SetText("")
		w.doneTeamLabel.Hide()
	}

	if len(res.Warnings) > 0 {
		cleanWarns := make([]string, 0, len(res.Warnings))
		for _, warn := range res.Warnings {
			cleanWarns = append(cleanWarns, "Warning: "+sanitize.Truncated(warn, 200))
		}

		w.doneWarnLabel.SetText(strings.Join(cleanWarns, "\n"))
		w.doneWarnLabel.Show()
	} else {
		w.doneWarnLabel.SetText("")
		w.doneWarnLabel.Hide()
	}
}

func (w *SetupWizard) updateCryptoDesc() {
	w.mu.Lock()
	env := w.env
	cur := w.selectedCrypto
	w.mu.Unlock()

	for _, b := range env.CryptoBackends {
		if b.Name == cur {
			w.cryptoDescLabel.SetText(sanitize.Untrusted(b.Description))

			return
		}
	}

	w.cryptoDescLabel.SetText("")
}

func (w *SetupWizard) updateStorageDesc() {
	w.mu.Lock()
	env := w.env
	cur := w.selectedStorage
	w.mu.Unlock()

	for _, b := range env.StorageBackends {
		if b.Name == cur {
			w.storageDescLabel.SetText(sanitize.Untrusted(b.Description))

			return
		}
	}

	w.storageDescLabel.SetText("")
}

func (w *SetupWizard) resolveIdentityIDLocked(backend, optionLabel string) string {
	for _, id := range w.identitiesByBE[backend] {
		if formatIdentityOption(id) == optionLabel {
			return id.ID
		}
	}

	return ""
}

func formatIdentityOption(id controller.SetupIdentity) string {
	formatted := sanitize.Truncated(strings.TrimSpace(id.Formatted), 96)
	if formatted != "" {
		return formatted
	}

	return sanitize.Truncated(id.ID, 96)
}

func setupModeFromLabel(label string) controller.SetupMode {
	switch label {
	case setupModeCloneLabel:
		return controller.SetupModeClone
	case setupModeCreateTeamLabel:
		return controller.SetupModeCreateTeam
	case setupModeJoinTeamLabel:
		return controller.SetupModeJoinTeam
	default:
		return controller.SetupModeNew
	}
}

func setupModeDescription(mode controller.SetupMode) string {
	switch mode {
	case controller.SetupModeClone:
		return "Clone an existing password store from a Git repository URL onto this computer."
	case controller.SetupModeCreateTeam:
		return "Initialize your personal root vault and create a new shared team submount (optionally pushed to an empty Git remote)."
	case controller.SetupModeJoinTeam:
		return "Initialize your personal root vault and clone an existing team password store as a submount."
	case controller.SetupModeNew:
		return "Initialize a fresh encrypted password store on this computer using age (recommended), OpenPGP, or GPG, with optional Git sync."
	default:
		return "Initialize a fresh encrypted password store on this computer using age (recommended), OpenPGP, or GPG, with optional Git sync."
	}
}

func setupCryptoLabel(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "openpgp":
		return setupCryptoOpenPGPLabel
	case "gpgcli", "gpg":
		return setupCryptoGPGCLILabel
	default:
		return setupCryptoAgeLabel
	}
}

func setupCryptoFromLabel(label string) string {
	switch label {
	case setupCryptoOpenPGPLabel:
		return "openpgp"
	case setupCryptoGPGCLILabel:
		return "gpgcli"
	default:
		return "age"
	}
}

func setupStorageLabel(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "gitfs":
		return setupStorageGitFSLabel
	case "fs":
		return setupStorageFSLabel
	default:
		return setupStorageGoGitLabel
	}
}

func setupStorageFromLabel(label string) string {
	switch label {
	case setupStorageGitFSLabel:
		return "gitfs"
	case setupStorageFSLabel:
		return "fs"
	default:
		return "gogit"
	}
}

// Inspection accessors for headless Fyne tests.

// ModeRadio returns the Step 1 onboarding mode radio group.
func (w *SetupWizard) ModeRadio() *widget.RadioGroup { return w.modeRadio }

// BackButton returns the wizard Back button.
func (w *SetupWizard) BackButton() *widget.Button { return w.backBtn }

// CancelButton returns the wizard Cancel button.
func (w *SetupWizard) CancelButton() *widget.Button { return w.cancelBtn }

// NextButton returns the wizard primary action button (Next / Initialize / Open Vault).
func (w *SetupWizard) NextButton() *widget.Button { return w.nextBtn }

// CryptoSelect returns the Step 2 crypto backend selector.
func (w *SetupWizard) CryptoSelect() *widget.Select { return w.cryptoSelect }

// StorageSelect returns the Step 2 storage backend selector.
func (w *SetupWizard) StorageSelect() *widget.Select { return w.storageSelect }

// KeySourceRadio returns the Generate vs Existing key selector.
func (w *SetupWizard) KeySourceRadio() *widget.RadioGroup { return w.keySourceRadio }

// PassphraseEntry returns the masked new-key passphrase entry.
func (w *SetupWizard) PassphraseEntry() *widget.Entry { return w.passEntry }

// ConfirmPassphraseEntry returns the masked passphrase confirmation entry.
func (w *SetupWizard) ConfirmPassphraseEntry() *widget.Entry { return w.confirmPassEntry }

// GeneratePassphraseButton returns the Generate passphrase button.
func (w *SetupWizard) GeneratePassphraseButton() *widget.Button { return w.genPassBtn }

// SavedPassphraseCheck returns the confirmation checkbox for generated passphrases.
func (w *SetupWizard) SavedPassphraseCheck() *widget.Check { return w.savedPassCheck }

// KeyringUnlockEntry returns the inline existing-keyring unlock passphrase entry.
func (w *SetupWizard) KeyringUnlockEntry() *widget.Entry { return w.keyringUnlockEntry }

// KeyringUnlockButton returns the inline Unlock & Load Keys button.
func (w *SetupWizard) KeyringUnlockButton() *widget.Button { return w.keyringUnlockBtn }

// ExistingKeySelect returns the existing private key dropdown.
func (w *SetupWizard) ExistingKeySelect() *widget.Select { return w.existingKeySelect }

// AuthorNameEntry returns the user name entry.
func (w *SetupWizard) AuthorNameEntry() *widget.Entry { return w.authorNameEntry }

// AuthorEmailEntry returns the user email entry.
func (w *SetupWizard) AuthorEmailEntry() *widget.Entry { return w.authorEmailEntry }

// StorePathEntry returns the root store path entry.
func (w *SetupWizard) StorePathEntry() *widget.Entry { return w.storePathEntry }

// NewRemoteEntry returns the optional Git remote entry for New vault mode.
func (w *SetupWizard) NewRemoteEntry() *widget.Entry { return w.newRemoteEntry }

// CloneRemoteEntry returns the Git remote entry for Clone mode.
func (w *SetupWizard) CloneRemoteEntry() *widget.Entry { return w.cloneRemoteEntry }

// TeamAliasEntry returns the team mount alias entry.
func (w *SetupWizard) TeamAliasEntry() *widget.Entry { return w.teamAliasEntry }

// TeamRemoteEntry returns the team Git remote entry.
func (w *SetupWizard) TeamRemoteEntry() *widget.Entry { return w.teamRemoteEntry }

// DoneSummaryText returns the rendered Step 3 summary text.
func (w *SetupWizard) DoneSummaryText() string { return w.doneSummaryLabel.Text }

// DoneTeamText returns the rendered Step 3 team status text.
func (w *SetupWizard) DoneTeamText() string { return w.doneTeamLabel.Text }

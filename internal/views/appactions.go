package views

import (
	"context"
	"fmt"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

func (m *MainWindow) handleSelectSecret(path string) {
	if m.IsLocked() {
		return
	}

	selectNow := func() {
		m.leavePairIfActive()
		m.setActiveSectionVisible(NavSectionVault)
		m.showDetailPane()

		if !m.asyncOps {
			ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
			defer cancel()

			_ = m.detailView.SelectSecret(ctx, path, "")

			return
		}

		m.selectSecretAsync(path)
	}

	if m.editorView.IsOpen() {
		m.editorView.RequestDiscard(selectNow)

		return
	}

	selectNow()
}

func (m *MainWindow) selectSecretAsync(path string) {
	m.cancelSelectOp()
	m.autoLock.Touch()
	m.detailView.ShowLoading(path)

	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)

	m.bgMu.Lock()
	m.selectGen++
	gen := m.selectGen
	m.selectCancel = cancel
	m.bgMu.Unlock()

	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		defer cancel()

		sec, policy, err := m.vault.Select(ctx, path, "")
		var otp *controller.OTPCode
		var otpErr error
		if err == nil && sec != nil && sec.HasOTP && m.store != nil {
			otp, otpErr = m.store.OTPCode(ctx, sec.Path)
		}

		fyne.Do(func() {
			m.bgMu.Lock()
			stale := m.selectGen != gen
			if !stale {
				m.selectCancel = nil
			}
			m.bgMu.Unlock()

			if stale || m.isClosed() || m.IsLocked() {
				if sec != nil {
					sec.Wipe()
				}

				if otp != nil {
					otp.Wipe()
				}

				return
			}

			if err != nil {
				m.detailView.Wipe()
				m.setStatusMessage("Failed to open secret: " + sanitize.Untrusted(err.Error()))

				return
			}

			m.detailView.RenderLoaded(sec, policy, otp, otpErr)
		})
	}()
}

func (m *MainWindow) handleMountFilterChanged(mountFilter string) {
	if !m.asyncOps {
		ctx, cancel := context.WithTimeout(context.Background(), policyInspectTimeout)
		defer cancel()

		m.updateNewSecretGating(ctx, mountFilter)

		return
	}

	if m.store == nil {
		m.newSecretBtn.Disable()

		return
	}

	m.cancelPolicyOp()
	ctx, cancel := context.WithTimeout(context.Background(), policyInspectTimeout)

	m.bgMu.Lock()
	m.policyGen++
	gen := m.policyGen
	m.policyCancel = cancel
	m.bgMu.Unlock()

	target := mountFilter
	if target == "" {
		target = controller.RootMountFilter
	}

	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		defer cancel()

		pol, err := m.store.EffectivePolicy(ctx, target)
		fyne.Do(func() {
			m.bgMu.Lock()
			stale := m.policyGen != gen
			if !stale {
				m.policyCancel = nil
			}
			m.bgMu.Unlock()

			if stale || m.isClosed() || m.IsLocked() {
				return
			}

			m.applyNewSecretGating(pol, err)
		})
	}()
}

func (m *MainWindow) updateNewSecretGating(ctx context.Context, mountFilter string) {
	if m.store == nil {
		m.newSecretBtn.Disable()

		return
	}

	target := mountFilter
	if target == "" {
		target = controller.RootMountFilter
	}

	pol, err := m.store.EffectivePolicy(ctx, target)
	m.applyNewSecretGating(pol, err)
}

func (m *MainWindow) applyNewSecretGating(pol controller.EffectivePolicy, err error) {
	if err != nil || pol.ReadOnly {
		m.newSecretBtn.Disable()

		return
	}

	m.newSecretBtn.Enable()
}

func (m *MainWindow) handleSyncClicked() {
	if m.IsLocked() {
		return
	}

	m.autoLock.Touch()
	m.syncBtn.Disable()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), syncOperationTimeout)
		defer cancel()

		err := m.syncCtrl.SyncAll(ctx)
		if m.isClosed() {
			return
		}

		fyne.Do(func() {
			if m.isClosed() {
				return
			}

			m.syncBtn.Enable()
			if err == nil && !m.IsLocked() {
				m.refreshAsync()
			}
		})
	}()
}

func (m *MainWindow) handleNewSecret() {
	if m.IsLocked() {
		return
	}

	m.autoLock.Touch()

	if m.OnNewSecret != nil {
		m.OnNewSecret()

		return
	}

	openNew := func() {
		m.leavePairIfActive()
		m.setActiveSectionVisible(NavSectionVault)

		ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
		defer cancel()

		initialMount := m.treeView.MountFilter()
		if err := m.editorView.OpenNew(ctx, initialMount); err != nil {
			m.setStatusMessage("Cannot create secret: " + sanitize.Untrusted(err.Error()))
			m.showDetailPane()

			return
		}

		m.showEditorPane()
	}

	if m.editorView.IsOpen() {
		m.editorView.RequestDiscard(openNew)

		return
	}

	openNew()
}

func (m *MainWindow) handleEditSecret(path string) {
	if m.IsLocked() || path == "" {
		return
	}

	m.autoLock.Touch()

	openEdit := func() {
		ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
		defer cancel()

		if err := m.editorView.OpenEdit(ctx, path); err != nil {
			m.setStatusMessage("Cannot edit secret: " + sanitize.Untrusted(err.Error()))
			m.showDetailPane()

			return
		}

		m.showEditorPane()
	}

	if m.editorView.IsOpen() {
		m.editorView.RequestDiscard(openEdit)

		return
	}

	openEdit()
}

func (m *MainWindow) handleRenameSecret(src string) {
	if m.IsLocked() || src == "" {
		return
	}

	m.autoLock.Touch()

	ctx, cancel := context.WithTimeout(context.Background(), policyInspectTimeout)
	pol, err := m.store.EffectivePolicy(ctx, src)
	cancel()
	if err != nil || pol.ReadOnly {
		m.setStatusMessage("Cannot rename secret on read-only mount.")

		return
	}

	handleDecision := func(dst string, confirmed bool) {
		m.clearActiveDialog()

		if !confirmed || m.IsLocked() {
			return
		}

		m.executeRename(src, dst)
	}

	if m.PromptRenameFunc != nil {
		m.PromptRenameFunc(src, handleDecision)

		return
	}

	dstEntry := widget.NewEntry()
	dstEntry.SetText(src)

	items := []*widget.FormItem{
		widget.NewFormItem("New Path", dstEntry),
	}

	dlg := dialog.NewForm(
		"Rename Secret",
		"Rename",
		"Cancel",
		items,
		func(confirmed bool) {
			dst := dstEntry.Text
			dstEntry.SetText("")
			handleDecision(dst, confirmed)
		},
		m.window,
	)

	m.setActiveDialog(dlg, func() {
		dstEntry.SetText("")
	})
	dlg.Show()
}

func (m *MainWindow) executeRename(src, dst string) {
	if err := ValidateSecretPath(dst); err != nil {
		m.setStatusMessage("Rename failed: " + sanitize.Untrusted(err.Error()))

		return
	}

	if dst == src {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
	defer cancel()

	dstPol, err := m.store.EffectivePolicy(ctx, dst)
	if err != nil {
		m.setStatusMessage("Rename failed: " + sanitize.Untrusted(err.Error()))

		return
	}

	if dstPol.ReadOnly {
		m.setStatusMessage("Rename failed: destination mount is read-only.")

		return
	}

	if m.store.Exists(ctx, dst) {
		m.confirmOverwrite(dst, func(confirmed bool) {
			if !confirmed || m.IsLocked() {
				return
			}

			m.commitRename(src, dst)
		})

		return
	}

	m.commitRename(src, dst)
}

func (m *MainWindow) commitRename(src, dst string) {
	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
	defer cancel()

	if err := m.vault.Rename(ctx, src, dst); err != nil {
		m.setStatusMessage("Rename failed: " + sanitize.Untrusted(err.Error()))

		return
	}

	m.treeView.Refresh()
	m.updateVaultSummary()
	m.showDetailPane()
	_ = m.detailView.SelectSecret(ctx, dst, "")
	m.setStatusMessage("Renamed to " + sanitize.Untrusted(dst))
}

func (m *MainWindow) handleDeleteSecret(path string) {
	if m.IsLocked() || path == "" {
		return
	}

	m.autoLock.Touch()

	ctx, cancel := context.WithTimeout(context.Background(), policyInspectTimeout)
	pol, err := m.store.EffectivePolicy(ctx, path)
	cancel()
	if err != nil || pol.ReadOnly {
		m.setStatusMessage("Cannot delete secret on read-only mount.")

		return
	}

	handleDecision := func(confirmed bool) {
		m.clearActiveDialog()

		if !confirmed || m.IsLocked() {
			return
		}

		delCtx, delCancel := context.WithTimeout(context.Background(), detailOpTimeout)
		defer delCancel()

		if err := m.vault.Delete(delCtx, path); err != nil {
			m.setStatusMessage("Delete failed: " + sanitize.Untrusted(err.Error()))

			return
		}

		m.detailView.Wipe()
		m.treeView.Refresh()
		m.updateVaultSummary()
		m.setStatusMessage("Deleted " + sanitize.Untrusted(path))
	}

	if m.ConfirmDeleteFunc != nil {
		m.ConfirmDeleteFunc(path, handleDecision)

		return
	}

	confirm := modals.NewDeleteConfirmModal(m.window, path, handleDecision)
	m.setActiveDialog(confirm.Dialog(), confirm.Dismiss)
	confirm.Show()
}

func (m *MainWindow) confirmOverwrite(dst string, onResult func(confirmed bool)) {
	wrapped := func(confirmed bool) {
		m.clearActiveDialog()
		onResult(confirmed)
	}

	if m.ConfirmOverwriteFunc != nil {
		m.ConfirmOverwriteFunc(dst, wrapped)

		return
	}

	confirm := modals.NewOverwriteConfirmModal(m.window, dst, wrapped)
	m.setActiveDialog(confirm.Dialog(), confirm.Dismiss)
	confirm.Show()
}

func (m *MainWindow) handleOpenConflicts() {
	if m.IsLocked() {
		return
	}

	m.autoLock.Touch()

	openConflicts := func() {
		m.leavePairIfActive()
		m.setActiveSectionVisible(NavSectionVault)

		ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
		defer cancel()

		_ = m.conflictView.Refresh(ctx)
		m.showConflictPane()
	}

	if m.editorView.IsOpen() {
		m.editorView.RequestDiscard(openConflicts)

		return
	}

	openConflicts()
}

func (m *MainWindow) handleConflictResolved(_ string) {
	if m.IsLocked() || m.isClosed() {
		return
	}

	m.refreshAsync()
}

func (m *MainWindow) handleRecipientPinMismatch(mount string, statuses []controller.RecipientPinStatus) {
	if m.isClosed() || m.IsLocked() || len(statuses) == 0 {
		return
	}

	fyne.Do(func() {
		if m.isClosed() || m.IsLocked() {
			return
		}

		tofuModal := modals.NewRecipientsTOFUModalWithAck(
			m.window,
			mount,
			statuses,
			m.syncCtrl,
			func(acknowledged bool, err error) {
				m.clearActiveDialog()
				if !acknowledged {
					if err != nil {
						m.setStatusMessage("Recipient pin change rejected: " + sanitize.Untrusted(err.Error()))
					} else {
						m.setStatusMessage("Recipient pin change rejected.")
					}

					return
				}

				m.setStatusMessage("Recipient pins acknowledged. Retry sync to continue.")
			},
		)

		m.setActiveDialog(tofuModal.Dialog(), tofuModal.Dismiss)
		tofuModal.Show()
	})
}

func (m *MainWindow) handleEditorSaved(path string) {
	m.showDetailPane()
	m.treeView.Refresh()
	m.updateVaultSummary()

	if m.asyncOps {
		m.selectSecretAsync(path)

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), detailOpTimeout)
	defer cancel()

	_ = m.detailView.SelectSecret(ctx, path, "")
}

func (m *MainWindow) handleEditorCanceled() {
	m.showDetailPane()
}

func (m *MainWindow) showEditorPane() {
	m.conflictView.CanvasObject().Hide()
	m.detailView.CanvasObject().Hide()
	m.rightSwap.SetActive(m.editorView.CanvasObject())
}

func (m *MainWindow) showDetailPane() {
	m.conflictView.CanvasObject().Hide()
	m.editorView.CanvasObject().Hide()
	m.rightSwap.SetActive(m.detailView.CanvasObject())
}

func (m *MainWindow) showConflictPane() {
	m.editorView.CanvasObject().Hide()
	m.detailView.CanvasObject().Hide()
	m.rightSwap.SetActive(m.conflictView.CanvasObject())
}

func (m *MainWindow) handleClearClipboard() {
	m.autoLock.Touch()

	ctx, cancel := context.WithTimeout(context.Background(), lockClearClipTimeout)
	defer cancel()

	if err := m.clipCtrl.ClearNow(ctx, false); err != nil {
		m.setStatusMessage("Clipboard clear failed: " + sanitize.Untrusted(err.Error()))
	}
}

func (m *MainWindow) onSyncStateChanged(st controller.SyncState) {
	if m.isClosed() {
		return
	}

	fyne.Do(func() {
		m.uiMu.Lock()
		defer m.uiMu.Unlock()

		if m.closed {
			return
		}

		if len(st.Conflicts) > 0 {
			m.conflictsBtn.SetText(fmt.Sprintf("Conflicts (%d)", len(st.Conflicts)))
			m.conflictsBtn.Show()
		} else {
			m.conflictsBtn.Hide()
		}

		switch st.Status {
		case controller.SyncSyncing:
			m.syncStatusLabel.SetText("Syncing...")
		case controller.SyncConflictsPending:
			m.syncStatusLabel.SetText(fmt.Sprintf("%d conflict(s) pending resolution", len(st.Conflicts)))
		case controller.SyncError:
			m.syncStatusLabel.SetText("Sync error: " + sanitize.Truncated(st.LastError, 80))
		case controller.SyncIdle:
			if !st.LastSyncAt.IsZero() {
				m.syncStatusLabel.SetText("Synced at " + st.LastSyncAt.UTC().Format("15:04:05 UTC"))
			} else {
				m.syncStatusLabel.SetText("Ready")
			}
		}
	})
}

func (m *MainWindow) onClipboardStateChanged(st controller.ClipboardState) {
	if m.isClosed() {
		return
	}

	if !st.Active {
		m.stopClipboardTicker()
		fyne.Do(func() {
			m.uiMu.Lock()
			defer m.uiMu.Unlock()

			if m.closed {
				return
			}

			m.clipStatusLabel.SetText("")
			m.clipBanner.Hide()
		})

		return
	}

	m.startClipboardTicker()
	fyne.Do(func() {
		m.uiMu.Lock()
		defer m.uiMu.Unlock()

		if m.closed {
			return
		}

		m.renderClipboardBanner(st)
	})
}

func (m *MainWindow) startClipboardTicker() {
	m.stopClipboardTicker()

	stopCh := make(chan struct{})
	m.clipTickMu.Lock()
	m.clipTickStop = stopCh
	m.clipTickMu.Unlock()

	m.clipTickWG.Add(1)
	go func() {
		defer m.clipTickWG.Done()

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				st := m.clipCtrl.State()
				if !st.Active {
					return
				}

				fyne.Do(func() {
					m.uiMu.Lock()
					defer m.uiMu.Unlock()

					if m.closed {
						return
					}

					m.renderClipboardBanner(st)
				})
			}
		}
	}()
}

func (m *MainWindow) stopClipboardTicker() {
	m.clipTickMu.Lock()
	stopCh := m.clipTickStop
	m.clipTickStop = nil
	m.clipTickMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}

	m.clipTickWG.Wait()
}

func (m *MainWindow) renderClipboardBanner(st controller.ClipboardState) {
	if !st.Active {
		m.clipStatusLabel.SetText("")
		m.clipBanner.Hide()

		return
	}

	rem := int(st.Remaining(time.Now()).Round(time.Second) / time.Second)
	field := sanitize.Untrusted(st.FieldLabel)
	if field == "" {
		field = "secret"
	}

	m.clipStatusLabel.SetText(fmt.Sprintf("Copied %s (%s) — clears in %ds", field, sanitize.Truncated(st.SecretName, 32), rem))
	m.clipBanner.Show()
}

func (m *MainWindow) ensureMountsView() *MountsView {
	if m.mountsView != nil {
		return m.mountsView
	}

	mv := NewMountsView(m.store, m.autoLock, m.window)
	mv.OnStatus = m.setStatusMessage
	mv.OnClose = m.OpenVault
	mv.OnMountsChanged = m.handleManagementStoreChanged
	mv.CanvasObject().Hide()
	m.mountsView = mv

	return mv
}

func (m *MainWindow) ensureRecipientsView() *RecipientsView {
	if m.recipientsView != nil {
		return m.recipientsView
	}

	rv := NewRecipientsView(m.store, m.syncCtrl, m.autoLock, m.window)
	rv.OnStatus = m.setStatusMessage
	rv.OnClose = m.OpenVault
	rv.OnRecipientsChanged = func(_ string) { m.handleManagementStoreChanged() }
	rv.CanvasObject().Hide()
	m.recipientsView = rv

	return rv
}

func (m *MainWindow) ensurePasskeysView() *PasskeysView {
	if m.passkeysView != nil {
		return m.passkeysView
	}

	pv := NewPasskeysView(m.store, m.autoLock, m.window)
	pv.OnStatus = m.setStatusMessage
	pv.OnClose = m.OpenVault
	pv.OnPasskeysChanged = m.handleManagementStoreChanged
	pv.OnSelectSecret = m.handleJumpToSecret
	pv.CanvasObject().Hide()
	m.passkeysView = pv

	return pv
}

func (m *MainWindow) ensureAuditView() *AuditView {
	if m.auditView != nil {
		return m.auditView
	}

	av := NewAuditView(m.store, m.autoLock, m.window)
	av.OnStatus = m.setStatusMessage
	av.OnClose = m.OpenVault
	av.OnSelectSecret = m.handleJumpToSecret
	av.CanvasObject().Hide()
	m.auditView = av

	return av
}

func (m *MainWindow) ensurePairView() *PairView {
	if m.pairView != nil {
		return m.pairView
	}

	pv := NewPairView(m.store, m.autoLock, m.window)
	pv.OnStatus = m.setStatusMessage
	pv.OnClose = m.OpenVault
	pv.OnRecipientsChanged = m.handleManagementStoreChanged
	pv.CanvasObject().Hide()
	m.pairView = pv

	return pv
}

func (m *MainWindow) stopManagementBackgrounds() {
	m.uiMu.Lock()
	pv := m.passkeysView
	av := m.auditView
	pair := m.pairView
	m.uiMu.Unlock()

	if pv != nil {
		pv.StopBackground()
	}

	if av != nil {
		av.Cancel()
	}

	if pair != nil {
		pair.StopBackground()
	}
}

func (m *MainWindow) wipeManagementViewsLocked() {
	if m.mountsView != nil {
		m.mountsView.Wipe()
	}

	if m.recipientsView != nil {
		m.recipientsView.Wipe()
	}

	if m.passkeysView != nil {
		m.passkeysView.Wipe()
	}

	if m.auditView != nil {
		m.auditView.Wipe()
	}

	if m.pairView != nil {
		m.pairView.Wipe()
	}
}

func (m *MainWindow) switchSection(target NavSection) {
	if m.IsLocked() || m.isClosed() {
		return
	}

	m.autoLock.Touch()

	if m.editorView.IsOpen() && target != NavSectionVault {
		m.editorView.RequestDiscard(func() {
			m.applySectionSwitch(target)
		})

		return
	}

	m.applySectionSwitch(target)
}

func (m *MainWindow) applySectionSwitch(target NavSection) {
	if m.IsLocked() || m.isClosed() {
		return
	}

	if m.ActiveSection() == NavSectionPair && target != NavSectionPair && m.pairView != nil {
		m.pairView.Wipe()
	}

	m.setActiveSectionVisible(target)

	ctx, cancel := context.WithTimeout(context.Background(), refreshVaultTimeout)
	defer cancel()

	switch target {
	case NavSectionMounts:
		_ = m.ensureMountsView().Refresh(ctx)
	case NavSectionRecipients:
		_ = m.ensureRecipientsView().Refresh(ctx)
	case NavSectionPasskeys:
		_ = m.ensurePasskeysView().Refresh(ctx)
	case NavSectionPair:
		_ = m.ensurePairView().Refresh(ctx)
	case NavSectionAudit:
		// Intentionally never auto-run Audit or HIBP on view open (TB-4).
	case NavSectionVault:
	}
}

func (m *MainWindow) leavePairIfActive() {
	if m.ActiveSection() == NavSectionPair && m.pairView != nil {
		m.pairView.Wipe()
	}
}

func (m *MainWindow) setActiveSectionVisible(target NavSection) {
	m.uiMu.Lock()
	m.setActiveSectionVisibleLocked(target)
	m.uiMu.Unlock()
}

func (m *MainWindow) setActiveSectionVisibleLocked(target NavSection) {
	m.activeSection = target

	var activeObj fyne.CanvasObject
	switch target {
	case NavSectionMounts:
		activeObj = m.ensureMountsView().CanvasObject()
	case NavSectionRecipients:
		activeObj = m.ensureRecipientsView().CanvasObject()
	case NavSectionPasskeys:
		activeObj = m.ensurePasskeysView().CanvasObject()
	case NavSectionAudit:
		activeObj = m.ensureAuditView().CanvasObject()
	case NavSectionPair:
		activeObj = m.ensurePairView().CanvasObject()
	case NavSectionVault:
		activeObj = m.vaultPane
	default:
		m.activeSection = NavSectionVault
		activeObj = m.vaultPane
	}

	m.mainSwap.SetActive(activeObj)
	m.updateNavButtonHighlightsLocked()
}

func (m *MainWindow) updateNavButtonHighlightsLocked() {
	buttons := []struct {
		sec NavSection
		btn *widget.Button
	}{
		{NavSectionVault, m.navVaultBtn},
		{NavSectionMounts, m.navMountsBtn},
		{NavSectionRecipients, m.navRecipientsBtn},
		{NavSectionPasskeys, m.navPasskeysBtn},
		{NavSectionAudit, m.navAuditBtn},
		{NavSectionPair, m.navPairBtn},
	}

	for _, item := range buttons {
		if item.btn == nil {
			continue
		}

		if item.sec == m.activeSection {
			item.btn.Importance = widget.HighImportance
		} else {
			item.btn.Importance = widget.LowImportance
		}

		item.btn.Refresh()
	}
}

func (m *MainWindow) handleManagementStoreChanged() {
	if m.IsLocked() || m.isClosed() {
		return
	}

	m.refreshAsync()
}

func (m *MainWindow) handleJumpToSecret(path string) {
	if path == "" || m.IsLocked() || m.isClosed() {
		return
	}

	m.handleSelectSecret(path)
}

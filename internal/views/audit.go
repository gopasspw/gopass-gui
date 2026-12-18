package views

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	auditOpTimeout        = 3 * time.Minute
	auditSplitOffset      = 0.56
	auditSeverityAllLabel = "All Severities"
	auditIdleNotice       = "No audit run yet. Click Run Audit to inspect password strength and duplicates locally."
)

// AuditView presents an explicitly-triggered vault password audit & optional
// Have I Been Pwned (HIBP) k-anonymity check. It NEVER runs automatically on
// construction or display and requires explicit opt-in plus a fail-closed
// confirmation modal before issuing any online HIBP network call (TB-4).
type AuditView struct {
	store    controller.StoreClient
	autoLock *controller.AutoLockController
	window   fyne.Window

	OnSelectSecret  func(secretPath string)
	OnStatus        func(msg string)
	OnClose         func()
	ConfirmHIBPFunc func(onResult func(confirmed bool))

	root           *fyne.Container
	hibpCheck      *widget.Check
	runBtn         *widget.Button
	cancelBtn      *widget.Button
	closeBtn       *widget.Button
	summaryLabel   *widget.Label
	errorBanner    *widget.Label
	severitySelect *widget.Select
	filterEntry    *widget.Entry
	listWidget     *widget.List
	emptyState     *fyne.Container
	detailPane     *fyne.Container
	severityLabel  *widget.Label
	pathLabel      *widget.Label
	reasonLabel    *widget.Label
	jumpBtn        *widget.Button

	allFindings  []controller.AuditFinding
	filtered     []controller.AuditFinding
	selectedIdx  int
	hasSelection bool
	hasRun       bool
	lastUsedHIBP bool

	runMu         sync.Mutex
	runGen        uint64
	running       bool
	cancelRun     context.CancelFunc
	runWG         sync.WaitGroup
	activeConfirm *modals.ConfirmModal
}

// NewAuditView constructs an AuditView without running any audit or network call.
func NewAuditView(
	store controller.StoreClient,
	autoLock *controller.AutoLockController,
	window fyne.Window,
) *AuditView {
	a := &AuditView{
		store:       store,
		autoLock:    autoLock,
		window:      window,
		selectedIdx: -1,
	}

	titleLbl := widget.NewLabelWithStyle("Audit & HIBP", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	a.hibpCheck = widget.NewCheck("Include online HIBP check (k-anonymity SHA-1 prefix lookup)", nil)
	a.hibpCheck.SetChecked(false)

	a.runBtn = widget.NewButtonWithIcon("Run Audit", theme.SearchIcon(), a.handleRunClicked)
	a.runBtn.Importance = widget.HighImportance

	a.cancelBtn = widget.NewButtonWithIcon("Cancel", theme.CancelIcon(), a.handleCancelClicked)
	a.cancelBtn.Disable()
	a.cancelBtn.Hide()

	a.closeBtn = widget.NewButtonWithIcon("Back", theme.NavigateBackIcon(), func() {
		a.touchAutoLock()
		if a.OnClose != nil {
			a.OnClose()
		}
	})

	header := container.NewBorder(
		nil,
		widget.NewSeparator(),
		titleLbl,
		container.NewHBox(a.runBtn, a.cancelBtn, a.closeBtn),
	)

	a.summaryLabel = widget.NewLabel(auditIdleNotice)
	a.summaryLabel.Wrapping = fyne.TextWrapWord

	a.errorBanner = widget.NewLabel("")
	a.errorBanner.Wrapping = fyne.TextWrapWord
	a.errorBanner.Hide()

	a.severitySelect = widget.NewSelect(
		[]string{auditSeverityAllLabel, "High", "Medium", "Low", "Info"},
		nil,
	)
	a.severitySelect.Selected = auditSeverityAllLabel
	a.severitySelect.OnChanged = func(_ string) {
		a.touchAutoLock()
		a.applyFilter()
	}

	a.filterEntry = widget.NewEntry()
	a.filterEntry.SetPlaceHolder("Filter findings by secret path or reason...")
	a.filterEntry.OnChanged = func(_ string) {
		a.touchAutoLock()
		a.applyFilter()
	}

	filterBar := container.NewBorder(nil, nil, a.severitySelect, nil, a.filterEntry)

	a.listWidget = widget.NewList(
		func() int { return len(a.filtered) },
		func() fyne.CanvasObject {
			lbl := widget.NewLabel("placeholder")
			lbl.Truncation = fyne.TextTruncateEllipsis

			return lbl
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			lbl, ok := obj.(*widget.Label)
			if !ok || id < 0 || id >= len(a.filtered) {
				return
			}

			lbl.SetText(formatAuditRow(a.filtered[id]))
		},
	)
	a.listWidget.OnSelected = func(id widget.ListItemID) {
		a.touchAutoLock()
		a.SelectFinding(id)
	}

	a.emptyState = container.NewCenter(widget.NewLabel("Select a finding to inspect details or jump to the secret."))

	a.severityLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	a.pathLabel = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	a.pathLabel.Wrapping = fyne.TextWrapBreak
	a.reasonLabel = widget.NewLabel("")
	a.reasonLabel.Wrapping = fyne.TextWrapWord

	a.jumpBtn = widget.NewButtonWithIcon("Jump to Secret", theme.NavigateNextIcon(), a.handleJumpClicked)
	a.jumpBtn.Importance = widget.HighImportance
	a.jumpBtn.Disable()

	a.detailPane = container.NewVBox(
		a.severityLabel,
		widget.NewLabelWithStyle("Secret Path", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		a.pathLabel,
		widget.NewLabelWithStyle("Finding", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		a.reasonLabel,
		widget.NewSeparator(),
		container.NewHBox(a.jumpBtn),
	)
	a.detailPane.Hide()

	topBox := container.NewVBox(
		header,
		a.hibpCheck,
		a.summaryLabel,
		a.errorBanner,
		filterBar,
	)

	split := container.NewHSplit(
		a.listWidget,
		container.NewVScroll(container.NewStack(a.emptyState, a.detailPane)),
	)
	split.Offset = auditSplitOffset

	a.root = container.NewPadded(container.NewBorder(topBox, nil, nil, nil, split))

	return a
}

// CanvasObject returns the root Fyne widget for embedding inside MainWindow.
func (a *AuditView) CanvasObject() fyne.CanvasObject { return a.root }

// RunAudit executes a vault audit synchronously on the caller's context and
// updates the sanitized findings table. Must be called on the Fyne UI thread.
func (a *AuditView) RunAudit(ctx context.Context, checkHIBP bool) ([]controller.AuditFinding, error) {
	a.touchAutoLock()
	a.clearError()

	if a.store == nil {
		err := errors.New("store client not configured")
		a.setError(err.Error())

		return nil, err
	}

	findings, err := a.store.Audit(ctx, checkHIBP)
	if err != nil {
		a.setError("Audit failed: " + err.Error())

		return nil, fmt.Errorf("audit store: %w", err)
	}

	a.applyAuditResults(findings, checkHIBP)

	return slices.Clone(a.allFindings), nil
}

// SelectFinding displays sanitized details for filtered finding index idx.
func (a *AuditView) SelectFinding(idx int) {
	if idx < 0 || idx >= len(a.filtered) {
		a.clearSelection()

		return
	}

	f := a.filtered[idx]
	a.selectedIdx = idx
	a.hasSelection = true

	badge, label := auditSeverityDetails(f.Severity)
	a.severityLabel.SetText(fmt.Sprintf("Severity: %s (%s)", badge, label))
	a.pathLabel.SetText(sanitize.Untrusted(f.SecretPath))
	a.reasonLabel.SetText(sanitize.Untrusted(f.Reason))

	if f.SecretPath != "" {
		a.jumpBtn.Enable()
	} else {
		a.jumpBtn.Disable()
	}

	a.emptyState.Hide()
	a.detailPane.Show()
}

// Cancel stops any in-flight background audit and invalidates pending results.
// Safe to invoke from any goroutine (including auto-lock hooks).
func (a *AuditView) Cancel() {
	a.runMu.Lock()
	a.runGen++
	cancel := a.cancelRun
	a.cancelRun = nil
	a.running = false
	a.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
}

// WaitIdle blocks until any in-flight background audit goroutine has exited.
func (a *AuditView) WaitIdle() {
	a.runWG.Wait()
}

// Wipe cancels any running audit, waits for background completion, dismisses
// active confirmation dialogs fail-closed, resets the HIBP opt-in checkbox to
// unchecked, and clears all findings and rendered widgets.
func (a *AuditView) Wipe() {
	a.Cancel()
	a.WaitIdle()
	a.dismissActiveConfirm()

	a.allFindings = nil
	a.filtered = nil
	a.hasRun = false
	a.lastUsedHIBP = false
	a.hibpCheck.SetChecked(false)
	a.filterEntry.SetText("")
	a.severitySelect.SetSelected(auditSeverityAllLabel)
	a.summaryLabel.SetText(auditIdleNotice)
	a.clearError()
	a.clearSelection()
	a.runBtn.Enable()
	a.cancelBtn.Disable()
	a.cancelBtn.Hide()
	a.listWidget.UnselectAll()
	a.listWidget.Refresh()
}

// Inspection accessors for headless Fyne tests.

// FindingCount returns the number of currently visible (filtered) findings.
func (a *AuditView) FindingCount() int { return len(a.filtered) }

// FindingDisplayText returns the sanitized list row text for index idx.
func (a *AuditView) FindingDisplayText(idx int) string {
	if idx < 0 || idx >= len(a.filtered) {
		return ""
	}

	return formatAuditRow(a.filtered[idx])
}

// SelectedDetailTexts returns sanitized severity, path, and reason texts.
func (a *AuditView) SelectedDetailTexts() (string, string, string) {
	return a.severityLabel.Text, a.pathLabel.Text, a.reasonLabel.Text
}

// SummaryText returns the audit summary label text.
func (a *AuditView) SummaryText() string { return a.summaryLabel.Text }

// ErrorText returns the sanitized error banner text.
func (a *AuditView) ErrorText() string { return a.errorBanner.Text }

// HIBPCheck returns the opt-in online HIBP checkbox (unchecked by default).
func (a *AuditView) HIBPCheck() *widget.Check { return a.hibpCheck }

// RunAuditButton returns the explicit Run Audit trigger button.
func (a *AuditView) RunAuditButton() *widget.Button { return a.runBtn }

// JumpButton returns the Jump to Secret navigation button.
func (a *AuditView) JumpButton() *widget.Button { return a.jumpBtn }

// FilterEntry returns the findings filter entry widget.
func (a *AuditView) FilterEntry() *widget.Entry { return a.filterEntry }

// SeveritySelect returns the severity filter dropdown widget.
func (a *AuditView) SeveritySelect() *widget.Select { return a.severitySelect }

// ActiveConfirmModal returns the currently open HIBP confirmation modal, if any.
func (a *AuditView) ActiveConfirmModal() *modals.ConfirmModal { return a.activeConfirm }

func (a *AuditView) handleRunClicked() {
	a.touchAutoLock()
	a.clearError()

	if a.hibpCheck.Checked {
		a.confirmOnlineHIBP(func() {
			a.startAuditAsync(true)
		})

		return
	}

	a.startAuditAsync(false)
}

func (a *AuditView) handleCancelClicked() {
	a.touchAutoLock()
	a.Cancel()
	a.runBtn.Enable()
	a.cancelBtn.Disable()
	a.cancelBtn.Hide()
	a.summaryLabel.SetText("Audit canceled.")
	a.notifyStatus("Audit canceled.")
}

func (a *AuditView) handleJumpClicked() {
	if !a.hasSelection || a.selectedIdx < 0 || a.selectedIdx >= len(a.filtered) {
		return
	}

	a.touchAutoLock()
	if a.OnSelectSecret != nil {
		a.OnSelectSecret(a.filtered[a.selectedIdx].SecretPath)
	}
}

func (a *AuditView) confirmOnlineHIBP(onConfirmed func()) {
	a.dismissActiveConfirm()

	handleDecision := func(confirmed bool) {
		a.activeConfirm = nil
		if !confirmed {
			a.notifyStatus("Online HIBP audit canceled.")

			return
		}

		if onConfirmed != nil {
			onConfirmed()
		}
	}

	if a.ConfirmHIBPFunc != nil {
		a.ConfirmHIBPFunc(handleDecision)

		return
	}

	msg := "Run an online Have I Been Pwned (HIBP) check?\n\n" +
		"Only 5-character SHA-1 hash prefixes (k-anonymity) are queried against api.pwnedpasswords.com; " +
		"plaintext passwords are never transmitted. Cancel to run offline only."

	confirm := modals.NewConfirmModal(a.window, modals.ConfirmOptions{
		Title:        "Confirm Online HIBP Check",
		Message:      msg,
		ConfirmLabel: "Run Audit + HIBP",
		CancelLabel:  "Cancel",
		Destructive:  false,
	}, handleDecision)
	a.activeConfirm = confirm
	confirm.Show()
}

func (a *AuditView) startAuditAsync(checkHIBP bool) {
	if a.store == nil {
		a.setError("Store client not configured.")

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), auditOpTimeout)

	a.runMu.Lock()
	if a.running {
		a.runMu.Unlock()
		cancel()

		return
	}

	a.runGen++
	gen := a.runGen
	a.running = true
	a.cancelRun = cancel
	a.runMu.Unlock()

	a.runBtn.Disable()
	a.cancelBtn.Enable()
	a.cancelBtn.Show()
	if checkHIBP {
		a.summaryLabel.SetText("Running audit with online HIBP check...")
	} else {
		a.summaryLabel.SetText("Running local audit (offline)...")
	}

	a.runWG.Add(1)
	go func() {
		defer a.runWG.Done()
		defer cancel()

		findings, err := a.store.Audit(ctx, checkHIBP)

		a.runMu.Lock()
		stillCurrent := a.runGen == gen
		if stillCurrent {
			a.running = false
			a.cancelRun = nil
		}
		a.runMu.Unlock()

		if !stillCurrent {
			return
		}

		fyne.Do(func() {
			a.runMu.Lock()
			ok := a.runGen == gen
			a.runMu.Unlock()
			if !ok {
				return
			}

			a.runBtn.Enable()
			a.cancelBtn.Disable()
			a.cancelBtn.Hide()

			if err != nil {
				if errors.Is(err, context.Canceled) {
					a.summaryLabel.SetText("Audit canceled.")

					return
				}

				a.setError("Audit failed: " + err.Error())

				return
			}

			a.applyAuditResults(findings, checkHIBP)
		})
	}()
}

func (a *AuditView) applyAuditResults(findings []controller.AuditFinding, checkHIBP bool) {
	sorted := slices.Clone(findings)
	slices.SortFunc(sorted, func(x, y controller.AuditFinding) int {
		if r := auditSeverityRank(x.Severity) - auditSeverityRank(y.Severity); r != 0 {
			return r
		}

		if c := strings.Compare(x.SecretPath, y.SecretPath); c != 0 {
			return c
		}

		return strings.Compare(x.Reason, y.Reason)
	})

	a.allFindings = sorted
	a.hasRun = true
	a.lastUsedHIBP = checkHIBP
	a.updateSummary()
	a.applyFilter()
}

func (a *AuditView) updateSummary() {
	mode := "local only (offline)"
	if a.lastUsedHIBP {
		mode = "local + online HIBP"
	}

	if len(a.allFindings) == 0 {
		msg := fmt.Sprintf("Audit complete (%s): 0 findings.", mode)
		a.summaryLabel.SetText(msg)
		a.notifyStatus(msg)

		return
	}

	var high, med, low int
	for _, f := range a.allFindings {
		switch normalizeAuditSeverity(f.Severity) {
		case "high":
			high++
		case "medium":
			med++
		case "low":
			low++
		}
	}

	msg := fmt.Sprintf(
		"Audit complete (%s): %d finding(s) — %d high, %d medium, %d low.",
		mode,
		len(a.allFindings),
		high,
		med,
		low,
	)
	a.summaryLabel.SetText(msg)
	a.notifyStatus(msg)
}

func (a *AuditView) applyFilter() {
	sevFilter := strings.ToLower(strings.TrimSpace(a.severitySelect.Selected))
	if sevFilter == "" || sevFilter == strings.ToLower(auditSeverityAllLabel) {
		sevFilter = ""
	}

	query := strings.ToLower(strings.TrimSpace(a.filterEntry.Text))
	filtered := make([]controller.AuditFinding, 0, len(a.allFindings))

	for _, f := range a.allFindings {
		if sevFilter != "" && normalizeAuditSeverity(f.Severity) != sevFilter {
			continue
		}

		if query != "" &&
			!strings.Contains(strings.ToLower(f.SecretPath), query) &&
			!strings.Contains(strings.ToLower(f.Reason), query) &&
			!strings.Contains(strings.ToLower(f.Severity), query) {
			continue
		}

		filtered = append(filtered, f)
	}

	a.filtered = filtered
	a.listWidget.UnselectAll()
	a.listWidget.Refresh()

	if len(a.filtered) == 0 {
		a.clearSelection()

		return
	}

	a.SelectFinding(0)
}

func (a *AuditView) clearSelection() {
	a.selectedIdx = -1
	a.hasSelection = false
	a.severityLabel.SetText("")
	a.pathLabel.SetText("")
	a.reasonLabel.SetText("")
	a.jumpBtn.Disable()
	a.detailPane.Hide()
	a.emptyState.Show()
}

func (a *AuditView) dismissActiveConfirm() {
	if a.activeConfirm != nil {
		dlg := a.activeConfirm
		a.activeConfirm = nil
		dlg.Dismiss()
	}
}

func (a *AuditView) notifyStatus(msg string) {
	if a.OnStatus != nil {
		a.OnStatus(sanitize.Untrusted(msg))
	}
}

func (a *AuditView) setError(msg string) {
	clean := sanitize.Untrusted(msg)
	a.errorBanner.SetText(clean)
	a.errorBanner.Show()
	a.notifyStatus(clean)
}

func (a *AuditView) clearError() {
	a.errorBanner.SetText("")
	a.errorBanner.Hide()
}

func (a *AuditView) touchAutoLock() {
	if a.autoLock != nil {
		a.autoLock.Touch()
	}
}

func formatAuditRow(f controller.AuditFinding) string {
	badge, _ := auditSeverityDetails(f.Severity)
	path := sanitize.Untrusted(f.SecretPath)
	reason := sanitize.Truncated(f.Reason, 72)

	if reason == "" {
		return fmt.Sprintf("%s %s", badge, path)
	}

	return fmt.Sprintf("%s %s — %s", badge, path, reason)
}

func normalizeAuditSeverity(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(sanitize.Untrusted(raw)))
	switch norm {
	case "critical", "error", "high":
		return "high"
	case "warn", "warning", "medium":
		return "medium"
	case "low":
		return "low"
	case "info", "notice":
		return "info"
	default:
		return norm
	}
}

func auditSeverityRank(raw string) int {
	switch normalizeAuditSeverity(raw) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	case "info":
		return 3
	default:
		return 4
	}
}

func auditSeverityDetails(raw string) (string, string) {
	clean := strings.ToLower(strings.TrimSpace(sanitize.Untrusted(raw)))
	switch normalizeAuditSeverity(clean) {
	case "high":
		return "[HIGH]", "High"
	case "medium":
		return "[MEDIUM]", "Medium"
	case "low":
		return "[LOW]", "Low"
	case "info":
		return "[INFO]", "Info"
	default:
		if clean == "" {
			return "[FINDING]", "Finding"
		}

		return "[" + strings.ToUpper(clean) + "]", clean
	}
}

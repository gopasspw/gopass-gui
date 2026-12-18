package modals

import (
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/gopasspw/gopass/pkg/gopass/api"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	sshHostKeyDialogWidth  = 560
	sshHostKeyDialogHeight = 320
)

// SSHHostKeyModal presents either an SSH host-key TOFU verification prompt on
// first connection (knownMismatch == false) or a hard-fail mismatch warning
// with zero override bypass (knownMismatch == true). Closing, canceling, or
// dismissing always fails closed with api.HostKeyReject.
type SSHHostKeyModal struct {
	dlg             *dialog.CustomDialog
	knownMismatch   bool
	hostText        string
	keyTypeText     string
	fingerprintText string
	warningText     string
	rejectBtn       *widget.Button
	acceptOnceBtn   *widget.Button
	acceptPinBtn    *widget.Button
	onResult        func(decision api.HostKeyDecision)
	once            sync.Once
}

// NewSSHHostKeyModal constructs an SSH host-key verification modal.
//
// When knownMismatch is true, no Accept buttons are created and the modal
// always resolves api.HostKeyReject (no override bypass).
func NewSSHHostKeyModal(
	parent fyne.Window,
	hostname, keyType, fingerprintSHA256 string,
	knownMismatch bool,
	onResult func(decision api.HostKeyDecision),
) *SSHHostKeyModal {
	cleanHost := strings.TrimSpace(sanitize.Untrusted(hostname))
	cleanType := strings.TrimSpace(sanitize.Untrusted(keyType))
	cleanFP := strings.TrimSpace(sanitize.Untrusted(fingerprintSHA256))

	title := "Verify SSH Host Key"
	warning := "The authenticity of this SSH host cannot be established. " +
		"Verify the SHA-256 fingerprint out-of-band before connecting."
	rejectLabel := "Reject"

	if knownMismatch {
		title = "SSH Host Key Verification Failed"
		warning = "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! " +
			"The presented host key does not match your pinned ssh_known_hosts entry. " +
			"Someone may be intercepting this connection (man-in-the-middle attack) or the host key was replaced. " +
			"Connection has been aborted; interactive override is disabled."
		rejectLabel = "Close (Connection Aborted)"
	}

	m := &SSHHostKeyModal{
		knownMismatch:   knownMismatch,
		hostText:        cleanHost,
		keyTypeText:     cleanType,
		fingerprintText: cleanFP,
		warningText:     warning,
		onResult:        onResult,
	}

	m.rejectBtn = widget.NewButtonWithIcon(rejectLabel, theme.CancelIcon(), func() {
		m.finish(api.HostKeyReject)
	})
	if knownMismatch {
		m.rejectBtn.Importance = widget.DangerImportance
	}

	// Only offer TOFU acceptance on first connect with valid host and fingerprint.
	if !knownMismatch {
		m.acceptOnceBtn = widget.NewButtonWithIcon("Accept Once", theme.ConfirmIcon(), func() {
			m.finish(api.HostKeyAcceptOnce)
		})
		m.acceptPinBtn = widget.NewButtonWithIcon("Accept & Pin", theme.ConfirmIcon(), func() {
			m.finish(api.HostKeyAcceptAndPin)
		})
		m.acceptPinBtn.Importance = widget.HighImportance

		if cleanHost == "" || cleanFP == "" {
			m.acceptOnceBtn.Disable()
			m.acceptPinBtn.Disable()
		}
	}

	if !hasValidParent(parent) || (!knownMismatch && (cleanHost == "" || cleanFP == "")) {
		return m
	}

	warnLbl := widget.NewLabel(warning)
	warnLbl.Wrapping = fyne.TextWrapWord

	displayHost := cleanHost
	if displayHost == "" {
		displayHost = "(unknown host)"
	}

	displayType := cleanType
	if displayType == "" {
		displayType = "(unknown key type)"
	}

	displayFP := cleanFP
	if displayFP == "" {
		displayFP = "(missing fingerprint)"
	}

	hostLbl := widget.NewLabelWithStyle("Host:        "+displayHost, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	hostLbl.Wrapping = fyne.TextWrapBreak
	typeLbl := widget.NewLabelWithStyle("Key Type:    "+displayType, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	typeLbl.Wrapping = fyne.TextWrapBreak
	fpLbl := widget.NewLabelWithStyle("Fingerprint: "+displayFP, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	fpLbl.Wrapping = fyne.TextWrapBreak

	content := container.NewVBox(
		warnLbl,
		widget.NewSeparator(),
		hostLbl,
		typeLbl,
		fpLbl,
	)

	dlg := dialog.NewCustomWithoutButtons(title, content, parent)
	if knownMismatch {
		dlg.SetButtons([]fyne.CanvasObject{m.rejectBtn})
	} else {
		dlg.SetButtons([]fyne.CanvasObject{m.rejectBtn, m.acceptOnceBtn, m.acceptPinBtn})
	}

	dlg.SetOnClosed(func() {
		m.finish(api.HostKeyReject)
	})
	dlg.Resize(fyne.NewSize(sshHostKeyDialogWidth, sshHostKeyDialogHeight))
	m.dlg = dlg

	return m
}

// ShowSSHHostKeyModal displays an SSHHostKeyModal on parent and returns a
// dismiss handle that closes the modal fail-closed with api.HostKeyReject.
func ShowSSHHostKeyModal(
	parent fyne.Window,
	hostname, keyType, fingerprintSHA256 string,
	knownMismatch bool,
	onResult func(decision api.HostKeyDecision),
) func() {
	m := NewSSHHostKeyModal(parent, hostname, keyType, fingerprintSHA256, knownMismatch, onResult)
	m.Show()

	return m.Dismiss
}

// Show displays the SSH host-key modal or immediately fails closed with
// api.HostKeyReject if no valid parent canvas exists (or required TOFU fields
// are missing).
func (m *SSHHostKeyModal) Show() {
	if m == nil {
		return
	}

	if m.dlg == nil {
		m.finish(api.HostKeyReject)

		return
	}

	m.dlg.Show()
}

// Dismiss closes the modal fail-closed with api.HostKeyReject.
func (m *SSHHostKeyModal) Dismiss() {
	if m == nil {
		return
	}

	m.finish(api.HostKeyReject)
}

// Dialog returns the underlying Fyne dialog or nil if unavailable.
func (m *SSHHostKeyModal) Dialog() dialog.Dialog {
	if m == nil || m.dlg == nil {
		return nil
	}

	return m.dlg
}

// IsMismatch reports whether this modal represents a hard-fail known-host mismatch.
func (m *SSHHostKeyModal) IsMismatch() bool { return m.knownMismatch }

// HostText returns the sanitized SSH hostname.
func (m *SSHHostKeyModal) HostText() string { return m.hostText }

// KeyTypeText returns the sanitized SSH key algorithm name.
func (m *SSHHostKeyModal) KeyTypeText() string { return m.keyTypeText }

// FingerprintText returns the sanitized SSH SHA-256 fingerprint.
func (m *SSHHostKeyModal) FingerprintText() string { return m.fingerprintText }

// WarningText returns the security warning message rendered in the dialog.
func (m *SSHHostKeyModal) WarningText() string { return m.warningText }

// RejectButton returns the reject/abort button.
func (m *SSHHostKeyModal) RejectButton() *widget.Button { return m.rejectBtn }

// AcceptOnceButton returns the Accept Once button (always nil on knownMismatch).
func (m *SSHHostKeyModal) AcceptOnceButton() *widget.Button { return m.acceptOnceBtn }

// AcceptAndPinButton returns the Accept & Pin button (always nil on knownMismatch).
func (m *SSHHostKeyModal) AcceptAndPinButton() *widget.Button { return m.acceptPinBtn }

func (m *SSHHostKeyModal) finish(decision api.HostKeyDecision) {
	// Hard-fail invariant: known host-key mismatches can NEVER be overridden.
	if m.knownMismatch || m.hostText == "" || m.fingerprintText == "" {
		decision = api.HostKeyReject
	}

	if decision != api.HostKeyAcceptOnce && decision != api.HostKeyAcceptAndPin {
		decision = api.HostKeyReject
	}

	shouldNotify := false
	m.once.Do(func() {
		shouldNotify = true
	})
	if !shouldNotify {
		return
	}

	if m.dlg != nil {
		m.dlg.Hide()
	}

	if m.onResult != nil {
		m.onResult(decision)
	}
}

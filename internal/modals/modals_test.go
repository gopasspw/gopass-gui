package modals

import (
	"context"
	"sync"
	"testing"

	"fyne.io/fyne/v2/test"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

type mockRecipientsAcker struct {
	mu           sync.Mutex
	calls        int
	lastMount    string
	lastExpected []controller.RecipientPinStatus
	err          error
}

func (m *mockRecipientsAcker) AckRecipients(
	_ context.Context,
	mount string,
	expected []controller.RecipientPinStatus,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.calls++
	m.lastMount = mount
	m.lastExpected = clonePinStatuses(expected)

	return m.err
}

func (m *mockRecipientsAcker) snapshot() (int, string, []controller.RecipientPinStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.calls, m.lastMount, clonePinStatuses(m.lastExpected)
}

func TestUnlockModalMaskedSanitizedAndBufferWiping(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// 1. Nil parent fails closed immediately.
	nilCalls := 0
	nilOK := true
	nilModal := NewUnlockModal(nil, "unlock", false, func(pw []byte, ok bool) {
		nilCalls++
		nilOK = ok
		assert.Nil(t, pw)
	})
	nilModal.Show()
	assert.Equal(t, 1, nilCalls)
	assert.False(t, nilOK)

	// 2. Sanitized reason, masked entry, cancel fails closed and wipes entry.
	cancelCalls := 0
	var cancelOK bool
	var cancelPW []byte
	mCancel := NewUnlockModal(win, "Unlock \u202e\x1b[31m\x07age keyring", false, func(pw []byte, ok bool) {
		cancelCalls++
		cancelOK = ok
		cancelPW = pw
	})
	mCancel.Show()

	assert.True(t, mCancel.PassphraseEntry().Password, "passphrase entry must be masked")
	assert.Equal(t, "Unlock [31mage keyring", mCancel.ReasonText())
	assert.NotContains(t, mCancel.ReasonText(), "\u202e")
	assert.NotContains(t, mCancel.ReasonText(), "\x1b")
	assert.NotContains(t, mCancel.ReasonText(), "\x07")

	mCancel.PassphraseEntry().SetText("TopSecretPin123")
	assert.NotContains(t, mCancel.SafeStr(), "TopSecretPin123")
	assert.NotContains(t, mCancel.String(), "TopSecretPin123")

	test.Tap(mCancel.CancelButton())
	assert.Equal(t, 1, cancelCalls)
	assert.False(t, cancelOK)
	assert.Nil(t, cancelPW)
	assert.Empty(t, mCancel.PassphraseEntry().Text, "cancel must wipe passphrase buffer")

	// Calling Dismiss after cancel must not deliver a duplicate result.
	mCancel.Dismiss()
	assert.Equal(t, 1, cancelCalls)

	// 3. External Hide / Dismiss (Escape or vault lock) fails closed & wipes both entries.
	dismissCalls := 0
	dismissOK := true
	mDismiss := NewUnlockModal(win, "Set keyring passphrase", true, func(pw []byte, ok bool) {
		dismissCalls++
		dismissOK = ok
		assert.Nil(t, pw)
	})
	mDismiss.Show()
	require.NotNil(t, mDismiss.ConfirmEntry())
	assert.True(t, mDismiss.ConfirmEntry().Password, "confirm entry must be masked")

	mDismiss.PassphraseEntry().SetText("DraftSecret!")
	mDismiss.ConfirmEntry().SetText("DraftSecret!")
	mDismiss.Dialog().Hide()

	assert.Equal(t, 1, dismissCalls)
	assert.False(t, dismissOK)
	assert.Empty(t, mDismiss.PassphraseEntry().Text, "dialog close must wipe primary passphrase buffer")
	assert.Empty(t, mDismiss.ConfirmEntry().Text, "dialog close must wipe confirm passphrase buffer")

	// 4. Empty submission and confirmation mismatch are rejected inline; matching submit succeeds and wipes.
	submitCalls := 0
	var gotPW []byte
	var gotOK bool
	mSubmit := NewUnlockModal(win, "Confirm passphrase", true, func(pw []byte, ok bool) {
		submitCalls++
		gotPW = pw
		gotOK = ok
	})
	mSubmit.Show()

	// Empty submit rejected.
	test.Tap(mSubmit.UnlockButton())
	assert.Equal(t, 0, submitCalls)
	assert.NotEmpty(t, mSubmit.ErrorText())

	// Mismatched confirmation rejected.
	mSubmit.PassphraseEntry().SetText("CorrectHorseBattery")
	mSubmit.ConfirmEntry().SetText("WrongConfirm")
	test.Tap(mSubmit.UnlockButton())
	assert.Equal(t, 0, submitCalls)
	assert.Contains(t, mSubmit.ErrorText(), "do not match")

	// Matching confirmation succeeds and immediately wipes both Fyne entries.
	mSubmit.ConfirmEntry().SetText("CorrectHorseBattery")
	test.Tap(mSubmit.UnlockButton())
	assert.Equal(t, 1, submitCalls)
	assert.True(t, gotOK)
	assert.Equal(t, []byte("CorrectHorseBattery"), gotPW)
	clear(gotPW)
	assert.Empty(t, mSubmit.PassphraseEntry().Text, "submit must wipe primary entry immediately")
	assert.Empty(t, mSubmit.ConfirmEntry().Text, "submit must wipe confirm entry immediately")
}

func TestRecipientsTOFUModalSanitizationFailClosedAndTOCTOUAck(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// 1. Empty status slice always fails closed without allowing approval.
	emptyCalls := 0
	emptyApproved := true
	emptyModal := NewRecipientsTOFUModal(win, nil, func(approved bool) {
		emptyCalls++
		emptyApproved = approved
	})
	assert.True(t, emptyModal.ApproveButton().Disabled())
	emptyModal.Show()
	assert.Equal(t, 1, emptyCalls)
	assert.False(t, emptyApproved)

	// 2. Nil parent fails closed immediately.
	statuses := []controller.RecipientPinStatus{
		{
			Mount:       "work\u202e\x1b[31m",
			RelPath:     "team/.age-recipients\u202e\x07",
			Backend:     "age\x00",
			ExpectedPin: "sha256:old\u202ehash",
			ActualPin:   "sha256:new\x1b[2Jhash",
			Added:       []string{"age1attacker\u202e\x07 # fake admin"},
			Removed:     []string{"age1alice\u2066"},
			NeedsAck:    true,
		},
	}

	nilParentCalls := 0
	nilParentApproved := true
	NewRecipientsTOFUModal(nil, statuses, func(approved bool) {
		nilParentCalls++
		nilParentApproved = approved
	}).Show()
	assert.Equal(t, 1, nilParentCalls)
	assert.False(t, nilParentApproved)

	// 3. Rendered summary strips Bidi/C0/C1 controls while displaying mount, path, hashes, and diff IDs.
	rejectCalls := 0
	rejectApproved := true
	mReject := NewRecipientsTOFUModal(win, statuses, func(approved bool) {
		rejectCalls++
		rejectApproved = approved
	})
	mReject.Show()

	summary := mReject.RenderedSummary()
	assert.Contains(t, summary, "work[31m")
	assert.Contains(t, summary, "team/.age-recipients")
	assert.Contains(t, summary, "sha256:oldhash")
	assert.Contains(t, summary, "sha256:new[2Jhash")
	assert.Contains(t, summary, "+ age1attacker # fake admin")
	assert.Contains(t, summary, "- age1alice")
	assert.NotContains(t, summary, "\u202e")
	assert.NotContains(t, summary, "\u2066")
	assert.NotContains(t, summary, "\x1b")
	assert.NotContains(t, summary, "\x07")
	assert.NotContains(t, summary, "\x00")

	// Reject button and external hide fail closed.
	test.Tap(mReject.RejectButton())
	assert.Equal(t, 1, rejectCalls)
	assert.False(t, rejectApproved)

	hideCalls := 0
	hideApproved := true
	mHide := NewRecipientsTOFUModal(win, statuses, func(approved bool) {
		hideCalls++
		hideApproved = approved
	})
	mHide.Show()
	mHide.Dialog().Hide()
	assert.Equal(t, 1, hideCalls)
	assert.False(t, hideApproved)

	// 4. Wired TOCTOU AckRecipients: cancel never calls acker.
	acker := &mockRecipientsAcker{}
	var cancelAcked bool
	var cancelErr error
	mAckCancel := NewRecipientsTOFUModalWithAck(win, "work", statuses, acker, func(acked bool, err error) {
		cancelAcked = acked
		cancelErr = err
	})
	mAckCancel.Show()
	mAckCancel.Dismiss()
	assert.False(t, cancelAcked)
	require.ErrorIs(t, cancelErr, controller.ErrDeclined)
	calls, _, _ := acker.snapshot()
	assert.Equal(t, 0, calls, "declining TOFU modal must never call AckRecipients")

	// 5. Wired TOCTOU AckRecipients: mutating input slice after modal creation does not tamper snapshot.
	mutable := clonePinStatuses(statuses)
	var okAcked bool
	var okErr error
	mAckApprove := NewRecipientsTOFUModalWithAck(win, "work", mutable, acker, func(acked bool, err error) {
		okAcked = acked
		okErr = err
	})
	mutable[0].ActualPin = "tampered-after-render"
	mutable[0].Added[0] = "age1injected-after-render"

	mAckApprove.Show()
	test.Tap(mAckApprove.ApproveButton())
	require.NoError(t, okErr)
	assert.True(t, okAcked)

	calls, gotMount, gotExpected := acker.snapshot()
	assert.Equal(t, 1, calls)
	assert.Equal(t, "work", gotMount)
	require.Len(t, gotExpected, 1)
	assert.Equal(t, statuses[0].ActualPin, gotExpected[0].ActualPin, "AckRecipients must receive immutable reviewed snapshot")
	assert.Equal(t, statuses[0].Added, gotExpected[0].Added)

	// 6. TOCTOU rejection error from AckRecipients propagates to caller.
	acker.err = controller.ErrRecipientPinMismatch
	var toctouAcked bool
	var toctouErr error
	mTOCTOU := NewRecipientsTOFUModalWithAck(win, "work", statuses, acker, func(acked bool, err error) {
		toctouAcked = acked
		toctouErr = err
	})
	mTOCTOU.Show()
	test.Tap(mTOCTOU.ApproveButton())
	assert.False(t, toctouAcked)
	require.ErrorIs(t, toctouErr, controller.ErrRecipientPinMismatch)

	// 7. Nil acker fails closed with ErrDeclined even on explicit approve tap.
	var nilAckerOK bool
	var nilAckerErr error
	mNilAcker := NewRecipientsTOFUModalWithAck(win, "work", statuses, nil, func(acked bool, err error) {
		nilAckerOK = acked
		nilAckerErr = err
	})
	mNilAcker.Show()
	test.Tap(mNilAcker.ApproveButton())
	assert.False(t, nilAckerOK)
	require.ErrorIs(t, nilAckerErr, controller.ErrDeclined)
}

func TestKeyImportAndAgeKeyringReviewModals(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// 1. GPG .public-keys/ import modal sanitizes fingerprint and UIDs, fails closed on reject/close/empty/nil.
	emptyKeyCalls := 0
	emptyKeyOK := true
	NewKeyImportModal(win, " \u202e\x1b ", []string{"Alice"}, func(approved bool) {
		emptyKeyCalls++
		emptyKeyOK = approved
	}).Show()
	assert.Equal(t, 1, emptyKeyCalls)
	assert.False(t, emptyKeyOK)

	nilWinOK := true
	NewKeyImportModal(nil, "0xDEADBEEF", []string{"Alice"}, func(approved bool) {
		nilWinOK = approved
	}).Show()
	assert.False(t, nilWinOK)

	keyRejectOK := true
	mKey := NewKeyImportModal(
		win,
		"ABCD1234\u202e\x1b[31m5678",
		[]string{"Mallory\u202e <mallory@evil.test>\x07", "Alias\u2066"},
		func(approved bool) {
			keyRejectOK = approved
		},
	)
	mKey.Show()
	assert.Equal(t, "ABCD1234[31m5678", mKey.FingerprintText())
	assert.Equal(t, []string{"Mallory <mallory@evil.test>", "Alias"}, mKey.UIDTexts())
	assert.NotContains(t, mKey.FingerprintText(), "\u202e")
	assert.NotContains(t, mKey.UIDTexts()[0], "\u202e")
	assert.NotContains(t, mKey.UIDTexts()[0], "\x07")

	mKey.Dialog().Hide()
	assert.False(t, keyRejectOK)

	keyApproveCalls := 0
	var keyApproveOK bool
	mKeyApprove := NewKeyImportModal(win, "0xCAFEBABE", []string{"Bob <bob@example.com>"}, func(approved bool) {
		keyApproveCalls++
		keyApproveOK = approved
	})
	mKeyApprove.Show()
	test.Tap(mKeyApprove.ApproveButton())
	mKeyApprove.Dismiss()
	assert.Equal(t, 1, keyApproveCalls)
	assert.True(t, keyApproveOK)

	// 2. age keyring recipient review modal sanitizes inline comments & fails closed on empty/cancel/close.
	emptyCurOK := true
	NewKeyringReviewModal(win, nil, []string{"age1old"}, func(approved bool) {
		emptyCurOK = approved
	}).Show()
	assert.False(t, emptyCurOK)

	prev := []string{"age1alice # laptop\u202e", "age1oldkey # retired\x07"}
	curr := []string{"age1alice # laptop\u202e", "age1newkey # yubikey\u202e\x1b[31m"}

	krRejectOK := true
	mKR := NewKeyringReviewModal(win, curr, prev, func(approved bool) {
		krRejectOK = approved
	})
	mKR.Show()

	assert.Equal(t, []string{"age1newkey # yubikey[31m"}, mKR.AddedTexts())
	assert.Equal(t, []string{"age1oldkey # retired"}, mKR.RemovedTexts())
	assert.NotContains(t, mKR.RenderedSummary(), "\u202e")
	assert.NotContains(t, mKR.RenderedSummary(), "\x1b")
	assert.NotContains(t, mKR.RenderedSummary(), "\x07")

	test.Tap(mKR.RejectButton())
	assert.False(t, krRejectOK)

	krApproveOK := false
	mKRApprove := NewKeyringReviewModal(win, curr, prev, func(approved bool) {
		krApproveOK = approved
	})
	mKRApprove.Show()
	test.Tap(mKRApprove.ApproveButton())
	assert.True(t, krApproveOK)
}

func TestSSHHostKeyModalTOFUAndHardFailMismatch(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// 1. First connect (knownMismatch == false): sanitizes fields, fail-closed on dismiss/cancel/nil.
	nilDec := api.HostKeyAcceptAndPin
	NewSSHHostKeyModal(nil, "git.example.com", "ssh-ed25519", "SHA256:abc", false, func(dec api.HostKeyDecision) {
		nilDec = dec
	}).Show()
	assert.Equal(t, api.HostKeyReject, nilDec)

	missingFPDec := api.HostKeyAcceptAndPin
	NewSSHHostKeyModal(win, "git.example.com", "ssh-ed25519", "", false, func(dec api.HostKeyDecision) {
		missingFPDec = dec
	}).Show()
	assert.Equal(t, api.HostKeyReject, missingFPDec)

	dismissDec := api.HostKeyAcceptAndPin
	mDismiss := NewSSHHostKeyModal(
		win,
		"git\u202e.example.com\x1b[31m",
		"ssh-ed25519\x07",
		"SHA256:deadbeef\u202e",
		false,
		func(dec api.HostKeyDecision) {
			dismissDec = dec
		},
	)
	mDismiss.Show()
	assert.False(t, mDismiss.IsMismatch())
	assert.Equal(t, "git.example.com[31m", mDismiss.HostText())
	assert.Equal(t, "ssh-ed25519", mDismiss.KeyTypeText())
	assert.Equal(t, "SHA256:deadbeef", mDismiss.FingerprintText())
	assert.NotContains(t, mDismiss.HostText(), "\u202e")
	assert.NotContains(t, mDismiss.FingerprintText(), "\u202e")
	require.NotNil(t, mDismiss.AcceptOnceButton())
	require.NotNil(t, mDismiss.AcceptAndPinButton())

	mDismiss.Dialog().Hide()
	assert.Equal(t, api.HostKeyReject, dismissDec)

	// Accept Once & Accept And Pin work explicitly on first connect.
	onceDec := api.HostKeyReject
	mOnce := NewSSHHostKeyModal(win, "git.example.com", "ssh-ed25519", "SHA256:once", false, func(dec api.HostKeyDecision) {
		onceDec = dec
	})
	mOnce.Show()
	test.Tap(mOnce.AcceptOnceButton())
	assert.Equal(t, api.HostKeyAcceptOnce, onceDec)

	pinDec := api.HostKeyReject
	mPin := NewSSHHostKeyModal(win, "git.example.com", "ssh-ed25519", "SHA256:pin", false, func(dec api.HostKeyDecision) {
		pinDec = dec
	})
	mPin.Show()
	test.Tap(mPin.AcceptAndPinButton())
	assert.Equal(t, api.HostKeyAcceptAndPin, pinDec)

	// 2. Host-key mismatch (knownMismatch == true): hard-fail with ZERO override bypass.
	mismatchCalls := 0
	mismatchDec := api.HostKeyAcceptAndPin
	mMismatch := NewSSHHostKeyModal(
		win,
		"git.example.com\u202e",
		"ssh-ed25519",
		"SHA256:MITMKEY\x1b[31m",
		true,
		func(dec api.HostKeyDecision) {
			mismatchCalls++
			mismatchDec = dec
		},
	)
	mMismatch.Show()
	assert.True(t, mMismatch.IsMismatch())
	assert.Nil(t, mMismatch.AcceptOnceButton(), "mismatch modal must have zero Accept Once override")
	assert.Nil(t, mMismatch.AcceptAndPinButton(), "mismatch modal must have zero Accept & Pin override")
	assert.Contains(t, mMismatch.WarningText(), "REMOTE HOST IDENTIFICATION HAS CHANGED")
	assert.Equal(t, "SHA256:MITMKEY[31m", mMismatch.FingerprintText())

	// Even attempting finish(HostKeyAcceptAndPin) must clamp to HostKeyReject.
	mMismatch.finish(api.HostKeyAcceptAndPin)
	assert.Equal(t, 1, mismatchCalls)
	assert.Equal(t, api.HostKeyReject, mismatchDec)
}

func TestConfirmModalDestructiveSanitizationAndFailClosed(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	// Nil parent fails closed.
	nilConfirmed := true
	NewDeleteConfirmModal(nil, "work/prod", func(confirmed bool) {
		nilConfirmed = confirmed
	}).Show()
	assert.False(t, nilConfirmed)

	// Delete confirmation sanitizes Bidi/C0/C1 and fails closed on cancel and hide.
	delConfirmed := true
	mDel := NewDeleteConfirmModal(win, "work/prod\u202e\x1b[31m\x07", func(confirmed bool) {
		delConfirmed = confirmed
	})
	mDel.Show()
	assert.Equal(t, "work/prod[31m", mDel.TargetText())
	assert.NotContains(t, mDel.TargetText(), "\u202e")
	assert.NotContains(t, mDel.TargetText(), "\x1b")
	assert.NotContains(t, mDel.TargetText(), "\x07")
	test.Tap(mDel.CancelButton())
	assert.False(t, delConfirmed)

	// Overwrite confirmation fails closed on Hide and succeeds on explicit confirm tap.
	owHideConfirmed := true
	mOWHide := NewOverwriteConfirmModal(win, "work/db\u202e", func(confirmed bool) {
		owHideConfirmed = confirmed
	})
	mOWHide.Show()
	assert.Equal(t, "work/db", mOWHide.TargetText())
	mOWHide.Dialog().Hide()
	assert.False(t, owHideConfirmed)

	owConfirmCalls := 0
	owConfirmed := false
	mOW := NewOverwriteConfirmModal(win, "work/db", func(confirmed bool) {
		owConfirmCalls++
		owConfirmed = confirmed
	})
	mOW.Show()
	test.Tap(mOW.ConfirmButton())
	mOW.Dismiss()
	assert.Equal(t, 1, owConfirmCalls)
	assert.True(t, owConfirmed)
}

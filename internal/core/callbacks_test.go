package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/modals"
)

func TestCallbackDispatcherNilHandlersFailClosed(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	d := NewCallbackDispatcher(win, CallbackHandlers{})
	defer d.Close()

	cb := d.HostCallbacks()
	ctx := t.Context()

	pw, err := cb.PromptPassphrase(ctx, "unlock", false)
	assert.Nil(t, pw)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, api.ErrCallbackNotConfigured)

	assert.False(t, cb.ConfirmKeyImport(ctx, "0xDEADBEEF", []string{"Alice"}))

	approved, err := cb.ReviewRecipientPins(ctx, []api.RecipientPinStatus{
		{Store: "", IDFile: ".age-recipients", NewHash: "sha256:new", HasChanges: true},
	})
	assert.False(t, approved)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, api.ErrCallbackNotConfigured)

	krOK, err := cb.ReviewKeyringRecipients(ctx, []string{"age1new"}, []string{"age1old"})
	assert.False(t, krOK)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, api.ErrCallbackNotConfigured)

	dec, err := cb.TransportProvider.VerifySSHHostKey(ctx, "git.example.com", "ssh-ed25519", "SHA256:abc", false)
	assert.Equal(t, api.HostKeyReject, dec)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, api.ErrCallbackNotConfigured)

	// CredentialsForURL returns (nil, nil) when unconfigured so desktop SSH/git helpers work.
	creds, err := cb.TransportProvider.CredentialsForURL(ctx, "ssh://git@example.com/repo.git")
	require.NoError(t, err)
	assert.Nil(t, creds)
}

func TestCallbackDispatcherClosedWindowCanceledCtxAndLockDismiss(t *testing.T) {
	app := test.NewTempApp(t)

	// 1. Nil window fails closed immediately.
	dNil := NewDefaultCallbackDispatcher(nil)
	defer dNil.Close()

	_, err := dNil.PromptPassphrase(t.Context(), "unlock", false)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, ErrWindowUnavailable)
	assert.False(t, dNil.ConfirmKeyImport(t.Context(), "0x1234", []string{"Alice"}))

	// 2. Pre-canceled context fails closed immediately without invoking UI handler.
	win := app.NewWindow("test")
	defer win.Close()

	handlerCalls := 0
	dCancel := NewCallbackDispatcher(win, CallbackHandlers{
		PromptPassphrase: func(_ fyne.Window, _ string, _ bool, _ func([]byte, bool)) func() {
			handlerCalls++

			return func() {}
		},
	})
	defer dCancel.Close()

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = dCancel.PromptPassphrase(canceledCtx, "unlock", false)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 0, handlerCalls, "canceled context must fail closed before opening modal")

	// 3. Context canceled mid-prompt dismisses and wipes the open UnlockModal.
	modalReady := make(chan *modals.UnlockModal, 1)
	dMidCancel := NewCallbackDispatcher(win, CallbackHandlers{
		PromptPassphrase: func(parent fyne.Window, reason string, confirm bool, onResult func([]byte, bool)) func() {
			m := modals.NewUnlockModal(parent, reason, confirm, onResult)
			m.Show()
			modalReady <- m

			return m.Dismiss
		},
	})
	defer dMidCancel.Close()

	midCtx, midCancel := context.WithCancel(t.Context())
	type pwOut struct {
		pw  []byte
		err error
	}

	doneCh := make(chan pwOut, 1)
	go func() {
		pw, callErr := dMidCancel.PromptPassphrase(midCtx, "Unlock age key", false)
		doneCh <- pwOut{pw: pw, err: callErr}
	}()

	activeModal := <-modalReady
	activeModal.PassphraseEntry().SetText("InFlightSecret!")
	midCancel()

	out := <-doneCh
	assert.Nil(t, out.pw)
	require.ErrorIs(t, out.err, controller.ErrDeclined)
	require.ErrorIs(t, out.err, context.Canceled)
	assert.Empty(t, activeModal.PassphraseEntry().Text, "context cancel must wipe in-flight passphrase buffer")

	// 4. DismissActive (vault lock) fails closed an in-flight modal & wipes buffer,
	// while keeping the dispatcher usable for a subsequent unlock prompt.
	doneCh2 := make(chan pwOut, 1)
	go func() {
		pw, callErr := dMidCancel.PromptPassphrase(t.Context(), "Unlock age key", false)
		doneCh2 <- pwOut{pw: pw, err: callErr}
	}()

	lockModal := <-modalReady
	lockModal.PassphraseEntry().SetText("LockedOutSecret!")
	dMidCancel.DismissActive()

	out2 := <-doneCh2
	assert.Nil(t, out2.pw)
	require.ErrorIs(t, out2.err, controller.ErrDeclined)
	assert.Empty(t, lockModal.PassphraseEntry().Text, "DismissActive must wipe passphrase buffer")

	// Subsequent unlock prompt still works after DismissActive.
	doneCh3 := make(chan pwOut, 1)
	go func() {
		pw, callErr := dMidCancel.PromptPassphrase(t.Context(), "Unlock again", false)
		doneCh3 <- pwOut{pw: pw, err: callErr}
	}()

	retryModal := <-modalReady
	retryModal.PassphraseEntry().SetText("FreshPass!")
	test.Tap(retryModal.UnlockButton())

	out3 := <-doneCh3
	require.NoError(t, out3.err)
	assert.Equal(t, []byte("FreshPass!"), out3.pw)
	clear(out3.pw)
	assert.Empty(t, retryModal.PassphraseEntry().Text)

	// 5. Closing the attached window mid-prompt immediately fails closed & blocks future prompts.
	closableWin := app.NewWindow("closable")
	closableReady := make(chan *modals.UnlockModal, 1)
	dWinClose := NewCallbackDispatcher(closableWin, CallbackHandlers{
		PromptPassphrase: func(parent fyne.Window, reason string, confirm bool, onResult func([]byte, bool)) func() {
			m := modals.NewUnlockModal(parent, reason, confirm, onResult)
			m.Show()
			closableReady <- m

			return m.Dismiss
		},
	})
	defer dWinClose.Close()

	closeDone := make(chan pwOut, 1)
	go func() {
		pw, callErr := dWinClose.PromptPassphrase(t.Context(), "Unlock before close", false)
		closeDone <- pwOut{pw: pw, err: callErr}
	}()

	closingModal := <-closableReady
	closingModal.PassphraseEntry().SetText("ClosingSecret!")
	closableWin.Close()

	closeOut := <-closeDone
	assert.Nil(t, closeOut.pw)
	require.ErrorIs(t, closeOut.err, controller.ErrDeclined)
	assert.Empty(t, closingModal.PassphraseEntry().Text, "window close must wipe active passphrase buffer")

	// Subsequent call after window close fails closed immediately.
	_, err = dWinClose.PromptPassphrase(t.Context(), "after close", false)
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, ErrWindowUnavailable)
}

func TestCallbackDispatcherAllSecurityModalsAndMismatchHardFail(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	keyCh := make(chan *modals.KeyImportModal, 1)
	tofuCh := make(chan *modals.RecipientsTOFUModal, 1)
	krCh := make(chan *modals.KeyringReviewModal, 1)
	sshCh := make(chan *modals.SSHHostKeyModal, 1)

	d := NewCallbackDispatcher(win, CallbackHandlers{
		ConfirmKeyImport: func(parent fyne.Window, keyID string, names []string, onResult func(bool)) func() {
			m := modals.NewKeyImportModal(parent, keyID, names, onResult)
			m.Show()
			keyCh <- m

			return m.Dismiss
		},
		ReviewRecipientPins: func(parent fyne.Window, statuses []controller.RecipientPinStatus, onResult func(bool)) func() {
			m := modals.NewRecipientsTOFUModal(parent, statuses, onResult)
			m.Show()
			tofuCh <- m

			return m.Dismiss
		},
		ReviewKeyringRecipients: func(parent fyne.Window, current, previous []string, onResult func(bool)) func() {
			m := modals.NewKeyringReviewModal(parent, current, previous, onResult)
			m.Show()
			krCh <- m

			return m.Dismiss
		},
		VerifySSHHostKey: func(parent fyne.Window, host, keyType, fp string, mismatch bool, onResult func(api.HostKeyDecision)) func() {
			m := modals.NewSSHHostKeyModal(parent, host, keyType, fp, mismatch, onResult)
			m.Show()
			sshCh <- m

			return m.Dismiss
		},
	})
	defer d.Close()

	cb := d.HostCallbacks()

	// 1. GPG key import approval via worker goroutine.
	keyResCh := make(chan bool, 1)
	go func() {
		keyResCh <- cb.ConfirmKeyImport(t.Context(), "0xABCD1234", []string{"Alice\u202e <alice@example.com>"})
	}()

	km := <-keyCh
	assert.Equal(t, []string{"Alice <alice@example.com>"}, km.UIDTexts())
	test.Tap(km.ApproveButton())
	assert.True(t, <-keyResCh)

	// 2. Recipient pins TOFU review via worker goroutine (empty fails closed; valid approves).
	emptyOK, emptyErr := cb.ReviewRecipientPins(t.Context(), nil)
	assert.False(t, emptyOK)
	require.ErrorIs(t, emptyErr, controller.ErrDeclined)

	type boolErr struct {
		ok  bool
		err error
	}

	tofuResCh := make(chan boolErr, 1)
	go func() {
		ok, err := cb.ReviewRecipientPins(t.Context(), []api.RecipientPinStatus{
			{
				Store:      "work",
				Crypto:     "age",
				IDFile:     ".age-recipients",
				OldHash:    "sha256:old",
				NewHash:    "sha256:new",
				OldIDs:     []string{"age1alice"},
				NewIDs:     []string{"age1alice", "age1bob"},
				HasChanges: true,
			},
		})
		tofuResCh <- boolErr{ok: ok, err: err}
	}()

	tm := <-tofuCh
	assert.Contains(t, tm.RenderedSummary(), "+ age1bob")
	test.Tap(tm.ApproveButton())
	tofuRes := <-tofuResCh
	require.NoError(t, tofuRes.err)
	assert.True(t, tofuRes.ok)

	// 3. Age keyring recipient review via worker goroutine (reject returns ErrDeclined).
	krResCh := make(chan boolErr, 1)
	go func() {
		ok, err := cb.ReviewKeyringRecipients(t.Context(), []string{"age1new # key\u202e"}, []string{"age1old"})
		krResCh <- boolErr{ok: ok, err: err}
	}()

	krm := <-krCh
	assert.Equal(t, []string{"age1new # key"}, krm.AddedTexts())
	test.Tap(krm.RejectButton())
	krRes := <-krResCh
	assert.False(t, krRes.ok)
	require.ErrorIs(t, krRes.err, controller.ErrDeclined)

	// 4. SSH host key TOFU accept-and-pin via worker goroutine.
	type sshOut struct {
		dec api.HostKeyDecision
		err error
	}

	sshResCh := make(chan sshOut, 1)
	go func() {
		dec, err := cb.TransportProvider.VerifySSHHostKey(t.Context(), "git.example.com", "ssh-ed25519", "SHA256:good", false)
		sshResCh <- sshOut{dec: dec, err: err}
	}()

	sm := <-sshCh
	test.Tap(sm.AcceptAndPinButton())
	sshRes := <-sshResCh
	require.NoError(t, sshRes.err)
	assert.Equal(t, api.HostKeyAcceptAndPin, sshRes.dec)

	// 5. Defense-in-depth: even if an adversarial UI handler calls onResult(HostKeyAcceptAndPin)
	// on knownMismatch == true, CallbackDispatcher MUST still return (HostKeyReject, ErrSSHHostKeyMismatch).
	dAdversarial := NewCallbackDispatcher(win, CallbackHandlers{
		VerifySSHHostKey: func(_ fyne.Window, _, _, _ string, _ bool, onResult func(api.HostKeyDecision)) func() {
			onResult(api.HostKeyAcceptAndPin)

			return func() {}
		},
	})
	defer dAdversarial.Close()

	dec, err := dAdversarial.VerifySSHHostKey(t.Context(), "git.example.com", "ssh-ed25519", "SHA256:evil", true)
	assert.Equal(t, api.HostKeyReject, dec, "knownMismatch must NEVER allow override")
	require.ErrorIs(t, err, controller.ErrDeclined)
	require.ErrorIs(t, err, ErrSSHHostKeyMismatch)
}

func TestCallbackDispatcherConcurrentSerialization(t *testing.T) {
	app := test.NewTempApp(t)
	win := app.NewWindow("test")
	defer win.Close()

	const workers = 4
	readyCh := make(chan func(bool), workers)

	d := NewCallbackDispatcher(win, CallbackHandlers{
		ConfirmKeyImport: func(_ fyne.Window, _ string, _ []string, onResult func(bool)) func() {
			readyCh <- onResult

			return func() { onResult(false) }
		},
	})
	defer d.Close()

	var wg sync.WaitGroup
	results := make(chan bool, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- d.ConfirmKeyImport(t.Context(), "0x1234", []string{"Alice"})
		}()
	}

	// Only one modal should open at a time; approve each sequentially.
	for i := range workers {
		select {
		case respond := <-readyCh:
			respond(i%2 == 0)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for serialized modal %d", i)
		}
	}

	wg.Wait()
	close(results)

	approvedCount := 0
	for ok := range results {
		if ok {
			approvedCount++
		}
	}

	assert.Equal(t, 2, approvedCount)
}

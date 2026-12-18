package core

import (
	"testing"

	"fyne.io/fyne/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

func TestCallbackDispatcherStagedPassphraseOneShotAndWipe(t *testing.T) {
	t.Parallel()

	modalCalls := 0
	d := NewCallbackDispatcher(nil, CallbackHandlers{
		PromptPassphrase: func(_ fyne.Window, _ string, _ bool, onResult func([]byte, bool)) func() {
			modalCalls++
			onResult([]byte("modal-pw"), true)

			return func() {}
		},
	})
	defer d.Close()

	// 1. Staged passphrase satisfies the first non-confirm prompt without opening a modal.
	d.StagePassphrase([]byte("inline-lock-secret"))
	got, err := d.PromptPassphrase(t.Context(), "unlock age", false)
	require.NoError(t, err)
	assert.Equal(t, []byte("inline-lock-secret"), got)
	assert.Equal(t, 0, modalCalls)

	// 2. One-shot: second prompt does not reuse the consumed passphrase (fails closed with nil window).
	_, err = d.PromptPassphrase(t.Context(), "unlock age again", false)
	require.ErrorIs(t, err, controller.ErrDeclined)

	// 3. confirm=true NEVER consumes a staged passphrase.
	d.StagePassphrase([]byte("should-not-be-used-for-confirm"))
	_, err = d.PromptPassphrase(t.Context(), "set new passphrase", true)
	require.ErrorIs(t, err, controller.ErrDeclined)

	// 4. DismissActive clears any staged passphrase immediately.
	d.DismissActive()
	_, err = d.PromptPassphrase(t.Context(), "after dismiss", false)
	require.ErrorIs(t, err, controller.ErrDeclined)
	assert.Equal(t, 0, modalCalls)
}

func TestFormatUnlockPromptReason(t *testing.T) {
	t.Parallel()

	assert.Contains(t, formatUnlockPromptReason([]string{"age"}, true), "age")
	assert.Contains(t, formatUnlockPromptReason([]string{"openpgp"}, true), "OpenPGP")
	assert.Contains(t, formatUnlockPromptReason([]string{"age", "openpgp"}, true), "age / OpenPGP")
	assert.Contains(t, formatUnlockPromptReason([]string{"gpg"}, false), "GPG agent")
	assert.Empty(t, formatUnlockPromptReason([]string{"plain"}, false))
}

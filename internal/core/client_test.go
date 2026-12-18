package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/gopasspw/gopass/pkg/clipboard"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

type testStoreFixture struct {
	homeDir   string
	rootDir   string
	roDir     string
	pinnedDir string
}

func setupTempPlainStore(t *testing.T) testStoreFixture {
	t.Helper()

	td := t.TempDir()
	rootDir := filepath.Join(td, "root-store")
	roDir := filepath.Join(td, "ro-store")
	pinnedDir := filepath.Join(td, "pinned-store")

	for _, dir := range []string{rootDir, roDir, pinnedDir} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, ".plain-id"), []byte("0xDEADBEEF\n"), 0o600))
	}

	// Per-store config in roDir tightens readonly, safecontent, and additive hidden-keys.
	roStoreCfg := "[core]\n\treadonly = true\n[show]\n\tsafecontent = true\n\thidden-keys = api_key\n"
	require.NoError(t, os.WriteFile(filepath.Join(roDir, "config"), []byte(roStoreCfg), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(roDir, "db.txt"), []byte("ro-secret-pass\napi_key: secret-val\nuser: alice\n"), 0o600))

	cfgPath := filepath.Join(td, "gopass.conf")
	cfgContent := fmt.Sprintf(`[mounts]
	path = %s
[mounts "ro"]
	path = %s
[mounts "pinned"]
	path = %s
[core]
	autosync = false
	autopush = false
	cliptimeout = 30
[store "pinned"]
	recipients.check = true
`, filepath.ToSlash(rootDir), filepath.ToSlash(roDir), filepath.ToSlash(pinnedDir))
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgContent), 0o600))

	t.Setenv("GOPASS_HOMEDIR", td)
	t.Setenv("GOPASS_CONFIG", cfgPath)
	t.Setenv("GOPASS_CONFIG_NO_MIGRATE", "true")
	t.Setenv("GOPASS_CONFIG_NOSYSTEM", "true")
	t.Setenv("GOPASS_DISABLE_ENCRYPTION", "true")
	t.Setenv("PASSWORD_STORE_DIR", "")

	return testStoreFixture{
		homeDir:   td,
		rootDir:   rootDir,
		roDir:     roDir,
		pinnedDir: pinnedDir,
	}
}

type stubAgeIdentityProvider struct {
	lockCalls atomic.Int32
}

func (s *stubAgeIdentityProvider) Identities(_ context.Context) ([]age.Identity, error) {
	return nil, errors.New("not configured")
}

func (s *stubAgeIdentityProvider) Recipients(_ context.Context) ([]string, error) {
	return nil, errors.New("not configured")
}

func (s *stubAgeIdentityProvider) Lock() error {
	s.lockCalls.Add(1)

	return nil
}

func TestClientIntegrationPolicySecretsAndLock(t *testing.T) {
	fix := setupTempPlainStore(t)
	ctx := t.Context()

	ageProv := &stubAgeIdentityProvider{}
	client, err := NewClient(
		ctx,
		WithHostCallbacks(api.HostCallbacks{
			AgeIdentityProvider: ageProv,
		}),
		WithAutoLockMinutes(15),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, client.Close(context.Background()))
	})

	// 1. Mounts returns root + configured submounts with read-only metadata.
	mounts, err := client.Mounts(ctx)
	require.NoError(t, err)
	require.Len(t, mounts, 3)

	mountMap := make(map[string]controller.MountInfo, len(mounts))
	for _, m := range mounts {
		mountMap[m.Alias] = m
	}

	assert.False(t, mountMap[""].ReadOnly)
	assert.True(t, mountMap["ro"].ReadOnly)
	assert.False(t, mountMap["pinned"].ReadOnly)

	// 2. EffectivePolicy resolves mount aliases and secret paths accurately.
	rootPol, err := client.EffectivePolicy(ctx, controller.RootMountFilter)
	require.NoError(t, err)
	assert.False(t, rootPol.ReadOnly)
	assert.Equal(t, 30, rootPol.ClipTimeoutSec)
	assert.Equal(t, 15, rootPol.AutoLockMin)

	roPol, err := client.EffectivePolicy(ctx, "ro/db")
	require.NoError(t, err)
	assert.True(t, roPol.ReadOnly)
	assert.True(t, roPol.SafeContent)
	assert.True(t, roPol.IsKeyHidden("api_key"))

	// 3. Mutations to read-only mount are refused with controller.ErrReadOnly.
	err = client.Set(ctx, "ro/new-item", []byte("blocked\n"))
	require.ErrorIs(t, err, controller.ErrReadOnly)

	err = client.Remove(ctx, "ro/db")
	require.ErrorIs(t, err, controller.ErrReadOnly)

	err = client.Copy(ctx, "ro/db", "ro/db-copy")
	require.ErrorIs(t, err, controller.ErrReadOnly)

	// 4. Write, read, structured parsing (KV, body, ref, OTP, binary) on root store.
	require.NoError(t, client.Set(ctx, "work/github", []byte("s3cr3t!\nuser: octocat\nurl: https://github.com\ntotp: JBSWY3DPEHPK3PXP\n\nRecovery note line\n")))
	assert.True(t, client.Exists(ctx, "work/github"))

	sec, err := client.Get(ctx, "work/github", "")
	require.NoError(t, err)
	assert.Equal(t, "work/github", sec.Path)
	assert.Empty(t, sec.Mount)
	assert.Equal(t, "s3cr3t!", sec.Password)
	assert.True(t, sec.HasOTP)
	assert.False(t, sec.IsBinary)
	assert.Contains(t, sec.Body, "Recovery note line")

	otpCode, err := client.OTPCode(ctx, "work/github")
	require.NoError(t, err)
	assert.Len(t, otpCode.Code, 6)
	assert.Equal(t, 30, otpCode.Period)
	assert.False(t, otpCode.ExpiresAt.IsZero())

	// gopass:// reference secret.
	require.NoError(t, client.Set(ctx, "work/alias", []byte("gopass://work/github\n")))
	refSec, err := client.Get(ctx, "work/alias", "")
	require.NoError(t, err)
	assert.Equal(t, "gopass://work/github", refSec.Ref)

	// Binary attachment secret.
	payload := []byte{0x00, 0x01, 0x02, 0xFE, 0xFF}
	binSecret := fmt.Sprintf("Content-Disposition: attachment; filename=\"key.bin\"\nContent-Transfer-Encoding: Base64\n\n%s\n",
		base64.StdEncoding.EncodeToString(payload))
	require.NoError(t, client.Set(ctx, "work/cert", []byte(binSecret)))
	binSec, err := client.Get(ctx, "work/cert", "")
	require.NoError(t, err)
	assert.True(t, binSec.IsBinary)
	assert.Equal(t, "application/octet-stream", binSec.MimeType)

	// RawGet returns raw bytes without parsing.
	raw, err := client.RawGet(ctx, "work/github")
	require.NoError(t, err)
	assert.Contains(t, string(raw), "s3cr3t!")

	// Read-only mount secret is readable.
	roSec, err := client.Get(ctx, "ro/db", "")
	require.NoError(t, err)
	assert.Equal(t, "ro-secret-pass", roSec.Password)
	assert.Equal(t, "ro", roSec.Mount)

	// Rename & Remove on writable mount.
	require.NoError(t, client.Copy(ctx, "work/github", "work/github-copy"))
	require.NoError(t, client.Rename(ctx, "work/github-copy", "work/github-renamed"))
	assert.True(t, client.Exists(ctx, "work/github-renamed"))
	require.NoError(t, client.Remove(ctx, "work/github-renamed"))
	assert.False(t, client.Exists(ctx, "work/github-renamed"))

	// 5. GeneratePassword supports standard, memorable, and xkcd modes.
	pw, err := client.GeneratePassword(ctx, controller.GeneratePasswordOpts{Length: 20, Symbols: true, Strict: true})
	require.NoError(t, err)
	assert.Len(t, pw, 20)

	xkcd, err := client.GeneratePassword(ctx, controller.GeneratePasswordOpts{Memorable: true, Words: 4, Separator: "-"})
	require.NoError(t, err)
	assert.Contains(t, xkcd, "-")

	// 6. Recipients, TOFU pin tamper detection, and TOCTOU-safe AckRecipients.
	recs, err := client.Recipients(ctx, "")
	require.NoError(t, err)
	require.NotEmpty(t, recs)
	assert.Equal(t, "0xDEADBEEF", recs[0].ID)

	require.NoError(t, client.Set(ctx, "pinned/first", []byte("pw1\n")))
	require.NoError(t, os.WriteFile(filepath.Join(fix.pinnedDir, ".plain-id"), []byte("0xDEADBEEF\n0xCAFEBABE\n"), 0o600))

	err = client.Set(ctx, "pinned/second", []byte("pw2\n"))
	require.ErrorIs(t, err, controller.ErrRecipientPinMismatch)

	statuses, err := client.RecipientPinStatuses(ctx, "pinned")
	require.NoError(t, err)
	require.Len(t, statuses, 1)
	assert.True(t, statuses[0].NeedsAck)
	assert.Equal(t, []string{"0xCAFEBABE"}, statuses[0].Added)

	// Empty AckRecipients must fail closed.
	require.ErrorIs(t, client.AckRecipients(ctx, "pinned", nil), controller.ErrDeclined)

	// Valid AckRecipients updates pins and restores writes.
	require.NoError(t, client.AckRecipients(ctx, "pinned", statuses))
	require.NoError(t, client.Set(ctx, "pinned/second", []byte("pw2\n")))

	// 7. Offline Audit and Passkeys work without network calls.
	_, err = client.Audit(ctx, false)
	require.NoError(t, err)

	pks, err := client.ListPasskeys(ctx)
	require.NoError(t, err)
	assert.Empty(t, pks)

	// 8. Lock() invokes provider Lock hooks cleanly.
	require.NoError(t, client.Lock())
	assert.Equal(t, int32(1), ageProv.lockCalls.Load())
}

func TestNewClientUninitializedReturnsError(t *testing.T) {
	td := t.TempDir()
	t.Setenv("GOPASS_HOMEDIR", td)
	t.Setenv("GOPASS_CONFIG", filepath.Join(td, "gopass.conf"))
	t.Setenv("GOPASS_CONFIG_NO_MIGRATE", "true")
	t.Setenv("GOPASS_CONFIG_NOSYSTEM", "true")
	t.Setenv("PASSWORD_STORE_DIR", "")

	client, err := NewClient(t.Context())
	require.Error(t, err)
	require.ErrorIs(t, err, api.ErrNotInitialized)
	assert.Nil(t, client)
}

func TestNewClientFailClosedWhenCallbacksNil(t *testing.T) {
	td := t.TempDir()
	rootDir := filepath.Join(td, "age-store")
	require.NoError(t, os.MkdirAll(rootDir, 0o700))

	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, ".age-recipients"), []byte(id.Recipient().String()+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "secret.age"), []byte("not-plaintext"), 0o600))

	cfgPath := filepath.Join(td, "gopass.conf")
	cfgContent := fmt.Sprintf("[mounts]\n\tpath = %s\n[core]\n\tautosync = false\n", filepath.ToSlash(rootDir))
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgContent), 0o600))

	t.Setenv("GOPASS_HOMEDIR", td)
	t.Setenv("GOPASS_CONFIG", cfgPath)
	t.Setenv("GOPASS_CONFIG_NO_MIGRATE", "true")
	t.Setenv("GOPASS_CONFIG_NOSYSTEM", "true")
	t.Setenv("GOPASS_DISABLE_ENCRYPTION", "")
	t.Setenv("PASSWORD_STORE_DIR", "")

	client, err := NewClient(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, client.Close(context.Background()))
	})

	// With nil HostCallbacks, decrypting an age secret must fail closed immediately
	// (leaf.Store wraps the fail-closed provider error as ErrDecrypt), never prompting TTY.
	_, err = client.Get(t.Context(), "secret", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decrypt")

	// Direct ErrCallbackNotConfigured errors map cleanly to controller.ErrDeclined.
	require.ErrorIs(t, mapStoreError("", fmt.Errorf("prompt: %w", api.ErrCallbackNotConfigured)), controller.ErrDeclined)
}

func TestClipboardUnclipStrategyAndExitHandoff(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	var (
		copiedName    string
		copiedTimeout int
		clearedName   string
		clearedSum    string
		clearedForce  bool
		handoffReq    clipboard.UnclipRequest
		handoffCalled bool
		handoffArgs   []string
	)

	c := NewClipboard()
	c.now = func() time.Time { return now }
	c.copyToFn = func(_ context.Context, name string, _ []byte, timeout int) error {
		copiedName = name
		copiedTimeout = timeout

		return nil
	}
	c.clearFn = func(_ context.Context, name, checksum string, force bool) error {
		clearedName = name
		clearedSum = checksum
		clearedForce = force

		return nil
	}
	c.scheduleDetached = func(_ context.Context, req clipboard.UnclipRequest) error {
		handoffCalled = true
		handoffReq = req
		args, err := guiUnclipArgs(req.Timeout)
		if err != nil {
			return err
		}

		handoffArgs = args

		return nil
	}

	// Populate pending state via explicit strategy capture test using real Clear/Handoff flow.
	require.NoError(t, c.CopyTo(t.Context(), "work/github", []byte("top-secret"), 45*time.Second))
	assert.Equal(t, "work/github", copiedName)
	assert.Equal(t, 45, copiedTimeout)
	assert.False(t, c.HasPending(), "no strategy callback invoked in mock copyToFn")

	// Simulate captured Argon2id checksum from pkg/clipboard UnclipStrategy.
	c.mu.Lock()
	c.active = true
	c.pending = clipboard.UnclipRequest{
		Name:     "work/github",
		Checksum: "$argon2id$v=19$m=65536,t=1,p=4$salt$hash",
		Timeout:  45,
	}
	c.expiresAt = now.Add(45 * time.Second)
	c.mu.Unlock()

	assert.True(t, c.HasPending())
	assert.NotContains(t, c.SafeStr(), "argon2id")
	assert.NotContains(t, c.String(), "argon2id")

	// Advance clock by 15s and trigger early-exit detached handoff.
	now = now.Add(15 * time.Second)
	require.NoError(t, c.HandoffOnExit(t.Context()))
	assert.True(t, handoffCalled)
	assert.Equal(t, "work/github", handoffReq.Name)
	assert.Equal(t, "$argon2id$v=19$m=65536,t=1,p=4$salt$hash", handoffReq.Checksum)
	assert.Equal(t, 30, handoffReq.Timeout)
	assert.Equal(t, []string{"--unclip", "--timeout", "30"}, handoffArgs)
	assert.False(t, c.HasPending())

	// Subsequent HandoffOnExit is a no-op.
	handoffCalled = false
	require.NoError(t, c.HandoffOnExit(t.Context()))
	assert.False(t, handoffCalled)

	// Re-arm pending state and verify Clear passes captured checksum and clears pending.
	c.mu.Lock()
	c.active = true
	c.pending = clipboard.UnclipRequest{
		Name:     "work/otp",
		Checksum: "$argon2id$otp",
		Timeout:  30,
	}
	c.expiresAt = now.Add(30 * time.Second)
	c.mu.Unlock()

	require.NoError(t, c.Clear(t.Context(), "ignored", false))
	assert.Equal(t, "work/otp", clearedName)
	assert.Equal(t, "$argon2id$otp", clearedSum)
	assert.False(t, clearedForce)
	assert.False(t, c.HasPending())
}

func TestClipboardLivePkgClipboardUnclipStrategy(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh not available on this platform")
	}

	// Drain STDIN completely before exiting so pkg/clipboard never sees EPIPE.
	helper := filepath.Join(t.TempDir(), "clip-copy.sh")
	require.NoError(t, os.WriteFile(helper, []byte("#!/bin/sh\ncat >/dev/null\n"), 0o700))

	t.Setenv("GOPASS_CLIPBOARD_COPY_CMD", helper)
	t.Setenv("GOPASS_NO_NOTIFY", "true")

	c := NewClipboard()
	var handedOff clipboard.UnclipRequest
	c.scheduleDetached = func(_ context.Context, req clipboard.UnclipRequest) error {
		handedOff = req

		return nil
	}

	require.NoError(t, c.CopyTo(t.Context(), "work/live-clip", []byte("hunter2"), 20*time.Second))
	assert.True(t, c.HasPending(), "real pkg/clipboard.CopyTo must invoke UnclipStrategy")

	require.NoError(t, c.HandoffOnExit(t.Context()))
	assert.Equal(t, "work/live-clip", handedOff.Name)
	assert.Contains(t, handedOff.Checksum, "$argon2id$")
	assert.Positive(t, handedOff.Timeout)
	assert.LessOrEqual(t, handedOff.Timeout, 20)
}

package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretViewWipeAndSafeStr(t *testing.T) {
	t.Parallel()

	raw := []byte("super-secret-password\napi_token: tok-999\n")
	sec := &SecretView{
		Path:     "work/\u202eaws/root",
		Mount:    "work",
		Revision: "abc1234",
		Password: "super-secret-password",
		Keys: []KVEntry{
			{Key: "api_token", Values: []string{"tok-999"}},
		},
		Body:   "private recovery notes",
		Raw:    raw,
		Ref:    "gopass://other/secret",
		HasOTP: true,
	}

	safe := sec.SafeStr()
	assert.Equal(t, safe, sec.String())
	assert.NotContains(t, safe, "super-secret-password")
	assert.NotContains(t, safe, "tok-999")
	assert.NotContains(t, safe, "private recovery notes")
	assert.NotContains(t, safe, "gopass://")
	assert.NotContains(t, safe, "\u202e")
	assert.Contains(t, safe, "work/aws/root")

	sec.Wipe()

	assert.Empty(t, sec.Password)
	assert.Empty(t, sec.Body)
	assert.Empty(t, sec.Ref)
	assert.Nil(t, sec.Keys)
	assert.Nil(t, sec.Raw)
	for _, b := range raw {
		assert.Equal(t, byte(0), b, "backing Raw bytes must be zeroed")
	}

	var nilSec *SecretView
	nilSec.Wipe()
	assert.Equal(t, "SecretView<nil>", nilSec.SafeStr())

	otp := &OTPCode{Code: "123456", ExpiresAt: time.Unix(1700000000, 0).UTC(), Period: 30}
	assert.NotContains(t, otp.SafeStr(), "123456")
	assert.NotContains(t, otp.String(), "123456")
	otp.Wipe()
	assert.Empty(t, otp.Code)
}

func TestBuildTreeMountsFiltersAndSanitization(t *testing.T) {
	t.Parallel()

	mounts := []MountInfo{
		{Alias: "", Path: "/vault/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: "work", Path: "/vault/work", CryptoBackend: "gpg", Storage: "gitfs", ReadOnly: true},
		{Alias: "work/prod", Path: "/vault/work-prod", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
		{Alias: "empty-mount", Path: "/vault/empty", CryptoBackend: "age", Storage: "fs"},
	}

	paths := []string{
		"personal/email",
		"personal/bank",
		"personal/email", // duplicate
		"root-secret",
		"work/github/alice",
		"work/prod/db",
		"work/spoof_\u202egnp.exe",
	}

	t.Run("all mounts", func(t *testing.T) {
		t.Parallel()

		tree := BuildTree(paths, mounts, "")
		require.NotNil(t, tree)

		// Folders appear before leaves, sorted lexicographically.
		require.Len(t, tree.Children, 4)
		assert.Equal(t, "empty-mount", tree.Children[0].Name)
		assert.True(t, tree.Children[0].IsMount)
		assert.Equal(t, "personal", tree.Children[1].Name)
		assert.False(t, tree.Children[1].IsMount)
		assert.Equal(t, "work", tree.Children[2].Name)
		assert.True(t, tree.Children[2].IsMount)
		assert.True(t, tree.Children[2].ReadOnly)
		assert.Equal(t, "root-secret", tree.Children[3].Name)
		assert.False(t, tree.Children[3].IsFolder)

		// Inside work: github, prod (nested mount), spoof leaf (sanitized).
		work := tree.Children[2]
		require.Len(t, work.Children, 3)
		assert.Equal(t, "github", work.Children[0].Name)
		assert.Equal(t, "prod", work.Children[1].Name)
		assert.True(t, work.Children[1].IsMount)
		assert.Equal(t, "work/prod", work.Children[1].Mount)
		assert.Equal(t, "spoof_gnp.exe", work.Children[2].Name)
		assert.Equal(t, "work/spoof_\u202egnp.exe", work.Children[2].FullPath)
	})

	t.Run("root mount filter excludes mounted stores", func(t *testing.T) {
		t.Parallel()

		tree := BuildTree(paths, mounts, RootMountFilter)
		require.Len(t, tree.Children, 2)
		assert.Equal(t, "personal", tree.Children[0].Name)
		assert.Equal(t, "root-secret", tree.Children[1].Name)
	})

	t.Run("nested mount filter selects only longest matching mount", func(t *testing.T) {
		t.Parallel()

		tree := BuildTree(paths, mounts, "work/prod")
		require.Len(t, tree.Children, 1)
		assert.Equal(t, "work", tree.Children[0].Name)
		require.Len(t, tree.Children[0].Children, 1)
		prod := tree.Children[0].Children[0]
		assert.Equal(t, "prod", prod.Name)
		assert.True(t, prod.IsMount)
		require.Len(t, prod.Children, 1)
		assert.Equal(t, "db", prod.Children[0].Name)
		assert.Equal(t, "work/prod", prod.Children[0].Mount)
	})
}

func TestVaultSelectionRevealPolicyAndLockReset(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newMockStore()
	store.setMounts(
		MountInfo{Alias: "", Path: "/root"},
		MountInfo{Alias: "work", Path: "/work"},
	)
	store.setPolicy("work", EffectivePolicy{
		SafeContent: true,
		HiddenKeys:  []string{"api_token", "Recovery_Code"},
	})
	store.setPolicy("", EffectivePolicy{
		SafeContent: false,
		HiddenKeys:  []string{"pin"},
	})

	store.addSecret(&SecretView{
		Path:     "work/service",
		Mount:    "work",
		Password: "pw1",
		Keys: []KVEntry{
			{Key: "username", Values: []string{"alice"}},
			{Key: "api_token", Values: []string{"tok123"}},
			{Key: "totp", Values: []string{"otpauth://..."}},
			{Key: "custom_secret", Values: []string{"hidden-by-meta"}},
			{Key: "unsafe-keys", Values: []string{"custom_secret, extra_key"}},
		},
	})
	store.addSecret(&SecretView{
		Path:     "personal/note",
		Mount:    "",
		Password: "pw2",
		Keys: []KVEntry{
			{Key: "pin", Values: []string{"9876"}},
			{Key: "totp", Values: []string{"otpauth://..."}},
		},
	})

	vc := NewVaultController(store)
	require.NoError(t, vc.Refresh(ctx))

	sec, pol, err := vc.Select(ctx, "work/service", "")
	require.NoError(t, err)
	assert.Equal(t, "pw1", sec.Password)
	assert.True(t, pol.SafeContent)

	// Default masked state under SafeContent + HiddenKeys + per-secret unsafe-keys.
	assert.True(t, vc.IsPasswordMasked())
	assert.False(t, vc.IsKeyMasked("username"))
	assert.True(t, vc.IsKeyMasked("API_TOKEN")) // case-insensitive HiddenKeys
	assert.True(t, vc.IsKeyMasked("recovery_code"))
	assert.True(t, vc.IsKeyMasked("totp"))          // default unsafe key under SafeContent
	assert.True(t, vc.IsKeyMasked("custom_secret")) // per-secret unsafe-keys

	// Explicit user reveal toggles visibility.
	vc.RevealPassword()
	vc.RevealKey("api_token")
	assert.False(t, vc.IsPasswordMasked())
	assert.False(t, vc.IsKeyMasked("API_TOKEN"))
	assert.True(t, vc.IsKeyMasked("custom_secret"))

	// Selection change MUST immediately reset all reveal state.
	_, pol2, err := vc.Select(ctx, "personal/note", "")
	require.NoError(t, err)
	assert.False(t, pol2.SafeContent)
	assert.True(t, vc.IsPasswordMasked(), "password reveal must reset on selection change")
	assert.True(t, vc.IsKeyMasked("pin"), "additive hidden-keys stay masked even if SafeContent is false")
	assert.False(t, vc.IsKeyMasked("totp"), "default unsafe keys only auto-mask when SafeContent is true")

	// Lock MUST wipe active secret and reset reveal state.
	vc.RevealPassword()
	vc.RevealKey("pin")
	assert.False(t, vc.IsPasswordMasked())
	assert.False(t, vc.IsKeyMasked("pin"))

	vc.SetLocked(true)
	assert.True(t, vc.IsPasswordMasked())
	assert.True(t, vc.IsKeyMasked("pin"))
	gotSec, _ := vc.Selected()
	assert.Nil(t, gotSec)

	// Operations while locked fail closed with ErrLocked.
	_, _, err = vc.Select(ctx, "work/service", "")
	require.ErrorIs(t, err, ErrLocked)
	require.ErrorIs(t, vc.Refresh(ctx), ErrLocked)
}

func TestVaultReadOnlyMutationGuard(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newMockStore()
	store.setMounts(
		MountInfo{Alias: "", Path: "/root", ReadOnly: false},
		MountInfo{Alias: "ro", Path: "/ro", ReadOnly: true},
	)
	store.setPolicy("ro", EffectivePolicy{ReadOnly: true, SafeContent: true})
	store.setPolicy("", EffectivePolicy{ReadOnly: false, SafeContent: true})
	store.addSecret(&SecretView{Path: "ro/existing", Mount: "ro", Password: "secret"})
	store.addSecret(&SecretView{Path: "rw/existing", Mount: "", Password: "secret"})

	vc := NewVaultController(store)
	require.NoError(t, vc.Refresh(ctx))

	writable, err := vc.CanWrite(ctx, "ro/existing")
	require.NoError(t, err)
	assert.False(t, writable)

	writable, err = vc.CanWrite(ctx, "rw/existing")
	require.NoError(t, err)
	assert.True(t, writable)

	require.ErrorIs(t, vc.Save(ctx, "ro/new", []byte("pw")), ErrReadOnly)
	require.ErrorIs(t, vc.Delete(ctx, "ro/existing"), ErrReadOnly)
	require.ErrorIs(t, vc.Rename(ctx, "ro/existing", "rw/moved"), ErrReadOnly)
	require.ErrorIs(t, vc.Rename(ctx, "rw/existing", "ro/moved"), ErrReadOnly)
	require.ErrorIs(t, vc.CopySecret(ctx, "rw/existing", "ro/copied"), ErrReadOnly)

	// Copying FROM read-only TO writable succeeds.
	require.NoError(t, vc.CopySecret(ctx, "ro/existing", "rw/copied"))
	assert.True(t, store.Exists(ctx, "rw/copied"))

	// Writable save/rename/delete succeed.
	require.NoError(t, vc.Save(ctx, "rw/created", []byte("new-pw")))
	require.NoError(t, vc.Rename(ctx, "rw/created", "rw/renamed"))
	assert.False(t, store.Exists(ctx, "rw/created"))
	assert.True(t, store.Exists(ctx, "rw/renamed"))

	require.NoError(t, vc.Delete(ctx, "rw/renamed"))
	assert.False(t, store.Exists(ctx, "rw/renamed"))
}

func TestVaultResolveRefAndAdversarialCases(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newMockStore()
	store.addSecret(&SecretView{Path: "alias/one", Password: "gopass://alias/two"})
	store.addSecret(&SecretView{Path: "alias/two", Ref: "gopass://real/target"})
	store.addSecret(&SecretView{Path: "real/target", Password: "final-password"})

	// Cycle: cyc/a -> cyc/b -> cyc/a.
	store.addSecret(&SecretView{Path: "cyc/a", Password: "gopass://cyc/b"})
	store.addSecret(&SecretView{Path: "cyc/b", Password: "gopass://cyc/a"})

	// Self cycle: self -> self.
	store.addSecret(&SecretView{Path: "cyc/self", Password: "gopass://cyc/self"})

	// Deep chain exceeding maxRefDepth (8).
	for i := range 10 {
		store.addSecret(&SecretView{
			Path:     fmt.Sprintf("deep/%d", i),
			Password: fmt.Sprintf("gopass://deep/%d", i+1),
		})
	}
	store.addSecret(&SecretView{Path: "deep/10", Password: "unreachable"})

	vc := NewVaultController(store)

	// Valid multi-hop chain.
	start, err := store.Get(ctx, "alias/one", "")
	require.NoError(t, err)
	resolved, chain, err := vc.ResolveRef(ctx, start)
	require.NoError(t, err)
	assert.Equal(t, "final-password", resolved.Password)
	assert.Equal(t, []string{"alias/two", "real/target"}, chain)

	// Indirect cycle rejected.
	cycStart, err := store.Get(ctx, "cyc/a", "")
	require.NoError(t, err)
	_, _, err = vc.ResolveRef(ctx, cycStart)
	require.ErrorIs(t, err, ErrRefCycle)

	// Self cycle rejected.
	selfStart, err := store.Get(ctx, "cyc/self", "")
	require.NoError(t, err)
	_, _, err = vc.ResolveRef(ctx, selfStart)
	require.ErrorIs(t, err, ErrRefCycle)

	// Depth limit enforced.
	deepStart, err := store.Get(ctx, "deep/0", "")
	require.NoError(t, err)
	_, _, err = vc.ResolveRef(ctx, deepStart)
	require.ErrorIs(t, err, ErrRefDepthExceeded)

	// Malformed / traversal / Bidi refs fail closed.
	for _, bad := range []string{
		"",
		"not-a-ref",
		"gopass://",
		"gopass:///leading/slash",
		"gopass://trailing/slash/",
		"gopass://a/../b",
		"gopass://a/./b",
		"gopass://a/\u202eb",
		"gopass://a/\x00b",
	} {
		target, ok := ParseRef(bad)
		assert.False(t, ok, "expected %q to be rejected", bad)
		assert.Empty(t, target)
	}
}

func TestSearchRankingMountFilterAndEdgeCases(t *testing.T) {
	t.Parallel()

	mounts := []MountInfo{
		{Alias: "", Path: "/root"},
		{Alias: "work", Path: "/work"},
		{Alias: "personal", Path: "/personal"},
	}

	paths := []string{
		"work/github.com/alice",
		"work/aws/github-actions",
		"personal/github",
		"github",
		"work/deep/nested/g-i-t-h-u-b",
		"work/evil/\u202esecret",
		"personal/café/login",
		"root-only",
	}

	t.Run("exact path beats exact leaf beats prefix beats fuzzy", func(t *testing.T) {
		t.Parallel()

		res := Search(paths, mounts, "github", "", 0)
		require.GreaterOrEqual(t, len(res), 5)
		assert.Equal(t, "github", res[0].Path)
		assert.Equal(t, "personal/github", res[1].Path)
		assert.Equal(t, "work/aws/github-actions", res[2].Path)
		assert.Equal(t, "work/github.com/alice", res[3].Path)
		assert.Equal(t, "work/deep/nested/g-i-t-h-u-b", res[4].Path)
	})

	t.Run("multi-token AND search", func(t *testing.T) {
		t.Parallel()

		res := Search(paths, mounts, "work ali", "", 0)
		require.Len(t, res, 1)
		assert.Equal(t, "work/github.com/alice", res[0].Path)
		assert.Equal(t, "work", res[0].Mount)
		assert.NotEmpty(t, res[0].MatchIndices)
	})

	t.Run("mount filter and root filter", func(t *testing.T) {
		t.Parallel()

		workOnly := Search(paths, mounts, "github", "work", 0)
		require.Len(t, workOnly, 3)
		for _, r := range workOnly {
			assert.Equal(t, "work", r.Mount)
		}

		rootOnly := Search(paths, mounts, "", RootMountFilter, 0)
		require.Len(t, rootOnly, 2)
		assert.Equal(t, "github", rootOnly[0].Path)
		assert.Equal(t, "root-only", rootOnly[1].Path)
	})

	t.Run("sanitizes Bidi in DisplayPath and respects limit", func(t *testing.T) {
		t.Parallel()

		res := Search(paths, mounts, "evil", "", 0)
		require.Len(t, res, 1)
		assert.Equal(t, "work/evil/secret", res[0].DisplayPath)
		assert.Equal(t, "work/evil/\u202esecret", res[0].Path)

		limited := Search(paths, mounts, "", "", 2)
		assert.Len(t, limited, 2)
	})

	t.Run("case-insensitive UTF-8 matching", func(t *testing.T) {
		t.Parallel()

		res := Search(paths, mounts, "CAFÉ", "", 0)
		require.Len(t, res, 1)
		assert.Equal(t, "personal/café/login", res[0].Path)
	})

	t.Run("no matches returns empty slice", func(t *testing.T) {
		t.Parallel()

		res := Search(paths, mounts, "zzzz-nonexistent", "", 0)
		assert.Empty(t, res)
	})
}

func TestAutoLockIdleTouchManualAndOSEvents(t *testing.T) {
	t.Parallel()

	store := newMockStore()
	lockedCh := make(chan LockReason, 4)

	var wiped atomic.Int32
	al := NewAutoLockController(store, 60*time.Millisecond, func(r LockReason) {
		lockedCh <- r
	})
	t.Cleanup(al.Stop)

	al.RegisterWipeHook(func() {
		wiped.Add(1)
	})

	// Activity touch extends the deadline past the initial 60ms.
	time.Sleep(35 * time.Millisecond)
	al.Touch()
	time.Sleep(35 * time.Millisecond)
	assert.False(t, al.IsLocked(), "Touch should have postponed idle lock")

	// Letting the idle timer expire triggers wipe + StoreClient.Lock + onLock.
	select {
	case reason := <-lockedCh:
		assert.Equal(t, LockReasonIdle, reason)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for idle auto-lock")
	}

	assert.True(t, al.IsLocked())
	assert.Equal(t, LockReasonIdle, al.LastLockReason())
	assert.Equal(t, int32(1), wiped.Load())
	assert.Equal(t, 1, store.getLockCount())

	// Repeated LockNow while already locked is idempotent.
	require.NoError(t, al.LockNow(LockReasonManual))
	assert.Equal(t, 1, store.getLockCount())

	// Unlock and trigger OS screen-lock event.
	al.SetIdleTimeout(0) // disable idle for deterministic OS lock test
	al.Unlock()
	assert.False(t, al.IsLocked())

	require.NoError(t, al.HandleOSEvent(LockReasonOSScreenLock))
	assert.True(t, al.IsLocked())
	assert.Equal(t, LockReasonOSScreenLock, al.LastLockReason())
	assert.Equal(t, int32(2), wiped.Load())
	assert.Equal(t, 2, store.getLockCount())

	select {
	case reason := <-lockedCh:
		assert.Equal(t, LockReasonOSScreenLock, reason)
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected OS screen-lock notification")
	}

	// SetIdleMinutes(0) disables timeout cleanly.
	al.SetIdleMinutes(0)
	assert.Equal(t, time.Duration(0), al.IdleTimeout())
	al.SetIdleMinutes(5)
	assert.Equal(t, 5*time.Minute, al.IdleTimeout())
}

func TestClipboardCopyCountdownPredecessorCancelAndClearOnLock(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	writer := newMockClipboardWriter()

	var (
		mu     sync.Mutex
		states []ClipboardState
	)
	cc := NewClipboardController(writer, 100*time.Millisecond, func(st ClipboardState) {
		mu.Lock()
		states = append(states, st)
		mu.Unlock()
	})
	t.Cleanup(cc.Stop)

	// Nil writer fails closed.
	nilCC := NewClipboardController(nil, time.Second, nil)
	require.Error(t, nilCC.Copy(ctx, "a", "password", []byte("pw"), time.Second))

	// Copy secret A with a short timeout, then quickly overwrite with secret B
	// using a longer timeout; A's timer MUST be cancelled and NOT clear B.
	require.NoError(t, cc.Copy(ctx, "work/\u202esecret-a", "password", []byte("pw-a"), 45*time.Millisecond))
	stA := cc.State()
	assert.True(t, stA.Active)
	assert.Equal(t, "work/secret-a", stA.SecretName)
	assert.Positive(t, stA.Remaining(stA.CopiedAt))

	require.NoError(t, cc.Copy(ctx, "work/secret-b", "totp", []byte("123456"), 140*time.Millisecond))

	// Wait past A's original 45ms timeout; B must still be active and uncleared.
	time.Sleep(75 * time.Millisecond)
	stB := cc.State()
	assert.True(t, stB.Active, "predecessor timer must not clear newer copy")
	assert.Equal(t, "work/secret-b", stB.SecretName)
	_, clearsMid, lastVal := writer.snapshot()
	assert.Empty(t, clearsMid)
	assert.Equal(t, "123456", lastVal)

	// Wait for B's timer to expire.
	select {
	case clearedName := <-writer.clearedCh:
		assert.Equal(t, "work/secret-b", clearedName)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for clipboard auto-clear")
	}

	assert.False(t, cc.State().Active)

	// ClearOnLock respects toggle.
	require.NoError(t, cc.Copy(ctx, "work/secret-c", "password", []byte("pw-c"), time.Second))
	cc.SetClearOnLock(false)
	require.NoError(t, cc.ClearOnLock(ctx))
	assert.True(t, cc.State().Active)

	cc.SetClearOnLock(true)
	require.NoError(t, cc.ClearOnLock(ctx))
	assert.False(t, cc.State().Active)

	_, clearsFinal, _ := writer.snapshot()
	require.Len(t, clearsFinal, 2)
	assert.Equal(t, "work/secret-c", clearsFinal[1].name)

	mu.Lock()
	assert.NotEmpty(t, states)
	mu.Unlock()
}

func TestSyncControllerStateMachineConflictsAndTOFU(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newMockStore()
	store.setMounts(
		MountInfo{Alias: "", Path: "/root"},
		MountInfo{Alias: "ro", Path: "/ro", ReadOnly: true},
		MountInfo{Alias: "work", Path: "/work"},
	)
	store.setPolicy("ro", EffectivePolicy{ReadOnly: true})
	store.setPolicy("work", EffectivePolicy{ReadOnly: false})

	var (
		mu          sync.Mutex
		transitions []SyncStatus
		pinEvents   [][]RecipientPinStatus
	)

	sc := NewSyncController(store, func(st SyncState) {
		mu.Lock()
		transitions = append(transitions, st.Status)
		mu.Unlock()
	})
	sc.SetOnPinMismatch(func(_ string, statuses []RecipientPinStatus) {
		mu.Lock()
		pinEvents = append(pinEvents, statuses)
		mu.Unlock()
	})

	// 1. Clean sync -> Idle -> Syncing -> Idle.
	require.NoError(t, sc.SyncAll(ctx))
	assert.Equal(t, SyncIdle, sc.State().Status)
	assert.False(t, sc.State().LastSyncAt.IsZero())

	// 2. Sync producing conflicts -> ConflictsPending -> ResolveConflict -> Idle.
	store.mu.Lock()
	store.conflicts = []ConflictInfo{
		{BasePath: "work/db", ConflictPath: "work/db.conflict-abc123", Mount: "work", ShortSHA: "abc123"},
		{BasePath: "ro/secret", ConflictPath: "ro/secret.conflict-def456", Mount: "ro", ShortSHA: "def456"},
	}
	store.mu.Unlock()

	require.NoError(t, sc.SyncAll(ctx))
	assert.Equal(t, SyncConflictsPending, sc.State().Status)
	assert.Len(t, sc.State().Conflicts, 2)

	// Read-only mount conflict resolution must fail closed with ErrReadOnly.
	require.ErrorIs(t, sc.ResolveConflict(ctx, "ro/secret", "ro/secret.conflict-def456", "keep-local"), ErrReadOnly)

	// Writable mount conflict resolves cleanly.
	require.NoError(t, sc.ResolveConflict(ctx, "work/db", "work/db.conflict-abc123", "keep-local"))
	assert.Equal(t, SyncConflictsPending, sc.State().Status)
	assert.Len(t, sc.State().Conflicts, 1)

	// Clearing remaining conflict transitions back to Idle.
	store.mu.Lock()
	store.conflicts = nil
	store.mu.Unlock()
	_, err := sc.RefreshConflicts(ctx)
	require.NoError(t, err)
	assert.Equal(t, SyncIdle, sc.State().Status)

	// 3. Recipient TOFU pin mismatch routes structured status to callback & state.
	expectedPin := RecipientPinStatus{
		Mount:       "work",
		RelPath:     ".age-recipients",
		Backend:     "age",
		ExpectedPin: "sha256:old",
		ActualPin:   "sha256:new",
		Added:       []string{"age1attacker"},
		NeedsAck:    true,
	}
	store.mu.Lock()
	store.pinStatus["work"] = []RecipientPinStatus{expectedPin}
	store.syncMountErr["work"] = &RecipientPinMismatchError{
		Mount:    "work",
		Statuses: []RecipientPinStatus{expectedPin},
	}
	store.mu.Unlock()

	err = sc.SyncMount(ctx, "work")
	require.ErrorIs(t, err, ErrRecipientPinMismatch)
	st := sc.State()
	assert.Equal(t, SyncError, st.Status)
	assert.Equal(t, "work", st.PinMismatchMount)
	require.Len(t, st.PendingPinMismatch, 1)
	assert.Equal(t, "sha256:new", st.PendingPinMismatch[0].ActualPin)

	mu.Lock()
	require.Len(t, pinEvents, 1)
	assert.Equal(t, []string{"age1attacker"}, pinEvents[0][0].Added)
	mu.Unlock()

	// Empty AckRecipients fails closed.
	require.ErrorIs(t, sc.AckRecipients(ctx, "work", nil), ErrDeclined)

	// Explicit AckRecipients clears pin mismatch error state.
	require.NoError(t, sc.AckRecipients(ctx, "work", st.PendingPinMismatch))
	assert.Equal(t, SyncIdle, sc.State().Status)
	assert.Empty(t, sc.State().PendingPinMismatch)

	// 4. Raw ErrRecipientPinMismatch sentinel falls back to store.RecipientPinStatuses.
	store.mu.Lock()
	store.pinStatus["work"] = []RecipientPinStatus{expectedPin}
	store.syncMountErr["work"] = fmt.Errorf("push blocked: %w", ErrRecipientPinMismatch)
	store.mu.Unlock()

	err = sc.SyncMount(ctx, "work")
	require.ErrorIs(t, err, ErrRecipientPinMismatch)
	require.Len(t, sc.State().PendingPinMismatch, 1)

	// 5. Generic error sanitizes Bidi/ANSI sequences.
	store.mu.Lock()
	store.syncMountErr["work"] = nil
	store.syncErr = errors.New("remote failed: \x1b[31m\u202eboom")
	store.mu.Unlock()

	err = sc.SyncAll(ctx)
	require.Error(t, err)
	assert.Equal(t, SyncError, sc.State().Status)
	assert.NotContains(t, sc.State().LastError, "\x1b")
	assert.NotContains(t, sc.State().LastError, "\u202e")

	// 6. ClearSensitiveState wipes cached errors/conflicts/pins on lock.
	sc.ClearSensitiveState()
	assert.Equal(t, SyncIdle, sc.State().Status)
	assert.Empty(t, sc.State().LastError)
	assert.Empty(t, sc.State().PendingPinMismatch)

	// 7. Concurrent sync rejects overlapping call with ErrSyncInProgress.
	store.mu.Lock()
	store.syncErr = nil
	store.syncDelay = 60 * time.Millisecond
	store.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		done <- sc.SyncAll(ctx)
	}()

	require.Eventually(t, func() bool {
		return sc.State().Status == SyncSyncing
	}, 200*time.Millisecond, 5*time.Millisecond)

	require.ErrorIs(t, sc.SyncAll(ctx), ErrSyncInProgress)
	require.NoError(t, <-done)

	mu.Lock()
	assert.Contains(t, transitions, SyncSyncing)
	assert.Contains(t, transitions, SyncConflictsPending)
	assert.Contains(t, transitions, SyncError)
	mu.Unlock()
}

func TestControllersConcurrentRaceSafety(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newMockStore()
	store.setMounts(MountInfo{Alias: "", Path: "/root"}, MountInfo{Alias: "work", Path: "/work"})
	for i := range 5 {
		p := fmt.Sprintf("work/secret-%d", i)
		store.addSecret(&SecretView{
			Path:     p,
			Mount:    "work",
			Password: fmt.Sprintf("pw-%d", i),
			Raw:      []byte(fmt.Sprintf("pw-%d", i)),
			Keys:     []KVEntry{{Key: "api_token", Values: []string{"tok"}}},
		})
	}

	vc := NewVaultController(store)
	require.NoError(t, vc.Refresh(ctx))

	writer := newMockClipboardWriter()
	cc := NewClipboardController(writer, 25*time.Millisecond, nil)
	t.Cleanup(cc.Stop)

	sc := NewSyncController(store, nil)

	al := NewAutoLockController(store, 40*time.Millisecond, func(_ LockReason) {
		vc.SetLocked(true)
	})
	t.Cleanup(al.Stop)
	al.RegisterWipeHook(vc.WipeBuffers)
	al.RegisterWipeHook(sc.ClearSensitiveState)
	al.RegisterWipeHook(func() {
		_ = cc.ClearOnLock(context.Background())
	})

	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			for i := range 20 {
				path := fmt.Sprintf("work/secret-%d", (id+i)%5)
				al.Touch()
				_, _, _ = vc.Select(ctx, path, "")
				vc.TogglePasswordReveal()
				_ = vc.IsPasswordMasked()
				_ = vc.IsKeyMasked("api_token")
				_ = vc.Tree("")
				_ = Search(vc.Paths(), vc.Mounts(), "sec", "", 5)
				_ = cc.Copy(ctx, path, "password", []byte("pw"), 20*time.Millisecond)

				if i%5 == 0 {
					_ = al.LockNow(LockReasonManual)
					vc.SetLocked(false)
					al.Unlock()
				}

				if i%7 == 0 {
					_ = sc.SyncAll(ctx)
				}
			}
		}(g)
	}

	wg.Wait()
}

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// ErrSyncInProgress is returned when a sync is requested while another sync
// operation is already running.
var ErrSyncInProgress = errors.New("sync already in progress")

// SyncStatus represents the current state of the SyncController state machine.
type SyncStatus string

const (
	// SyncIdle indicates no sync is running and no conflicts are pending.
	SyncIdle SyncStatus = "idle"

	// SyncSyncing indicates a sync operation is actively running.
	SyncSyncing SyncStatus = "syncing"

	// SyncError indicates the most recent sync failed (including TOFU pin mismatch).
	SyncError SyncStatus = "error"

	// SyncConflictsPending indicates one or more unresolved Git conflicts exist.
	SyncConflictsPending SyncStatus = "conflicts_pending"
)

// SyncState is an immutable-by-convention snapshot of SyncController state.
type SyncState struct {
	Status             SyncStatus
	ActiveMount        string
	LastSyncAt         time.Time
	LastError          string
	Conflicts          []ConflictInfo
	PinMismatchMount   string
	PendingPinMismatch []RecipientPinStatus
}

// Clone returns a deep copy of SyncState.
func (s SyncState) Clone() SyncState {
	out := s
	if s.Conflicts != nil {
		out.Conflicts = slices.Clone(s.Conflicts)
	}

	if s.PendingPinMismatch != nil {
		out.PendingPinMismatch = make([]RecipientPinStatus, len(s.PendingPinMismatch))
		for i, st := range s.PendingPinMismatch {
			out.PendingPinMismatch[i] = st.Clone()
		}
	}

	return out
}

// SyncController manages the sync state machine (Idle / Syncing / Error /
// ConflictsPending), conflict list refresh and resolution, and recipient TOFU
// pin-mismatch routing.
type SyncController struct {
	store StoreClient

	mu            sync.Mutex
	state         SyncState
	onStateChange func(SyncState)
	onPinMismatch func(mount string, statuses []RecipientPinStatus)
	now           func() time.Time
}

// NewSyncController constructs a SyncController in the SyncIdle state.
func NewSyncController(store StoreClient, onStateChange func(SyncState)) *SyncController {
	return &SyncController{
		store: store,
		state: SyncState{
			Status: SyncIdle,
		},
		onStateChange: onStateChange,
		now:           time.Now,
	}
}

// SetOnPinMismatch registers a callback triggered whenever Sync encounters
// ErrRecipientPinMismatch so the UI can present the fail-closed TOFU modal.
func (s *SyncController) SetOnPinMismatch(fn func(mount string, statuses []RecipientPinStatus)) {
	s.mu.Lock()
	s.onPinMismatch = fn
	s.mu.Unlock()
}

// State returns a defensive copy of the current sync state.
func (s *SyncController) State() SyncState {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.state.Clone()
}

// SyncAll synchronizes the root store and all mounts.
func (s *SyncController) SyncAll(ctx context.Context) error {
	return s.runSync(ctx, "")
}

// SyncMount synchronizes a single mount (or root store when mount == "").
func (s *SyncController) SyncMount(ctx context.Context, mount string) error {
	return s.runSync(ctx, mount)
}

func (s *SyncController) runSync(ctx context.Context, mount string) error {
	if s.store == nil {
		return errors.New("store client not configured")
	}

	s.mu.Lock()
	if s.state.Status == SyncSyncing {
		s.mu.Unlock()

		return ErrSyncInProgress
	}

	s.state.Status = SyncSyncing
	s.state.ActiveMount = sanitize.Untrusted(mount)
	s.state.LastError = ""
	s.state.PinMismatchMount = ""
	s.state.PendingPinMismatch = nil
	snap := s.state.Clone()
	cb := s.onStateChange
	s.mu.Unlock()

	notifySync(cb, snap)

	var syncErr error
	if mount == "" {
		syncErr = s.store.Sync(ctx)
	} else {
		syncErr = s.store.SyncMount(ctx, mount)
	}

	if syncErr != nil {
		return s.handleSyncError(ctx, mount, syncErr)
	}

	conflicts, err := s.store.ListConflicts(ctx)
	if err != nil {
		return s.finishWithError(fmt.Errorf("list conflicts after sync: %w", err))
	}

	s.mu.Lock()
	s.state.ActiveMount = ""
	s.state.LastSyncAt = s.now()
	s.state.LastError = ""
	s.state.Conflicts = slices.Clone(conflicts)

	if len(conflicts) > 0 {
		s.state.Status = SyncConflictsPending
	} else {
		s.state.Status = SyncIdle
	}

	snap = s.state.Clone()
	cb = s.onStateChange
	s.mu.Unlock()

	notifySync(cb, snap)

	return nil
}

func (s *SyncController) handleSyncError(ctx context.Context, mount string, syncErr error) error {
	if errors.Is(syncErr, ErrRecipientPinMismatch) {
		pinMount, statuses := s.resolvePinMismatchDetails(ctx, mount, syncErr)

		s.mu.Lock()
		s.state.Status = SyncError
		s.state.ActiveMount = ""
		s.state.LastError = sanitize.Untrusted(syncErr.Error())
		s.state.PinMismatchMount = sanitize.Untrusted(pinMount)
		s.state.PendingPinMismatch = clonePinStatuses(statuses)
		snap := s.state.Clone()
		cb := s.onStateChange
		pinCB := s.onPinMismatch
		s.mu.Unlock()

		notifySync(cb, snap)

		if pinCB != nil {
			pinCB(pinMount, clonePinStatuses(statuses))
		}

		return syncErr
	}

	return s.finishWithError(syncErr)
}

func (s *SyncController) resolvePinMismatchDetails(
	ctx context.Context,
	mount string,
	syncErr error,
) (string, []RecipientPinStatus) {
	var pinErr *RecipientPinMismatchError
	if errors.As(syncErr, &pinErr) {
		targetMount := pinErr.Mount
		if targetMount == "" {
			targetMount = mount
		}

		if len(pinErr.Statuses) > 0 {
			return targetMount, clonePinStatuses(pinErr.Statuses)
		}

		mount = targetMount
	}

	statuses, err := s.store.RecipientPinStatuses(ctx, mount)
	if err != nil {
		return mount, nil
	}

	mismatched := make([]RecipientPinStatus, 0, len(statuses))
	for _, st := range statuses {
		if st.NeedsAck {
			mismatched = append(mismatched, st.Clone())
		}
	}

	return mount, mismatched
}

func (s *SyncController) finishWithError(err error) error {
	s.mu.Lock()
	s.state.Status = SyncError
	s.state.ActiveMount = ""
	s.state.LastError = sanitize.Untrusted(err.Error())
	snap := s.state.Clone()
	cb := s.onStateChange
	s.mu.Unlock()

	notifySync(cb, snap)

	return err
}

// RefreshConflicts reloads unresolved Git conflict entries from StoreClient
// and updates the state machine between SyncConflictsPending and SyncIdle
// when not actively syncing.
func (s *SyncController) RefreshConflicts(ctx context.Context) ([]ConflictInfo, error) {
	if s.store == nil {
		return nil, errors.New("store client not configured")
	}

	conflicts, err := s.store.ListConflicts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list conflicts: %w", err)
	}

	s.mu.Lock()
	s.state.Conflicts = slices.Clone(conflicts)

	if s.state.Status != SyncSyncing && s.state.Status != SyncError {
		if len(conflicts) > 0 {
			s.state.Status = SyncConflictsPending
		} else {
			s.state.Status = SyncIdle
		}
	}

	snap := s.state.Clone()
	cb := s.onStateChange
	s.mu.Unlock()

	notifySync(cb, snap)

	return slices.Clone(conflicts), nil
}

// ResolveConflict resolves a Git merge conflict after enforcing core.readonly,
// then refreshes the pending conflict list.
func (s *SyncController) ResolveConflict(ctx context.Context, basePath, conflictPath, choice string) error {
	if s.store == nil {
		return errors.New("store client not configured")
	}

	policy, err := s.store.EffectivePolicy(ctx, basePath)
	if err != nil {
		return fmt.Errorf("effective policy: %w", err)
	}

	if policy.ReadOnly {
		return fmt.Errorf("%w: %s", ErrReadOnly, sanitize.Untrusted(basePath))
	}

	if err := s.store.ResolveConflict(ctx, basePath, conflictPath, choice); err != nil {
		return fmt.Errorf("resolve conflict: %w", err)
	}

	_, err = s.RefreshConflicts(ctx)

	return err
}

// AckRecipients submits explicit TOCTOU-safe recipient pin acknowledgement for
// the reviewed RecipientPinStatus slice. Empty expected slices fail closed.
func (s *SyncController) AckRecipients(ctx context.Context, mount string, expected []RecipientPinStatus) error {
	if s.store == nil {
		return errors.New("store client not configured")
	}

	if len(expected) == 0 {
		return ErrDeclined
	}

	if err := s.store.AckRecipients(ctx, mount, clonePinStatuses(expected)); err != nil {
		return fmt.Errorf("ack recipients: %w", err)
	}

	s.mu.Lock()
	s.state.PinMismatchMount = ""
	s.state.PendingPinMismatch = nil
	if s.state.Status == SyncError {
		s.state.LastError = ""
		if len(s.state.Conflicts) > 0 {
			s.state.Status = SyncConflictsPending
		} else {
			s.state.Status = SyncIdle
		}
	}

	snap := s.state.Clone()
	cb := s.onStateChange
	s.mu.Unlock()

	notifySync(cb, snap)

	return nil
}

// ClearSensitiveState wipes cached conflict paths, recipient pin details, and
// error messages on vault lock.
func (s *SyncController) ClearSensitiveState() {
	s.mu.Lock()
	s.state.Conflicts = nil
	s.state.PinMismatchMount = ""
	s.state.PendingPinMismatch = nil
	s.state.LastError = ""
	if s.state.Status != SyncSyncing {
		s.state.Status = SyncIdle
	}

	snap := s.state.Clone()
	cb := s.onStateChange
	s.mu.Unlock()

	notifySync(cb, snap)
}

func clonePinStatuses(in []RecipientPinStatus) []RecipientPinStatus {
	if in == nil {
		return nil
	}

	out := make([]RecipientPinStatus, len(in))
	for i, st := range in {
		out[i] = st.Clone()
	}

	return out
}

func notifySync(cb func(SyncState), snap SyncState) {
	if cb != nil {
		cb(snap)
	}
}

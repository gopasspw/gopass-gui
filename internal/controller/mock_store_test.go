package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

type mockStore struct {
	mu sync.RWMutex

	mounts     []MountInfo
	secrets    map[string]*SecretView
	policies   map[string]EffectivePolicy // Keyed by mount alias or exact path.
	defaultPol EffectivePolicy
	revisions  map[string][]RevisionInfo
	otps       map[string]*OTPCode
	conflicts  []ConflictInfo
	recipients map[string][]RecipientInfo
	pinStatus  map[string][]RecipientPinStatus
	passkeys   []PasskeyInfo
	findings   []AuditFinding

	lockCount      int
	syncCount      int
	ackCount       int
	resolvedCalls  int
	lockErr        error
	syncErr        error
	syncMountErr   map[string]error
	syncDelay      time.Duration
	ackErr         error
	listConflictsE error
}

func newMockStore() *mockStore {
	return &mockStore{
		secrets:      make(map[string]*SecretView),
		policies:     make(map[string]EffectivePolicy),
		revisions:    make(map[string][]RevisionInfo),
		otps:         make(map[string]*OTPCode),
		recipients:   make(map[string][]RecipientInfo),
		pinStatus:    make(map[string][]RecipientPinStatus),
		syncMountErr: make(map[string]error),
		defaultPol: EffectivePolicy{
			SafeContent:    true,
			ClipTimeoutSec: 45,
			AutoLockMin:    10,
		},
	}
}

func (m *mockStore) addSecret(sec *SecretView) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.secrets[sec.Path] = sec.Clone()
}

func (m *mockStore) setPolicy(key string, pol EffectivePolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.policies[key] = pol.Clone()
}

func (m *mockStore) setMounts(mounts ...MountInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mounts = slices.Clone(mounts)
}

func (m *mockStore) getLockCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.lockCount
}

func (m *mockStore) EffectivePolicy(_ context.Context, pathOrMount string) (EffectivePolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if pol, ok := m.policies[pathOrMount]; ok {
		return pol.Clone(), nil
	}

	mount := ResolveMountForPath(pathOrMount, m.mounts)
	if pol, ok := m.policies[mount]; ok {
		return pol.Clone(), nil
	}

	return m.defaultPol.Clone(), nil
}

func (m *mockStore) Lock() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lockCount++

	return m.lockErr
}

func (m *mockStore) Close(_ context.Context) error {
	return nil
}

func (m *mockStore) Mounts(_ context.Context) ([]MountInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.mounts), nil
}

func (m *mockStore) List(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	paths := make([]string, 0, len(m.secrets))
	for p := range m.secrets {
		paths = append(paths, p)
	}

	slices.Sort(paths)

	return paths, nil
}

func (m *mockStore) Exists(_ context.Context, name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	_, ok := m.secrets[name]

	return ok
}

func (m *mockStore) Get(_ context.Context, name, _ string) (*SecretView, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sec, ok := m.secrets[name]
	if !ok {
		return nil, fmt.Errorf("secret not found: %s", name)
	}

	return sec.Clone(), nil
}

func (m *mockStore) RawGet(_ context.Context, name string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sec, ok := m.secrets[name]
	if !ok {
		return nil, fmt.Errorf("secret not found: %s", name)
	}

	return slices.Clone(sec.Raw), nil
}

func (m *mockStore) ListRevisions(_ context.Context, name string) ([]RevisionInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.revisions[name]), nil
}

func (m *mockStore) OTPCode(_ context.Context, name string) (*OTPCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	code, ok := m.otps[name]
	if !ok {
		return nil, errors.New("no OTP configured")
	}

	cp := *code

	return &cp, nil
}

func (m *mockStore) Set(_ context.Context, name string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.secrets[name] = &SecretView{
		Path:     name,
		Mount:    ResolveMountForPath(name, m.mounts),
		Password: string(raw),
		Raw:      slices.Clone(raw),
	}

	return nil
}

func (m *mockStore) Remove(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.secrets, name)

	return nil
}

func (m *mockStore) Rename(_ context.Context, src, dst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sec, ok := m.secrets[src]
	if !ok {
		return fmt.Errorf("secret not found: %s", src)
	}

	cp := sec.Clone()
	cp.Path = dst
	cp.Mount = ResolveMountForPath(dst, m.mounts)
	m.secrets[dst] = cp
	delete(m.secrets, src)

	return nil
}

func (m *mockStore) Copy(_ context.Context, src, dst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sec, ok := m.secrets[src]
	if !ok {
		return fmt.Errorf("secret not found: %s", src)
	}

	cp := sec.Clone()
	cp.Path = dst
	cp.Mount = ResolveMountForPath(dst, m.mounts)
	m.secrets[dst] = cp

	return nil
}

func (m *mockStore) GeneratePassword(_ context.Context, opts GeneratePasswordOpts) (string, error) {
	if opts.Length <= 0 {
		return "generated-default", nil
	}

	return "generated-custom", nil
}

func (m *mockStore) Sync(ctx context.Context) error {
	m.mu.RLock()
	delay := m.syncDelay
	syncErr := m.syncErr
	m.mu.RUnlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	m.mu.Lock()
	m.syncCount++
	m.mu.Unlock()

	return syncErr
}

func (m *mockStore) SyncMount(ctx context.Context, mount string) error {
	m.mu.RLock()
	delay := m.syncDelay
	syncErr := m.syncMountErr[mount]
	if syncErr == nil {
		syncErr = m.syncErr
	}
	m.mu.RUnlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	m.mu.Lock()
	m.syncCount++
	m.mu.Unlock()

	return syncErr
}

func (m *mockStore) ListConflicts(_ context.Context) ([]ConflictInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.listConflictsE != nil {
		return nil, m.listConflictsE
	}

	return slices.Clone(m.conflicts), nil
}

func (m *mockStore) ResolveConflict(_ context.Context, basePath, conflictPath, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.resolvedCalls++
	m.conflicts = slices.DeleteFunc(m.conflicts, func(c ConflictInfo) bool {
		return c.BasePath == basePath && c.ConflictPath == conflictPath
	})

	return nil
}

func (m *mockStore) Recipients(_ context.Context, mount string) ([]RecipientInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.recipients[mount]), nil
}

func (m *mockStore) AddRecipient(_ context.Context, mount, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.recipients[mount] = append(m.recipients[mount], RecipientInfo{ID: id, Status: "valid"})

	return nil
}

func (m *mockStore) RemoveRecipient(_ context.Context, mount, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.recipients[mount] = slices.DeleteFunc(m.recipients[mount], func(r RecipientInfo) bool {
		return r.ID == id
	})

	return nil
}

func (m *mockStore) RecipientPinStatuses(_ context.Context, mount string) ([]RecipientPinStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return clonePinStatuses(m.pinStatus[mount]), nil
}

func (m *mockStore) AckRecipients(_ context.Context, mount string, _ []RecipientPinStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.ackErr != nil {
		return m.ackErr
	}

	m.ackCount++
	delete(m.pinStatus, mount)

	return nil
}

func (m *mockStore) AddMount(_ context.Context, alias, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mounts = append(m.mounts, MountInfo{Alias: alias, Path: path})

	return nil
}

func (m *mockStore) RemoveMount(_ context.Context, alias string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mounts = slices.DeleteFunc(m.mounts, func(mi MountInfo) bool {
		return mi.Alias == alias
	})

	return nil
}

func (m *mockStore) CloneMount(_ context.Context, _, alias string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mounts = append(m.mounts, MountInfo{Alias: alias})

	return nil
}

func (m *mockStore) ListPasskeys(_ context.Context) ([]PasskeyInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.passkeys), nil
}

func (m *mockStore) Audit(_ context.Context, _ bool) ([]AuditFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.findings), nil
}

type mockClipboardWriter struct {
	mu        sync.Mutex
	copies    []clipCopyCall
	clears    []clipClearCall
	copyErr   error
	clearErr  error
	copyDelay time.Duration
	lastValue string
	clearedCh chan string
}

type clipCopyCall struct {
	name    string
	content string
	timeout time.Duration
}

type clipClearCall struct {
	name  string
	force bool
}

func newMockClipboardWriter() *mockClipboardWriter {
	return &mockClipboardWriter{
		clearedCh: make(chan string, 32),
	}
}

func (w *mockClipboardWriter) CopyTo(ctx context.Context, name string, content []byte, timeout time.Duration) error {
	w.mu.Lock()
	delay := w.copyDelay
	err := w.copyErr
	w.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if err != nil {
		return err
	}

	w.mu.Lock()
	w.copies = append(w.copies, clipCopyCall{
		name:    name,
		content: string(content),
		timeout: timeout,
	})
	w.lastValue = string(content)
	w.mu.Unlock()

	return nil
}

func (w *mockClipboardWriter) Clear(_ context.Context, name string, force bool) error {
	w.mu.Lock()
	err := w.clearErr
	w.clears = append(w.clears, clipClearCall{name: name, force: force})
	w.lastValue = ""
	w.mu.Unlock()

	select {
	case w.clearedCh <- name:
	default:
	}

	return err
}

func (w *mockClipboardWriter) snapshot() ([]clipCopyCall, []clipClearCall, string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	return slices.Clone(w.copies), slices.Clone(w.clears), w.lastValue
}

var (
	_ StoreClient     = (*mockStore)(nil)
	_ ClipboardWriter = (*mockClipboardWriter)(nil)
)

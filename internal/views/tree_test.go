package views

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gopasspw/gopass-gui/internal/controller"
)

// viewMockStore is a thread-safe in-memory StoreClient for headless Fyne view tests.
type viewMockStore struct {
	mu            sync.RWMutex
	mounts        []controller.MountInfo
	secrets       map[string]*controller.SecretView
	revisions     map[string][]controller.RevisionInfo
	revViews      map[string]*controller.SecretView // key: path + "@" + rev
	policies      map[string]controller.EffectivePolicy
	otpCodes      map[string]*controller.OTPCode
	conflicts     []controller.ConflictInfo
	resolveCalls  int
	lastChoice    string
	setErr        error
	syncErr       error
	pinStatuses   []controller.RecipientPinStatus
	ackCalls      int
	lastAckMount  string
	lastAckStatus []controller.RecipientPinStatus
	lockCalls     int
	syncCalls     int
	setCalls      int
	removeCalls   int
	renameCalls   int
	lastGenOpts   controller.GeneratePasswordOpts
	genCalls      int
	genFn         func(opts controller.GeneratePasswordOpts) (string, error)

	recipients        map[string][]controller.RecipientInfo
	pinStatusesByMnt  map[string][]controller.RecipientPinStatus
	addRecipientCalls int
	rmRecipientCalls  int
	addedRecipients   []string
	removedRecipients []string
	addMountCalls     int
	rmMountCalls      int
	cloneMountCalls   int
	lastCloneURL      string
	lastCloneAlias    string
	lastAddMountOpts  controller.AddMountOptions
	mountStoresDir    string
	mountEnv          *controller.SetupEnvironment
	mountIdentities   map[string][]controller.SetupIdentity
	listIdentityCalls map[string]int
	addMountErr       error
	passkeys          []controller.PasskeyInfo
	auditFindings     []controller.AuditFinding
	auditCalls        int
	auditHIBPCalls    int
	auditFn           func(ctx context.Context, checkHIBP bool) ([]controller.AuditFinding, error)
}

func newViewMockStore() *viewMockStore {
	return &viewMockStore{
		mounts: []controller.MountInfo{
			{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		},
		secrets:           make(map[string]*controller.SecretView),
		revisions:         make(map[string][]controller.RevisionInfo),
		revViews:          make(map[string]*controller.SecretView),
		policies:          make(map[string]controller.EffectivePolicy),
		otpCodes:          make(map[string]*controller.OTPCode),
		recipients:        make(map[string][]controller.RecipientInfo),
		pinStatusesByMnt:  make(map[string][]controller.RecipientPinStatus),
		mountStoresDir:    "/home/user/.local/share/gopass/stores",
		mountIdentities:   map[string][]controller.SetupIdentity{"age": {{ID: "age1alice", Formatted: "age1alice (default)"}}},
		listIdentityCalls: make(map[string]int),
	}
}

func (m *viewMockStore) EffectivePolicy(_ context.Context, pathOrMount string) (controller.EffectivePolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if pol, ok := m.policies[pathOrMount]; ok {
		return pol.Clone(), nil
	}

	mount := controller.ResolveMountForPath(pathOrMount, m.mounts)
	if pol, ok := m.policies[mount]; ok {
		return pol.Clone(), nil
	}

	if pathOrMount == controller.RootMountFilter {
		if pol, ok := m.policies[""]; ok {
			return pol.Clone(), nil
		}
	}

	return controller.EffectivePolicy{ClipTimeoutSec: 30, AutoLockMin: 10}, nil
}

func (m *viewMockStore) Lock() error {
	m.mu.Lock()
	m.lockCalls++
	m.mu.Unlock()

	return nil
}

func (m *viewMockStore) LockCalls() int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.lockCalls
}

func (m *viewMockStore) Close(_ context.Context) error { return nil }

func (m *viewMockStore) Mounts(_ context.Context) ([]controller.MountInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.mounts), nil
}

func (m *viewMockStore) List(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]string, 0, len(m.secrets))
	for k := range m.secrets {
		out = append(out, k)
	}

	slices.Sort(out)

	return out, nil
}

func (m *viewMockStore) Exists(_ context.Context, name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	_, ok := m.secrets[name]

	return ok
}

func (m *viewMockStore) Get(_ context.Context, name, revision string) (*controller.SecretView, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if revision != "" && revision != "latest" {
		if rv, ok := m.revViews[name+"@"+revision]; ok {
			return rv.Clone(), nil
		}
	}

	sec, ok := m.secrets[name]
	if !ok {
		return nil, context.DeadlineExceeded
	}

	return sec.Clone(), nil
}

func (m *viewMockStore) RawGet(_ context.Context, name string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sec, ok := m.secrets[name]
	if !ok {
		return nil, context.DeadlineExceeded
	}

	return slices.Clone(sec.Raw), nil
}

func (m *viewMockStore) ListRevisions(_ context.Context, name string) ([]controller.RevisionInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.revisions[name]), nil
}

func (m *viewMockStore) OTPCode(_ context.Context, name string) (*controller.OTPCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	code, ok := m.otpCodes[name]
	if !ok {
		return nil, context.DeadlineExceeded
	}

	cp := *code

	return &cp, nil
}

func (m *viewMockStore) policyLocked(pathOrMount string) controller.EffectivePolicy {
	if pol, ok := m.policies[pathOrMount]; ok {
		return pol.Clone()
	}

	mount := controller.ResolveMountForPath(pathOrMount, m.mounts)
	if pol, ok := m.policies[mount]; ok {
		return pol.Clone()
	}

	if pathOrMount == controller.RootMountFilter {
		if pol, ok := m.policies[""]; ok {
			return pol.Clone()
		}
	}

	return controller.EffectivePolicy{ClipTimeoutSec: 30, AutoLockMin: 10}
}

func (m *viewMockStore) Set(_ context.Context, name string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.setErr != nil {
		return m.setErr
	}

	if m.policyLocked(name).ReadOnly {
		return controller.ErrReadOnly
	}

	parsed, err := ParseRawSecret(raw)
	if err != nil {
		return err
	}

	m.setCalls++
	m.secrets[name] = &controller.SecretView{
		Path:     name,
		Mount:    controller.ResolveMountForPath(name, m.mounts),
		Password: parsed.Password,
		Keys:     parsed.Keys,
		Body:     parsed.Notes,
		Raw:      slices.Clone(raw),
	}

	return nil
}

func (m *viewMockStore) Remove(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.policyLocked(name).ReadOnly {
		return controller.ErrReadOnly
	}

	m.removeCalls++
	delete(m.secrets, name)

	return nil
}

func (m *viewMockStore) Rename(_ context.Context, src, dst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.policyLocked(src).ReadOnly || m.policyLocked(dst).ReadOnly {
		return controller.ErrReadOnly
	}

	sec, ok := m.secrets[src]
	if !ok {
		return context.DeadlineExceeded
	}

	m.renameCalls++
	cp := sec.Clone()
	cp.Path = dst
	cp.Mount = controller.ResolveMountForPath(dst, m.mounts)
	delete(m.secrets, src)
	m.secrets[dst] = cp

	return nil
}

func (m *viewMockStore) Copy(_ context.Context, src, dst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.policyLocked(dst).ReadOnly {
		return controller.ErrReadOnly
	}

	sec, ok := m.secrets[src]
	if !ok {
		return context.DeadlineExceeded
	}

	cp := sec.Clone()
	cp.Path = dst
	cp.Mount = controller.ResolveMountForPath(dst, m.mounts)
	m.secrets[dst] = cp

	return nil
}

func (m *viewMockStore) GeneratePassword(_ context.Context, opts controller.GeneratePasswordOpts) (string, error) {
	m.mu.Lock()
	m.genCalls++
	m.lastGenOpts = opts
	fn := m.genFn
	m.mu.Unlock()

	if fn != nil {
		return fn(opts)
	}

	return "gen-pw", nil
}

func (m *viewMockStore) LastGenOpts() (controller.GeneratePasswordOpts, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.lastGenOpts, m.genCalls
}

func (m *viewMockStore) MutationCounts() (int, int, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.setCalls, m.removeCalls, m.renameCalls
}

func (m *viewMockStore) Sync(_ context.Context) error {
	m.mu.Lock()
	m.syncCalls++
	err := m.syncErr
	m.mu.Unlock()

	return err
}

func (m *viewMockStore) SyncMount(_ context.Context, _ string) error { return nil }
func (m *viewMockStore) ListConflicts(_ context.Context) ([]controller.ConflictInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.conflicts), nil
}

func (m *viewMockStore) ResolveConflict(_ context.Context, basePath, conflictPath, choice string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.policyLocked(basePath).ReadOnly {
		return controller.ErrReadOnly
	}

	m.resolveCalls++
	m.lastChoice = choice

	switch choice {
	case "keep-remote", "remote":
		if remote, ok := m.secrets[conflictPath]; ok {
			cp := remote.Clone()
			cp.Path = basePath
			m.secrets[basePath] = cp
		}
	case "keep-local", "local":
		// Keep local secret as-is and drop conflict file.
	}

	delete(m.secrets, conflictPath)
	m.conflicts = slices.DeleteFunc(m.conflicts, func(cf controller.ConflictInfo) bool {
		return cf.BasePath == basePath && cf.ConflictPath == conflictPath
	})

	return nil
}

func (m *viewMockStore) ResolveCounts() (int, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.resolveCalls, m.lastChoice
}

func (m *viewMockStore) Recipients(_ context.Context, mount string) ([]controller.RecipientInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if mount == controller.RootMountFilter {
		mount = ""
	}

	return slices.Clone(m.recipients[mount]), nil
}

func (m *viewMockStore) AddRecipient(_ context.Context, mount, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if mount == controller.RootMountFilter {
		mount = ""
	}

	if m.policyLocked(mount).ReadOnly {
		return controller.ErrReadOnly
	}

	m.addRecipientCalls++
	m.addedRecipients = append(m.addedRecipients, mount+":"+id)
	m.recipients[mount] = append(m.recipients[mount], controller.RecipientInfo{
		ID:          id,
		DisplayName: id,
		Status:      "valid",
	})

	return nil
}

func (m *viewMockStore) RemoveRecipient(_ context.Context, mount, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if mount == controller.RootMountFilter {
		mount = ""
	}

	if m.policyLocked(mount).ReadOnly {
		return controller.ErrReadOnly
	}

	m.rmRecipientCalls++
	m.removedRecipients = append(m.removedRecipients, mount+":"+id)
	m.recipients[mount] = slices.DeleteFunc(m.recipients[mount], func(r controller.RecipientInfo) bool {
		return r.ID == id
	})

	return nil
}

func (m *viewMockStore) RecipientPinStatuses(_ context.Context, mount string) ([]controller.RecipientPinStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if mount == controller.RootMountFilter {
		mount = ""
	}

	src := m.pinStatuses
	if byMnt, ok := m.pinStatusesByMnt[mount]; ok {
		src = byMnt
	}

	out := make([]controller.RecipientPinStatus, len(src))
	for i, st := range src {
		out[i] = st.Clone()
	}

	return out, nil
}

func (m *viewMockStore) AckRecipients(_ context.Context, mount string, expected []controller.RecipientPinStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(expected) == 0 {
		return controller.ErrDeclined
	}

	if mount == controller.RootMountFilter {
		mount = ""
	}

	m.ackCalls++
	m.lastAckMount = mount
	m.lastAckStatus = make([]controller.RecipientPinStatus, len(expected))
	for i, st := range expected {
		m.lastAckStatus[i] = st.Clone()
	}

	// Mark acknowledged pins as no longer needing ack.
	for i := range m.pinStatuses {
		m.pinStatuses[i].NeedsAck = false
		m.pinStatuses[i].ExpectedPin = m.pinStatuses[i].ActualPin
	}

	if byMnt, ok := m.pinStatusesByMnt[mount]; ok {
		for i := range byMnt {
			byMnt[i].NeedsAck = false
			byMnt[i].ExpectedPin = byMnt[i].ActualPin
		}
	}

	return nil
}

func (m *viewMockStore) AddMount(_ context.Context, alias, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.addMountCalls++
	m.lastAddMountOpts = controller.AddMountOptions{Alias: alias, Path: path}
	m.mounts = append(m.mounts, controller.MountInfo{
		Alias:         alias,
		Path:          path,
		CryptoBackend: "age",
		Storage:       "gitfs",
	})

	return nil
}

func (m *viewMockStore) DefaultMountPath(alias string) string {
	m.mu.RLock()
	base := m.mountStoresDir
	m.mu.RUnlock()

	return controller.BuildDefaultMountPath(base, alias)
}

func (m *viewMockStore) InspectMountBackends(_ context.Context) (controller.SetupEnvironment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.mountEnv != nil {
		return *m.mountEnv, nil
	}

	return controller.FallbackMountEnvironment(), nil
}

func (m *viewMockStore) ListMountIdentities(_ context.Context, cryptoBackend string) ([]controller.SetupIdentity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.listIdentityCalls[cryptoBackend]++

	return slices.Clone(m.mountIdentities[cryptoBackend]), nil
}

func (m *viewMockStore) AddMountWithOptions(_ context.Context, opts controller.AddMountOptions) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.addMountErr != nil {
		return m.addMountErr
	}

	m.addMountCalls++
	m.lastAddMountOpts = opts
	m.lastAddMountOpts.Keys = slices.Clone(opts.Keys)

	crypto := opts.CryptoBackend
	if crypto == "" {
		crypto = "age"
	}

	storage := opts.StorageBackend
	if storage == "" {
		storage = "gitfs"
	}

	m.mounts = append(m.mounts, controller.MountInfo{
		Alias:         opts.Alias,
		Path:          opts.Path,
		CryptoBackend: crypto,
		Storage:       storage,
	})

	return nil
}

func (m *viewMockStore) LastAddMountOptions() controller.AddMountOptions {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cp := m.lastAddMountOpts
	cp.Keys = slices.Clone(cp.Keys)

	return cp
}

func (m *viewMockStore) ListIdentityCalls(cryptoBackend string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.listIdentityCalls[cryptoBackend]
}

func (m *viewMockStore) RemoveMount(_ context.Context, alias string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.rmMountCalls++
	m.mounts = slices.DeleteFunc(m.mounts, func(mt controller.MountInfo) bool {
		return mt.Alias == alias
	})

	return nil
}

func (m *viewMockStore) CloneMount(_ context.Context, remoteURL, alias string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.cloneMountCalls++
	m.lastCloneURL = remoteURL
	m.lastCloneAlias = alias
	m.mounts = append(m.mounts, controller.MountInfo{
		Alias:         alias,
		Path:          "/cloned/" + alias,
		CryptoBackend: "age",
		Storage:       "gitfs",
	})

	return nil
}

func (m *viewMockStore) ListPasskeys(_ context.Context) ([]controller.PasskeyInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.passkeys), nil
}

func (m *viewMockStore) Audit(ctx context.Context, checkHIBP bool) ([]controller.AuditFinding, error) {
	m.mu.Lock()
	m.auditCalls++
	if checkHIBP {
		m.auditHIBPCalls++
	}

	fn := m.auditFn
	findings := slices.Clone(m.auditFindings)
	m.mu.Unlock()

	if fn != nil {
		return fn(ctx, checkHIBP)
	}

	return findings, nil
}

func (m *viewMockStore) AuditCounts() (int, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.auditCalls, m.auditHIBPCalls
}

func (m *viewMockStore) MountMutationCounts() (int, int, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.addMountCalls, m.cloneMountCalls, m.rmMountCalls
}

func (m *viewMockStore) RecipientMutationCounts() (int, int, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.addRecipientCalls, m.rmRecipientCalls, m.ackCalls
}

func (m *viewMockStore) AddedRecipientsSnapshot() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.addedRecipients)
}

type viewMockClipboard struct {
	mu          sync.Mutex
	lastName    string
	lastContent string
	copyCalls   int
	clearCalls  int
}

func (c *viewMockClipboard) CopyTo(_ context.Context, name string, content []byte, _ time.Duration) error {
	c.mu.Lock()
	c.lastName = name
	c.lastContent = string(content)
	c.copyCalls++
	c.mu.Unlock()

	return nil
}

func (c *viewMockClipboard) Clear(_ context.Context, _ string, _ bool) error {
	c.mu.Lock()
	c.clearCalls++
	c.mu.Unlock()

	return nil
}

type clipboardSnapshot struct {
	name    string
	content string
	copies  int
	clears  int
}

func (c *viewMockClipboard) Snapshot() clipboardSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	return clipboardSnapshot{
		name:    c.lastName,
		content: c.lastContent,
		copies:  c.copyCalls,
		clears:  c.clearCalls,
	}
}

func TestTreeViewSanitizationMountFilterAndFuzzySearch(t *testing.T) {
	_ = test.NewTempApp(t)

	store := newViewMockStore()
	bidiMount := "work\u202e\x1b[31m"
	bidiSecret := bidiMount + "/git\u202ehub\x07"
	rootSecret := "personal/email"

	store.mounts = []controller.MountInfo{
		{Alias: "", Path: "/root", CryptoBackend: "age", Storage: "gitfs"},
		{Alias: bidiMount, Path: "/work", CryptoBackend: "age", Storage: "gitfs", ReadOnly: true},
	}
	store.secrets[bidiSecret] = &controller.SecretView{Path: bidiSecret, Mount: bidiMount, Password: "pw1"}
	store.secrets[rootSecret] = &controller.SecretView{Path: rootSecret, Mount: "", Password: "pw2"}

	vault := controller.NewVaultController(store)
	require.NoError(t, vault.Refresh(t.Context()))

	var selectedPath string
	tv := NewTreeView(vault, nil, func(path string) {
		selectedPath = path
	}, nil)
	tv.Refresh()

	// 1. Mount dropdown sanitizes Bidi & C0/C1 control characters and shows [RO].
	opts := tv.MountSelect().Options
	require.Len(t, opts, 3)
	assert.Equal(t, allMountsLabel, opts[0])
	assert.Equal(t, controller.RootMountFilter, opts[1])
	assert.Equal(t, "work[31m [RO]", opts[2])
	assert.NotContains(t, opts[2], "\u202e")
	assert.NotContains(t, opts[2], "\x1b")

	// 2. Tree node display names strip Bidi & control chars while selection returns raw path.
	mountLabel, ok := tv.NodeDisplayText(bidiMount)
	require.True(t, ok)
	assert.Equal(t, "work[31m [RO]", mountLabel)
	assert.NotContains(t, mountLabel, "\u202e")

	leafLabel, ok := tv.NodeDisplayText(bidiSecret)
	require.True(t, ok)
	assert.Equal(t, "github", leafLabel)
	assert.NotContains(t, leafLabel, "\u202e")
	assert.NotContains(t, leafLabel, "\x07")

	// Selecting leaf passes raw path back to caller.
	tv.TreeWidget().Select(bidiSecret)
	assert.Equal(t, bidiSecret, selectedPath)

	// 3. Mount filtering scopes fuzzy search results and tree nodes.
	tv.MountSelect().SetSelected(controller.RootMountFilter)
	test.Type(tv.SearchEntry(), "github")
	assert.Empty(t, tv.SearchResults(), "work mount secret must not appear when filtered to <root>")

	tv.MountSelect().SetSelected(allMountsLabel)
	results := tv.SearchResults()
	require.Len(t, results, 1)
	assert.Equal(t, bidiSecret, results[0].Path)
	assert.Equal(t, "work[31m/github", results[0].DisplayPath)
	assert.NotContains(t, results[0].DisplayPath, "\u202e")

	// Submitting search selects the top fuzzy result using its raw path.
	selectedPath = ""
	tv.SearchEntry().OnSubmitted(tv.SearchEntry().Text)
	assert.Equal(t, bidiSecret, selectedPath)

	// 4. ClearSearch wipes search query and returns to tree view.
	tv.ClearSearch()
	assert.Empty(t, tv.SearchEntry().Text)
	assert.True(t, tv.TreeWidget().Visible())
	assert.False(t, tv.ResultsList().Visible())
}

package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	gopassRefPrefix = "gopass://"
	maxRefDepth     = 8
)

var (
	// ErrRefCycle is returned when following a gopass:// reference chain encounters a cycle.
	ErrRefCycle = errors.New("cyclic gopass:// reference detected")

	// ErrRefDepthExceeded is returned when a gopass:// reference chain exceeds maxRefDepth hops.
	ErrRefDepthExceeded = errors.New("gopass:// reference depth limit exceeded")

	// ErrInvalidRef is returned when a gopass:// reference target is empty or malformed.
	ErrInvalidRef = errors.New("invalid gopass:// reference")

	defaultUnsafeKeys = []string{"hotp", "otpauth", "passkey", "password", "totp"}
)

// TreeNode represents a mount root, folder, or secret leaf in the vault tree.
type TreeNode struct {
	ID       string
	Name     string
	FullPath string
	Mount    string
	IsFolder bool
	IsMount  bool
	ReadOnly bool
	Children []*TreeNode
}

// VaultController manages the mount-aware vault tree, selected secret state,
// SafeContent/HiddenKeys reveal state, core.readonly mutation guards, and
// gopass:// reference resolution.
type VaultController struct {
	store StoreClient

	mu               sync.RWMutex
	locked           bool
	mounts           []MountInfo
	paths            []string
	selectedPath     string
	selectedRev      string
	activeSecret     *SecretView
	activePolicy     EffectivePolicy
	passwordRevealed bool
	revealedKeys     map[string]bool
}

// NewVaultController constructs a VaultController backed by store.
func NewVaultController(store StoreClient) *VaultController {
	return &VaultController{
		store: store,
	}
}

// IsLocked reports whether the vault is currently locked.
func (v *VaultController) IsLocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	return v.locked
}

// SetLocked updates the lock state. Transitioning to locked immediately wipes
// the active decrypted secret buffer and resets all reveal flags.
func (v *VaultController) SetLocked(locked bool) {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.locked = locked
	if locked {
		v.wipeActiveLocked()
	}
}

// WipeBuffers clears any cached decrypted secret and resets all reveal flags.
// Intended to be registered as a wipe hook with AutoLockController.
func (v *VaultController) WipeBuffers() {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.wipeActiveLocked()
}

func (v *VaultController) wipeActiveLocked() {
	if v.activeSecret != nil {
		v.activeSecret.Wipe()
		v.activeSecret = nil
	}

	v.selectedPath = ""
	v.selectedRev = ""
	v.activePolicy = EffectivePolicy{}
	v.passwordRevealed = false
	v.revealedKeys = nil
}

// Refresh reloads mount metadata and secret paths from the backing StoreClient.
func (v *VaultController) Refresh(ctx context.Context) error {
	if v.IsLocked() {
		return ErrLocked
	}

	if v.store == nil {
		return errors.New("store client not configured")
	}

	mounts, err := v.store.Mounts(ctx)
	if err != nil {
		return fmt.Errorf("list mounts: %w", err)
	}

	paths, err := v.store.List(ctx)
	if err != nil {
		return fmt.Errorf("list secrets: %w", err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.locked {
		return ErrLocked
	}

	v.mounts = slices.Clone(mounts)
	v.paths = slices.Clone(paths)

	if v.selectedPath != "" && !slices.Contains(v.paths, v.selectedPath) {
		v.wipeActiveLocked()
	}

	return nil
}

// Mounts returns a defensive copy of the cached mount list.
func (v *VaultController) Mounts() []MountInfo {
	v.mu.RLock()
	defer v.mu.RUnlock()

	return slices.Clone(v.mounts)
}

// Paths returns a defensive copy of the cached secret path list.
func (v *VaultController) Paths() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	return slices.Clone(v.paths)
}

// MountForPath returns the longest matching mount alias for path, or "" for root.
func (v *VaultController) MountForPath(path string) string {
	v.mu.RLock()
	mounts := slices.Clone(v.mounts)
	v.mu.RUnlock()

	return ResolveMountForPath(path, mounts)
}

// Tree builds a mount-aware hierarchical tree from the cached paths and mounts,
// optionally filtered by mountFilter ("" for all, RootMountFilter for root only,
// or a specific mount alias).
func (v *VaultController) Tree(mountFilter string) *TreeNode {
	v.mu.RLock()
	paths := slices.Clone(v.paths)
	mounts := slices.Clone(v.mounts)
	v.mu.RUnlock()

	return BuildTree(paths, mounts, mountFilter)
}

// Select decrypts and selects the secret at path (and optional revision),
// fetching its EffectivePolicy and immediately resetting reveal state and
// wiping any previously cached secret.
func (v *VaultController) Select(ctx context.Context, path, revision string) (*SecretView, EffectivePolicy, error) {
	v.mu.Lock()
	if v.locked {
		v.mu.Unlock()

		return nil, EffectivePolicy{}, ErrLocked
	}

	// Wipe previous secret and reset reveal state before fetching the new one.
	v.wipeActiveLocked()
	v.mu.Unlock()

	if v.store == nil {
		return nil, EffectivePolicy{}, errors.New("store client not configured")
	}

	policy, err := v.store.EffectivePolicy(ctx, path)
	if err != nil {
		return nil, EffectivePolicy{}, fmt.Errorf("effective policy: %w", err)
	}

	sec, err := v.store.Get(ctx, path, revision)
	if err != nil {
		return nil, EffectivePolicy{}, fmt.Errorf("get secret: %w", err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.locked {
		sec.Wipe()

		return nil, EffectivePolicy{}, ErrLocked
	}

	v.selectedPath = path
	v.selectedRev = revision
	v.activeSecret = sec.Clone()
	v.activePolicy = policy.Clone()
	v.passwordRevealed = false
	v.revealedKeys = nil

	// Wipe the temporary copy returned by store.Get once stored internally.
	sec.Wipe()

	return v.activeSecret.Clone(), v.activePolicy.Clone(), nil
}

// ClearSelection wipes the active secret and clears selection and reveal state.
func (v *VaultController) ClearSelection() {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.wipeActiveLocked()
}

// Selected returns a defensive copy of the currently selected secret and its
// EffectivePolicy, or (nil, EffectivePolicy{}) when locked or unselected.
func (v *VaultController) Selected() (*SecretView, EffectivePolicy) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if v.locked || v.activeSecret == nil {
		return nil, EffectivePolicy{}
	}

	return v.activeSecret.Clone(), v.activePolicy.Clone()
}

// IsPasswordMasked reports whether the active secret's password must be masked.
// Passwords default to masked until explicitly revealed and re-mask on lock or
// selection change.
func (v *VaultController) IsPasswordMasked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if v.locked || v.activeSecret == nil {
		return true
	}

	return !v.passwordRevealed
}

// RevealPassword explicitly reveals the currently selected secret's password
// until selection changes or the vault locks.
func (v *VaultController) RevealPassword() {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.locked || v.activeSecret == nil {
		return
	}

	v.passwordRevealed = true
}

// HidePassword masks the currently selected secret's password.
func (v *VaultController) HidePassword() {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.passwordRevealed = false
}

// TogglePasswordReveal toggles password visibility and returns the new revealed state.
func (v *VaultController) TogglePasswordReveal() bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.locked || v.activeSecret == nil {
		v.passwordRevealed = false

		return false
	}

	v.passwordRevealed = !v.passwordRevealed

	return v.passwordRevealed
}

// IsKeyMasked reports whether the given KV field key must be masked under the
// active secret's EffectivePolicy (SafeContent + additive HiddenKeys + per-secret
// unsafe-keys) unless explicitly revealed by the user.
func (v *VaultController) IsKeyMasked(key string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if v.locked || v.activeSecret == nil {
		return true
	}

	norm := strings.ToLower(strings.TrimSpace(key))
	if norm == "" {
		return false
	}

	if v.revealedKeys[norm] {
		return false
	}

	if v.activePolicy.IsKeyHidden(norm) {
		return true
	}

	if !v.activePolicy.SafeContent {
		return false
	}

	if isDefaultUnsafeKey(norm) {
		return true
	}

	return isSecretUnsafeKey(v.activeSecret, norm)
}

// RevealKey explicitly reveals a masked KV key until selection changes or lock.
func (v *VaultController) RevealKey(key string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.locked || v.activeSecret == nil {
		return
	}

	norm := strings.ToLower(strings.TrimSpace(key))
	if norm == "" {
		return
	}

	if v.revealedKeys == nil {
		v.revealedKeys = make(map[string]bool)
	}

	v.revealedKeys[norm] = true
}

// HideKey re-masks a previously revealed KV key.
func (v *VaultController) HideKey(key string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	norm := strings.ToLower(strings.TrimSpace(key))
	delete(v.revealedKeys, norm)
}

// ToggleKeyReveal toggles visibility for a KV key and returns whether it is now revealed.
func (v *VaultController) ToggleKeyReveal(key string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.locked || v.activeSecret == nil {
		return false
	}

	norm := strings.ToLower(strings.TrimSpace(key))
	if norm == "" {
		return false
	}

	if v.revealedKeys == nil {
		v.revealedKeys = make(map[string]bool)
	}

	next := !v.revealedKeys[norm]
	if next {
		v.revealedKeys[norm] = true
	} else {
		delete(v.revealedKeys, norm)
	}

	return next
}

// ResetReveal hides the password and all revealed KV keys.
func (v *VaultController) ResetReveal() {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.passwordRevealed = false
	v.revealedKeys = nil
}

// CanWrite checks whether mutations are permitted for pathOrMount under the
// store's monotonic EffectivePolicy.
func (v *VaultController) CanWrite(ctx context.Context, pathOrMount string) (bool, error) {
	if v.IsLocked() {
		return false, ErrLocked
	}

	if v.store == nil {
		return false, errors.New("store client not configured")
	}

	policy, err := v.store.EffectivePolicy(ctx, pathOrMount)
	if err != nil {
		return false, fmt.Errorf("effective policy: %w", err)
	}

	return !policy.ReadOnly, nil
}

// Save writes raw secret content to path after enforcing lock and core.readonly
// guards. A defensive copy of raw is passed and cleared after write.
func (v *VaultController) Save(ctx context.Context, path string, raw []byte) error {
	if err := v.requireWritable(ctx, path); err != nil {
		return err
	}

	buf := slices.Clone(raw)
	defer clear(buf)

	if err := v.store.Set(ctx, path, buf); err != nil {
		return fmt.Errorf("save secret: %w", err)
	}

	v.mu.Lock()
	if !v.locked && !slices.Contains(v.paths, path) {
		v.paths = append(v.paths, path)
	}
	v.mu.Unlock()

	return nil
}

// Delete removes the secret at path after enforcing lock and core.readonly guards.
func (v *VaultController) Delete(ctx context.Context, path string) error {
	if err := v.requireWritable(ctx, path); err != nil {
		return err
	}

	if err := v.store.Remove(ctx, path); err != nil {
		return fmt.Errorf("remove secret: %w", err)
	}

	v.mu.Lock()
	v.paths = slices.DeleteFunc(v.paths, func(p string) bool {
		return p == path
	})

	if v.selectedPath == path {
		v.wipeActiveLocked()
	}
	v.mu.Unlock()

	return nil
}

// Rename moves a secret from src to dst after verifying that both src and dst
// mounts allow writes.
func (v *VaultController) Rename(ctx context.Context, src, dst string) error {
	if err := v.requireWritable(ctx, src); err != nil {
		return err
	}

	if err := v.requireWritable(ctx, dst); err != nil {
		return err
	}

	if err := v.store.Rename(ctx, src, dst); err != nil {
		return fmt.Errorf("rename secret: %w", err)
	}

	v.mu.Lock()
	v.paths = slices.DeleteFunc(v.paths, func(p string) bool {
		return p == src
	})

	if !slices.Contains(v.paths, dst) {
		v.paths = append(v.paths, dst)
	}

	if v.selectedPath == src {
		v.wipeActiveLocked()
	}
	v.mu.Unlock()

	return nil
}

// CopySecret copies a secret from src to dst after verifying that dst allows writes.
func (v *VaultController) CopySecret(ctx context.Context, src, dst string) error {
	if err := v.requireWritable(ctx, dst); err != nil {
		return err
	}

	if err := v.store.Copy(ctx, src, dst); err != nil {
		return fmt.Errorf("copy secret: %w", err)
	}

	v.mu.Lock()
	if !v.locked && !slices.Contains(v.paths, dst) {
		v.paths = append(v.paths, dst)
	}
	v.mu.Unlock()

	return nil
}

func (v *VaultController) requireWritable(ctx context.Context, path string) error {
	if v.IsLocked() {
		return ErrLocked
	}

	if v.store == nil {
		return errors.New("store client not configured")
	}

	policy, err := v.store.EffectivePolicy(ctx, path)
	if err != nil {
		return fmt.Errorf("effective policy: %w", err)
	}

	if policy.ReadOnly {
		return fmt.Errorf("%w: %s", ErrReadOnly, sanitize.Untrusted(path))
	}

	return nil
}

// ParseRef extracts the target path from a gopass:// reference URI. It rejects
// empty targets, control/Bidi characters, leading/trailing slashes, and path
// traversal segments ("..").
func ParseRef(raw string) (string, bool) {
	if !strings.HasPrefix(raw, gopassRefPrefix) {
		return "", false
	}

	target := strings.TrimPrefix(raw, gopassRefPrefix)
	if !isValidRefTarget(target) {
		return "", false
	}

	return target, true
}

// SecretRefTarget extracts the gopass:// target path from sec, checking
// sec.Ref first and falling back to sec.Password.
func SecretRefTarget(sec *SecretView) (string, bool) {
	if sec == nil {
		return "", false
	}

	if sec.Ref != "" {
		if target, ok := ParseRef(sec.Ref); ok {
			return target, true
		}

		if isValidRefTarget(sec.Ref) {
			return sec.Ref, true
		}

		return "", false
	}

	return ParseRef(sec.Password)
}

// ResolveRef follows a chain of gopass:// references starting from start,
// returning the final resolved secret and the ordered slice of followed target
// paths. Intermediate SecretViews are wiped immediately. Cycles and excessive
// reference depth fail closed with ErrRefCycle / ErrRefDepthExceeded.
func (v *VaultController) ResolveRef(ctx context.Context, start *SecretView) (*SecretView, []string, error) {
	if v.IsLocked() {
		return nil, nil, ErrLocked
	}

	if v.store == nil {
		return nil, nil, errors.New("store client not configured")
	}

	if start == nil {
		return nil, nil, ErrInvalidRef
	}

	target, ok := SecretRefTarget(start)
	if !ok {
		return nil, nil, ErrInvalidRef
	}

	visited := make(map[string]bool, maxRefDepth+1)
	if start.Path != "" {
		visited[start.Path] = true
	}

	chain := make([]string, 0, maxRefDepth)

	for range maxRefDepth {
		if v.IsLocked() {
			return nil, nil, ErrLocked
		}

		if visited[target] {
			return nil, chain, fmt.Errorf("%w: %s", ErrRefCycle, sanitize.Untrusted(target))
		}

		visited[target] = true
		chain = append(chain, target)

		next, err := v.store.Get(ctx, target, "")
		if err != nil {
			return nil, chain, fmt.Errorf("resolve ref %s: %w", sanitize.Untrusted(target), err)
		}

		nextTarget, isRef := SecretRefTarget(next)
		if !isRef {
			return next, chain, nil
		}

		next.Wipe()
		target = nextTarget
	}

	if visited[target] {
		return nil, chain, fmt.Errorf("%w: %s", ErrRefCycle, sanitize.Untrusted(target))
	}

	return nil, chain, fmt.Errorf("%w (max %d)", ErrRefDepthExceeded, maxRefDepth)
}

// ResolveMountForPath returns the longest matching mount alias for path, or ""
// when path belongs to the root store.
func ResolveMountForPath(path string, mounts []MountInfo) string {
	best := ""
	for _, m := range mounts {
		alias := strings.Trim(m.Alias, "/")
		if alias == "" {
			continue
		}

		if path == alias || strings.HasPrefix(path, alias+"/") {
			if len(alias) > len(best) {
				best = alias
			}
		}
	}

	return best
}

// BuildTree constructs a deterministic, mount-aware hierarchical tree from flat
// secret paths and mount metadata. Every node's display Name is sanitized via
// sanitize.Untrusted.
func BuildTree(paths []string, mounts []MountInfo, mountFilter string) *TreeNode {
	root := &TreeNode{
		ID:       "",
		Name:     "",
		IsFolder: true,
	}

	mountByAlias := make(map[string]MountInfo, len(mounts))
	for _, m := range mounts {
		alias := strings.Trim(m.Alias, "/")
		mountByAlias[alias] = m
	}

	if rootMount, ok := mountByAlias[""]; ok {
		root.ReadOnly = rootMount.ReadOnly
	}

	nodes := map[string]*TreeNode{"": root}

	// Ensure configured mounts matching the filter appear even when empty.
	for _, m := range mounts {
		alias := strings.Trim(m.Alias, "/")
		if alias == "" || !mountMatchesFilter(alias, mountFilter) {
			continue
		}

		ensureFolderPath(root, nodes, alias, alias, mountByAlias, true)
	}

	// Insert deduplicated secret paths matching the mount filter.
	seen := make(map[string]bool, len(paths))
	for _, rawPath := range paths {
		if rawPath == "" || seen[rawPath] {
			continue
		}

		seen[rawPath] = true

		mount := ResolveMountForPath(rawPath, mounts)
		if !mountMatchesFilter(mount, mountFilter) {
			continue
		}

		segments := splitNonEmpty(rawPath)
		if len(segments) == 0 {
			continue
		}

		parent := root
		if len(segments) > 1 {
			folderPath := strings.Join(segments[:len(segments)-1], "/")
			parent = ensureFolderPath(root, nodes, folderPath, mount, mountByAlias, false)
		}

		leafID := strings.Join(segments, "/")
		if existing, exists := nodes[leafID]; exists && !existing.IsFolder {
			continue
		}

		readOnly := false
		if mi, ok := mountByAlias[mount]; ok {
			readOnly = mi.ReadOnly
		}

		leaf := &TreeNode{
			ID:       leafID,
			Name:     sanitize.Untrusted(segments[len(segments)-1]),
			FullPath: rawPath,
			Mount:    mount,
			IsFolder: false,
			ReadOnly: readOnly,
		}

		// If a folder already occupies the exact same ID (rare edge case), keep
		// both distinguishable by using rawPath key only for folders and appending leaf.
		if _, exists := nodes[leafID]; !exists {
			nodes[leafID] = leaf
		}

		parent.Children = append(parent.Children, leaf)
	}

	sortTree(root)

	return root
}

func ensureFolderPath(
	root *TreeNode,
	nodes map[string]*TreeNode,
	folderPath string,
	mount string,
	mountByAlias map[string]MountInfo,
	markTerminalAsMount bool,
) *TreeNode {
	segments := splitNonEmpty(folderPath)
	parent := root

	var prefix strings.Builder
	for i, seg := range segments {
		if i > 0 {
			prefix.WriteByte('/')
		}

		prefix.WriteString(seg)
		curID := prefix.String()

		node, exists := nodes[curID]
		isTerminalMount := markTerminalAsMount && i == len(segments)-1
		if !exists || !node.IsFolder {
			node = newFolderNode(curID, seg, mount, mountByAlias, isTerminalMount)
			nodes[curID] = node
			parent.Children = append(parent.Children, node)
		} else if isTerminalMount {
			node.IsMount = true
			node.Mount = curID
			if mi, ok := mountByAlias[curID]; ok {
				node.ReadOnly = mi.ReadOnly
			}
		}

		parent = node
	}

	return parent
}

func newFolderNode(
	curID string,
	seg string,
	mount string,
	mountByAlias map[string]MountInfo,
	markMount bool,
) *TreeNode {
	isMount := false
	nodeMount := ""
	readOnly := false

	switch {
	case hasMount(mountByAlias, curID):
		isMount = true
		nodeMount = curID
		readOnly = mountByAlias[curID].ReadOnly
	case hasMount(mountByAlias, mount) && (curID == mount || strings.HasPrefix(curID, mount+"/")):
		nodeMount = mount
		readOnly = mountByAlias[mount].ReadOnly
	case hasMount(mountByAlias, ""):
		readOnly = mountByAlias[""].ReadOnly
	}

	if markMount {
		isMount = true
		nodeMount = curID
	}

	return &TreeNode{
		ID:       curID,
		Name:     sanitize.Untrusted(seg),
		FullPath: curID,
		Mount:    nodeMount,
		IsFolder: true,
		IsMount:  isMount,
		ReadOnly: readOnly,
	}
}

func hasMount(m map[string]MountInfo, key string) bool {
	_, ok := m[key]

	return ok
}

func sortTree(node *TreeNode) {
	slices.SortFunc(node.Children, func(a, b *TreeNode) int {
		if a.IsFolder != b.IsFolder {
			if a.IsFolder {
				return -1
			}

			return 1
		}

		if c := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}

		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}

		return cmp.Compare(a.FullPath, b.FullPath)
	})

	for _, child := range node.Children {
		if len(child.Children) > 0 {
			sortTree(child)
		}
	}
}

func mountMatchesFilter(mount, filter string) bool {
	switch filter {
	case "":
		return true
	case RootMountFilter:
		return mount == ""
	default:
		return mount == strings.Trim(filter, "/")
	}
}

func splitNonEmpty(path string) []string {
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))

	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}

	return out
}

func isDefaultUnsafeKey(normKey string) bool {
	for _, duk := range defaultUnsafeKeys {
		if normKey == duk {
			return true
		}
	}

	return false
}

func isSecretUnsafeKey(sec *SecretView, normKey string) bool {
	if sec == nil {
		return false
	}

	for _, kv := range sec.Keys {
		if !strings.EqualFold(kv.Key, "unsafe-keys") {
			continue
		}

		for _, rawVal := range kv.Values {
			for item := range strings.SplitSeq(rawVal, ",") {
				if strings.EqualFold(strings.TrimSpace(item), normKey) {
					return true
				}
			}
		}
	}

	return false
}

func isValidRefTarget(target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.HasSuffix(target, "/") {
		return false
	}

	if sanitize.Untrusted(target) != target {
		return false
	}

	for seg := range strings.SplitSeq(target, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}

	return true
}

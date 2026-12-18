package views

import (
	"fmt"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
	"github.com/gopasspw/gopass-gui/internal/uitheme"
)

const allMountsLabel = "All Mounts"

// TreeView renders the mount filter dropdown, live fuzzy search entry backed
// by controller.Search, and sanitized mount-aware widget.Tree.
type TreeView struct {
	vault         *controller.VaultController
	autoLock      *controller.AutoLockController
	onSelect      func(path string)
	onMountChange func(mountFilter string)

	root        fyne.CanvasObject
	mountSelect *widget.Select
	searchEntry *widget.Entry
	clearBtn    *widget.Button
	tree        *widget.Tree
	resultsList *widget.List
	contentSwap *SwapContainer
	emptyLabel  *widget.Label

	mu               sync.RWMutex
	updatingMounts   bool
	mountFilter      string
	mountOptionToRaw map[string]string
	nodes            map[widget.TreeNodeID]*controller.TreeNode
	children         map[widget.TreeNodeID][]widget.TreeNodeID
	searchQuery      string
	searchResults    []controller.SearchResult
}

// NewTreeView creates a TreeView backed by vault and autoLock.
func NewTreeView(
	vault *controller.VaultController,
	autoLock *controller.AutoLockController,
	onSelect func(path string),
	onMountChange func(mountFilter string),
) *TreeView {
	tv := &TreeView{
		vault:            vault,
		autoLock:         autoLock,
		onSelect:         onSelect,
		onMountChange:    onMountChange,
		mountOptionToRaw: map[string]string{allMountsLabel: ""},
		nodes:            make(map[widget.TreeNodeID]*controller.TreeNode),
		children:         make(map[widget.TreeNodeID][]widget.TreeNodeID),
	}

	tv.mountSelect = widget.NewSelect([]string{allMountsLabel}, tv.handleMountChanged)
	tv.mountSelect.Selected = allMountsLabel

	tv.searchEntry = widget.NewEntry()
	tv.searchEntry.SetPlaceHolder("Search secrets (Ctrl+K)...")
	tv.searchEntry.OnChanged = tv.handleSearchChanged
	tv.searchEntry.OnSubmitted = tv.handleSearchSubmitted

	tv.clearBtn = widget.NewButtonWithIcon("", theme.ContentClearIcon(), tv.ClearSearch)
	tv.clearBtn.Importance = widget.LowImportance
	tv.clearBtn.Hide()
	tv.searchEntry.ActionItem = tv.clearBtn

	tv.tree = widget.NewTree(
		tv.treeChildUIDs,
		tv.treeIsBranch,
		tv.treeCreateNode,
		tv.treeUpdateNode,
	)
	tv.tree.OnSelected = tv.handleTreeSelected

	tv.resultsList = widget.NewList(
		tv.searchLen,
		tv.searchCreateItem,
		tv.searchUpdateItem,
	)
	tv.resultsList.OnSelected = tv.handleSearchSelected
	tv.resultsList.Hide()

	tv.emptyLabel = widget.NewLabel("No matching secrets.")
	tv.emptyLabel.Alignment = fyne.TextAlignCenter
	tv.emptyLabel.Hide()

	tv.contentSwap = NewSwapContainer(tv.tree)

	header := container.NewVBox(
		tv.mountSelect,
		tv.searchEntry,
		NewVSpacer(2),
	)

	inner := container.NewBorder(header, nil, nil, nil, tv.contentSwap.CanvasObject())
	tv.root = NewSurfacePanel(uitheme.ColorNameCardBackground, 8, inner)

	return tv
}

// CanvasObject returns the root Fyne widget for layout embedding.
func (t *TreeView) CanvasObject() fyne.CanvasObject {
	return t.root
}

// SearchEntry returns the fuzzy search entry widget (intended for shortcuts & tests).
func (t *TreeView) SearchEntry() *widget.Entry {
	return t.searchEntry
}

// MountSelect returns the mount filter dropdown widget (intended for tests).
func (t *TreeView) MountSelect() *widget.Select {
	return t.mountSelect
}

// TreeWidget returns the underlying widget.Tree (intended for tests).
func (t *TreeView) TreeWidget() *widget.Tree {
	return t.tree
}

// ResultsList returns the fuzzy search results widget.List (intended for tests).
func (t *TreeView) ResultsList() *widget.List {
	return t.resultsList
}

// MountFilter returns the currently selected raw mount filter ("", "<root>", or mount alias).
func (t *TreeView) MountFilter() string {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.mountFilter
}

// NodeDisplayText returns the exact sanitized label rendered for tree node uid.
func (t *TreeView) NodeDisplayText(uid widget.TreeNodeID) (string, bool) {
	t.mu.RLock()
	node, ok := t.nodes[uid]
	t.mu.RUnlock()
	if !ok {
		return "", false
	}

	return formatTreeNodeLabel(node), true
}

// SearchResults returns a snapshot of the current fuzzy search results.
func (t *TreeView) SearchResults() []controller.SearchResult {
	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]controller.SearchResult, len(t.searchResults))
	copy(out, t.searchResults)

	return out
}

// FocusSearch focuses the fuzzy search entry on canvas.
func (t *TreeView) FocusSearch(canvas fyne.Canvas) {
	if canvas != nil {
		canvas.Focus(t.searchEntry)
	}
}

// ClearSearch clears the search input, resets selection, and returns to the tree view.
func (t *TreeView) ClearSearch() {
	t.searchEntry.SetText("")
	t.tree.UnselectAll()
	t.resultsList.UnselectAll()
}

// Refresh reloads mounts and secret paths from VaultController and rebuilds
// the mount selector, hierarchical tree, and active search results.
func (t *TreeView) Refresh() {
	if t.vault == nil {
		return
	}

	mounts := t.vault.Mounts()
	options, optMap, selectedOpt := buildMountOptions(mounts, t.MountFilter())

	t.mu.Lock()
	t.updatingMounts = true
	t.mountOptionToRaw = optMap
	t.mountFilter = optMap[selectedOpt]
	t.mu.Unlock()

	t.mountSelect.Options = options
	t.mountSelect.SetSelected(selectedOpt)

	t.mu.Lock()
	t.updatingMounts = false
	t.mu.Unlock()

	t.rebuildData()
}

func (t *TreeView) handleMountChanged(selected string) {
	t.mu.Lock()
	if t.updatingMounts {
		t.mu.Unlock()

		return
	}

	rawFilter, ok := t.mountOptionToRaw[selected]
	if !ok {
		rawFilter = ""
	}

	t.mountFilter = rawFilter
	t.mu.Unlock()

	if t.autoLock != nil {
		t.autoLock.Touch()
	}

	t.rebuildData()

	if t.onMountChange != nil {
		t.onMountChange(rawFilter)
	}
}

func (t *TreeView) handleSearchChanged(query string) {
	if t.autoLock != nil {
		t.autoLock.Touch()
	}

	t.mu.Lock()
	t.searchQuery = query
	t.mu.Unlock()

	t.rebuildData()
}

func (t *TreeView) handleSearchSubmitted(_ string) {
	t.mu.RLock()
	var top string
	if len(t.searchResults) > 0 {
		top = t.searchResults[0].Path
	}
	t.mu.RUnlock()

	if top != "" && t.onSelect != nil {
		t.onSelect(top)
	}
}

func (t *TreeView) handleTreeSelected(uid widget.TreeNodeID) {
	if t.autoLock != nil {
		t.autoLock.Touch()
	}

	t.mu.RLock()
	node := t.nodes[uid]
	t.mu.RUnlock()

	if node == nil {
		return
	}

	if node.IsFolder {
		t.tree.ToggleBranch(uid)
		t.tree.Unselect(uid)

		return
	}

	if t.onSelect != nil {
		t.onSelect(node.FullPath)
	}
}

func (t *TreeView) handleSearchSelected(id widget.ListItemID) {
	if t.autoLock != nil {
		t.autoLock.Touch()
	}

	t.mu.RLock()
	var rawPath string
	if id >= 0 && id < len(t.searchResults) {
		rawPath = t.searchResults[id].Path
	}
	t.mu.RUnlock()

	if rawPath != "" && t.onSelect != nil {
		t.onSelect(rawPath)
	}
}

func (t *TreeView) rebuildData() {
	if t.vault == nil {
		return
	}

	t.mu.RLock()
	filter := t.mountFilter
	query := t.searchQuery
	t.mu.RUnlock()

	rootNode := t.vault.Tree(filter)
	nodeMap := make(map[widget.TreeNodeID]*controller.TreeNode)
	childMap := make(map[widget.TreeNodeID][]widget.TreeNodeID)
	flattenTreeNodes(rootNode, nodeMap, childMap)

	var results []controller.SearchResult
	if query != "" {
		results = controller.Search(t.vault.Paths(), t.vault.Mounts(), query, filter, 0)
	}

	t.mu.Lock()
	t.nodes = nodeMap
	t.children = childMap
	t.searchResults = results
	t.mu.Unlock()

	if query != "" {
		t.clearBtn.Show()
	} else {
		t.clearBtn.Hide()
	}

	t.tree.Refresh()
	t.resultsList.Refresh()

	if query != "" {
		if len(results) == 0 {
			t.tree.Hide()
			t.resultsList.Hide()
			t.contentSwap.SetActive(t.emptyLabel)
		} else {
			t.tree.Hide()
			t.emptyLabel.Hide()
			t.contentSwap.SetActive(t.resultsList)
		}

		return
	}

	t.resultsList.Hide()
	if len(childMap[""]) == 0 {
		t.tree.Hide()
		t.contentSwap.SetActive(t.emptyLabel)
	} else {
		t.emptyLabel.Hide()
		t.contentSwap.SetActive(t.tree)
	}
}

func (t *TreeView) treeChildUIDs(uid widget.TreeNodeID) []widget.TreeNodeID {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.children[uid]
}

func (t *TreeView) treeIsBranch(uid widget.TreeNodeID) bool {
	if uid == "" {
		return true
	}

	t.mu.RLock()
	node, ok := t.nodes[uid]
	t.mu.RUnlock()

	return ok && node.IsFolder
}

func (t *TreeView) treeCreateNode(_ bool) fyne.CanvasObject {
	icon := widget.NewIcon(theme.DocumentIcon())
	label := widget.NewLabel("secret")

	return container.NewHBox(icon, label)
}

func (t *TreeView) treeUpdateNode(uid widget.TreeNodeID, _ bool, obj fyne.CanvasObject) {
	box, ok := obj.(*fyne.Container)
	if !ok || len(box.Objects) < 2 {
		return
	}

	icon, _ := box.Objects[0].(*widget.Icon)
	label, _ := box.Objects[1].(*widget.Label)

	t.mu.RLock()
	node := t.nodes[uid]
	t.mu.RUnlock()

	if node == nil {
		if label != nil {
			label.SetText("")
		}

		return
	}

	if icon != nil {
		switch {
		case node.IsMount:
			icon.SetResource(theme.StorageIcon())
		case node.IsFolder:
			icon.SetResource(theme.FolderIcon())
		default:
			icon.SetResource(theme.DocumentIcon())
		}
	}

	if label != nil {
		label.SetText(formatTreeNodeLabel(node))
	}
}

func (t *TreeView) searchLen() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return len(t.searchResults)
}

func (t *TreeView) searchCreateItem() fyne.CanvasObject {
	return widget.NewLabel("search result")
}

func (t *TreeView) searchUpdateItem(id widget.ListItemID, obj fyne.CanvasObject) {
	label, ok := obj.(*widget.Label)
	if !ok {
		return
	}

	t.mu.RLock()
	var text string
	if id >= 0 && id < len(t.searchResults) {
		res := t.searchResults[id]
		text = sanitize.Untrusted(res.DisplayPath)
	}
	t.mu.RUnlock()

	label.SetText(text)
}

func flattenTreeNodes(
	node *controller.TreeNode,
	nodeMap map[widget.TreeNodeID]*controller.TreeNode,
	childMap map[widget.TreeNodeID][]widget.TreeNodeID,
) {
	if node == nil {
		return
	}

	nodeMap[node.ID] = node
	if len(node.Children) == 0 {
		return
	}

	ids := make([]widget.TreeNodeID, 0, len(node.Children))
	for _, ch := range node.Children {
		uid := ch.ID
		// Guard against rare folder/leaf ID collision so widget.Tree stays unique.
		if _, exists := nodeMap[uid]; exists && !ch.IsFolder {
			uid = "leaf:" + ch.FullPath
		}

		nodeMap[uid] = ch
		ids = append(ids, uid)
		if len(ch.Children) > 0 {
			flattenTreeNodes(ch, nodeMap, childMap)
		}
	}

	childMap[node.ID] = ids
}

func formatTreeNodeLabel(node *controller.TreeNode) string {
	name := sanitize.Untrusted(node.Name)
	if node.IsMount && node.ReadOnly {
		return name + " [RO]"
	}

	return name
}

func buildMountOptions(mounts []controller.MountInfo, currentFilter string) ([]string, map[string]string, string) {
	options := []string{allMountsLabel, controller.RootMountFilter}
	optMap := map[string]string{
		allMountsLabel:             "",
		controller.RootMountFilter: controller.RootMountFilter,
	}
	selectedOpt := allMountsLabel

	if currentFilter == controller.RootMountFilter {
		selectedOpt = controller.RootMountFilter
	}

	for _, m := range mounts {
		if m.Alias == "" {
			continue
		}

		label := sanitize.Untrusted(m.Alias)
		if m.ReadOnly {
			label += " [RO]"
		}

		// Ensure distinct display strings even if untrusted mount aliases collide after sanitization.
		base := label
		for suffix := 2; ; suffix++ {
			if _, exists := optMap[label]; !exists {
				break
			}

			label = fmt.Sprintf("%s (%d)", base, suffix)
		}

		options = append(options, label)
		optMap[label] = m.Alias
		if currentFilter == m.Alias {
			selectedOpt = label
		}
	}

	return options, optMap, selectedOpt
}

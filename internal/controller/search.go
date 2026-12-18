package controller

import (
	"cmp"
	"slices"
	"strings"
	"unicode"

	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	scoreExactPath      = 1000
	scoreExactLeaf      = 500
	scorePrefixPath     = 200
	scorePrefixLeaf     = 250
	scoreSubstringBonus = 250
	scoreBoundaryHit    = 20
	scoreConsecutiveHit = 20
	scoreLeafRuneBonus  = 10
	scoreBaseCharMatch  = 5
)

// SearchResult represents a single ranked match produced by Search.
// DisplayPath is sanitized via sanitize.Untrusted and safe to render directly;
// Path preserves the raw store path for StoreClient lookups.
type SearchResult struct {
	Path         string
	DisplayPath  string
	Mount        string
	Score        int
	MatchIndices []int
}

// Search performs case-insensitive fuzzy subsequence matching over paths with
// optional mount filtering ("" for all mounts, RootMountFilter for root only,
// or a mount alias) and deterministic ranking. It is shared by both the main
// vault window and the --quick launcher.
//
// Whitespace-separated query tokens are matched with AND semantics (every token
// must match) and their scores sum. A non-positive limit returns all matches.
func Search(paths []string, mounts []MountInfo, query, mountFilter string, limit int) []SearchResult {
	tokens := strings.Fields(strings.TrimSpace(query))
	results := make([]SearchResult, 0, len(paths))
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

		display := sanitize.Untrusted(rawPath)
		if len(tokens) == 0 {
			results = append(results, SearchResult{
				Path:        rawPath,
				DisplayPath: display,
				Mount:       mount,
			})

			continue
		}

		score, indices, ok := scoreCandidate(display, tokens)
		if !ok {
			continue
		}

		results = append(results, SearchResult{
			Path:         rawPath,
			DisplayPath:  display,
			Mount:        mount,
			Score:        score,
			MatchIndices: indices,
		})
	}

	slices.SortFunc(results, func(a, b SearchResult) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}

		if len(tokens) > 0 {
			if c := cmp.Compare(len(a.DisplayPath), len(b.DisplayPath)); c != 0 {
				return c
			}
		}

		if c := cmp.Compare(strings.ToLower(a.DisplayPath), strings.ToLower(b.DisplayPath)); c != 0 {
			return c
		}

		return cmp.Compare(a.Path, b.Path)
	})

	if limit > 0 && len(results) > limit {
		results = results[:limit]
	}

	return results
}

func scoreCandidate(display string, tokens []string) (int, []int, bool) {
	candRunes := []rune(display)
	lowerCand := make([]rune, len(candRunes))

	leafStart := 0
	for i, r := range candRunes {
		lowerCand[i] = unicode.ToLower(r)
		if r == '/' {
			leafStart = i + 1
		}
	}

	totalScore := 0
	var combinedIndices []int

	for _, rawTok := range tokens {
		tokRunes := toLowerRunes(sanitize.Untrusted(rawTok))
		if len(tokRunes) == 0 {
			continue
		}

		s, idxs, ok := scoreToken(lowerCand, leafStart, tokRunes)
		if !ok {
			return 0, nil, false
		}

		totalScore += s
		combinedIndices = append(combinedIndices, idxs...)
	}

	// Slight length penalty favors shorter, more specific paths on equal match quality.
	totalScore -= len(candRunes)

	if len(tokens) > 1 && len(combinedIndices) > 1 {
		slices.Sort(combinedIndices)
		combinedIndices = slices.Compact(combinedIndices)
	}

	return totalScore, combinedIndices, true
}

func scoreToken(lowerCand []rune, leafStart int, tokRunes []rune) (int, []int, bool) {
	if len(tokRunes) == 0 {
		return 0, nil, true
	}

	if len(tokRunes) > len(lowerCand) {
		return 0, nil, false
	}

	// Prefer a contiguous substring match when available, especially in the leaf
	// segment, before falling back to a general fuzzy subsequence match.
	indices, ok := findBestMatchIndices(lowerCand, leafStart, tokRunes)
	if !ok {
		return 0, nil, false
	}

	score := 0
	leafRunes := lowerCand[leafStart:]

	if slices.Equal(lowerCand, tokRunes) {
		score += scoreExactPath
	}

	if slices.Equal(leafRunes, tokRunes) {
		score += scoreExactLeaf
	}

	if hasRunePrefix(lowerCand, tokRunes) {
		score += scorePrefixPath
	}

	if hasRunePrefix(leafRunes, tokRunes) {
		score += scorePrefixLeaf
	}

	contiguous := len(indices) > 1 && indices[len(indices)-1]-indices[0] == len(indices)-1
	if contiguous || len(indices) == 1 {
		score += scoreSubstringBonus
	}

	for i, idx := range indices {
		score += scoreBaseCharMatch

		if idx >= leafStart {
			score += scoreLeafRuneBonus
		}

		if isBoundary(lowerCand, idx) {
			score += scoreBoundaryHit
		}

		if i > 0 && idx == indices[i-1]+1 {
			score += scoreConsecutiveHit
		}
	}

	return score, indices, true
}

func findBestMatchIndices(lowerCand []rune, leafStart int, tokRunes []rune) ([]int, bool) {
	// 1. Check contiguous match inside leaf segment first.
	if pos := indexRunes(lowerCand[leafStart:], tokRunes); pos >= 0 {
		return makeContiguousIndices(leafStart+pos, len(tokRunes)), true
	}

	// 2. Check contiguous match anywhere in the full path.
	if pos := indexRunes(lowerCand, tokRunes); pos >= 0 {
		return makeContiguousIndices(pos, len(tokRunes)), true
	}

	// 3. Check fuzzy subsequence inside leaf segment first.
	if idxs, ok := subsequenceMatch(lowerCand, leafStart, tokRunes); ok {
		return idxs, true
	}

	// 4. Fall back to fuzzy subsequence across the full path.
	return subsequenceMatch(lowerCand, 0, tokRunes)
}

func subsequenceMatch(lowerCand []rune, start int, tokRunes []rune) ([]int, bool) {
	indices := make([]int, 0, len(tokRunes))
	ti := 0

	for i := start; i < len(lowerCand) && ti < len(tokRunes); i++ {
		if lowerCand[i] == tokRunes[ti] {
			indices = append(indices, i)
			ti++
		}
	}

	if ti != len(tokRunes) {
		return nil, false
	}

	return indices, true
}

func indexRunes(haystack, needle []rune) int {
	if len(needle) == 0 {
		return 0
	}

	if len(needle) > len(haystack) {
		return -1
	}

	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; i++ {
		if slices.Equal(haystack[i:i+len(needle)], needle) {
			return i
		}
	}

	return -1
}

func makeContiguousIndices(start, length int) []int {
	out := make([]int, length)
	for i := range length {
		out[i] = start + i
	}

	return out
}

func hasRunePrefix(s, prefix []rune) bool {
	return len(s) >= len(prefix) && slices.Equal(s[:len(prefix)], prefix)
}

func isBoundary(runes []rune, idx int) bool {
	if idx == 0 {
		return true
	}

	prev := runes[idx-1]

	return prev == '/' || prev == '-' || prev == '_' || prev == '.' || prev == ' '
}

func toLowerRunes(s string) []rune {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		out = append(out, unicode.ToLower(r))
	}

	return out
}

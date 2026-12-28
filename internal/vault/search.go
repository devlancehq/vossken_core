package vault

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// SearchResult is an item found by Search.
type SearchResult struct {
	ItemSummary
	Match *FieldMatch // nil when the item name alone matches
}

// FieldMatch says which field made an item match. Like ItemSummary, it never
// contains a hidden value.
type FieldMatch struct {
	Label   string
	Excerpt string // one line of the visible value around the match; "" if only the label matched
	Hidden  bool   // the field holds a hidden value
}

// Search returns the live items matching query. Every word must match somewhere
// (case-insensitive, after NFC). It searches the item name, field labels, visible
// values and visible parts. It never searches hidden values, unknown fields, keys
// or wallet words. Results are sorted by name.
//
// Known limit: the texts are Go strings and can't be wiped; nothing is cached.
func (t *Tree) Search(query string) []SearchResult {
	terms := strings.Fields(foldText(query))
	if len(terms) == 0 {
		return nil
	}
	matches := map[string]*FieldMatch{}
	var ids []string
	for id, r := range t.records {
		if r.Kind != RecordItem {
			continue
		}
		if m, ok := matchItem(r.Item, terms); ok {
			ids = append(ids, id)
			matches[id] = m
		}
	}
	slices.SortFunc(ids, t.byName)
	out := make([]SearchResult, 0, len(ids))
	for _, id := range ids {
		out = append(out, SearchResult{Summarize(t.records[id]), matches[id]})
	}
	return out
}

// matchItem reports whether every term is somewhere in the item, and the field
// that has most of the terms the name lacks (the first one if several do).
func matchItem(it *Item, terms []string) (*FieldMatch, bool) {
	missing := without(terms, foldText(it.Name))
	if len(missing) == 0 {
		return nil, true
	}
	left := missing
	var best *FieldMatch
	bestLeft := len(missing)
	for _, f := range it.Fields {
		if f.IsUnknown() {
			continue
		}
		texts := visibleTexts(f)
		fieldLeft := without(missing, foldText(f.Label))
		for _, txt := range texts {
			fieldLeft = without(fieldLeft, foldText(txt))
		}
		if len(fieldLeft) < bestLeft {
			bestLeft = len(fieldLeft)
			best = &FieldMatch{Label: f.Label, Excerpt: excerpt(texts, missing), Hidden: hasHiddenValue(f)}
		}
		left = slices.DeleteFunc(slices.Clone(left), func(term string) bool {
			return !slices.Contains(fieldLeft, term)
		})
	}
	return best, len(left) == 0
}

// without returns the terms that are not in the folded text.
func without(terms []string, text string) []string {
	var out []string
	for _, term := range terms {
		if !strings.Contains(text, term) {
			out = append(out, term)
		}
	}
	return out
}

// visibleTexts lists the values of a known field that may be searched and shown.
func visibleTexts(f Field) []string {
	var out []string
	for _, part := range f.Parts() {
		if pol, ok := f.Policy(part); ok && !pol.Hidden && f.part(part) != "" {
			out = append(out, f.part(part))
		}
	}
	return out
}

func hasHiddenValue(f Field) bool {
	return slices.ContainsFunc(f.Parts(), func(part string) bool {
		pol, _ := f.Policy(part)
		return pol.Hidden
	})
}

const (
	excerptBefore = 16 // runes kept in front of the match
	excerptLength = 80 // runes in all, without the ellipses
)

// excerpt returns one line around the first term found in texts, or "".
func excerpt(texts, terms []string) string {
	for _, txt := range texts {
		line := strings.Join(strings.Fields(norm.NFC.String(txt)), " ")
		folded := foldText(line)
		for _, term := range terms {
			if at := strings.Index(folded, term); at >= 0 {
				// Folding keeps the number of runes, but not of bytes.
				return cutAround([]rune(line), utf8.RuneCountInString(folded[:at]))
			}
		}
	}
	return ""
}

// cutAround shortens line to the part around the rune at. It starts with a whole
// word if one starts shortly before the match.
func cutAround(line []rune, at int) string {
	start := max(0, at-excerptBefore)
	if start > 0 {
		if space := slices.Index(line[start:at], ' '); space >= 0 {
			start += space + 1
		}
	}
	end := min(len(line), start+excerptLength)
	out := string(line[start:end])
	if start > 0 {
		out = "…" + out
	}
	if end < len(line) {
		out = strings.TrimRight(out, " ") + "…"
	}
	return out
}

// foldText is the search key: NFC, then each rune replaced by the smallest rune
// that folds to the same letter. Two texts get the same key exactly when
// strings.EqualFold says they are equal (so "K" (Kelvin sign) = "k").
func foldText(s string) string {
	return strings.Map(foldRune, norm.NFC.String(s))
}

func foldRune(r rune) rune {
	min := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < min {
			min = f
		}
	}
	return min
}

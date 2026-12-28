package vault

import "slices"

// AllItems returns every readable item, sorted by name, with its folder path
// (top level first). Used by the credential provider's lists.
func (t *Tree) AllItems() (items []*Record, location map[string][]string) {
	location = map[string][]string{}
	for folder, ids := range t.items {
		path := t.pathOf(folder)
		for _, id := range ids {
			if r := t.records[id]; r != nil && r.Kind == RecordItem {
				items = append(items, r)
				location[id] = path
			}
		}
	}
	slices.SortFunc(items, func(a, b *Record) int { return t.byName(a.Meta.ID, b.Meta.ID) })
	return items, location
}

// pathOf returns the folder names from the top level down to folder.
func (t *Tree) pathOf(folder string) []string {
	var names []string
	seen := map[string]bool{}
	for folder != "" && !seen[folder] {
		seen[folder] = true
		names = append(names, t.name(folder))
		folder = t.parent[folder]
	}
	slices.Reverse(names)
	return names
}

package main

import (
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Conflict copies: listing, comparing and resolving them. Hidden values are
// compared in here and never returned.

// versionView says which device wrote a version, and when. The name is null for
// a device this vault doesn't know.
type versionView struct {
	DeviceID   string  `json:"deviceId"`
	Name       *string `json:"name"`
	ThisDevice bool    `json:"thisDevice"`
	At         string  `json:"at"`
}

// conflictOrigin is null in copies made before the details were stored.
type conflictOrigin struct {
	Kept  *versionView `json:"kept"`
	Other *versionView `json:"other"`
}

// deviceNames also works while sync is off.
func deviceNames(s *store.Store) (map[string]string, error) {
	ds, err := s.DeviceRecords()
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, d := range ds {
		names[d.DeviceID] = d.Name
	}
	return names, nil
}

func originOf(s *store.Store, names map[string]string, c vault.Conflict) conflictOrigin {
	info := c.Copy.Item.Conflict
	if info == nil {
		return conflictOrigin{}
	}
	view := func(v vault.ConflictVersion) *versionView {
		return &versionView{v.Device, nullIfEmpty(names[v.Device]), v.Device == s.DeviceID(), vault.SortableTime(v.At)}
	}
	return conflictOrigin{view(info.Kept), view(info.Other)}
}

type conflictRow struct {
	Item summaryView `json:"item"`
	Copy summaryView `json:"copy"`
	conflictOrigin
}

// apiListConflicts → {"conflicts": [{"item", "copy", "kept", "other"}]}: every
// conflict copy whose item still exists, by item name.
func apiListConflicts(h int64) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		t, _, err := s.Tree()
		if err != nil {
			return nil, err
		}
		names, err := deviceNames(s)
		if err != nil {
			return nil, err
		}
		out := []conflictRow{}
		for _, c := range t.Conflicts() {
			out = append(out, conflictRow{summary(vault.Summarize(c.Item)), summary(vault.Summarize(c.Copy)), originOf(s, names, c)})
		}
		return map[string]any{"conflicts": out}, nil
	})
}

type fieldPairView struct {
	Item *int `json:"item"` // index in item.fields, null if only the copy has it
	Copy *int `json:"copy"`
	Same bool `json:"same"`
}

type conflictView struct {
	Item itemView `json:"item"`
	Copy itemView `json:"copy"`
	conflictOrigin
	NameSame   bool            `json:"nameSame"`
	FolderSame bool            `json:"folderSame"`
	Fields     []fieldPairView `json:"fields"`
}

// apiGetConflict → both versions as item views, and which fields are the same.
func apiGetConflict(h int64, copyID string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		c, err := s.Conflict(copyID)
		if err != nil {
			return nil, err
		}
		names, err := deviceNames(s)
		if err != nil {
			return nil, err
		}
		index := func(i int) *int {
			if i < 0 {
				return nil
			}
			return &i
		}
		d := c.Compare()
		v := conflictView{Item: viewOf(c.Item), Copy: viewOf(c.Copy), conflictOrigin: originOf(s, names, c),
			NameSame: d.NameSame, FolderSame: d.FolderSame, Fields: []fieldPairView{}}
		for _, p := range d.Fields {
			v.Fields = append(v.Fields, fieldPairView{index(p.Item), index(p.Copy), p.Same})
		}
		return v, nil
	})
}

// apiResolveConflict keeps "current" (the item), "other" (the copy) or "both".
// Both revisions come from vossken_get_conflict; if either record changed since:
// CONFLICT, nothing written.
func apiResolveConflict(h int64, copyID, copyRev, itemRev, keep string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		return nil, s.ResolveConflict(copyID, copyRev, itemRev, store.Keep(keep))
	})
}

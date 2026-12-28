package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

func TestConflictsAPI(t *testing.T) {
	h, _, _ := createVault(t)
	bank := addItem(t, h, secretItem)
	other := strings.Repeat("d", 32)
	mustOK(t, func() (any, error) {
		return unlocked(h, func(s *store.Store) (any, error) {
			rec, err := s.Get(bank)
			if err != nil {
				return nil, err
			}
			if err := s.SetOwnDevice("Laptop", "macos"); err != nil {
				return nil, err
			}
			cp, err := s.Vault().CopyAsNew(other, rec, vault.CopyOptions{NameSuffix: vault.ConflictSuffix, ConflictOf: bank,
				Conflict: &vault.ConflictInfo{Kept: vault.ConflictVersion{Device: s.DeviceID(), At: "2026-11-23T14:02:00Z"},
					Other: vault.ConflictVersion{Device: other, At: "2026-11-23T14:01:00Z"}}})
			if err != nil {
				return nil, err
			}
			return nil, s.Put(cp)
		})
	})
	var view itemView
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, bank) }), &view)
	changed := strings.Replace(secretItem, "PW-SECRET-77", "PW-SECRET-88", 1)
	mustOK(t, func() (any, error) { return apiUpdateItem(h, bank, view.Rev, []byte(changed)) })

	raw := mustOK(t, func() (any, error) { return apiListConflicts(h) })
	var list struct{ Conflicts []conflictRow }
	json.Unmarshal(raw, &list)
	if len(list.Conflicts) != 1 {
		t.Fatalf("list: %s", raw)
	}
	row := list.Conflicts[0]
	if row.Item.ID != bank || row.Copy.Name != "Bank (conflict copy)" || !row.Kept.ThisDevice || row.Kept.Name == nil ||
		*row.Kept.Name != "Laptop" || row.Other.ThisDevice || row.Other.Name != nil || !strings.HasPrefix(row.Other.At, "2026-11-23T14:01") {
		t.Fatalf("row: %s", raw)
	}

	raw = mustOK(t, func() (any, error) { return apiGetConflict(h, row.Copy.ID) })
	var c conflictView
	json.Unmarshal(raw, &c)
	if !c.NameSame || !c.FolderSame || len(c.Fields) != 3 || !c.Fields[0].Same || c.Fields[1].Same || !c.Fields[2].Same {
		t.Fatalf("compare: %s", raw)
	}
	if strings.Contains(string(raw), "SECRET") {
		t.Fatalf("a hidden value leaked: %s", raw)
	}

	for name, call1 := range map[string]func() (any, error){
		"CONFLICT":         func() (any, error) { return apiResolveConflict(h, row.Copy.ID, c.Copy.Rev, view.Rev, "other") },
		"INVALID_ARGUMENT": func() (any, error) { return apiResolveConflict(h, row.Copy.ID, c.Copy.Rev, c.Item.Rev, "") },
		"NOT_FOUND":        func() (any, error) { return apiGetConflict(h, bank) },
	} {
		if e := decodeEnv(t, call(call1)); e.OK || string(e.Error.Code) != name {
			t.Errorf("%s: %+v", name, e)
		}
	}
	mustOK(t, func() (any, error) { return apiResolveConflict(h, row.Copy.ID, c.Copy.Rev, c.Item.Rev, "other") })
	pw := mustOK(t, func() (any, error) { return apiPart(h, bank, "f-pw", "value", false) })
	if string(pw) != `{"value":"PW-SECRET-77"}` {
		t.Fatalf("kept: %s", pw)
	}
	if raw := mustOK(t, func() (any, error) { return apiListConflicts(h) }); string(raw) != `{"conflicts":[]}` {
		t.Fatalf("after: %s", raw)
	}
}

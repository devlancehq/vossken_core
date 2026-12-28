package backup

import (
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Restorable lists the records a same-vault Merge left deleted because this
// vault deleted them after the backup was made. It holds only sealed rows and
// each local tombstone's version, so nothing secret is kept while the user decides.
type Restorable struct {
	vaultID string
	rows    []restorableRow
}

type restorableRow struct {
	sealed  vault.SealedRecord
	localVV string // the local tombstone's version at import time
}

// Len is the number of records that can be brought back.
func (r *Restorable) Len() int {
	if r == nil {
		return 0
	}
	return len(r.rows)
}

// RestoreDeleted brings back the records of r as new edits by this device, so
// they win over the delete here and on synced devices.
//
// A record is skipped if its row changed since the import or no longer opens. A
// folder whose name is now taken in the same place merges into the existing one.
// If a parent is still deleted, the record goes to the top level.
//
// One transaction: on error nothing is written.
func RestoreDeleted(s *store.Store, r *Restorable) (Result, error) {
	if s.Vault().IsLocked() {
		return Result{}, vault.ErrLocked
	}
	if r.Len() == 0 {
		return Result{}, nil
	}
	if r.vaultID != s.Vault().Header().VaultID {
		return Result{}, vault.NewError(vault.CodeInvalidArgument, "This list belongs to another vault", nil)
	}
	local, damaged, err := s.All()
	if err != nil {
		return Result{}, err
	}
	p := &plan{s: s, dev: s.DeviceID(), local: map[string]*vault.Record{}, damaged: map[string]bool{}}
	for _, l := range local {
		p.local[l.Meta.ID] = l
	}
	for _, id := range damaged {
		p.damaged[id] = true
	}

	// Open the rows that still match their tombstone.
	back := map[string]*vault.Record{}
	tombVV := map[string]vault.VersionVector{}
	var recs []*vault.Record
	for _, row := range r.rows {
		id := row.sealed.Meta.ID
		l := p.local[id]
		if p.damaged[id] || l == nil || live(l) || l.Meta.VersionVector.String() != row.localVV {
			p.skip(id)
			continue
		}
		rec, err := s.Vault().OpenRecord(row.sealed)
		if err != nil || !live(rec) {
			p.skip(id)
			continue
		}
		back[id], tombVV[id] = rec, l.Meta.VersionVector
		recs = append(recs, rec)
	}

	// Place folders parents first, over the live folders plus the ones coming back.
	liveNow := make([]*vault.Record, 0, len(local)+len(recs))
	for _, l := range local {
		if live(l) {
			liveNow = append(liveNow, l)
		}
	}
	liveNow = append(liveNow, recs...)
	type sibling struct{ name, id string }
	siblings := map[string][]sibling{} // effective parent ("" = top) → live folders there
	parentKey := func(pid *string) string {
		if pid == nil {
			return ""
		}
		return *pid
	}
	for _, l := range local {
		if live(l) && l.Kind == vault.RecordFolder {
			k := parentKey(l.Folder.ParentID)
			if pl := p.local[k]; k != "" && (!live(pl) || pl.Kind != vault.RecordFolder) {
				k = "" // orphan: top level
			}
			siblings[k] = append(siblings[k], sibling{l.Folder.Name, l.Meta.ID})
		}
	}
	into := map[string]string{} // restored folder ID → existing folder it merges into
	remap := func(pid *string) *string {
		if pid != nil {
			if m, ok := into[*pid]; ok {
				return &m
			}
		}
		return pid
	}
	for _, f := range vault.NewTree(liveNow).ListTree() {
		rec, ok := back[f.ID]
		if !ok {
			continue
		}
		parent := remap(rec.Folder.ParentID)
		k := parentKey(parent)
		if k != "" {
			if _, coming := back[k]; !coming {
				if pl := p.local[k]; !live(pl) || pl.Kind != vault.RecordFolder {
					k = "" // parent still deleted: top level
				}
			}
		}
		taken := ""
		for _, sb := range siblings[k] {
			if vault.SameFolderName(sb.name, rec.Folder.Name) {
				taken = sb.id
				break
			}
		}
		if taken != "" {
			into[f.ID] = taken
			continue
		}
		rec.Folder.ParentID = parent
		if err := p.newEdit(rec, tombVV[f.ID]); err != nil {
			return Result{}, err
		}
		p.res.Added++
		siblings[k] = append(siblings[k], sibling{rec.Folder.Name, f.ID})
	}
	for _, rec := range recs {
		if rec.Kind == vault.RecordFolder {
			continue
		}
		if rec.Kind == vault.RecordItem {
			rec.Item.FolderID = remap(rec.Item.FolderID)
		}
		if err := p.newEdit(rec, tombVV[rec.Meta.ID]); err != nil {
			return Result{}, err
		}
		p.res.Added++
	}
	if len(p.writes) > 0 {
		if err := s.Put(p.writes...); err != nil {
			return Result{}, err
		}
	}
	return p.res, nil
}

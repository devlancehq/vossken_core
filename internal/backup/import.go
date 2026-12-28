package backup

import (
	"time"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Mode is the import mode.
type Mode int

const (
	Merge   Mode = iota // combine with the vault's records (default)
	Replace             // the vault's content becomes the backup's
)

// Import applies a backup to an unlocked vault. The vault's own password and
// Secret Key never change; the backup's only open the backup. "Same vault" means
// the same vault ID and the same account key.
//
//	            Merge                                Replace
//	same vault  version-vector rules per record      every backup row as a new edit, the
//	                                                 rest of the vault deleted
//	other vault copy live rows as new records        delete everything, then copy
//	            (new IDs, folder links remapped)
//
// Everything is written in one transaction; on error nothing is written. Damaged
// local rows are never touched. The backup's keys are wiped afterwards.
func Import(s *store.Store, backupPath string, password, secretKey []byte, mode Mode) (Result, error) {
	return ImportWithProgress(s, backupPath, password, secretKey, mode, nil)
}

// ImportWithProgress is Import that reports progress to prog (may be nil).
func ImportWithProgress(s *store.Store, backupPath string, password, secretKey []byte, mode Mode,
	prog *Progress) (Result, error) {
	if s.Vault().IsLocked() {
		return Result{}, vault.ErrLocked // before any Argon2id
	}
	if mode != Merge && mode != Replace {
		return Result{}, vault.NewError(vault.CodeInvalidArgument, "Unknown import mode", nil)
	}
	o, err := load(backupPath, password, secretKey, prog)
	if err != nil {
		return Result{}, err
	}
	defer o.v.Lock() // wipe the backup's keys
	prog.set(PhaseWriting, len(o.records)+len(o.skipped), len(o.records)+len(o.skipped))

	same, err := s.Vault().SameVault(o.v)
	if err != nil {
		return Result{}, err
	}
	local, damaged, err := s.All()
	if err != nil {
		return Result{}, err
	}
	p := &plan{s: s, dev: s.DeviceID(), local: map[string]*vault.Record{}, damaged: map[string]bool{}}
	for _, r := range local {
		if r.Kind == vault.RecordDevice {
			continue // device records are never touched by an import
		}
		p.local[r.Meta.ID] = r
	}
	for _, id := range damaged {
		p.damaged[id] = true
	}
	p.res.Skipped, p.res.SkippedIDs = len(o.skipped), append([]string(nil), o.skipped...)
	p.res.SkippedUnreadable = len(o.skipped)

	switch {
	case same && mode == Merge:
		err = p.mergeSame(o)
	case same && mode == Replace:
		err = p.replaceSame(o)
	case mode == Merge:
		err = p.copyOther(o, local)
	default:
		if err = p.tombstoneAllLocal(nil); err == nil {
			err = p.copyOther(o, nil)
		}
	}
	if err != nil {
		return Result{}, err
	}
	if len(p.writes) > 0 {
		if err := s.Put(p.writes...); err != nil {
			return Result{}, err
		}
	}
	return p.res, nil
}

type plan struct {
	s       *store.Store
	dev     string
	local   map[string]*vault.Record // live and tombstoned local records that open
	damaged map[string]bool          // local rows that don't open; never touched
	writes  []vault.SealedRecord
	res     Result
}

func (p *plan) skip(id string) {
	p.res.Skipped++
	p.res.SkippedIDs = append(p.res.SkippedIDs, id)
}

func (p *plan) skipDamagedHere(id string) {
	p.skip(id)
	p.res.SkippedDamagedHere++
}

func live(r *vault.Record) bool { return r != nil && r.Kind != vault.RecordTombstone }

// count records one write that replaces local (nil = no local row).
func (p *plan) count(local, written *vault.Record) {
	switch {
	case !live(local) && live(written):
		p.res.Added++
	case live(local) && live(written):
		p.res.Updated++
	case live(local) && !live(written):
		p.res.Deleted++
	}
}

// newEdit reseals rec as an edit by this device that follows both histories:
// vv = Merge(other, rec).Bump(thisDevice).
func (p *plan) newEdit(rec *vault.Record, otherVV vault.VersionVector) error {
	vv, err := vault.Merge(otherVV, rec.Meta.VersionVector)
	if err == nil {
		vv, err = vv.Bump(p.dev)
	}
	if err != nil {
		return err
	}
	sr, err := p.s.Vault().Reseal(rec, vault.RecordMeta{
		ID: rec.Meta.ID, VersionVector: vv, Deleted: rec.Kind == vault.RecordTombstone,
		ModifiedAt: time.Now().UTC().Format(time.RFC3339Nano), ModifiedBy: p.dev,
	})
	if err != nil {
		return err
	}
	p.writes = append(p.writes, sr)
	return nil
}

// mergeSame applies the version-vector rules to each record:
//   - backup newer: take it; local newer or equal: keep it.
//   - concurrent edits: the newest edit wins; for items the other is kept as
//     "<name> (conflict copy)".
//   - delete vs edit: the edit wins. Both deleted: deleted.
//   - unsupported records in a concurrent case: local kept, reported as skipped.
func (p *plan) mergeSame(o *opened) error {
	for i, b := range o.records {
		id := b.Meta.ID
		if p.damaged[id] {
			p.skipDamagedHere(id)
			continue
		}
		l := p.local[id]
		if l == nil {
			p.writes = append(p.writes, o.sealed[i])
			p.count(nil, b)
			continue
		}
		switch cmp := b.Meta.VersionVector.Compare(l.Meta.VersionVector); cmp {
		case vault.After:
			p.writes = append(p.writes, o.sealed[i]) // same keys and AAD, so it verifies as is
			p.count(l, b)
		case vault.Before, vault.Equal:
			// local is newer or the same: keep it
			p.kept(l, b, o.sealed[i], cmp)
		case vault.Concurrent:
			if err := p.resolve(l, b); err != nil {
				return err
			}
		}
	}
	return nil
}

// kept counts a backup record that Merge left alone. A live backup record whose
// local copy was deleted later is remembered for RestoreDeleted.
func (p *plan) kept(l, b *vault.Record, sealed vault.SealedRecord, cmp vault.Order) {
	if !live(b) {
		return
	}
	switch {
	case cmp == vault.Equal:
		p.res.Unchanged++
	case live(l):
		p.res.KeptNewer++
	default:
		if p.res.Restorable == nil {
			p.res.Restorable = &Restorable{vaultID: p.s.Vault().Header().VaultID}
		}
		p.res.Restorable.rows = append(p.res.Restorable.rows,
			restorableRow{sealed: sealed, localVV: l.Meta.VersionVector.String()})
		if b.Kind == vault.RecordFolder {
			p.res.DeletedHereFolders++
		} else {
			p.res.DeletedHereItems++
		}
	}
}

func (p *plan) resolve(l, b *vault.Record) error {
	switch {
	case !live(l) && !live(b):
		return nil // both deleted
	case !live(l): // delete (local) vs edit (backup): the edit wins
		p.count(l, b)
		return p.newEdit(b, l.Meta.VersionVector)
	case !live(b): // edit (local) vs delete (backup): keep the local edit
		return nil
	case l.Kind == vault.RecordUnsupported || b.Kind == vault.RecordUnsupported || l.Kind != b.Kind:
		p.skip(b.Meta.ID)
		p.res.SkippedUnsupported++
		return nil
	}
	winner, loser := l, b
	if vault.NewerEdit(b, l) {
		winner, loser = b, l
	}
	// Write the winner with a version that follows both histories.
	if err := p.newEdit(winner, loser.Meta.VersionVector); err != nil {
		return err
	}
	if winner == b {
		p.res.Updated++
	}
	if l.Kind != vault.RecordItem {
		return nil // folders: newest wins, no conflict copy
	}
	cp, err := p.s.Vault().CopyAsNew(p.dev, loser, vault.CopyOptions{
		Parent: loser.Item.FolderID, NameSuffix: vault.ConflictSuffix, ConflictOf: loser.Meta.ID,
		Conflict: vault.NewConflictInfo(winner, loser),
	})
	if err != nil {
		return err
	}
	p.writes = append(p.writes, cp)
	p.res.Conflicts++
	return nil
}

// replaceSame writes every backup row as a new edit and deletes every live local
// record not in the backup.
func (p *plan) replaceSame(o *opened) error {
	inBackup := map[string]bool{}
	for _, id := range o.skipped {
		inBackup[id] = true // in the backup but unreadable: keep the local copy
	}
	for _, b := range o.records {
		id := b.Meta.ID
		inBackup[id] = true
		if p.damaged[id] {
			p.skipDamagedHere(id)
			continue
		}
		var localVV vault.VersionVector
		l := p.local[id]
		if l != nil {
			localVV = l.Meta.VersionVector
		}
		p.count(l, b)
		if err := p.newEdit(b, localVV); err != nil {
			return err
		}
	}
	return p.tombstoneAllLocal(inBackup)
}

// tombstoneAllLocal deletes every live local record whose ID is not in keep.
func (p *plan) tombstoneAllLocal(keep map[string]bool) error {
	for id, l := range p.local {
		if !live(l) || keep[id] {
			continue
		}
		sr, err := p.s.Vault().DeleteRecord(p.dev, l)
		if err != nil {
			return err
		}
		p.writes = append(p.writes, sr)
		p.res.Deleted++
	}
	return nil
}

// copyOther copies the backup's live records as new records (new IDs and keys,
// folder links remapped). A folder whose name already exists in the same parent
// is reused. localLive is the vault's current records for that check.
func (p *plan) copyOther(o *opened, localLive []*vault.Record) error {
	type entry struct{ name, id string }
	byParent := map[string][]entry{} // "" = top level
	var liveLocal []*vault.Record
	for _, r := range localLive {
		if live(r) {
			liveLocal = append(liveLocal, r)
		}
	}
	for _, f := range vault.NewTree(liveLocal).ListTree() {
		key := ""
		if f.ParentID != nil {
			key = *f.ParentID
		}
		byParent[key] = append(byParent[key], entry{f.Name, f.ID})
	}

	bt := vault.NewTree(o.records)
	idMap := map[string]string{}      // backup folder ID → local folder ID
	for _, f := range bt.ListTree() { // parents before children
		var parent *string
		key := ""
		if f.ParentID != nil {
			if m, ok := idMap[*f.ParentID]; ok {
				parent, key = &m, m
			}
		}
		reused := ""
		for _, e := range byParent[key] {
			if vault.SameFolderName(e.name, f.Name) {
				reused = e.id
				break
			}
		}
		if reused != "" {
			idMap[f.ID] = reused
			continue
		}
		sr, err := p.s.Vault().CopyAsNew(p.dev, bt.Record(f.ID), vault.CopyOptions{Parent: parent})
		if err != nil {
			return err
		}
		p.writes = append(p.writes, sr)
		idMap[f.ID] = sr.Meta.ID
		byParent[key] = append(byParent[key], entry{f.Name, sr.Meta.ID})
		p.res.Added++
	}
	for _, r := range o.records {
		if r.Kind != vault.RecordItem && r.Kind != vault.RecordUnsupported {
			continue
		}
		var parent *string
		if r.Kind == vault.RecordItem && r.Item.FolderID != nil {
			if m, ok := idMap[*r.Item.FolderID]; ok {
				parent = &m
			}
		}
		sr, err := p.s.Vault().CopyAsNew(p.dev, r, vault.CopyOptions{Parent: parent})
		if err != nil {
			return err
		}
		p.writes = append(p.writes, sr)
		p.res.Added++
	}
	return nil
}

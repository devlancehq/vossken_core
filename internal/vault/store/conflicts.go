package store

import (
	"database/sql"
	"errors"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// Keep says which version of an item stays when a conflict is resolved.
type Keep string

const (
	KeepCurrent Keep = "current" // the item as it is; the copy is deleted
	KeepOther   Keep = "other"   // the copy's content replaces the item's
	KeepBoth    Keep = "both"    // the copy becomes an item of its own
)

// Conflict opens a conflict copy and its item.
func (s *Store) Conflict(copyID string) (vault.Conflict, error) {
	cp, err := s.Get(copyID)
	if err != nil {
		return vault.Conflict{}, err
	}
	if cp.Kind != vault.RecordItem || cp.Item.ConflictOf == "" {
		return vault.Conflict{}, vault.ErrNoConflict
	}
	item, err := s.Get(cp.Item.ConflictOf)
	if err != nil {
		return vault.Conflict{}, err
	}
	return vault.ConflictOf(item, cp)
}

// ResolveConflict applies keep in one transaction, all or nothing. Both records
// must still have the revisions the user looked at, else ErrRecordChanged.
func (s *Store) ResolveConflict(copyID, copyRev, itemRev string, keep Keep) error {
	if keep != KeepCurrent && keep != KeepOther && keep != KeepBoth {
		return vault.NewError(vault.CodeInvalidArgument, "Unknown choice", nil)
	}
	if s.v.IsLocked() {
		return vault.ErrLocked
	}
	err := s.tx(func(tx *sql.Tx) error {
		open := func(id string) (*vault.Record, error) {
			sr, err := scanSealed(tx.QueryRow(selectRecord+" WHERE id = ?", id))
			switch {
			case errors.Is(err, sql.ErrNoRows):
				return nil, vault.ErrNoConflict
			case vault.CodeOf(err) == vault.CodeTampered:
				return nil, err
			case err != nil:
				return nil, ioErr(err)
			}
			return s.v.OpenRecord(sr)
		}
		cp, err := open(copyID)
		if err != nil {
			return err
		}
		if cp.Kind != vault.RecordItem || cp.Item.ConflictOf == "" {
			return vault.ErrNoConflict
		}
		item, err := open(cp.Item.ConflictOf)
		if err != nil {
			return err
		}
		c, err := vault.ConflictOf(item, cp)
		if err != nil {
			return err
		}
		if vault.Rev(cp) != copyRev || vault.Rev(item) != itemRev {
			return vault.ErrRecordChanged
		}

		var writes []vault.SealedRecord
		switch keep {
		case KeepCurrent:
			writes, err = s.v.KeepItem(s.deviceID, c)
		case KeepOther:
			folder := cp.Item.FolderID
			if folder != nil {
				switch err := s.checkFolderIn(tx, *folder); vault.CodeOf(err) {
				case "":
				case vault.CodeNotFound, vault.CodeTampered: // its folder is gone
					folder = item.Item.FolderID
				default:
					return err
				}
			}
			writes, err = s.v.KeepCopy(s.deviceID, c, folder)
		case KeepBoth:
			writes, err = s.v.KeepBoth(s.deviceID, c)
		}
		if err != nil {
			return err
		}
		for _, sr := range writes {
			if err := insertRecord(tx, sr); err != nil {
				return err
			}
			if err := hook("resolve"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.retryCheckpoint()
	return nil
}

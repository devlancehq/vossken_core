package store

import (
	"database/sql"
	"errors"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// The manifest table keeps the newest version of each manifest shard (see
// vault.Manifest) that the server accepted: pulled from it, or pushed and
// accepted. Rows are sealed like records and opened again on every read.

const selectManifest = "SELECT id, wrapped_key, blob, vv, 0, modified_at, modified_by FROM manifest"

// Manifests opens every kept shard, by record ID. A shard from a newer version
// is listed with a nil value: it can't be checked and must not be overwritten.
func (s *Store) Manifests() (map[string]*vault.Manifest, error) {
	rows, err := s.db.Query(selectManifest + " ORDER BY id")
	if err != nil {
		return nil, ioErr(err)
	}
	var sealed []vault.SealedRecord
	for rows.Next() {
		sr, err := scanSealed(rows)
		if err != nil {
			_ = rows.Close() // already failing
			return nil, ioErrOrTampered(err)
		}
		sealed = append(sealed, sr)
	}
	if err := rows.Close(); err != nil {
		return nil, ioErr(err)
	}
	out := make(map[string]*vault.Manifest, len(sealed))
	for _, sr := range sealed {
		m, err := s.v.OpenManifest(sr)
		switch {
		case errors.Is(err, vault.ErrManifestUnsupported):
			out[sr.Meta.ID] = nil
			continue
		case err != nil:
			return nil, err
		}
		out[sr.Meta.ID] = m
	}
	return out, nil
}

// KeepManifest stores a shard the server accepted if it is newer than the kept
// version, and returns how it compares with that version (After if none was
// kept). The caller has opened it with vault.OpenManifest.
func (s *Store) KeepManifest(sr vault.SealedRecord) (vault.Order, error) {
	order := vault.After
	err := s.tx(func(tx *sql.Tx) error {
		var vv string
		err := tx.QueryRow(`SELECT vv FROM manifest WHERE id = ?`, sr.Meta.ID).Scan(&vv)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return ioErr(err)
		default:
			kept, err := vault.ParseVersionVector([]byte(vv))
			if err != nil {
				return vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, err)
			}
			order = sr.Meta.VersionVector.Compare(kept)
		}
		if order != vault.After {
			return nil
		}
		_, err = tx.Exec(`INSERT INTO manifest (id, wrapped_key, blob, vv, modified_at, modified_by)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET wrapped_key = excluded.wrapped_key, blob = excluded.blob,
			  vv = excluded.vv, modified_at = excluded.modified_at, modified_by = excluded.modified_by`,
			sr.Meta.ID, sr.WrappedKey, sr.Blob, sr.Meta.VersionVector.String(), sr.Meta.ModifiedAt, sr.Meta.ModifiedBy)
		return ioErrOrNil(err)
	})
	return order, err
}

// PullAllAgain makes the next sync pull every row again (last_seq 0), for rows
// the server withheld: once it sends them, the device catches up by itself.
func (s *Store) PullAllAgain() error {
	_, err := s.db.Exec(`UPDATE sync_state SET last_seq = 0 WHERE id = 1`)
	return ioErrOrNil(err)
}

func clearManifest(tx *sql.Tx) error {
	_, err := tx.Exec(`DELETE FROM manifest`)
	return ioErrOrNil(err)
}

// Version is a record's version as stored, read without opening it.
type Version struct {
	VersionVector vault.VersionVector
	Deleted       bool
	Dirty         bool // changed here and not yet accepted by the server
}

// Versions returns the version of every stored record, by ID.
func (s *Store) Versions() (map[string]Version, error) {
	rows, err := s.db.Query(`SELECT id, vv, deleted, dirty FROM records`)
	if err != nil {
		return nil, ioErr(err)
	}
	defer rows.Close()
	out := map[string]Version{}
	for rows.Next() {
		var (
			id, vv         string
			deleted, dirty int64
		)
		if err := rows.Scan(&id, &vv, &deleted, &dirty); err != nil {
			return nil, ioErr(err)
		}
		parsed, err := vault.ParseVersionVector([]byte(vv))
		if err != nil {
			return nil, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, err)
		}
		out[id] = Version{VersionVector: parsed, Deleted: deleted == 1, Dirty: dirty == 1}
	}
	return out, ioErrOrNil(rows.Err())
}

func ioErrOrTampered(err error) error {
	if vault.CodeOf(err) == vault.CodeTampered {
		return err
	}
	return ioErr(err)
}

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// The device side of sync: the sync_state row, dirty flags, the quarantine, and
// the one-transaction steps package sync runs. No network code and no keys here.

// Sync modes as stored in sync_state.mode.
const (
	ModeOffline = "offline"
	ModeOnline  = "online"
)

// SyncState is this file's sync settings. Pins are not secret.
type SyncState struct {
	Mode    string
	Origin  string   // https://host[:port]; "" when offline
	Pins    []string // sha256/… pins of the server's TLS key
	LastSeq int64    // the server seq this device has pulled up to
	// LoginNeeded: the server refused the login and nothing has synced since. Never
	// true while offline.
	LoginNeeded bool
	// SignedOut: another device signed this one out. Nothing is sent any more.
	// Never true while offline.
	SignedOut bool
}

// ErrSyncOff: the call needs sync to be on.
var ErrSyncOff = vault.NewError(vault.CodeSyncOff, "Sync is off for this vault", nil)

// SyncState reads the sync settings. No unlock needed.
func (s *Store) SyncState() (SyncState, error) { return readSyncState(s.db) }

// readSyncState reads the row through q. Inside a transaction q must be the
// transaction, since the store has one connection.
func readSyncState(q interface {
	QueryRow(string, ...any) *sql.Row
}) (SyncState, error) {
	var (
		st          SyncState
		origin, pin sql.NullString
		loginNeeded int
		signedOut   int
	)
	err := q.QueryRow(`SELECT mode, server_url, pins, last_seq, login_needed, signed_out FROM sync_state WHERE id = 1`).
		Scan(&st.Mode, &origin, &pin, &st.LastSeq, &loginNeeded, &signedOut)
	if err != nil {
		return SyncState{}, ioErr(err)
	}
	st.Origin = origin.String
	st.LoginNeeded = loginNeeded == 1 && st.Mode == ModeOnline
	st.SignedOut = signedOut == 1 && st.Mode == ModeOnline
	if pin.Valid {
		if err := json.Unmarshal([]byte(pin.String), &st.Pins); err != nil {
			return SyncState{}, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("sync_state: bad pins"))
		}
	}
	if st.Mode != ModeOffline && st.Mode != ModeOnline || st.LastSeq < 0 ||
		(st.Mode == ModeOnline && (st.Origin == "" || len(st.Pins) == 0)) {
		return SyncState{}, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("sync_state: bad row"))
	}
	return st, nil
}

func setOnline(tx *sql.Tx, st SyncState) error {
	if st.Origin == "" || len(st.Pins) == 0 || st.LastSeq < 0 {
		return vault.NewError(vault.CodeInvalidArgument, "Server address and pin are needed", nil)
	}
	pins, err := json.Marshal(st.Pins)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE sync_state SET mode = 'online', server_url = ?, pins = ?, last_seq = ? WHERE id = 1`,
		st.Origin, string(pins), st.LastSeq); err != nil {
		return ioErr(err)
	}
	return nil
}

// tx runs fn in one BEGIN IMMEDIATE transaction.
func (s *Store) tx(fn func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return ioErr(err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ioErr(err)
	}
	return nil
}

// EnableSync turns sync on: last_seq 0 and every record dirty, so the first sync
// uploads everything.
func (s *Store) EnableSync(origin string, pins []string) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := setOnline(tx, SyncState{Mode: ModeOnline, Origin: origin, Pins: pins}); err != nil {
			return err
		}
		if err := resetSyncFlags(tx); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE records SET dirty = 1`); err != nil {
			return ioErr(err)
		}
		return nil
	})
}

// SetLoginNeeded sets or clears the "login needed" flag. Setting it needs sync to be on.
func (s *Store) SetLoginNeeded(on bool) error {
	return s.tx(func(tx *sql.Tx) error {
		st, err := readSyncState(tx)
		if err != nil {
			return err
		}
		if on && st.Mode != ModeOnline {
			return ErrSyncOff
		}
		v := 0
		if on {
			v = 1
		}
		if _, err := tx.Exec(`UPDATE sync_state SET login_needed = ? WHERE id = 1`, v); err != nil {
			return ioErr(err)
		}
		return nil
	})
}

// SetPins replaces the server's pins. Only while sync is on.
func (s *Store) SetPins(pins []string) error {
	return s.tx(func(tx *sql.Tx) error {
		st, err := readSyncState(tx)
		if err != nil {
			return err
		}
		if st.Mode != ModeOnline {
			return ErrSyncOff
		}
		st.Pins = pins
		return setOnline(tx, st)
	})
}

// DisableSync turns sync off: no server, no pins, last_seq 0. Records stay as they are.
func (s *Store) DisableSync() error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE sync_state SET mode = 'offline', server_url = NULL, pins = NULL, last_seq = 0 WHERE id = 1`); err != nil {
			return ioErr(err)
		}
		return resetSyncFlags(tx)
	})
}

// ResetServerSeq is for a server that lost data (its seq is below last_seq):
// pull and push everything again, and start the manifest over, since the server's
// shards may be older than the ones kept here.
func (s *Store) ResetServerSeq() error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE sync_state SET last_seq = 0 WHERE id = 1`); err != nil {
			return ioErr(err)
		}
		if _, err := tx.Exec(`UPDATE records SET dirty = 1`); err != nil {
			return ioErr(err)
		}
		return clearManifest(tx)
	})
}

// Dirty returns the dirty rows that open, ordered by id. Damaged rows are never
// sent; a pull repairs them.
func (s *Store) Dirty() ([]vault.SealedRecord, error) {
	if s.v.IsLocked() {
		return nil, vault.ErrLocked
	}
	rows, err := s.db.Query(selectRecord + " WHERE dirty = 1 ORDER BY id")
	if err != nil {
		return nil, ioErr(err)
	}
	defer rows.Close()
	var out []vault.SealedRecord
	for rows.Next() {
		sr, err := scanSealed(rows)
		if err != nil && vault.CodeOf(err) != vault.CodeTampered {
			return nil, ioErr(err)
		}
		if err == nil {
			_, err = s.v.OpenRecord(sr)
		}
		switch {
		case err == nil:
			out = append(out, sr)
		case vault.CodeOf(err) == vault.CodeTampered:
		default:
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, ioErr(err)
	}
	return out, nil
}

// DirtyCount is the number of rows not yet on the server. No unlock needed.
func (s *Store) DirtyCount() (int, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM records WHERE dirty = 1`).Scan(&n); err != nil {
		return 0, ioErr(err)
	}
	return n, nil
}

// MarkPushed clears the dirty flag of rows the server accepted. A row changed
// since it was read stays dirty.
func (s *Store) MarkPushed(rows []vault.SealedRecord) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, sr := range rows {
			if _, err := tx.Exec(`UPDATE records SET dirty = 0 WHERE id = ? AND vv = ?`,
				sr.Meta.ID, sr.Meta.VersionVector.String()); err != nil {
				return ioErr(err)
			}
		}
		return nil
	})
}

// Quarantine

// Quarantined is a row from the server that failed its checks: kept, never applied.
type Quarantined struct {
	ID     string // as the server sent it; never trusted
	Reason string // QuarantineFormat or QuarantineVerify
	Raw    []byte // the row exactly as received
}

// Quarantine reasons.
const (
	QuarantineFormat = "format" // the row breaks the wire rules
	QuarantineVerify = "verify" // the row doesn't open
)

// maxQuarantineID stops a hostile ID from filling the file.
const maxQuarantineID = 64

func quarantine(tx *sql.Tx, q Quarantined) error {
	id := q.ID
	if len(id) > maxQuarantineID {
		id = id[:maxQuarantineID]
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM quarantine WHERE id = ? AND raw = ?`, id, q.Raw).Scan(&n); err != nil {
		return ioErr(err)
	}
	if n > 0 {
		return nil // the same bad row again: keep one copy
	}
	if _, err := tx.Exec(`INSERT INTO quarantine (id, received_at, reason, raw) VALUES (?, ?, ?, ?)`,
		id, time.Now().UTC().Format(time.RFC3339), q.Reason, q.Raw); err != nil {
		return ioErr(err)
	}
	return nil
}

// QuarantineCount is the number of quarantined rows. No unlock needed.
func (s *Store) QuarantineCount() (int, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM quarantine`).Scan(&n); err != nil {
		return 0, ioErr(err)
	}
	return n, nil
}

// Applying rows from the server

// Remote is one row from the server. If Bad != "", it could not be parsed and
// goes to the quarantine with Raw.
type Remote struct {
	Sealed vault.SealedRecord
	ID     string
	Raw    []byte
	Bad    string
}

// ApplyResult counts what ApplyRemote did.
type ApplyResult struct {
	Added, Updated, Deleted int // rows added / changed / deleted here
	ConflictCopies          int // items kept twice as "<name> (conflict copy)"
	EditBeatDelete          int // a delete that lost against an edit
	Repaired                int // damaged local rows replaced by the server's copy
	Skipped                 int // newer-version records in a conflict; local kept
	Quarantined             int // rows that failed their checks
	// RolledBack: rows the server sent in an older version than one it had
	// accepted from or sent to this device. Local copy kept and pushed again.
	RolledBack int
}

// Add sums two results.
func (r *ApplyResult) Add(o ApplyResult) {
	r.Added += o.Added
	r.Updated += o.Updated
	r.Deleted += o.Deleted
	r.ConflictCopies += o.ConflictCopies
	r.EditBeatDelete += o.EditBeatDelete
	r.Repaired += o.Repaired
	r.Skipped += o.Skipped
	r.Quarantined += o.Quarantined
	r.RolledBack += o.RolledBack
}

func live(r *vault.Record) bool { return r != nil && r.Kind != vault.RecordTombstone }

// ApplyRemote applies rows from the server in one transaction and, if lastSeq >= 0,
// moves last_seq forward to it. Every row is verified first; a row that fails
// goes to the quarantine.
//
//	remote newer              → stored as is (clean)
//	equal                     → nothing; a dirty local copy is now clean
//	local newer               → local kept and pushed again; if the local copy
//	                            was clean the server went back (RolledBack)
//	concurrent edit vs edit   → newest edit wins; an item's other version is
//	                            kept as "<name> (conflict copy)"
//	concurrent edit vs delete → the edit wins
//	concurrent both deleted   → stays deleted
//	unsupported (newer app)   → local kept, reported as skipped
//	local row damaged         → replaced by the server's copy
//
// Concurrent results are written as new local edits that follow both versions,
// so the server accepts the next push.
func (s *Store) ApplyRemote(rows []Remote, lastSeq int64) (ApplyResult, error) {
	var res ApplyResult
	if s.v.IsLocked() {
		return res, vault.ErrLocked
	}
	err := s.tx(func(tx *sql.Tx) error {
		for _, r := range rows {
			if err := s.applyOne(tx, r, &res); err != nil {
				return err
			}
		}
		if lastSeq >= 0 {
			if _, err := tx.Exec(`UPDATE sync_state SET last_seq = ? WHERE id = 1 AND last_seq <= ?`, lastSeq, lastSeq); err != nil {
				return ioErr(err)
			}
		}
		return hook("apply")
	})
	if err != nil {
		return ApplyResult{}, err
	}
	s.retryCheckpoint()
	return res, nil
}

func (s *Store) applyOne(tx *sql.Tx, r Remote, res *ApplyResult) error {
	if r.Bad != "" {
		res.Quarantined++
		return quarantine(tx, Quarantined{ID: r.ID, Reason: r.Bad, Raw: r.Raw})
	}
	remote, err := s.v.OpenRecord(r.Sealed)
	switch {
	case vault.CodeOf(err) == vault.CodeTampered:
		res.Quarantined++
		return quarantine(tx, Quarantined{ID: r.Sealed.Meta.ID, Reason: QuarantineVerify, Raw: r.Raw})
	case err != nil:
		return err
	}
	id := remote.Meta.ID

	stored, err := scanSealed(tx.QueryRow(selectRecord+" WHERE id = ?", id))
	var local *vault.Record
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case vault.CodeOf(err) == vault.CodeTampered:
		res.Repaired++
		return writeRow(tx, r.Sealed, false)
	case err != nil:
		return ioErr(err)
	default:
		local, err = s.v.OpenRecord(stored)
		switch {
		case vault.CodeOf(err) == vault.CodeTampered:
			res.Repaired++
			return writeRow(tx, r.Sealed, false)
		case err != nil:
			return err
		}
	}
	if local == nil {
		if live(remote) && remote.Kind != vault.RecordDevice {
			res.Added++
		}
		return writeRow(tx, r.Sealed, false)
	}

	switch remote.Meta.VersionVector.Compare(local.Meta.VersionVector) {
	case vault.After:
		count(res, local, remote)
		return writeRow(tx, r.Sealed, false)
	case vault.Equal:
		_, err := tx.Exec(`UPDATE records SET dirty = 0 WHERE id = ? AND vv = ?`, id, stored.Meta.VersionVector.String())
		return ioErrOrNil(err)
	case vault.Before:
		// A clean local copy is a version the server accepted, and the server only
		// keeps newer ones, so an older answer means it went back.
		rb, err := tx.Exec(`UPDATE records SET dirty = 1 WHERE id = ? AND dirty = 0`, id)
		if err != nil {
			return ioErr(err)
		}
		if n, err := rb.RowsAffected(); err != nil {
			return ioErr(err)
		} else if n == 1 {
			res.RolledBack++
		}
		return nil
	}
	return s.resolve(tx, local, remote, res)
}

func ioErrOrNil(err error) error {
	if err != nil {
		return ioErr(err)
	}
	return nil
}

// count adds a change to the result. Device records are never counted.
func count(res *ApplyResult, local, written *vault.Record) {
	if local.Kind == vault.RecordDevice || written.Kind == vault.RecordDevice {
		return
	}
	switch {
	case !live(local) && live(written):
		res.Added++
	case live(local) && live(written):
		res.Updated++
	case live(local) && !live(written):
		res.Deleted++
	}
}

// resolve handles a concurrent local / remote pair (see ApplyRemote).
func (s *Store) resolve(tx *sql.Tx, local, remote *vault.Record, res *ApplyResult) error {
	var winner, loser *vault.Record
	switch {
	case !live(local) && !live(remote):
		winner, loser = local, remote
	case !live(local):
		winner, loser = remote, local
		res.EditBeatDelete++
	case !live(remote):
		winner, loser = local, remote
		res.EditBeatDelete++
	case local.Kind == vault.RecordUnsupported || remote.Kind == vault.RecordUnsupported || local.Kind != remote.Kind:
		winner, loser = local, remote
		res.Skipped++
	default:
		winner, loser = local, remote
		if vault.NewerEdit(remote, local) {
			winner, loser = remote, local
		}
	}
	if err := s.newEdit(tx, winner, loser); err != nil {
		return err
	}
	if winner == remote {
		count(res, local, remote)
	}
	if !live(local) || !live(remote) || local.Kind != vault.RecordItem || remote.Kind != vault.RecordItem {
		return nil // folders, deletes and unsupported records get no conflict copy
	}
	cp, err := s.v.CopyAsNew(s.deviceID, loser, vault.CopyOptions{
		Parent: loser.Item.FolderID, NameSuffix: vault.ConflictSuffix, ConflictOf: loser.Meta.ID,
		Conflict: vault.NewConflictInfo(winner, loser),
	})
	if err != nil {
		return err
	}
	res.ConflictCopies++
	return writeRow(tx, cp, true)
}

// newEdit writes winner as a new local edit that follows both histories.
func (s *Store) newEdit(tx *sql.Tx, winner, loser *vault.Record) error {
	vv, err := vault.Merge(winner.Meta.VersionVector, loser.Meta.VersionVector)
	if err == nil {
		vv, err = vv.Bump(s.deviceID)
	}
	if err != nil {
		return err
	}
	sr, err := s.v.Reseal(winner, vault.RecordMeta{
		ID: winner.Meta.ID, VersionVector: vv, Deleted: winner.Kind == vault.RecordTombstone,
		ModifiedAt: time.Now().UTC().Format(time.RFC3339Nano), ModifiedBy: s.deviceID,
	})
	if err != nil {
		return err
	}
	return writeRow(tx, sr, true)
}

// Headers from the server

// AdoptRemoteHeader saves the server's newer header after a relogin (rules in
// vault.AdoptHeader). While locked, a few stored rows are tried to prove the
// account key. On success the vault is unlocked with the new header and the old
// wrapped key is truncated out of the WAL.
func (s *Store) AdoptRemoteHeader(k *vault.RemoteKey, h vault.Header) error {
	newRev, err := revInt64(h.Rev)
	if err != nil {
		return err
	}
	save := func(h vault.Header) error {
		return s.tx(func(tx *sql.Tx) error {
			res, err := tx.Exec(`UPDATE header SET kdf = ?, salt = ?, wrapped_account_key = ?, header_rev = ?
				WHERE id = 1 AND vault_id = ? AND header_rev < ?`,
				encodeKDF(h.KDF), h.KDF.Salt, h.WrappedAccountKey, newRev, h.VaultID, newRev)
			if err != nil {
				return ioErr(err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return vault.ErrConcurrentChange
			}
			return nil
		})
	}
	var samples []vault.SealedRecord
	if s.v.IsLocked() {
		if samples, err = s.sampleRows(5); err != nil {
			return err
		}
	}
	if len(samples) == 0 {
		err = s.v.AdoptHeader(k, h, nil, save)
	}
	for i := range samples {
		if err = s.v.AdoptHeader(k, h, &samples[i], save); vault.CodeOf(err) != vault.CodeTampered {
			break
		}
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.pendingCheckpoint = true
	s.mu.Unlock()
	s.retryCheckpoint()
	s.afterUnlock()
	return nil
}

// sampleRows returns up to n stored rows that parse (not opened).
func (s *Store) sampleRows(n int) ([]vault.SealedRecord, error) {
	rows, err := s.db.Query(selectRecord+" ORDER BY id LIMIT ?", n*4)
	if err != nil {
		return nil, ioErr(err)
	}
	defer rows.Close()
	var out []vault.SealedRecord
	for rows.Next() && len(out) < n {
		if sr, err := scanSealed(rows); err == nil {
			out = append(out, sr)
		}
	}
	return out, ioErrOrNil(rows.Err())
}

// Join

// CreateFromServer writes a new vault file at path for a device joining a synced
// vault: the server's header, deviceID, sync settings, the pulled rows (clean)
// and the quarantined ones, in one transaction. Same file rules as Create.
func CreateFromServer(path, deviceID string, v *vault.Vault, records []vault.SealedRecord, st SyncState, q []Quarantined) (s *Store, err error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, ErrExists
	}
	if err != nil {
		return nil, ioErr(err)
	}
	_ = f.Close() // empty file, nothing written
	var db *sql.DB
	defer func() {
		if err != nil {
			if db != nil {
				_ = db.Close() // already failing
			}
			removeVaultFiles(path)
		}
	}()
	if db, err = openDB(path); err != nil {
		return nil, err
	}
	if crypto.ValidateID(deviceID) != nil {
		return nil, vault.NewError(vault.CodeInvalidArgument, "Invalid device ID", nil)
	}
	st.Mode = ModeOnline
	if err = createSchemaWith(db, v.Header(), deviceID, newFile{records: records, dirty: false, sync: &st, quarantine: q}); err != nil {
		return nil, err
	}
	if err = checkpoint(db); err != nil {
		return nil, err
	}
	return &Store{db: db, path: path, v: v, deviceID: deviceID}, nil
}

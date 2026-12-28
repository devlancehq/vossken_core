package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

const (
	testOrigin = "https://vault.example.de:8443"
	testPin    = "sha256/ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
)

// twoStores returns device A (created here, sync on) and device B, which joined from A's
// header and rows (CreateFromServer), both unlocked.
func twoStores(t *testing.T) (a, b *Store, sk []byte) {
	t.Helper()
	a, _, sk = newStore(t)
	if err := a.EnableSync(testOrigin, []string{testPin}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddFolder("Work", nil); err != nil {
		t.Fatal(err)
	}
	h := a.Vault().Header()
	k, err := vault.BeginJoin(h.VaultID, h.KDF, pw1, sk)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	v, err := k.FinishJoin(h)
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := a.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	b, err = CreateFromServer(filepath.Join(t.TempDir(), "b.vault"), crypto.NewID(), v, rows,
		SyncState{Origin: testOrigin, Pins: []string{testPin}, LastSeq: 7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if a.DeviceID() == b.DeviceID() {
		t.Fatal("joined device has the same device ID")
	}
	return a, b, sk
}

func sealedOf(t *testing.T, s *Store, id string) vault.SealedRecord {
	t.Helper()
	rows, _, err := s.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Meta.ID == id {
			return r
		}
	}
	t.Fatalf("no row %s", id)
	return vault.SealedRecord{}
}

func remote(srs ...vault.SealedRecord) []Remote {
	out := make([]Remote, len(srs))
	for i, sr := range srs {
		out[i] = Remote{Sealed: sr, ID: sr.Meta.ID, Raw: []byte("raw-" + sr.Meta.ID + sr.Meta.VersionVector.String())}
	}
	return out
}

func apply(t *testing.T, s *Store, seq int64, srs ...vault.SealedRecord) ApplyResult {
	t.Helper()
	res, err := s.ApplyRemote(remote(srs...), seq)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func isDirty(t *testing.T, s *Store, id string) bool {
	t.Helper()
	var d int
	if err := s.db.QueryRow(`SELECT dirty FROM records WHERE id = ?`, id).Scan(&d); err != nil {
		t.Fatal(err)
	}
	return d == 1
}

func itemName(t *testing.T, s *Store, id string) string {
	t.Helper()
	rec, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Kind != vault.RecordItem {
		return "<" + map[vault.RecordKind]string{vault.RecordTombstone: "deleted", vault.RecordFolder: "folder"}[rec.Kind] + ">"
	}
	return rec.Item.Name
}

func TestSyncStateRoundTrip(t *testing.T) {
	s, _, _ := newStore(t)
	st, err := s.SyncState()
	if err != nil || st.Mode != ModeOffline || st.Origin != "" || st.Pins != nil {
		t.Fatalf("new vault: %+v %v", st, err)
	}
	if err := s.SetPins([]string{testPin}); !errors.Is(err, ErrSyncOff) {
		t.Fatalf("pins while offline: %v", err)
	}
	id, _ := s.AddItem(vault.Item{Name: "a"})
	exec1(t, s.db, `UPDATE records SET dirty = 0`)
	if err := s.EnableSync(testOrigin, []string{testPin}); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.DirtyCount(); n != 1 || !isDirty(t, s, id) {
		t.Fatal("enable did not mark every record dirty")
	}
	if err := s.EnableSync("", nil); vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("enable without server: %v", err)
	}
	if err := s.SetPins([]string{testPin, "sha256/other"}); err != nil {
		t.Fatal(err)
	}
	st, _ = s.SyncState()
	if st.Mode != ModeOnline || st.Origin != testOrigin || len(st.Pins) != 2 {
		t.Fatalf("online: %+v", st)
	}
	if err := s.DisableSync(); err != nil {
		t.Fatal(err)
	}
	st, _ = s.SyncState()
	if st.Mode != ModeOffline || st.Origin != "" || st.LastSeq != 0 {
		t.Fatalf("off: %+v", st)
	}
	// A broken row is TAMPERED, never "offline".
	exec1(t, s.db, `UPDATE sync_state SET mode = 'online', server_url = NULL`)
	if _, err := s.SyncState(); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("broken row: %v", err)
	}
}

// The "login needed" flag: only while sync is on, kept across a reopen
// and a new pin, cleared by turning sync off or on again. Never true while offline.
func TestLoginNeededFlag(t *testing.T) {
	s, path, sk := newStore(t)
	if err := s.SetLoginNeeded(true); !errors.Is(err, ErrSyncOff) {
		t.Fatalf("flag while offline: %v", err)
	}
	if err := s.EnableSync(testOrigin, []string{testPin}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SyncState(); st.LoginNeeded {
		t.Fatal("set after enable")
	}
	if err := s.SetLoginNeeded(true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPins([]string{"sha256/other"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = mustOpen(t, path, sk, pw1)
	s.Lock()
	if st, err := s.SyncState(); err != nil || !st.LoginNeeded {
		t.Fatalf("flag not kept (reopen, locked): %+v %v", st, err)
	}
	if err := s.SetLoginNeeded(false); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SyncState(); st.LoginNeeded {
		t.Fatal("not cleared")
	}
	_ = s.SetLoginNeeded(true)
	if err := s.DisableSync(); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SyncState(); st.LoginNeeded {
		t.Fatal("still set after turning sync off")
	}
	// A stray 1 on an offline row (never written by this code) still reads as off.
	exec1(t, s.db, `UPDATE sync_state SET login_needed = 1`)
	if st, _ := s.SyncState(); st.LoginNeeded {
		t.Fatal("flag reported while offline")
	}
	if err := s.EnableSync(testOrigin, []string{testPin}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SyncState(); st.LoginNeeded {
		t.Fatal("enable did not clear the flag")
	}
}

func TestJoinFile(t *testing.T) {
	a, b, _ := twoStores(t)
	st, _ := b.SyncState()
	if st.Mode != ModeOnline || st.LastSeq != 7 || st.Pins[0] != testPin {
		t.Fatalf("joined state %+v", st)
	}
	if n, _ := b.DirtyCount(); n != 0 {
		t.Fatal("rows from the server are dirty")
	}
	tree, _, err := b.Tree()
	if err != nil || len(tree.ListTree()) != 1 {
		t.Fatalf("joined tree: %v", err)
	}
	if a.Vault().Header().Wire() != b.Vault().Header().Wire() {
		t.Fatal("joined header differs")
	}
}

func TestApplyRemoteOrders(t *testing.T) {
	a, b, _ := twoStores(t)
	id, _ := a.AddItem(vault.Item{Name: "v1"})
	v1 := sealedOf(t, a, id)

	// New here.
	if res := apply(t, b, 10, v1); res.Added != 1 || itemName(t, b, id) != "v1" || isDirty(t, b, id) {
		t.Fatalf("new: %+v", res)
	}
	if st, _ := b.SyncState(); st.LastSeq != 10 {
		t.Fatal("last_seq not moved")
	}
	// Remote newer.
	if err := a.UpdateItem(id, revOf(t, a, id), setTo(vault.Item{Name: "v2"})); err != nil {
		t.Fatal(err)
	}
	if res := apply(t, b, 11, sealedOf(t, a, id)); res.Updated != 1 || itemName(t, b, id) != "v2" {
		t.Fatalf("newer: %+v", res)
	}
	// Remote older than a clean copy (one the server sent): it went back. Local
	// kept and pushed again.
	if res := apply(t, b, 12, v1); res != (ApplyResult{RolledBack: 1}) || itemName(t, b, id) != "v2" || !isDirty(t, b, id) {
		t.Fatalf("older: %+v", res)
	}
	// Equal: a dirty local copy is now on the server.
	apply(t, b, 13, sealedOf(t, a, id))
	if isDirty(t, b, id) {
		t.Fatal("equal row still dirty")
	}
	// last_seq never goes back.
	apply(t, b, 5)
	if st, _ := b.SyncState(); st.LastSeq != 13 {
		t.Fatalf("last_seq went back to %d", st.LastSeq)
	}
	// Remote delete (newer).
	if err := a.DeleteItem(id, revOf(t, a, id)); err != nil {
		t.Fatal(err)
	}
	if res := apply(t, b, -1, sealedOf(t, a, id)); res.Deleted != 1 || itemName(t, b, id) != "<deleted>" {
		t.Fatalf("delete: %+v", res)
	}
}

func TestApplyRemoteConcurrent(t *testing.T) {
	a, b, _ := twoStores(t)
	id, _ := a.AddItem(vault.Item{Name: "base"})
	apply(t, b, -1, sealedOf(t, a, id))

	// Edit vs edit: the newest edit wins, the other version is kept as a conflict copy.
	if err := b.UpdateItem(id, revOf(t, b, id), setTo(vault.Item{Name: "from b"})); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateItem(id, revOf(t, a, id), setTo(vault.Item{Name: "from a"})); err != nil {
		t.Fatal(err)
	}
	fromA := sealedOf(t, a, id) // a edited last: newer modifiedAt
	res := apply(t, b, -1, fromA)
	if res.ConflictCopies != 1 || res.Updated != 1 || itemName(t, b, id) != "from a" || !isDirty(t, b, id) {
		t.Fatalf("edit vs edit: %+v name %q", res, itemName(t, b, id))
	}
	merged := sealedOf(t, b, id)
	if merged.Meta.VersionVector.Compare(fromA.Meta.VersionVector) != vault.After {
		t.Fatal("resolved version does not dominate the remote one")
	}
	copies := 0
	all, _, _ := b.All()
	for _, r := range all {
		if r.Kind == vault.RecordItem && r.Item.ConflictOf == id {
			copies++
			if r.Item.Name != "from b (conflict copy)" || !isDirty(t, b, r.Meta.ID) {
				t.Fatalf("copy %q", r.Item.Name)
			}
		}
	}
	if copies != 1 {
		t.Fatalf("%d copies", copies)
	}

	// Edit (here) vs delete (remote): the edit wins and follows both.
	id2, _ := a.AddItem(vault.Item{Name: "keep me"})
	apply(t, b, -1, sealedOf(t, a, id2))
	if err := b.UpdateItem(id2, revOf(t, b, id2), setTo(vault.Item{Name: "edited"})); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteItem(id2, revOf(t, a, id2)); err != nil {
		t.Fatal(err)
	}
	del := sealedOf(t, a, id2)
	res = apply(t, b, -1, del)
	if res.EditBeatDelete != 1 || itemName(t, b, id2) != "edited" ||
		sealedOf(t, b, id2).Meta.VersionVector.Compare(del.Meta.VersionVector) != vault.After {
		t.Fatalf("edit vs delete: %+v", res)
	}
	// ... and the other way round on A: delete (here) vs edit (remote) → the edit comes back.
	res = apply(t, a, -1, sealedOf(t, b, id2))
	if itemName(t, a, id2) != "edited" {
		t.Fatalf("delete vs edit: %+v", res)
	}

	// Both deleted: stays deleted, written to follow both.
	id3, _ := a.AddItem(vault.Item{Name: "gone"})
	apply(t, b, -1, sealedOf(t, a, id3))
	_ = a.DeleteItem(id3, revOf(t, a, id3))
	_ = b.DeleteItem(id3, revOf(t, b, id3))
	res = apply(t, b, -1, sealedOf(t, a, id3))
	if itemName(t, b, id3) != "<deleted>" || res.ConflictCopies != 0 ||
		sealedOf(t, b, id3).Meta.VersionVector.Compare(sealedOf(t, a, id3).Meta.VersionVector) != vault.After {
		t.Fatalf("both deleted: %+v", res)
	}
}

func TestApplyRemoteFolderNoCopy(t *testing.T) {
	a, b, _ := twoStores(t)
	tree, _, _ := a.Tree()
	fid := tree.ListTree()[0].ID
	if err := b.RenameFolder(fid, revOf(t, b, fid), "Office"); err != nil {
		t.Fatal(err)
	}
	if err := a.RenameFolder(fid, revOf(t, a, fid), "Job"); err != nil {
		t.Fatal(err)
	}
	res := apply(t, b, -1, sealedOf(t, a, fid))
	tree, _, _ = b.Tree()
	if res.ConflictCopies != 0 || len(tree.ListTree()) != 1 || tree.ListTree()[0].Name != "Job" {
		t.Fatalf("folder: %+v", res)
	}
}

func TestApplyRemoteQuarantine(t *testing.T) {
	a, b, _ := twoStores(t)
	id, _ := a.AddItem(vault.Item{Name: "x"})
	good := sealedOf(t, a, id)

	bad := good
	bad.Blob = append([]byte(nil), good.Blob...)
	bad.Blob[len(bad.Blob)-1] ^= 1 // tampered ciphertext
	moved := good
	moved.Meta.ID = strings.Repeat("ab", 16) // a row moved to another ID
	rows := append(remote(bad, moved), Remote{ID: "junk", Raw: []byte("{not json"), Bad: QuarantineFormat})
	res, err := b.ApplyRemote(rows, 20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Quarantined != 3 || res.Added != 0 {
		t.Fatalf("quarantine: %+v", res)
	}
	if _, err := b.Get(id); vault.CodeOf(err) != vault.CodeNotFound {
		t.Fatalf("tampered row applied: %v", err)
	}
	// The seq still moves (the bad rows are not fetched forever) and the same rows again are
	// stored once.
	if _, err := b.ApplyRemote(rows, 21); err != nil {
		t.Fatal(err)
	}
	if n, _ := b.QuarantineCount(); n != 3 {
		t.Fatalf("%d quarantined", n)
	}
	if st, _ := b.SyncState(); st.LastSeq != 21 {
		t.Fatal("seq stuck")
	}
	// A huge ID is cut, not stored whole.
	if _, err := b.ApplyRemote([]Remote{{ID: strings.Repeat("x", 10000), Raw: []byte("r"), Bad: QuarantineFormat}}, -1); err != nil {
		t.Fatal(err)
	}
	var maxLen int
	_ = b.db.QueryRow(`SELECT MAX(LENGTH(id)) FROM quarantine`).Scan(&maxLen)
	if maxLen > maxQuarantineID {
		t.Fatalf("id of %d chars stored", maxLen)
	}
}

func TestApplyRemoteRepairsDamaged(t *testing.T) {
	a, b, _ := twoStores(t)
	id, _ := a.AddItem(vault.Item{Name: "x"})
	apply(t, b, -1, sealedOf(t, a, id))
	exec1(t, rawDB(t, b.path), `UPDATE records SET modified_by = ? WHERE id = ?`, strings.Repeat("0", 32), id)
	if _, err := b.Get(id); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatal("row not damaged")
	}
	if res := apply(t, b, -1, sealedOf(t, a, id)); res.Repaired != 1 || itemName(t, b, id) != "x" {
		t.Fatalf("repair: %+v", res)
	}
}

func TestDirtyAndMarkPushed(t *testing.T) {
	_, b, _ := twoStores(t)
	id, _ := b.AddItem(vault.Item{Name: "x"})
	d, err := b.Dirty()
	if err != nil || len(d) != 1 || d[0].Meta.ID != id {
		t.Fatalf("dirty %v", err)
	}
	// Edited again after the push read it: stays dirty.
	if err := b.UpdateItem(id, revOf(t, b, id), setTo(vault.Item{Name: "y"})); err != nil {
		t.Fatal(err)
	}
	if err := b.MarkPushed(d); err != nil || !isDirty(t, b, id) {
		t.Fatal("newer edit marked pushed")
	}
	d, _ = b.Dirty()
	if err := b.MarkPushed(d); err != nil || isDirty(t, b, id) {
		t.Fatal("pushed row still dirty")
	}
	b.Lock()
	if _, err := b.Dirty(); !errors.Is(err, vault.ErrLocked) {
		t.Fatal("dirty rows while locked")
	}
	if _, err := b.ApplyRemote(nil, 1); !errors.Is(err, vault.ErrLocked) {
		t.Fatal("apply while locked")
	}
}

func TestChangePasswordPublishing(t *testing.T) {
	s, path, sk := newStore(t)
	boom := errors.New("server unreachable")
	var sent vault.Header
	if err := s.ChangePasswordPublishing(pw2, func(h vault.Header) error { sent = h; return boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if sent.Rev != 2 || s.Vault().Header().Rev != 1 {
		t.Fatal("refused publish changed the vault")
	}
	// The app stops after the server took the header: the file keeps the old one.
	testHook = func(step string) error {
		if step == "published" {
			return errors.New("crash")
		}
		return nil
	}
	err := s.ChangePasswordPublishing(pw2, func(vault.Header) error { return nil })
	testHook = nil
	if err == nil {
		t.Fatal("crash not reported")
	}
	s.Close()
	s2 := mustOpen(t, path, sk, pw1) // the old password still opens this file
	if s2.Vault().Header().Rev != 1 {
		t.Fatal("header saved despite the crash")
	}
}

// The server has a newer header (password changed on A): B adopts it after a relogin with the
// new password — unlocked, and locked (the "login needed" unlock screen) after reopening the file.
func TestAdoptRemoteHeader(t *testing.T) {
	a, b, sk := twoStores(t)
	if _, err := b.AddItem(vault.Item{Name: "proof"}); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangePassword(pw2); err != nil {
		t.Fatal(err)
	}
	nh := a.Vault().Header()

	k, err := b.Vault().BeginRelogin(nh.KDF, pw2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	if err := b.AdoptRemoteHeader(k, nh); err != nil {
		t.Fatal(err)
	}
	// Saved: reopen and unlock with the new password.
	path := b.path
	b.Close()
	b2 := mustOpen(t, path, sk, pw2)
	if b2.Vault().Header().Rev != 2 {
		t.Fatal("not saved")
	}

	// Locked: a third password change on A, B is locked and adopts with the Secret Key.
	pw3 := []byte("third long master password")
	if err := a.ChangePassword(pw3); err != nil {
		t.Fatal(err)
	}
	h3 := a.Vault().Header()
	b2.Lock()
	k3, err := b2.Vault().BeginRelogin(h3.KDF, pw3, sk)
	if err != nil {
		t.Fatal(err)
	}
	defer k3.Wipe()
	if err := b2.AdoptRemoteHeader(k3, h3); err != nil {
		t.Fatal(err)
	}
	if b2.Vault().IsLocked() || b2.Vault().Header().Rev != 3 {
		t.Fatal("locked adopt")
	}
	// The same header again is not newer.
	k4, _ := b2.Vault().BeginRelogin(h3.KDF, pw3, nil)
	defer k4.Wipe()
	if err := b2.AdoptRemoteHeader(k4, h3); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("same header again: %v", err)
	}
}

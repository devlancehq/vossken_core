package store

import (
	"errors"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

func deviceRecordID(t *testing.T, s *Store, device string) string {
	t.Helper()
	recs, _, err := s.All()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Kind == vault.RecordDevice && r.Device.DeviceID == device {
			return r.Meta.ID
		}
	}
	return ""
}

// rowOf reads a stored row as it is (Sealed leaves device records out).
func rowOf(t *testing.T, s *Store, id string) vault.SealedRecord {
	t.Helper()
	sr, err := scanSealed(s.db.QueryRow(selectRecord+" WHERE id = ?", id))
	if err != nil {
		t.Fatal(err)
	}
	return sr
}

// The own device record: created once, edited after, never a second one; never an item.
func TestSetOwnDevice(t *testing.T) {
	a, b, _ := twoStores(t)
	if err := a.SetOwnDevice("  MacBook Air ", "macos"); err != nil {
		t.Fatal(err)
	}
	id := deviceRecordID(t, a, a.DeviceID())
	if id == "" || !isDirty(t, a, id) {
		t.Fatal("no dirty device record")
	}
	before := rowOf(t, a, id)
	if err := a.SetOwnDevice("MacBook Air", "macos"); err != nil { // unchanged: nothing written
		t.Fatal(err)
	}
	if rowOf(t, a, id).Meta.VersionVector.String() != before.Meta.VersionVector.String() {
		t.Fatal("unchanged name rewrote the record")
	}
	if err := a.SetOwnDevice("Work Mac", "macos"); err != nil {
		t.Fatal(err)
	}
	ds, err := a.DeviceRecords()
	if err != nil || len(ds) != 1 || ds[0].Name != "Work Mac" || ds[0].DeviceID != a.DeviceID() {
		t.Fatalf("records: %+v %v", ds, err)
	}
	for _, bad := range []struct{ name, platform string }{{"x", ""}, {"x", "Mac OS"}, {"a\tb", "macos"}} {
		if err := a.SetOwnDevice(bad.name, bad.platform); vault.CodeOf(err) != vault.CodeInvalidArgument {
			t.Errorf("%q / %q: %v", bad.name, bad.platform, err)
		}
	}

	// Not an item: no tree entry, no item call reads or changes it, not in an export.
	tr, _, err := a.Tree()
	if err != nil || tr.Record(id) != nil {
		t.Fatal("device record in the tree")
	}
	if items, _ := tr.ListItems(nil); len(items) != 0 {
		t.Fatalf("items: %+v", items)
	}
	if _, err := a.Get(id); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("Get: %v", err)
	}
	rev := vault.Rev(&vault.Record{Meta: rowOf(t, a, id).Meta})
	if err := a.DeleteItem(id, rev); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("DeleteItem: %v", err)
	}
	if _, _, err := a.DuplicateItem(id, "copy"); err == nil {
		t.Fatal("duplicated a device record")
	}
	good, _, err := a.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range good {
		if r.Meta.ID == id {
			t.Fatal("device record in the export")
		}
	}

	// B gets A's record from the server: listed as A's, B's own write is separate.
	apply(t, b, 1, rowOf(t, a, id))
	if err := b.SetOwnDevice("Pixel", "android"); err != nil {
		t.Fatal(err)
	}
	ds, err = b.DeviceRecords()
	if err != nil || len(ds) != 2 {
		t.Fatalf("B's records: %+v %v", ds, err)
	}
	if got := rowOf(t, b, id); got.Meta.VersionVector.String() != rowOf(t, a, id).Meta.VersionVector.String() {
		t.Fatal("B changed A's record")
	}
}

// Hiding keeps the name; it also works without a record and only once per ID.
func TestHideDevice(t *testing.T) {
	a, b, _ := twoStores(t)
	if err := a.SetOwnDevice("Mac", "macos"); err != nil {
		t.Fatal(err)
	}
	gone := crypto.NewID()
	for _, s := range []*Store{a, b} {
		for range 2 {
			if err := s.HideDevice(gone, "ios"); err != nil {
				t.Fatal(err)
			}
		}
		ds, err := s.DeviceRecords()
		if err != nil || len(ds) != 1 || len(ds[0].Hides) != 1 || ds[0].Hides[0] != gone {
			t.Fatalf("records: %+v %v", ds, err)
		}
	}
	if ds, _ := a.DeviceRecords(); ds[0].Name != "Mac" || ds[0].Platform != "macos" {
		t.Fatalf("name lost: %+v", ds)
	}
	if err := a.HideDevice("nope", "ios"); vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("bad ID: %v", err)
	}
}

// A pulled device record is not counted as an added item.
func TestDeviceRecordNotCounted(t *testing.T) {
	a, b, _ := twoStores(t)
	if err := a.SetOwnDevice("Mac", "macos"); err != nil {
		t.Fatal(err)
	}
	if res := apply(t, b, 1, rowOf(t, a, deviceRecordID(t, a, a.DeviceID()))); res.Added != 0 || res.Updated != 0 {
		t.Fatalf("counted: %+v", res)
	}
}

func TestSignedOutAndRejoin(t *testing.T) {
	a, _, _ := twoStores(t)
	if err := a.SetOwnDevice("Mac", "macos"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetLoginNeeded(true); err != nil {
		t.Fatal(err)
	}
	if err := a.Rejoin(crypto.NewID()); vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("rejoin while not signed out: %v", err)
	}
	if err := a.SetSignedOut(); err != nil {
		t.Fatal(err)
	}
	st, err := a.SyncState()
	if err != nil || !st.SignedOut || st.LoginNeeded {
		t.Fatalf("state: %+v %v", st, err)
	}
	if _, err := a.NoteDevices([]SeenDevice{{ID: crypto.NewID()}}); err != nil {
		t.Fatal(err)
	}
	old := a.DeviceID()
	if err := a.Rejoin(old); vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("same ID: %v", err)
	}
	newID := crypto.NewID()
	if err := a.Rejoin(newID); err != nil {
		t.Fatal(err)
	}
	st, err = a.SyncState()
	if err != nil || st.SignedOut || st.LastSeq != 0 || st.Mode != ModeOnline || a.DeviceID() != newID {
		t.Fatalf("after rejoin: %+v %v %s", st, err, a.DeviceID())
	}
	if ids, _ := a.NewDevices(); len(ids) != 0 {
		t.Fatal("seen devices kept")
	}
	// The new ID is stored.
	a.Close()
	s := mustOpen(t, a.path, nil, nil)
	if s.DeviceID() != newID {
		t.Fatal("device ID not saved")
	}

	// Turn off clears the flag; offline it can't be set.
	if err := s.SetSignedOut(); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableSync(); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SyncState(); st.SignedOut {
		t.Fatal("signed out after turn off")
	}
	if err := s.SetSignedOut(); !errors.Is(err, ErrSyncOff) {
		t.Fatalf("offline: %v", err)
	}
}

// the new-device notice: the first list after turn on is known; later unknown IDs are new until acknowledged,
// except this device's and devices already signed out.
func TestNoteDevices(t *testing.T) {
	a, _, _ := twoStores(t)
	x, y, z, r := crypto.NewID(), crypto.NewID(), crypto.NewID(), crypto.NewID()
	if n, err := a.NoteDevices([]SeenDevice{{ID: a.DeviceID()}, {ID: x}}); err != nil || n != 0 {
		t.Fatalf("seed: %d %v", n, err)
	}
	n, err := a.NoteDevices([]SeenDevice{{ID: a.DeviceID()}, {ID: x}, {ID: y}, {ID: r, Revoked: true}, {ID: "bad"}})
	if err != nil || n != 1 {
		t.Fatalf("second list: %d %v", n, err)
	}
	if ids, err := a.NewDevices(); err != nil || len(ids) != 1 || ids[0] != y {
		t.Fatalf("new: %v %v", ids, err)
	}
	if err := a.AckDevices(); err != nil {
		t.Fatal(err)
	}
	if n, _ := a.NoteDevices([]SeenDevice{{ID: y}, {ID: z}}); n != 1 {
		t.Fatalf("after ack: %d", n)
	}
	// Turning sync off and on again forgets them: the next list is a new seed.
	if err := a.DisableSync(); err != nil {
		t.Fatal(err)
	}
	if err := a.EnableSync(testOrigin, []string{testPin}); err != nil {
		t.Fatal(err)
	}
	if n, _ := a.NoteDevices([]SeenDevice{{ID: crypto.NewID()}}); n != 0 {
		t.Fatalf("after turn on: %d", n)
	}
}

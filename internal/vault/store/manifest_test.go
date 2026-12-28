package store

import (
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

const otherDevice = "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"

func TestKeepManifest(t *testing.T) {
	a, _, _ := twoStores(t)
	v := a.Vault()
	first, err := v.SealManifest(a.DeviceID(), 3, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	keep := func(sr vault.SealedRecord, want vault.Order) {
		t.Helper()
		if got, err := a.KeepManifest(sr); err != nil || got != want {
			t.Fatalf("KeepManifest = %v, %v; want %v", got, err, want)
		}
	}
	keep(first, vault.After)
	keep(first, vault.Equal)
	m1, _ := v.OpenManifest(first)
	second, _ := v.SealManifest(otherDevice, 3, m1, nil)
	keep(second, vault.After)
	keep(first, vault.Before)
	// A branch beside the kept version.
	branch, _ := v.SealManifest(a.DeviceID(), 3, m1, nil)
	keep(branch, vault.Concurrent)

	ms, err := a.Manifests()
	if err != nil || len(ms) != 1 || ms[second.Meta.ID].Meta.VersionVector.Compare(second.Meta.VersionVector) != vault.Equal {
		t.Fatalf("Manifests = %+v, %v", ms, err)
	}
	// Starting over clears it.
	if err := a.ResetServerSeq(); err != nil {
		t.Fatal(err)
	}
	if ms, _ := a.Manifests(); len(ms) != 0 {
		t.Fatal("manifest kept after the server lost data")
	}
	keep(first, vault.After)
	if err := a.DisableSync(); err != nil {
		t.Fatal(err)
	}
	if ms, _ := a.Manifests(); len(ms) != 0 {
		t.Fatal("manifest kept after sync was turned off")
	}
}

func TestVersions(t *testing.T) {
	a, b, _ := twoStores(t)
	id, _ := a.AddItem(vault.Item{Name: "v1"})
	apply(t, b, 10, sealedOf(t, a, id))
	vs, err := b.Versions()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := vs[id]
	if !ok || got.Dirty || got.Deleted || got.VersionVector.Compare(sealedOf(t, a, id).Meta.VersionVector) != vault.Equal {
		t.Fatalf("version %+v", got)
	}
	if err := b.DeleteItem(id, revOf(t, b, id)); err != nil {
		t.Fatal(err)
	}
	if vs, _ := b.Versions(); !vs[id].Dirty || !vs[id].Deleted {
		t.Fatalf("after delete %+v", vs[id])
	}
}

// An older answer is a rollback only if the local copy was one the server had.
func TestOlderThanLocalEditIsNoRollback(t *testing.T) {
	a, b, _ := twoStores(t)
	id, _ := a.AddItem(vault.Item{Name: "v1"})
	v1 := sealedOf(t, a, id)
	apply(t, b, 10, v1)
	if err := b.UpdateItem(id, revOf(t, b, id), setTo(vault.Item{Name: "v2"})); err != nil {
		t.Fatal(err)
	}
	if res := apply(t, b, 11, v1); res != (ApplyResult{}) || itemName(t, b, id) != "v2" || !isDirty(t, b, id) {
		t.Fatalf("older than a local edit: %+v", res)
	}
}

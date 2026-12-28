package vault

import (
	"errors"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// idInShard returns a valid record ID in shard n, made unique by i.
func idInShard(n, i int) string {
	return hexByte(n*4) + strings.Repeat("0", 28) + hexByte(i)
}

func hexByte(b int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&15]})
}

func TestShardOf(t *testing.T) {
	for id, want := range map[string]int{
		"00" + strings.Repeat("a", 30): 0,
		"03" + strings.Repeat("a", 30): 0,
		"04" + strings.Repeat("a", 30): 1,
		"ff" + strings.Repeat("a", 30): 63,
		"zz" + strings.Repeat("a", 30): -1,
		"ff":                           -1,
	} {
		if got := ShardOf(id); got != want {
			t.Errorf("ShardOf(%q) = %d, want %d", id, got, want)
		}
	}
}

func TestManifestIDs(t *testing.T) {
	v, _ := mustCreate(t)
	ids, err := v.ManifestIDs()
	if err != nil || len(ids) != ManifestShards {
		t.Fatalf("ids = %d, %v", len(ids), err)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if crypto.ValidateID(id) != nil || seen[id] {
			t.Fatalf("bad or repeated shard ID %q", id)
		}
		seen[id] = true
	}
	again, _ := v.ManifestIDs()
	if again[7] != ids[7] {
		t.Fatal("shard IDs are not stable")
	}
	other, _ := mustCreate(t)
	if o, _ := other.ManifestIDs(); o[7] == ids[7] {
		t.Fatal("two vaults share shard IDs")
	}
	v.Lock()
	if _, err := v.ManifestIDs(); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
}

func TestManifestRoundTrip(t *testing.T) {
	v, _ := mustCreate(t)
	vv1, _ := VersionVector{}.Bump(dev1)
	vv2, _ := vv1.Bump(dev2)
	entries := []ManifestEntry{
		{ID: idInShard(5, 1), VersionVector: vv1},
		{ID: idInShard(5, 2), VersionVector: vv2, Deleted: true},
	}
	sr, err := v.SealManifest(dev1, 5, nil, entries)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := v.ManifestIDs()
	if sr.Meta.ID != ids[5] || sr.Meta.ModifiedBy != dev1 || sr.Meta.VersionVector.String() != vv1.String() {
		t.Fatalf("meta %+v", sr.Meta)
	}
	want := `{"schema":1,"kind":"manifest","shard":5,"entries":[{"id":"` + entries[0].ID + `","vv":` +
		jsonString(vv1.String()) + `,"deleted":false},{"id":"` + entries[1].ID + `","vv":` + jsonString(vv2.String()) + `,"deleted":true}]}`
	if got := string(plaintextOf(t, v, sr)); got != want {
		t.Fatalf("plaintext %s\nwant      %s", got, want)
	}
	m, err := v.OpenManifest(sr)
	if err != nil || m.Shard != 5 || len(m.Entries) != 2 || !m.Entries[1].Deleted ||
		m.Entries[1].VersionVector.Compare(vv2) != Equal {
		t.Fatalf("opened %+v, %v", m, err)
	}
	// The next version follows the last one.
	next, err := v.SealManifest(dev2, 5, m, entries[:1])
	if err != nil || next.Meta.VersionVector.Compare(sr.Meta.VersionVector) != After {
		t.Fatalf("next %+v, %v", next.Meta, err)
	}
	// An ordinary record never opens as a shard; a shard is not an item.
	item, _ := v.NewItem(dev1, sampleItem())
	if _, err := v.OpenManifest(item); CodeOf(err) != CodeTampered {
		t.Fatalf("item opened as shard: %v", err)
	}
	if rec, err := v.OpenRecord(sr); err != nil || rec.Kind != RecordUnsupported {
		t.Fatalf("shard as record: %+v, %v", rec, err)
	}
	// Changed metadata or another vault's shard: TAMPERED.
	moved := sr
	moved.Meta.ModifiedBy = dev2
	if _, err := v.OpenManifest(moved); CodeOf(err) != CodeTampered {
		t.Fatalf("changed meta: %v", err)
	}
	other, _ := mustCreate(t)
	if _, err := other.OpenManifest(sr); CodeOf(err) != CodeTampered {
		t.Fatalf("other vault: %v", err)
	}
}

func TestManifestRules(t *testing.T) {
	v, _ := mustCreate(t)
	vv, _ := VersionVector{}.Bump(dev1)
	a, b := idInShard(3, 1), idInShard(3, 2)
	for name, es := range map[string][]ManifestEntry{
		"wrong shard": {{ID: idInShard(4, 1), VersionVector: vv}},
		"unsorted":    {{ID: b, VersionVector: vv}, {ID: a, VersionVector: vv}},
		"duplicate":   {{ID: a, VersionVector: vv}, {ID: a, VersionVector: vv}},
		"bad ID":      {{ID: "nope", VersionVector: vv}},
	} {
		if _, err := v.SealManifest(dev1, 3, nil, es); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, n := range []int{-1, ManifestShards} {
		if _, err := v.SealManifest(dev1, n, nil, nil); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("shard %d: %v", n, err)
		}
	}
	// An empty shard is fine.
	if _, err := v.SealManifest(dev1, 3, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeManifest(t *testing.T) {
	vv, _ := VersionVector{}.Bump(dev1)
	id := idInShard(2, 1)
	entry := `{"id":"` + id + `","vv":` + jsonString(vv.String()) + `,"deleted":false}`
	ok := `{"schema":1,"kind":"manifest","shard":2,"entries":[` + entry + `]}`
	if m, err := decodeManifest(RecordMeta{}, 2, []byte(ok)); err != nil || len(m.Entries) != 1 {
		t.Fatalf("ok: %+v, %v", m, err)
	}
	if _, err := decodeManifest(RecordMeta{}, 2, []byte(`{"schema":2,"kind":"manifest"}`)); !errors.Is(err, ErrManifestUnsupported) {
		t.Fatalf("newer schema: %v", err)
	}
	for name, pt := range map[string]string{
		"not JSON":      `{`,
		"other shard":   strings.Replace(ok, `"shard":2`, `"shard":3`, 1),
		"other kind":    strings.Replace(ok, `"manifest"`, `"item"`, 1),
		"unknown field": strings.Replace(ok, `"shard":2`, `"shard":2,"x":1`, 1),
		"bad vv":        strings.Replace(ok, jsonString(vv.String()), `"{}"`, 1),
		"trailing":      ok + `{}`,
	} {
		if _, err := decodeManifest(RecordMeta{}, 2, []byte(pt)); CodeOf(err) != CodeTampered {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func jsonString(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

package vault

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// The vault manifest is ManifestShards sealed records that together list the
// latest version the server accepted of every other record. Devices write them
// at the end of a sync; after a full pull a device checks that it holds every
// version they list, so a server can't hide rows or serve old versions to a
// device that has seen them. To the server a shard is an ordinary record. On
// devices shards live apart from items: never listed, counted or exported.
//
// A record belongs to shard (first byte of its ID) / 4. A shard's own record ID
// is the first 16 bytes of HMAC-SHA256(manifestKey, "shard|<n>"), with
// manifestKey = HKDF(accountKey, "vault/manifest/v1"). Its plaintext, entries
// sorted by ID:
//
//	{"schema":1,"kind":"manifest","shard":<n>,"entries":[{"id":…,"vv":…,"deleted":…},…]}

// ManifestShards is the number of shards.
const ManifestShards = 64

// ManifestEntry is one record version the server accepted.
type ManifestEntry struct {
	ID            string
	VersionVector VersionVector
	Deleted       bool
}

// Manifest is one opened shard.
type Manifest struct {
	Meta    RecordMeta
	Shard   int
	Entries []ManifestEntry // sorted by ID, every ID in Shard
}

// ErrManifestUnsupported: a shard written by a newer version. It is left alone.
var ErrManifestUnsupported = errors.New("vault: manifest needs a newer version")

// ShardOf returns the shard of a record ID, or -1 for an invalid ID.
func ShardOf(recordID string) int {
	if crypto.ValidateID(recordID) != nil {
		return -1
	}
	b, err := strconv.ParseUint(recordID[:2], 16, 8)
	if err != nil {
		return -1
	}
	return int(b) / 4
}

// ManifestIDs returns the record ID of every shard, by shard number.
func (v *Vault) ManifestIDs() ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var ids []string
	err := v.withKeys(func(k *unlockedKeys) error {
		mk, err := crypto.DeriveManifestKey(k.accountKey)
		if err != nil {
			return err
		}
		defer crypto.Wipe(mk)
		ids = make([]string, ManifestShards)
		for n := range ids {
			m := hmac.New(sha256.New, mk)
			m.Write([]byte("shard|" + strconv.Itoa(n)))
			ids[n] = hex.EncodeToString(m.Sum(nil)[:16])
		}
		return nil
	})
	return ids, err
}

type manifestJSON struct {
	Schema  int                 `json:"schema"`
	Kind    string              `json:"kind"`
	Shard   int                 `json:"shard"`
	Entries []manifestEntryJSON `json:"entries"`
}

type manifestEntryJSON struct {
	ID      string `json:"id"`
	VV      string `json:"vv"`
	Deleted bool   `json:"deleted"`
}

// SealManifest seals a new version of shard with entries: base's version bumped
// for device, or a first version if base is nil. entries must be sorted by ID and
// belong to shard.
func (v *Vault) SealManifest(device string, shard int, base *Manifest, entries []ManifestEntry) (SealedRecord, error) {
	if shard < 0 || shard >= ManifestShards {
		return SealedRecord{}, invalidArg("Invalid manifest shard")
	}
	if err := checkEntries(shard, entries); err != nil {
		return SealedRecord{}, invalidArg("Invalid manifest entries")
	}
	ids, err := v.ManifestIDs()
	if err != nil {
		return SealedRecord{}, err
	}
	var vv VersionVector
	if base != nil {
		if base.Shard != shard {
			return SealedRecord{}, invalidArg("Invalid manifest shard")
		}
		vv = base.Meta.VersionVector
	}
	if vv, err = vv.Bump(device); err != nil {
		return SealedRecord{}, err
	}
	j := manifestJSON{Schema: 1, Kind: "manifest", Shard: shard, Entries: make([]manifestEntryJSON, len(entries))}
	for i, e := range entries {
		j.Entries[i] = manifestEntryJSON{ID: e.ID, VV: e.VersionVector.String(), Deleted: e.Deleted}
	}
	pt, err := json.Marshal(j)
	if err != nil {
		return SealedRecord{}, err
	}
	_, modifiedAt := timestamps()
	meta := RecordMeta{ID: ids[shard], VersionVector: vv, ModifiedAt: modifiedAt, ModifiedBy: device}
	return v.sealWithMeta(meta, pt)
}

// sealWithMeta seals plaintext under a new item key with the given metadata.
func (v *Vault) sealWithMeta(meta RecordMeta, plaintext []byte) (SealedRecord, error) {
	defer crypto.Wipe(plaintext)
	v.mu.Lock()
	defer v.mu.Unlock()
	var sr SealedRecord
	err := v.withKeys(func(k *unlockedKeys) error {
		itemKey := crypto.RandomBytes(crypto.KeySize)
		defer crypto.Wipe(itemKey)
		keyAAD, err := crypto.ItemKeyAAD(v.header.VaultID, meta.ID)
		if err != nil {
			return err
		}
		wrapped, err := crypto.Seal(k.accountKey, itemKey, keyAAD)
		if err != nil {
			return err
		}
		blob, err := sealBlob(itemKey, plaintext, meta, v.header.VaultID)
		if err != nil {
			return err
		}
		sr = SealedRecord{Meta: meta, WrappedKey: wrapped, Blob: blob}
		return nil
	})
	return sr, err
}

// OpenManifest checks and decrypts a shard. A failed check is TAMPERED; a shard
// from a newer version is ErrManifestUnsupported.
func (v *Vault) OpenManifest(sr SealedRecord) (*Manifest, error) {
	ids, err := v.ManifestIDs()
	if err != nil {
		return nil, err
	}
	shard := -1
	for n, id := range ids {
		if id == sr.Meta.ID {
			shard = n
		}
	}
	if shard < 0 || sr.Meta.Deleted {
		return nil, tampered(errors.New("not a manifest shard"))
	}
	v.mu.Lock()
	var pt []byte
	err = v.withKeys(func(k *unlockedKeys) error {
		itemKey, err := unwrapItemKey(k.accountKey, v.header.VaultID, sr)
		if err != nil {
			return err
		}
		defer crypto.Wipe(itemKey)
		aad, err := sr.Meta.AAD(v.header.VaultID)
		if err != nil {
			return tampered(err)
		}
		if pt, err = crypto.Open(itemKey, sr.Blob, aad); err != nil {
			return tampered(err)
		}
		return nil
	})
	v.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return decodeManifest(sr.Meta, shard, pt)
}

func decodeManifest(meta RecordMeta, shard int, pt []byte) (*Manifest, error) {
	var probe struct {
		Schema json.RawMessage `json:"schema"`
	}
	if json.Unmarshal(pt, &probe) != nil {
		return nil, tampered(errors.New("manifest is not JSON"))
	}
	if string(probe.Schema) != "1" {
		return nil, ErrManifestUnsupported
	}
	var j manifestJSON
	dec := json.NewDecoder(bytes.NewReader(pt))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil || dec.More() || j.Kind != "manifest" || j.Shard != shard {
		return nil, tampered(errors.New("malformed manifest"))
	}
	m := &Manifest{Meta: meta, Shard: shard, Entries: make([]ManifestEntry, len(j.Entries))}
	for i, e := range j.Entries {
		vv, err := ParseVersionVector([]byte(e.VV))
		if err != nil || vv.Len() == 0 {
			return nil, tampered(errors.New("malformed manifest entry"))
		}
		m.Entries[i] = ManifestEntry{ID: e.ID, VersionVector: vv, Deleted: e.Deleted}
	}
	if err := checkEntries(shard, m.Entries); err != nil {
		return nil, tampered(err)
	}
	return m, nil
}

// checkEntries: every ID valid and in shard, sorted, no duplicates.
func checkEntries(shard int, entries []ManifestEntry) error {
	for i, e := range entries {
		if ShardOf(e.ID) != shard || (i > 0 && entries[i-1].ID >= e.ID) {
			return errors.New("manifest entries out of order or in the wrong shard")
		}
	}
	return nil
}

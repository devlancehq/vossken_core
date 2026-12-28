package sync

import (
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
	"github.com/devlancehq/vossken_core/protocol"
)

// Rows on the wire are exactly the rows in the vault file. The server can't check
// them; the device verifies each one in store.ApplyRemote before applying it.

// toWire converts a stored row into its wire form.
func toWire(sr vault.SealedRecord) protocol.Record {
	return protocol.Record{
		Blob:       protocol.EncodeBase64(sr.Blob),
		Deleted:    sr.Meta.Deleted,
		ID:         sr.Meta.ID,
		ModifiedAt: sr.Meta.ModifiedAt,
		ModifiedBy: sr.Meta.ModifiedBy,
		VV:         sr.Meta.VersionVector.String(),
		WrappedKey: protocol.EncodeBase64(sr.WrappedKey),
	}
}

// fromWire parses a row from the server. A malformed row becomes a quarantine
// entry, not an error, so one bad row doesn't stop the rest.
func fromWire(r protocol.Record) store.Remote {
	raw := protocol.Marshal(r)
	if _, err := r.Validate(); err != nil {
		return store.Remote{ID: r.ID, Raw: raw, Bad: store.QuarantineFormat}
	}
	vv, err := protocol.ParseVersionVector([]byte(r.VV))
	if err != nil || vv.String() != r.VV {
		return store.Remote{ID: r.ID, Raw: raw, Bad: store.QuarantineFormat}
	}
	blob, err1 := protocol.DecodeBase64(r.Blob)
	wk, err2 := protocol.DecodeBase64(r.WrappedKey)
	if err1 != nil || err2 != nil {
		return store.Remote{ID: r.ID, Raw: raw, Bad: store.QuarantineFormat}
	}
	return store.Remote{
		ID:  r.ID,
		Raw: raw,
		Sealed: vault.SealedRecord{
			Meta: vault.RecordMeta{
				ID: r.ID, VersionVector: vv, Deleted: r.Deleted, ModifiedAt: r.ModifiedAt, ModifiedBy: r.ModifiedBy,
			},
			WrappedKey: wk,
			Blob:       blob,
		},
	}
}

// wireSize estimates a row's size in a push body.
func wireSize(r protocol.Record) int {
	return len(r.Blob) + len(r.WrappedKey) + len(r.VV) + len(r.ID) + len(r.ModifiedAt) + len(r.ModifiedBy) + 120
}

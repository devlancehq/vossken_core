// Package backup implements encrypted export, restore onto a new device, and
// import (Merge / Replace) into an existing vault.
//
// File:
//
//	{"kind":"vault-backup","format":1,"exportedAt":"…",
//	 "header":{"headerRev":…,"kdf":{…},"salt":"…","vaultId":"…","wrappedAccountKey":"…"},
//	 "body":"<base64 sealed blob>"}
//
// body = Seal(backupKey, canonical {"records":[…]}, AAD), where
// backupKey = HKDF(accountKey, "vault/backup/v1") and
// AAD = vault:<vaultId>|backup|1|<exportedAt>|<hex SHA-256(header bytes)>|v1.
// Records and their metadata can't be read without the keys, and a changed or
// truncated body is refused before anything is written.
package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

const (
	fileKind   = "vault-backup"
	fileFormat = 1
)

// Limits, checked before anything is decoded or derived. Variables so tests can lower them.
var (
	maxFileBytes int64 = 256 << 20
	maxRecords         = 100_000
)

var (
	ErrNotBackup = vault.NewError(vault.CodeInvalidArgument, "This file is not a Vossken backup", nil)
	ErrNewer     = vault.NewError(vault.CodeInvalidArgument, "This backup needs a newer Vossken version", nil)
	ErrTooLarge  = vault.NewError(vault.CodeInvalidArgument, "The backup is too large", nil)
	ErrExists    = vault.NewError(vault.CodeInvalidArgument, "A file already exists at this path", nil)
)

// fileJSON fields are in file order. The file must be exactly
// json.Marshal(fileJSON) + "\n".
type fileJSON struct {
	Kind       string          `json:"kind"`
	Format     int             `json:"format"`
	ExportedAt string          `json:"exportedAt"`
	Header     json.RawMessage `json:"header"`
	Body       string          `json:"body"`
}

// headerJSON is the canonical header; its exact bytes are hashed into the body AAD.
type headerJSON struct {
	HeaderRev         uint64  `json:"headerRev"`
	KDF               kdfJSON `json:"kdf"`
	Salt              string  `json:"salt"`
	VaultID           string  `json:"vaultId"`
	WrappedAccountKey string  `json:"wrappedAccountKey"`
}

type kdfJSON struct {
	Alg       string `json:"alg"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Time      uint32 `json:"time"`
}

// bodyJSON and rowJSON are canonical; rows are sorted by id.
type bodyJSON struct {
	Records []rowJSON `json:"records"`
}

type rowJSON struct {
	Blob       string `json:"blob"`
	Deleted    bool   `json:"deleted"`
	ID         string `json:"id"`
	ModifiedAt string `json:"modifiedAt"`
	ModifiedBy string `json:"modifiedBy"`
	VV         string `json:"vv"` // exact canonical bytes (part of the record AAD)
	WrappedKey string `json:"wrappedKey"`
}

var b64 = base64.StdEncoding.Strict()

// marshal encodes without HTML escaping.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic("backup: encoding failed") // only plain strings and numbers: can't happen
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// strictCanonical decodes b into v (no unknown keys) and requires that
// re-encoding gives exactly b.
func strictCanonical(b []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return bytes.Equal(marshal(v), b)
}

func encodeHeader(h vault.Header) []byte {
	return marshal(headerJSON{
		HeaderRev:         h.Rev,
		KDF:               kdfJSON{Alg: h.KDF.Alg, MemoryKiB: h.KDF.MemoryKiB, Threads: h.KDF.Threads, Time: h.KDF.Time},
		Salt:              b64.EncodeToString(h.KDF.Salt),
		VaultID:           h.VaultID,
		WrappedAccountKey: b64.EncodeToString(h.WrappedAccountKey),
	})
}

// parsedFile is a backup file after the outer, unauthenticated checks.
type parsedFile struct {
	exportedAt string
	header     vault.Header
	headerHash []byte
	body       []byte
}

// parseFile checks the outer layer: size, canonical JSON, kind, format, header. Nothing is derived.
func parseFile(raw []byte) (*parsedFile, error) {
	if int64(len(raw)) > maxFileBytes {
		return nil, ErrTooLarge
	}
	// Check the format first, so a newer file says "newer" and not "not a backup".
	var probe struct {
		Kind   string          `json:"kind"`
		Format json.RawMessage `json:"format"`
	}
	if json.Unmarshal(raw, &probe) != nil || probe.Kind != fileKind {
		return nil, ErrNotBackup
	}
	if string(probe.Format) != "1" {
		return nil, ErrNewer
	}
	var f fileJSON
	if !bytes.HasSuffix(raw, []byte("\n")) || !strictCanonical(bytes.TrimSuffix(raw, []byte("\n")), &f) {
		return nil, ErrNotBackup
	}
	if _, err := time.Parse(time.RFC3339Nano, f.ExportedAt); err != nil {
		return nil, ErrNotBackup
	}
	var hj headerJSON
	if !strictCanonical(f.Header, &hj) || hj.HeaderRev < 1 || hj.HeaderRev > math.MaxInt64 {
		return nil, ErrNotBackup
	}
	salt, err1 := b64.DecodeString(hj.Salt)
	wrapped, err2 := b64.DecodeString(hj.WrappedAccountKey)
	body, err3 := b64.DecodeString(f.Body)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, ErrNotBackup
	}
	sum := sha256.Sum256(f.Header)
	return &parsedFile{
		exportedAt: f.ExportedAt,
		header: vault.Header{VaultID: hj.VaultID, Rev: hj.HeaderRev, WrappedAccountKey: wrapped,
			KDF: crypto.KDFParams{Alg: hj.KDF.Alg, MemoryKiB: hj.KDF.MemoryKiB, Threads: hj.KDF.Threads, Time: hj.KDF.Time, Salt: salt}},
		headerHash: sum[:],
		body:       body,
	}, nil
}

func encodeFile(exportedAt string, header []byte, body []byte) []byte {
	return append(marshal(fileJSON{Kind: fileKind, Format: fileFormat, ExportedAt: exportedAt,
		Header: header, Body: b64.EncodeToString(body)}), '\n')
}

func encodeBody(records []vault.SealedRecord) []byte {
	rows := make([]rowJSON, len(records))
	for i, sr := range records {
		rows[i] = rowJSON{
			Blob: b64.EncodeToString(sr.Blob), Deleted: sr.Meta.Deleted, ID: sr.Meta.ID,
			ModifiedAt: sr.Meta.ModifiedAt, ModifiedBy: sr.Meta.ModifiedBy,
			VV: sr.Meta.VersionVector.String(), WrappedKey: b64.EncodeToString(sr.WrappedKey),
		}
	}
	return marshal(bodyJSON{Records: rows})
}

var errBadBody = errors.New("backup body is not canonical")

// parseBody strictly parses the decrypted record list: canonical JSON, ids
// strictly increasing, every column well formed. Anything else is TAMPERED.
func parseBody(pt []byte) ([]vault.SealedRecord, error) {
	var bj bodyJSON
	if !strictCanonical(pt, &bj) || bj.Records == nil || len(bj.Records) > maxRecords {
		return nil, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errBadBody)
	}
	out := make([]vault.SealedRecord, 0, len(bj.Records))
	for i, r := range bj.Records {
		vv, err := vault.ParseVersionVector([]byte(r.VV))
		blob, err1 := b64.DecodeString(r.Blob)
		wk, err2 := b64.DecodeString(r.WrappedKey)
		if err != nil || err1 != nil || err2 != nil || crypto.ValidateID(r.ID) != nil ||
			(i > 0 && r.ID <= bj.Records[i-1].ID) {
			return nil, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errBadBody)
		}
		out = append(out, vault.SealedRecord{
			Meta:       vault.RecordMeta{ID: r.ID, VersionVector: vv, Deleted: r.Deleted, ModifiedAt: r.ModifiedAt, ModifiedBy: r.ModifiedBy},
			WrappedKey: wk, Blob: blob,
		})
	}
	return out, nil
}

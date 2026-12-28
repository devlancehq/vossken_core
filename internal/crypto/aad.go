package crypto

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AAD strings bind each ciphertext to its exact place (vault, record, version).
// Moving a blob, restoring an older one or editing a bound column makes Open fail.
// Every field is validated so it can't contain the '|' separator; otherwise two
// different inputs could produce the same AAD.

// AccountKeyAAD returns "vault:<vaultId>|account-key|v1".
func AccountKeyAAD(vaultID string) (string, error) {
	if err := ValidateID(vaultID); err != nil {
		return "", err
	}
	return "vault:" + vaultID + "|account-key|v1", nil
}

// ItemKeyAAD returns "vault:<vaultId>|item-key|<recordId>|v1".
func ItemKeyAAD(vaultID, recordID string) (string, error) {
	if err := ValidateID(vaultID); err != nil {
		return "", err
	}
	if err := ValidateID(recordID); err != nil {
		return "", err
	}
	return "vault:" + vaultID + "|item-key|" + recordID + "|v1", nil
}

// RecordAADInput holds the record columns bound into the AAD, byte for byte as stored.
type RecordAADInput struct {
	VaultID  string
	RecordID string
	// Canonical JSON with sorted keys, exactly as stored.
	VersionVector string
	Deleted       bool
	// RFC 3339 timestamp, exactly as stored (never re-formatted).
	ModifiedAt string
	ModifiedBy string // device ID
}

// RecordAAD returns the AAD for items, folders and tombstones:
//
//	vault:<vaultId>|item|<recordId>|ver:<versionVector>|del:<bool>|at:<RFC3339Nano>|by:<deviceId>|v1
func RecordAAD(in RecordAADInput) (string, error) {
	if err := ValidateID(in.VaultID); err != nil {
		return "", err
	}
	if err := ValidateID(in.RecordID); err != nil {
		return "", err
	}
	if err := ValidateID(in.ModifiedBy); err != nil {
		return "", err
	}
	if in.VersionVector == "" || strings.ContainsRune(in.VersionVector, '|') {
		return "", fmt.Errorf("%w: invalid version vector", ErrInvalidArgument)
	}
	// A valid RFC 3339 time can't contain '|'.
	if _, err := time.Parse(time.RFC3339Nano, in.ModifiedAt); err != nil {
		return "", fmt.Errorf("%w: invalid modification time", ErrInvalidArgument)
	}
	var b strings.Builder
	b.WriteString("vault:")
	b.WriteString(in.VaultID)
	b.WriteString("|item|")
	b.WriteString(in.RecordID)
	b.WriteString("|ver:")
	b.WriteString(in.VersionVector)
	b.WriteString("|del:")
	b.WriteString(strconv.FormatBool(in.Deleted))
	b.WriteString("|at:")
	b.WriteString(in.ModifiedAt)
	b.WriteString("|by:")
	b.WriteString(in.ModifiedBy)
	b.WriteString("|v1")
	return b.String(), nil
}

// BackupAAD returns
//
//	vault:<vaultId>|backup|1|<exportedAt>|<hex SHA-256 of the header JSON>|v1
//
// so a backup body can't be moved to another file or paired with an older header.
func BackupAAD(vaultID, exportedAt string, headerSHA256 []byte) (string, error) {
	if err := ValidateID(vaultID); err != nil {
		return "", err
	}
	if _, err := time.Parse(time.RFC3339Nano, exportedAt); err != nil {
		return "", fmt.Errorf("%w: invalid export time", ErrInvalidArgument)
	}
	if len(headerSHA256) != 32 {
		return "", fmt.Errorf("%w: header hash must be 32 bytes", ErrInvalidArgument)
	}
	return "vault:" + vaultID + "|backup|1|" + exportedAt + "|" + hex.EncodeToString(headerSHA256) + "|v1", nil
}

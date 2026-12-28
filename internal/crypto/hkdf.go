package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

// HKDF info labels: one label per purpose keeps derived keys independent.
const (
	infoMaster   = "vault/master/v1"
	infoWrap     = "vault/wrap/v1"
	infoBackup   = "vault/backup/v1"
	infoManifest = "vault/manifest/v1"
	infoSign     = "vault/sign/v1"
)

// KeySize is the size of every symmetric key.
const KeySize = 32

// SecretKeySize is the size of the raw Secret Key (128 bits).
const SecretKeySize = 16

// DeriveMasterKey computes HKDF-SHA256(pwKey ‖ secretKey, salt = vault salt, "vault/master/v1").
// Because the Secret Key never leaves the device, a stolen vault file can't be
// attacked by guessing passwords alone.
func DeriveMasterKey(pwKey, secretKey, vaultSalt []byte) ([]byte, error) {
	if len(pwKey) != KeySize {
		return nil, fmt.Errorf("%w: password key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	if len(secretKey) != SecretKeySize {
		return nil, fmt.Errorf("%w: Secret Key must be %d bytes", ErrInvalidArgument, SecretKeySize)
	}
	if len(vaultSalt) < MinKDFSaltSize {
		return nil, fmt.Errorf("%w: vault salt too short", ErrInvalidArgument)
	}
	ikm := make([]byte, 0, KeySize+SecretKeySize)
	ikm = append(ikm, pwKey...)
	ikm = append(ikm, secretKey...)
	defer Wipe(ikm)
	return hkdfSHA256(ikm, vaultSalt, infoMaster)
}

// DeriveWrappingKey derives the key that seals the account key: HKDF(masterKey, "vault/wrap/v1").
// Sub-keys of the master key use an empty salt; the master key is already uniformly random.
func DeriveWrappingKey(masterKey []byte) ([]byte, error) {
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("%w: master key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	return hkdfSHA256(masterKey, nil, infoWrap)
}

// DeriveLoginSeed derives the Ed25519 seed of the server login key: HKDF(masterKey, "vault/sign/v1").
// It changes with every password change. The caller wipes it.
func DeriveLoginSeed(masterKey []byte) ([]byte, error) {
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("%w: master key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	return hkdfSHA256(masterKey, nil, infoSign)
}

// DeriveBackupKey derives the key that seals a backup's record list: HKDF(accountKey, "vault/backup/v1").
// Every backup of a vault uses the same key; the AAD binds each body to its own file.
func DeriveBackupKey(accountKey []byte) ([]byte, error) {
	if len(accountKey) != KeySize {
		return nil, fmt.Errorf("%w: account key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	return hkdfSHA256(accountKey, nil, infoBackup)
}

// DeriveManifestKey derives the key that names the manifest's shard records:
// HKDF(accountKey, "vault/manifest/v1").
func DeriveManifestKey(accountKey []byte) ([]byte, error) {
	if len(accountKey) != KeySize {
		return nil, fmt.Errorf("%w: account key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	return hkdfSHA256(accountKey, nil, infoManifest)
}

func hkdfSHA256(ikm, salt []byte, info string) ([]byte, error) {
	return hkdfSHA256Len(ikm, salt, info, KeySize)
}

// hkdfSHA256Len takes a length so the RFC 5869 vectors can test the exact call.
func hkdfSHA256Len(ikm, salt []byte, info string, n int) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, ikm, salt, info, n)
	if err != nil {
		// Only fails for invalid lengths, which are never requested.
		return nil, fmt.Errorf("crypto: HKDF failed")
	}
	return k, nil
}

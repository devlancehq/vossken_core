package vault

import (
	"bytes"
	"crypto/subtle"
	"errors"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Biometric unlock: the app wraps the master key with a hardware key that needs
// a fresh biometric check, and stores it on this device only. The vault never
// keeps the master key; it is derived again on request and handed out once.

// BiometricKey checks password (Argon2id) and returns the master key for the
// caller to wrap. The caller must wipe it.
func (v *Vault) BiometricKey(password []byte) ([]byte, error) {
	v.mu.Lock()
	if v.keys == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	h, gen := v.header.Clone(), v.gen
	v.mu.Unlock()

	pwKey, err := slowPasswordKey(password, h.KDF)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(pwKey)

	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.staleErr(gen); err != nil {
		return nil, err
	}
	master, err := crypto.DeriveMasterKey(pwKey, v.keys.secretKey, h.KDF.Salt)
	if err != nil {
		return nil, err
	}
	accountKey, err := openAccountKeyWithMaster(master, h)
	if err != nil {
		crypto.Wipe(master)
		return nil, err
	}
	defer crypto.Wipe(accountKey)
	if subtle.ConstantTimeCompare(accountKey, v.keys.accountKey) != 1 {
		crypto.Wipe(master)
		return nil, tampered(errors.New("account key mismatch"))
	}
	return master, nil
}

// UnlockWithMasterKey unlocks with a master key from BiometricKey, without
// Argon2id. If the password or Secret Key changed since, it returns
// ErrWrongPassword; the app then deletes its copy and asks for the password.
func (v *Vault) UnlockWithMasterKey(masterKey, secretKey []byte) error {
	if len(secretKey) != crypto.SecretKeySize {
		return &Error{Code: CodeInvalidArgument, Msg: "The Secret Key is malformed"}
	}
	if len(masterKey) != crypto.KeySize {
		return &Error{Code: CodeInvalidArgument, Msg: "The key is malformed"}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys != nil {
		return ErrAlreadyUnlocked
	}
	return v.unlockWithMaster(masterKey, secretKey, v.header)
}

// unlockWithMaster opens the account key, makes the login key and stores both.
// Call with v.mu held.
func (v *Vault) unlockWithMaster(master, secretKey []byte, h Header) error {
	accountKey, err := openAccountKeyWithMaster(master, h)
	if err != nil {
		return err
	}
	login, err := newLoginKey(master)
	if err != nil {
		crypto.Wipe(accountKey)
		return err
	}
	v.keys = &unlockedKeys{accountKey: accountKey, secretKey: bytes.Clone(secretKey), login: login}
	v.gen++
	return nil
}

// openAccountKeyWithMaster opens the account key from the master key.
func openAccountKeyWithMaster(master []byte, h Header) ([]byte, error) {
	wrap, err := crypto.DeriveWrappingKey(master)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(wrap)
	aad, err := crypto.AccountKeyAAD(h.VaultID)
	if err != nil {
		return nil, tampered(err)
	}
	accountKey, err := crypto.Open(wrap, h.WrappedAccountKey, aad)
	switch {
	case errors.Is(err, crypto.ErrAuthFailed):
		return nil, ErrWrongPassword
	case err != nil:
		return nil, tampered(err)
	case len(accountKey) != crypto.KeySize:
		crypto.Wipe(accountKey)
		return nil, tampered(errors.New("account key has wrong size"))
	}
	return accountKey, nil
}

package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/protocol"
)

// Headers from a server. Two flows start from a password typed for a header
// this device doesn't have yet:
//
//   - Join (new device): BeginJoin runs Argon2id with the server's KDF params and
//     makes the login key; after the login, FinishJoin opens the server's header
//     and returns the unlocked vault.
//   - Relogin (password changed on another device): BeginRelogin does the same for
//     an existing vault. AdoptHeader then takes the server's header only if
//      1. it has the same vault ID,
//      2. its rev is higher than ours (an old header never comes back),
//      3. its KDF params match the ones the key was made with, and
//      4. it opens to the same account key this device has (constant-time
//         compare; while locked, proven by unwrapping a stored record's item key).
//     Anything else is TAMPERED and nothing changes.
//
// The caller must Wipe the RemoteKey when done.

// RemoteKey is a login key made from a typed password for a server's header.
type RemoteKey struct {
	vaultID string
	kdf     crypto.KDFParams
	master  []byte
	secret  []byte
	login   ed25519.PrivateKey
	gen     uint64 // the vault's gen when a relogin on an unlocked vault started
	relogin bool
}

// Wipe drops every key. Safe to call twice and on nil.
func (k *RemoteKey) Wipe() {
	if k == nil {
		return
	}
	crypto.Wipe(k.master)
	crypto.Wipe(k.secret)
	crypto.Wipe(k.login)
	k.master, k.secret, k.login = nil, nil, nil
}

// LoginPublicKey is the public key the server must have for this password.
func (k *RemoteKey) LoginPublicKey() (string, error) {
	if k.login == nil {
		return "", ErrLocked
	}
	return publicOf(k.login), nil
}

// SignLogin signs the server's login challenge, bound to deviceID.
func (k *RemoteKey) SignLogin(origin, nonce, deviceID string) (protocol.LoginRequest, error) {
	if k.login == nil {
		return protocol.LoginRequest{}, ErrLocked
	}
	return signLogin(k.login, origin, k.vaultID, nonce, deviceID)
}

// newRemoteKey runs Argon2id with the server's params, after checking them against the KDF limits.
func newRemoteKey(vaultID string, kdf crypto.KDFParams, password, secretKey []byte) (*RemoteKey, error) {
	if crypto.ValidateID(vaultID) != nil {
		return nil, &Error{Code: CodeInvalidArgument, Msg: "The vault ID is malformed"}
	}
	if len(secretKey) != crypto.SecretKeySize {
		return nil, &Error{Code: CodeInvalidArgument, Msg: "The Secret Key is malformed"}
	}
	kdf.Salt = bytes.Clone(kdf.Salt)
	pwKey, err := slowPasswordKey(password, kdf) // limits first, so a server can't make it cheap or huge
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(pwKey)
	master, err := crypto.DeriveMasterKey(pwKey, secretKey, kdf.Salt)
	if err != nil {
		return nil, err
	}
	login, err := newLoginKey(master)
	if err != nil {
		crypto.Wipe(master)
		return nil, err
	}
	return &RemoteKey{vaultID: vaultID, kdf: kdf, master: master, secret: bytes.Clone(secretKey), login: login}, nil
}

// BeginJoin makes the login key for joining vaultID on a new device (slow).
func BeginJoin(vaultID string, kdf crypto.KDFParams, password, secretKey []byte) (*RemoteKey, error) {
	return newRemoteKey(vaultID, kdf, password, secretKey)
}

// FinishJoin opens the server's header and returns the vault, unlocked. The
// header must be for this vault, with the same KDF params, and must open;
// otherwise it is TAMPERED. The caller still wipes k.
func (k *RemoteKey) FinishJoin(h Header) (*Vault, error) {
	if k.master == nil || k.relogin {
		return nil, ErrLocked
	}
	if err := checkHeaderShape(h); err != nil {
		return nil, err
	}
	if h.VaultID != k.vaultID || !sameKDF(h.KDF, k.kdf) {
		return nil, tampered(errors.New("join: header does not match the prelogin answer"))
	}
	accountKey, err := openAccountKeyWithMaster(k.master, h)
	if err != nil {
		return nil, tampered(err)
	}
	login := ed25519.NewKeyFromSeed(k.login.Seed())
	return &Vault{header: h.Clone(), keys: &unlockedKeys{accountKey: accountKey, secretKey: bytes.Clone(k.secret), login: login}}, nil
}

// BeginRelogin makes the login key for this vault's new password (slow).
// secretKey may be nil while unlocked; a locked vault needs it.
func (v *Vault) BeginRelogin(kdf crypto.KDFParams, password, secretKey []byte) (*RemoteKey, error) {
	v.mu.Lock()
	vaultID, gen, unlocked := v.header.VaultID, v.gen, v.keys != nil
	var sk []byte
	switch {
	case unlocked:
		sk = bytes.Clone(v.keys.secretKey)
	case secretKey != nil:
		sk = bytes.Clone(secretKey)
	}
	v.mu.Unlock()
	if sk == nil {
		return nil, &Error{Code: CodeInvalidArgument, Msg: "The Secret Key is needed"}
	}
	defer crypto.Wipe(sk)
	k, err := newRemoteKey(vaultID, kdf, password, sk)
	if err != nil {
		return nil, err
	}
	k.gen, k.relogin = gen, true
	return k, nil
}

// AdoptHeader takes the server's header h after a relogin (rules 1–4 above).
// sample is a stored record that proves the account key while locked; with no
// sample a locked vault refuses the header. save writes h in one transaction
// under the vault mutex, so it must be short. On success a locked vault is also
// unlocked.
func (v *Vault) AdoptHeader(k *RemoteKey, h Header, sample *SealedRecord, save func(Header) error) error {
	if k == nil || k.master == nil || !k.relogin {
		return ErrLocked
	}
	if err := checkHeaderShape(h); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if h.VaultID != v.header.VaultID || h.VaultID != k.vaultID {
		return tampered(errors.New("adopt: header of another vault"))
	}
	if h.Rev <= v.header.Rev {
		return tampered(errors.New("adopt: header is not newer"))
	}
	if !sameKDF(h.KDF, k.kdf) {
		return tampered(errors.New("adopt: header does not match the prelogin answer"))
	}
	accountKey, err := openAccountKeyWithMaster(k.master, h)
	if err != nil {
		return tampered(err)
	}
	keep := false
	defer func() {
		if !keep {
			crypto.Wipe(accountKey)
		}
	}()
	if v.keys != nil {
		if v.gen != k.gen {
			return ErrConcurrentChange
		}
		if subtle.ConstantTimeCompare(accountKey, v.keys.accountKey) != 1 {
			return tampered(errors.New("adopt: header opens to another account key"))
		}
	} else {
		if sample == nil {
			return tampered(errors.New("adopt: no record to prove the account key"))
		}
		itemKey, err := unwrapItemKey(accountKey, v.header.VaultID, *sample)
		if err != nil {
			return tampered(errors.New("adopt: header opens to another account key"))
		}
		crypto.Wipe(itemKey)
	}
	if err := save(h); err != nil {
		return err
	}
	login := ed25519.NewKeyFromSeed(k.login.Seed())
	if v.keys != nil {
		crypto.Wipe(v.keys.login)
		v.keys.login = login
	} else {
		v.keys = &unlockedKeys{accountKey: accountKey, secretKey: bytes.Clone(k.secret), login: login}
		keep = true
	}
	v.pending.wipe()
	v.pending = nil
	v.header = h.Clone()
	v.gen++
	return nil
}

func sameKDF(a, b crypto.KDFParams) bool {
	return a.Alg == b.Alg && a.Time == b.Time && a.MemoryKiB == b.MemoryKiB && a.Threads == b.Threads &&
		bytes.Equal(a.Salt, b.Salt)
}

// KDFFromProtocol converts the server's KDF params. Limits are checked later,
// right before Argon2id. A malformed salt is TAMPERED.
func KDFFromProtocol(kdf protocol.KDF, salt string) (crypto.KDFParams, error) {
	s, err := protocol.DecodeBase64(salt)
	if err != nil {
		return crypto.KDFParams{}, tampered(err)
	}
	return crypto.KDFParams{Alg: kdf.Alg, Time: kdf.Time, MemoryKiB: kdf.MemoryKiB, Threads: kdf.Threads, Salt: s}, nil
}

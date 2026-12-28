package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"sync"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Key hierarchy:
//
//	password ─NFC─Argon2id(salt)─► pwKey
//	pwKey ‖ secretKey ─HKDF(salt, "vault/master/v1")─► masterKey
//	masterKey ─HKDF("vault/wrap/v1")─► wrappingKey ─opens─► ACCOUNT KEY
//
// pwKey, masterKey and wrappingKey exist only during one call. While unlocked,
// the vault keeps only the account key, a copy of the Secret Key and the server
// login key.
//
// Concurrency: Argon2id (about a second) never runs under the mutex, so Lock
// never waits for it. A slow call:
//  1. under the mutex: checks state, copies the header and notes gen;
//  2. without the mutex: runs Argon2id;
//  3. under the mutex: gives up if gen changed, else finishes (fast).
//
// So Lock never waits for Argon2id, and a result from before a Lock or header
// change is never used.

// Header is the unencrypted part of a vault, needed to unlock it. It doesn't
// allow offline password guessing without the Secret Key.
type Header struct {
	VaultID           string
	KDF               crypto.KDFParams // KDF.Salt is header.salt
	WrappedAccountKey []byte
	// Rev goes up by one with every header change. A vault only takes a header with
	// a higher Rev, so an old password can't come back. Rev isn't inside any AEAD;
	// on the server the signatures cover it.
	Rev uint64
}

// Clone returns a deep copy.
func (h Header) Clone() Header {
	h.KDF.Salt = bytes.Clone(h.KDF.Salt)
	h.WrappedAccountKey = bytes.Clone(h.WrappedAccountKey)
	return h
}

// unlockedKeys is everything secret the vault holds while unlocked.
type unlockedKeys struct {
	accountKey []byte
	secretKey  []byte             // raw
	login      ed25519.PrivateKey // server login key; nil after a foreign header
}

func (k *unlockedKeys) wipe() {
	crypto.Wipe(k.accountKey)
	crypto.Wipe(k.secretKey)
	crypto.Wipe(k.login)
}

// Vault is an open vault, locked or unlocked. Safe for concurrent use.
type Vault struct {
	mu     sync.Mutex
	header Header
	keys   *unlockedKeys // nil when locked
	// pending is the login key of a header from ChangePassword not yet applied.
	pending *pendingLogin
	// gen changes on Lock, every unlock, ApplyHeader and AdoptHeader. Slow calls
	// check it before using their result.
	gen uint64
}

// runKDF is replaced in tests to count calls and to pause Argon2id.
var runKDF = crypto.DerivePasswordKey

// Create makes a new vault (new ID, salt, Secret Key and account key) and returns
// it unlocked. The raw Secret Key is returned only here: the caller shows it,
// stores it in the Keychain / Keystore and wipes its copy. Writes nothing.
func Create(password []byte) (*Vault, []byte, error) {
	pw, err := normalizeNewPassword(password)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.Wipe(pw)

	h := Header{VaultID: crypto.NewID(), KDF: crypto.NewKDFParams(), Rev: 1}
	pwKey, err := passwordKey(pw, h.KDF)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.Wipe(pwKey)

	secretKey := crypto.NewSecretKey()
	accountKey := crypto.RandomBytes(crypto.KeySize)
	fail := func(err error) (*Vault, []byte, error) {
		crypto.Wipe(secretKey)
		crypto.Wipe(accountKey)
		return nil, nil, err
	}
	master, err := crypto.DeriveMasterKey(pwKey, secretKey, h.KDF.Salt)
	if err != nil {
		return fail(err)
	}
	defer crypto.Wipe(master)
	wrapped, err := sealAccountKeyWithMaster(master, h, accountKey)
	if err != nil {
		return fail(err)
	}
	h.WrappedAccountKey = wrapped
	login, err := newLoginKey(master)
	if err != nil {
		return fail(err)
	}

	v := &Vault{header: h, keys: &unlockedKeys{accountKey: accountKey, secretKey: bytes.Clone(secretKey), login: login}}
	return v, secretKey, nil
}

// Open returns a locked vault for a stored header. Only the shape is checked;
// KDF limits are checked right before Argon2id.
func Open(h Header) (*Vault, error) {
	if err := checkHeaderShape(h); err != nil {
		return nil, err
	}
	return &Vault{header: h.Clone()}, nil
}

func checkHeaderShape(h Header) error {
	if crypto.ValidateID(h.VaultID) != nil {
		return tampered(errors.New("header: bad vault ID"))
	}
	if len(h.WrappedAccountKey) != crypto.BlobOverhead+crypto.KeySize {
		return tampered(errors.New("header: bad wrapped account key size"))
	}
	return nil
}

// Header returns a copy of the current header.
func (v *Vault) Header() Header {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.header.Clone()
}

// IsLocked reports whether the vault is locked.
func (v *Vault) IsLocked() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.keys == nil
}

// Unlock opens the account key with the password and raw Secret Key. Bad input
// is refused before Argon2id. Any failure to open the account key is
// ErrWrongPassword, whether the password, the Secret Key or the header was wrong.
// If Lock happens meanwhile, the result is wiped and Unlock returns ErrLocked.
func (v *Vault) Unlock(password, secretKey []byte) error {
	if len(secretKey) != crypto.SecretKeySize {
		return &Error{Code: CodeInvalidArgument, Msg: "The Secret Key is malformed"}
	}

	v.mu.Lock()
	if v.keys != nil {
		v.mu.Unlock()
		return ErrAlreadyUnlocked
	}
	h, gen := v.header.Clone(), v.gen
	v.mu.Unlock()

	pwKey, err := slowPasswordKey(password, h.KDF)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pwKey)

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.gen != gen {
		if v.keys != nil {
			return ErrAlreadyUnlocked // another Unlock won
		}
		return ErrLocked // locked or header changed meanwhile
	}
	master, err := crypto.DeriveMasterKey(pwKey, secretKey, h.KDF.Salt)
	if err != nil {
		return err
	}
	defer crypto.Wipe(master)
	return v.unlockWithMaster(master, secretKey, h)
}

// VerifyPassword checks password against the unlocked vault. The vault stays unlocked either way.
func (v *Vault) VerifyPassword(password []byte) error {
	v.mu.Lock()
	if v.keys == nil {
		v.mu.Unlock()
		return ErrLocked
	}
	h, gen := v.header.Clone(), v.gen
	v.mu.Unlock()

	pwKey, err := slowPasswordKey(password, h.KDF)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pwKey)

	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.staleErr(gen); err != nil {
		return err
	}
	accountKey, err := openAccountKey(pwKey, v.keys.secretKey, h)
	if err != nil {
		return err
	}
	defer crypto.Wipe(accountKey)
	if subtle.ConstantTimeCompare(accountKey, v.keys.accountKey) != 1 {
		// The header opened to another account key than the one we hold.
		return tampered(errors.New("account key mismatch"))
	}
	return nil
}

// Lock wipes the keys. It never waits for Argon2id; a running slow call notices
// and discards its result. Locking a locked vault does nothing.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys != nil {
		v.keys.wipe()
		v.keys = nil
	}
	v.pending.wipe()
	v.pending = nil
	v.gen++
}

// ChangePassword builds the header for a new password: new salt, the same account
// key re-wrapped with the same Secret Key, Rev + 1. Records don't change.
//
// It changes nothing itself: the store saves the header and then calls
// ApplyHeader. If that fails, the old password keeps working.
func (v *Vault) ChangePassword(newPassword []byte) (Header, error) {
	pw, err := normalizeNewPassword(newPassword)
	if err != nil {
		return Header{}, err
	}
	defer crypto.Wipe(pw)

	v.mu.Lock()
	if v.keys == nil {
		v.mu.Unlock()
		return Header{}, ErrLocked
	}
	nh := Header{VaultID: v.header.VaultID, KDF: crypto.NewKDFParams(), Rev: v.header.Rev + 1}
	gen := v.gen
	v.mu.Unlock()

	pwKey, err := passwordKey(pw, nh.KDF)
	if err != nil {
		return Header{}, err
	}
	defer crypto.Wipe(pwKey)

	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.staleErr(gen); err != nil {
		return Header{}, err
	}
	master, err := crypto.DeriveMasterKey(pwKey, v.keys.secretKey, nh.KDF.Salt)
	if err != nil {
		return Header{}, err
	}
	defer crypto.Wipe(master)
	wrapped, err := sealAccountKeyWithMaster(master, nh, v.keys.accountKey)
	if err != nil {
		return Header{}, err
	}
	nh.WrappedAccountKey = wrapped
	login, err := newLoginKey(master)
	if err != nil {
		return Header{}, err
	}
	v.pending.wipe() // from an earlier ChangePassword never applied
	v.pending = &pendingLogin{wrapped: bytes.Clone(wrapped), rev: nh.Rev, key: login}
	return nh, nil
}

// ApplyHeader replaces the header after the store saved it. It must belong to
// this vault and be newer.
func (v *Vault) ApplyHeader(h Header) error {
	if err := checkHeaderShape(h); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if h.VaultID != v.header.VaultID || h.Rev <= v.header.Rev {
		return ErrHeaderMismatch
	}
	if v.keys != nil {
		// The login key belongs to the old header. Use the pending one if this is the
		// header ChangePassword made, else drop it.
		crypto.Wipe(v.keys.login)
		v.keys.login = nil
		if p := v.pending; p != nil && p.rev == h.Rev && bytes.Equal(p.wrapped, h.WrappedAccountKey) {
			v.keys.login, p.key = p.key, nil
		}
	}
	v.pending.wipe()
	v.pending = nil
	v.header = h.Clone()
	v.gen++
	return nil
}

// withKeys runs fn with the unlocked keys, or returns ErrLocked. Call with v.mu held.
func (v *Vault) withKeys(fn func(k *unlockedKeys) error) error {
	if v.keys == nil {
		return ErrLocked
	}
	return fn(v.keys)
}

// staleErr reports why a slow call started at gen can't use its result. Call with v.mu held.
func (v *Vault) staleErr(gen uint64) error {
	switch {
	case v.keys == nil:
		return ErrLocked
	case v.gen != gen:
		return ErrConcurrentChange
	}
	return nil
}

// slowPasswordKey runs Argon2id for an existing header: normalize only, check KDF limits first.
func slowPasswordKey(password []byte, p crypto.KDFParams) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	pw := normalizePassword(password)
	defer crypto.Wipe(pw)
	return passwordKey(pw, p)
}

// passwordKey runs Argon2id on a normalized password. runKDF checks p again.
func passwordKey(normalizedPw []byte, p crypto.KDFParams) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return runKDF(normalizedPw, p)
}

// wrappingKey derives masterKey and then wrappingKey (fast, HKDF).
func wrappingKey(pwKey, secretKey []byte, salt []byte) ([]byte, error) {
	master, err := crypto.DeriveMasterKey(pwKey, secretKey, salt)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(master)
	return crypto.DeriveWrappingKey(master)
}

func sealAccountKeyWithMaster(master []byte, h Header, accountKey []byte) ([]byte, error) {
	wrap, err := crypto.DeriveWrappingKey(master)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(wrap)
	aad, err := crypto.AccountKeyAAD(h.VaultID)
	if err != nil {
		return nil, err
	}
	return crypto.Seal(wrap, accountKey, aad)
}

// openAccountKey maps every AEAD failure to ErrWrongPassword (the only place
// that does) and everything else to TAMPERED.
func openAccountKey(pwKey, secretKey []byte, h Header) ([]byte, error) {
	wrap, err := wrappingKey(pwKey, secretKey, h.KDF.Salt)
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

package importer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Bitwarden password-protected export, using Bitwarden's published format:
//
//	salt   = base64 of 16 random bytes; the base64 text is the salt
//	key    = PBKDF2-HMAC-SHA256(password, salt, kdfIterations) → 32 B          (kdfType 0)
//	       | Argon2id(password, SHA-256(salt), kdfIterations,
//	                  kdfMemory MiB, kdfParallelism) → 32 B                       (kdfType 1)
//	encKey = HKDF-Expand-SHA256(key, "enc", 32); macKey = HKDF-Expand-SHA256(key, "mac", 32)
//	EncString type 2 = "2." b64(iv 16 B) "|" b64(ct) "|" b64(mac 32 B)
//	mac = HMAC-SHA256(macKey, iv ‖ ct); ct = AES-256-CBC-PKCS7(encKey, iv, plaintext)
//	encKeyValidation_DO_NOT_EDIT = EncString of a random GUID (key check)
//	data = EncString of the plain JSON export
//
// KDF limits are checked before deriving, the MAC is checked in constant time
// before decrypting, and every failure after the KDF is the same
// ErrWrongFilePassword (no padding or MAC oracle).

const (
	bwKDFPBKDF2   = 0
	bwKDFArgon2id = 1
)

// kdfHook lets tests count KDF runs.
var kdfHook func()

func openProtected(f *bwFile, password []byte) ([]byte, error) {
	if f.Salt == "" || f.EncKeyValidation == "" || f.Data == "" || f.KDFType == nil || f.KDFIterations == nil {
		return nil, formatErr(FormatBitwarden)
	}
	// Parse both EncStrings first: a malformed file is a format error, not a
	// password error, and costs no KDF run.
	check, err := parseEncString(f.EncKeyValidation)
	if err != nil {
		return nil, formatErr(FormatBitwarden)
	}
	payload, err := parseEncString(f.Data)
	if err != nil {
		return nil, formatErr(FormatBitwarden)
	}
	key, err := deriveFileKey(f, password)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(key)
	encKey, macKey, err := stretch(key)
	if err != nil {
		return nil, ErrWrongFilePassword
	}
	defer crypto.Wipe(encKey)
	defer crypto.Wipe(macKey)

	guid, err := check.open(encKey, macKey)
	if err != nil {
		return nil, ErrWrongFilePassword
	}
	crypto.Wipe(guid)
	plain, err := payload.open(encKey, macKey)
	if err != nil {
		return nil, ErrWrongFilePassword
	}
	return plain, nil
}

// deriveFileKey checks the KDF parameters against the limits, then runs the KDF.
func deriveFileKey(f *bwFile, password []byte) ([]byte, error) {
	salt := []byte(f.Salt)
	iter := *f.KDFIterations
	switch *f.KDFType {
	case bwKDFPBKDF2:
		if iter < 1 || iter > maxPBKDF2Iterations {
			return nil, ErrKDFLimits
		}
		if kdfHook != nil {
			kdfHook()
		}
		return pbkdf2.Key(password, salt, iter, 32, sha256.New), nil
	case bwKDFArgon2id:
		if f.KDFMemory == nil || f.KDFParallelism == nil {
			return nil, formatErr(FormatBitwarden)
		}
		mem, par := *f.KDFMemory, *f.KDFParallelism
		// Upper limits are the vault's own; the minimums are what Argon2 needs to run.
		if iter < 1 || iter > crypto.MaxKDFTime ||
			mem < 1 || mem > crypto.MaxKDFMemoryKiB/1024 ||
			par < 1 || par > crypto.MaxKDFThreads {
			return nil, ErrKDFLimits
		}
		if kdfHook != nil {
			kdfHook()
		}
		s := sha256.Sum256(salt)
		return argon2.IDKey(password, s[:], uint32(iter), uint32(mem)*1024, uint8(par), 32), nil // ranges checked above
	}
	return nil, ErrKDFLimits
}

// stretch runs HKDF-Expand only (the KDF output is the PRK).
func stretch(key []byte) (encKey, macKey []byte, err error) {
	encKey, err = hkdf.Expand(sha256.New, key, "enc", 32)
	if err != nil {
		return nil, nil, err
	}
	macKey, err = hkdf.Expand(sha256.New, key, "mac", 32)
	if err != nil {
		crypto.Wipe(encKey)
		return nil, nil, err
	}
	return encKey, macKey, nil
}

type encString struct {
	iv, ct, mac []byte
}

var errEncString = newErr(CodeFormat, "bad EncString")

// parseEncString accepts only type 2 (AES-256-CBC + HMAC-SHA256) with a 16-byte
// IV, 32-byte MAC and a non-empty, block-aligned ciphertext.
func parseEncString(s string) (*encString, error) {
	body, ok := strings.CutPrefix(s, "2.")
	if !ok {
		return nil, errEncString
	}
	parts := strings.Split(body, "|")
	if len(parts) != 3 {
		return nil, errEncString
	}
	var out [3][]byte
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			return nil, errEncString
		}
		out[i] = b
	}
	e := &encString{iv: out[0], ct: out[1], mac: out[2]}
	if len(e.iv) != aes.BlockSize || len(e.mac) != sha256.Size || len(e.ct) == 0 || len(e.ct)%aes.BlockSize != 0 {
		return nil, errEncString
	}
	return e, nil
}

// open checks the MAC in constant time, then decrypts.
func (e *encString) open(encKey, macKey []byte) ([]byte, error) {
	m := hmac.New(sha256.New, macKey)
	m.Write(e.iv)
	m.Write(e.ct)
	want := m.Sum(nil)
	if !hmac.Equal(want, e.mac) {
		return nil, ErrWrongFilePassword
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, ErrWrongFilePassword
	}
	pt := make([]byte, len(e.ct))
	cipher.NewCBCDecrypter(block, e.iv).CryptBlocks(pt, e.ct)
	n := int(pt[len(pt)-1])
	if n < 1 || n > aes.BlockSize {
		crypto.Wipe(pt)
		return nil, ErrWrongFilePassword
	}
	for _, b := range pt[len(pt)-n:] {
		if int(b) != n {
			crypto.Wipe(pt)
			return nil, ErrWrongFilePassword
		}
	}
	out := pt[:len(pt)-n]
	crypto.Wipe(pt[len(pt)-n:])
	return out, nil
}

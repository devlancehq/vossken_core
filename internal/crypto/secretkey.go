package crypto

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Secret Key display format v1: V1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
//
// 128 key bits + a 12-bit checksum (first 12 bits of SHA-256("vossken/secret-key/v1" ‖ key)),
// written as 28 Crockford Base32 characters, most significant bits first.
//
// The checksum only catches typos before the slow KDF runs; it isn't a security
// feature. About 1 in 4096 single-character typos slips through and later fails
// as WRONG_PASSWORD.
const (
	secretKeyPrefix      = "V1-"
	secretKeyChars       = 28
	secretKeyGroupSize   = 4
	secretKeyDisplayLen  = len(secretKeyPrefix) + secretKeyChars + secretKeyChars/secretKeyGroupSize - 1
	secretKeyChecksumTag = "vossken/secret-key/v1"
	crockfordAlphabet    = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

var errSecretKeyTypo = fmt.Errorf("%w: This Secret Key has a typo", ErrInvalidArgument)

// NewSecretKey returns a random 16-byte Secret Key. The caller should Wipe it.
func NewSecretKey() []byte {
	return RandomBytes(SecretKeySize)
}

// FormatSecretKey returns the display form. It returns []byte so it can be wiped,
// and runs in constant time with respect to the key.
func FormatSecretKey(key []byte) ([]byte, error) {
	if len(key) != SecretKeySize {
		return nil, fmt.Errorf("%w: Secret Key must be %d bytes", ErrInvalidArgument, SecretKeySize)
	}
	bits := secretKeyBits(key)
	defer Wipe(bits)

	out := make([]byte, 0, secretKeyDisplayLen)
	out = append(out, secretKeyPrefix...)
	for i := range secretKeyChars {
		if i > 0 && i%secretKeyGroupSize == 0 {
			out = append(out, '-')
		}
		out = append(out, encodeCrockford(read5(bits, i*5)))
	}
	return out, nil
}

// ParseSecretKey turns a typed or pasted Secret Key into its 16 raw bytes.
//
// It ignores case, surrounding whitespace and separators (spaces and dashes,
// including the Unicode ones PDF copy-paste produces), and reads O as 0 and I/L
// as 1. An unknown version prefix returns ErrNeedsNewerVersion; anything else
// wrong returns "This Secret Key has a typo". Decoding and the checksum compare
// don't branch on key data. The caller should Wipe the input and the result.
func ParseSecretKey(input []byte) ([]byte, error) {
	input = bytes.TrimFunc(input, unicode.IsSpace)

	// Separator positions are not secret.
	s := make([]byte, 0, len(input))
	defer func() { Wipe(s) }()
	for i := 0; i < len(input); {
		c := input[i]
		if c < utf8.RuneSelf {
			if c != ' ' && c != '-' {
				s = append(s, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(input[i:])
		if !isSecretKeySeparator(r) {
			// No valid key character is non-ASCII.
			return nil, errSecretKeyTypo
		}
		i += size
	}

	if len(s) < 2 || (s[0] != 'V' && s[0] != 'v') {
		return nil, errSecretKeyTypo
	}
	switch v, ok := decodeCrockford(s[1]); {
	case ok == 1 && v == 1: // "V1" (also "VI" / "VL", same alias rules)
	case s[1] >= '2' && s[1] <= '9':
		return nil, fmt.Errorf("%w: Secret Key format", ErrNeedsNewerVersion)
	default:
		return nil, errSecretKeyTypo
	}
	data := s[2:]
	if len(data) != secretKeyChars {
		return nil, errSecretKeyTypo
	}

	// 140 bits fit in 18 bytes.
	bits := make([]byte, 18)
	defer Wipe(bits)
	valid := 1
	for i, c := range data {
		v, ok := decodeCrockford(c)
		valid &= ok
		write5(bits, i*5, v)
	}

	key := bits[:SecretKeySize]
	want := checksum12(key)
	checksumOK := subtle.ConstantTimeCompare(bits[SecretKeySize:], want[:])
	if valid&checksumOK != 1 {
		return nil, errSecretKeyTypo
	}
	return append([]byte(nil), key...), nil
}

// isSecretKeySeparator reports whether a non-ASCII rune is ignored: no-break
// space, the dashes U+2010–U+2015 and the minus sign U+2212.
func isSecretKeySeparator(r rune) bool {
	return r == ' ' || (r >= '‐' && r <= '―') || r == '−'
}

// secretKeyBits returns key ‖ 12-bit checksum, packed big-endian in 18 bytes.
func secretKeyBits(key []byte) []byte {
	bits := make([]byte, 18)
	copy(bits, key)
	c := checksum12(key)
	bits[16], bits[17] = c[0], c[1]
	return bits
}

// checksum12 returns the first 12 bits of SHA-256(tag ‖ key).
func checksum12(key []byte) [2]byte {
	h := sha256.New()
	h.Write([]byte(secretKeyChecksumTag))
	h.Write(key)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	c := [2]byte{sum[0], sum[1] & 0xF0}
	clear(sum[:])
	return c
}

// read5 reads the 5-bit group that starts at bit position pos (big-endian).
func read5(buf []byte, pos int) byte {
	var v byte
	for b := range 5 {
		p := pos + b
		bit := (buf[p/8] >> (7 - p%8)) & 1
		v = v<<1 | bit
	}
	return v
}

// write5 ORs the 5-bit value v into buf at bit position pos (big-endian).
func write5(buf []byte, pos int, v byte) {
	for b := range 5 {
		p := pos + b
		bit := (v >> (4 - b)) & 1
		buf[p/8] |= bit << (7 - p%8)
	}
}

// encodeCrockford scans the whole alphabet every time, so it never indexes a table with secret data.
func encodeCrockford(v byte) byte {
	var out byte
	for i := range len(crockfordAlphabet) {
		eq := subtle.ConstantTimeByteEq(v, byte(i))
		out |= byte(subtle.ConstantTimeSelect(eq, int(crockfordAlphabet[i]), 0)) //nolint:gosec // G115: an alphabet byte or 0
	}
	return out
}

// decodeCrockford maps a character to 0..31 (ok = 1 if valid, aliases included).
// It scans every candidate, so its timing doesn't depend on c.
func decodeCrockford(c byte) (v byte, ok int) {
	for i := range len(crockfordAlphabet) {
		a := crockfordAlphabet[i]
		eq := subtle.ConstantTimeByteEq(c, a) | subtle.ConstantTimeByteEq(c, a|0x20) // lower case for letters; digits are unchanged
		v |= byte(subtle.ConstantTimeSelect(eq, i, 0))                               //nolint:gosec // G115: i < 32
		ok |= eq
	}
	isZero := subtle.ConstantTimeByteEq(c, 'O') | subtle.ConstantTimeByteEq(c, 'o')
	isOne := subtle.ConstantTimeByteEq(c, 'I') | subtle.ConstantTimeByteEq(c, 'i') |
		subtle.ConstantTimeByteEq(c, 'L') | subtle.ConstantTimeByteEq(c, 'l')
	v |= byte(subtle.ConstantTimeSelect(isOne, 1, 0)) //nolint:gosec // G115: 0 or 1 (O→0 adds nothing to v)
	ok |= isZero | isOne
	return v, ok
}

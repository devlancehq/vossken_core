// Package passkey is the WebAuthn authenticator for Vossken's passkey provider:
// ES256 keys, attestation "none", an all-zero AAGUID, flags UP + UV + BE + BS and
// sign count 0. The private key lives in the vault item and is passed in only to
// sign; nothing here stores it.
//
// The browser or OS builds clientDataJSON and passes only its SHA-256; the
// authenticator signs authenticatorData ‖ clientDataHash.
package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Authenticator data flags.
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified (biometric or master password)
	FlagBE = 0x08 // backup eligible
	FlagBS = 0x10 // backed up
	FlagAT = 0x40 // attested credential data included (create only)

	// AlgES256 (-7) is the only COSE algorithm Vossken creates.
	AlgES256 = -7

	credentialIDSize = 16
)

// AAGUID is all zero, so sites learn nothing about the provider.
var AAGUID [16]byte

var (
	// ErrNotSupported: the site doesn't accept ES256.
	ErrNotSupported = errors.New("passkey: ES256 not offered")
	// ErrBadInput: malformed request data; nothing is signed.
	ErrBadInput = errors.New("passkey: invalid request")
	// ErrBadKey: the stored key doesn't parse as a P-256 PKCS#8 key.
	ErrBadKey = errors.New("passkey: stored key is unusable")
)

// Created is the result of Create. The caller stores PrivateKey (PKCS#8 DER) in
// the vault and wipes it; everything else is public.
type Created struct {
	CredentialID      []byte
	PrivateKey        []byte
	PublicKeySPKI     []byte // SubjectPublicKeyInfo DER
	AuthenticatorData []byte
	AttestationObject []byte
}

// Create makes a new key pair and the registration data for rpID.
func Create(rpID string) (*Created, error) {
	if rpID == "" {
		return nil, ErrBadInput
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic("passkey: no randomness") // never continue without randomness
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		crypto.Wipe(pkcs8)
		return nil, err
	}
	id := make([]byte, credentialIDSize)
	if _, err := rand.Read(id); err != nil {
		panic("passkey: no randomness")
	}
	cose, err := coseKey(&priv.PublicKey)
	if err != nil {
		crypto.Wipe(pkcs8)
		return nil, err
	}
	auth := RegistrationAuthData(rpID, id, cose)
	return &Created{
		CredentialID:      id,
		PrivateKey:        pkcs8,
		PublicKeySPKI:     spki,
		AuthenticatorData: auth,
		AttestationObject: NoneAttestationObject(auth),
	}, nil
}

// RPIDHash is SHA-256 of the rpId's UTF-8 bytes.
func RPIDHash(rpID string) [32]byte { return sha256.Sum256([]byte(rpID)) }

// AssertionAuthData: rpIdHash ‖ flags ‖ signCount(0), 37 bytes.
func AssertionAuthData(rpID string) []byte {
	h := RPIDHash(rpID)
	b := append(h[:], FlagUP|FlagUV|FlagBE|FlagBS)
	return append(b, 0, 0, 0, 0)
}

// RegistrationAuthData adds the attested credential data (AAGUID, ID length, ID, COSE key).
func RegistrationAuthData(rpID string, credentialID, cose []byte) []byte {
	h := RPIDHash(rpID)
	b := append(h[:], FlagUP|FlagUV|FlagBE|FlagBS|FlagAT, 0, 0, 0, 0)
	b = append(b, AAGUID[:]...)
	b = append(b, byte(len(credentialID)>>8), byte(len(credentialID))) //nolint:gosec // G115: big-endian uint16; ids are 16 B
	b = append(b, credentialID...)
	return append(b, cose...)
}

// coseKey builds the COSE key for P-256 / ES256, in CTAP2 canonical order.
func coseKey(pub *ecdsa.PublicKey) ([]byte, error) {
	raw, err := pub.Bytes() // 0x04 ‖ X(32) ‖ Y(32)
	if err != nil || len(raw) != 65 {
		return nil, ErrBadKey
	}
	return cborEncode(cborMap{
		{cborInt(1), cborInt(2)},            // kty: EC2
		{cborInt(3), cborInt(AlgES256)},     // alg: ES256
		{cborInt(-1), cborInt(1)},           // crv: P-256
		{cborInt(-2), cborBytes(raw[1:33])}, // x
		{cborInt(-3), cborBytes(raw[33:])},  // y
	}), nil
}

// NoneAttestationObject builds {"fmt":"none","attStmt":{},"authData":…} in canonical order.
func NoneAttestationObject(authData []byte) []byte {
	return cborEncode(cborMap{
		{cborText("fmt"), cborText("none")},
		{cborText("attStmt"), cborMap{}},
		{cborText("authData"), cborBytes(authData)},
	})
}

// CheckKey: Sign can use this PKCS#8 key.
func CheckKey(pkcs8 []byte) error {
	_, err := parseKey(pkcs8)
	return err
}

func parseKey(pkcs8 []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, ErrBadKey
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, ErrBadKey
	}
	return priv, nil
}

// Sign signs authenticatorData ‖ clientDataHash for rpID with the PKCS#8 key and
// returns authData and the DER signature. The caller wipes the key bytes. Known
// limit: the parsed key can't be wiped.
func Sign(pkcs8 []byte, rpID string, clientDataHash []byte) (authData, signature []byte, err error) {
	if len(clientDataHash) != sha256.Size || rpID == "" {
		return nil, nil, ErrBadInput
	}
	priv, err := parseKey(pkcs8)
	if err != nil {
		return nil, nil, err
	}
	authData = AssertionAuthData(rpID)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), clientDataHash...))
	signature, err = ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, nil, err
	}
	return authData, signature, nil
}

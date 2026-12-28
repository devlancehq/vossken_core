package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// The messages a device signs with its Ed25519 login key:
//
//	register: vossken-register-v1|<origin>|<vaultId>|<hex SHA-256(header)>
//	login:    vossken-login-v1|<origin>|<vaultId>|<nonce>|<deviceId>
//	action:   vossken-action-v1|<origin>|<vaultId>|<nonce>|<action>|<hex SHA-256(signed body)>
//	push:     vossken-push-v1|<origin>|<vaultId>|<hex SHA-256(signed body)>
//
// Each has its own prefix, so a signature for one kind never works as another.
// The server only sends a nonce, never a string to sign, and the device signs the
// origin it was configured with, so a signature never works on another server.
// A push has no nonce: sending the same rows again changes nothing (equal rows are
// kept, older ones fail the version check), so a replay gains nothing.
// Fields may not contain '|' or line breaks.
const (
	prefixRegister = "vossken-register-v1"
	prefixLogin    = "vossken-login-v1"
	prefixAction   = "vossken-action-v1"
	prefixPush     = "vossken-push-v1"
)

// Action names a dangerous operation that needs a fresh signature on top of the access token.
type Action string

const (
	ActionChangeHeader Action = "change-header" // password change: new header and public key
	ActionDeleteVault  Action = "delete-vault"  // delete the vault on the server
	ActionRevokeDevice Action = "revoke-device" // sign one device out of sync
)

// ErrBadField: a message field is empty, malformed, or contains '|' or a line break.
var ErrBadField = errors.New("protocol: invalid message field")

// Sizes of the Ed25519 values on the wire (standard base64).
const (
	PublicKeySize = ed25519.PublicKeySize
	SignatureSize = ed25519.SignatureSize
)

// RegisterMessage builds the register message. header must be the vault's canonical header.
func RegisterMessage(origin, vaultID, header string) ([]byte, error) {
	if !ValidOrigin(origin) || ValidateID(vaultID) != nil {
		return nil, ErrBadField
	}
	h, err := ParseHeader(header)
	if err != nil || h.VaultID != vaultID {
		return nil, ErrBadField
	}
	return join(prefixRegister, origin, vaultID, HeaderHash(header))
}

// LoginMessage builds the login message for a nonce from POST /v1/auth/challenge.
// It binds the device ID, so the ID can't be swapped.
func LoginMessage(origin, vaultID, nonce, deviceID string) ([]byte, error) {
	if !ValidOrigin(origin) || ValidateID(vaultID) != nil || !ValidNonce(nonce) || ValidateID(deviceID) != nil {
		return nil, ErrBadField
	}
	return join(prefixLogin, origin, vaultID, nonce, deviceID)
}

// ActionMessage builds the message for a dangerous action. signedBody is the
// request's body without its signature field.
func ActionMessage(origin, vaultID, nonce string, action Action, signedBody []byte) ([]byte, error) {
	if !ValidOrigin(origin) || ValidateID(vaultID) != nil || !ValidNonce(nonce) || len(signedBody) == 0 {
		return nil, ErrBadField
	}
	switch action {
	case ActionChangeHeader, ActionDeleteVault, ActionRevokeDevice:
	default:
		return nil, ErrBadField
	}
	sum := sha256.Sum256(signedBody)
	return join(prefixAction, origin, vaultID, nonce, string(action), hex.EncodeToString(sum[:]))
}

// PushMessage builds the message for a push. signedBody is PushRequest.SignedBody.
func PushMessage(origin, vaultID string, signedBody []byte) ([]byte, error) {
	if !ValidOrigin(origin) || ValidateID(vaultID) != nil || len(signedBody) == 0 {
		return nil, ErrBadField
	}
	sum := sha256.Sum256(signedBody)
	return join(prefixPush, origin, vaultID, hex.EncodeToString(sum[:]))
}

func join(fields ...string) ([]byte, error) {
	for _, f := range fields {
		if f == "" || strings.ContainsAny(f, "|\r\n") {
			return nil, ErrBadField
		}
	}
	return []byte(strings.Join(fields, "|")), nil
}

// ValidPublicKey checks the shape of a login public key: standard base64 of 32 bytes.
func ValidPublicKey(s string) bool {
	b, err := DecodeBase64(s)
	return err == nil && len(b) == PublicKeySize
}

// Verify checks an Ed25519 signature. Malformed input simply returns false.
func Verify(publicKey string, message []byte, signature string) bool {
	pk, err := DecodeBase64(publicKey)
	if err != nil || len(pk) != PublicKeySize {
		return false
	}
	sig, err := DecodeBase64(signature)
	if err != nil || len(sig) != SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pk), message, sig)
}

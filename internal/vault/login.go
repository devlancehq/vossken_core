package vault

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/protocol"
)

// The server login key is an Ed25519 key derived from the master key:
//
//	masterKey ─HKDF("vault/sign/v1")─► 32-byte seed ─► Ed25519 key pair
//
// It is made during create, unlock, biometric unlock and password change, and
// kept until Lock. The private key never leaves this file. Callers can only sign
// the fixed request types from package protocol; there is no "sign these bytes",
// so a server can't get anything else signed.
//
// Password change: ChangePassword also makes the new login key and keeps it as
// pending. The change-header request is signed with the old key, and applying
// that exact header swaps the keys. Applying any other header drops the login
// key until the next unlock.

// ErrLoginKeyUnavailable: the header changed and there is no matching login key.
// Unlocking again makes one.
var ErrLoginKeyUnavailable = &Error{Code: CodeLocked, Msg: "Unlock the vault again to sign in to the server"}

// ErrNotPendingHeader: SignChangeHeader got a header that is not the one ChangePassword made.
var ErrNotPendingHeader = &Error{Code: CodeInvalidArgument, Msg: "This header is not the pending password change"}

// pendingLogin is the login key of a header made by ChangePassword and not yet applied.
type pendingLogin struct {
	wrapped []byte // the new header's wrapped account key (unique: it has a random nonce)
	rev     uint64
	key     ed25519.PrivateKey
}

func (p *pendingLogin) wipe() {
	if p != nil {
		crypto.Wipe(p.key)
	}
}

// newLoginKey derives the login key pair from masterKey.
func newLoginKey(master []byte) (ed25519.PrivateKey, error) {
	seed, err := crypto.DeriveLoginSeed(master)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func publicOf(k ed25519.PrivateKey) string {
	return protocol.EncodeBase64(k.Public().(ed25519.PublicKey))
}

// loginKey returns the current login key. Call with v.mu held.
func (v *Vault) loginKey() (ed25519.PrivateKey, error) {
	if v.keys == nil {
		return nil, ErrLocked
	}
	if v.keys.login == nil {
		return nil, ErrLoginKeyUnavailable
	}
	return v.keys.login, nil
}

// LoginPublicKey returns the login public key in standard base64, as the server stores it.
func (v *Vault) LoginPublicKey() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return "", err
	}
	return publicOf(k), nil
}

// SignRegister builds the register request for the current header (turning sync
// on). The caller adds the invite token.
func (v *Vault) SignRegister(origin string) (protocol.RegisterRequest, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return protocol.RegisterRequest{}, err
	}
	header := v.header.Wire()
	msg, err := protocol.RegisterMessage(origin, v.header.VaultID, header)
	if err != nil {
		return protocol.RegisterRequest{}, err
	}
	return protocol.RegisterRequest{
		Header:    header,
		PublicKey: publicOf(k),
		Signature: protocol.EncodeBase64(ed25519.Sign(k, msg)),
		VaultID:   v.header.VaultID,
	}, nil
}

// SignLogin signs the server's login challenge, bound to deviceID.
func (v *Vault) SignLogin(origin, nonce, deviceID string) (protocol.LoginRequest, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return protocol.LoginRequest{}, err
	}
	return signLogin(k, origin, v.header.VaultID, nonce, deviceID)
}

func signLogin(k ed25519.PrivateKey, origin, vaultID, nonce, deviceID string) (protocol.LoginRequest, error) {
	msg, err := protocol.LoginMessage(origin, vaultID, nonce, deviceID)
	if err != nil {
		return protocol.LoginRequest{}, err
	}
	return protocol.LoginRequest{
		DeviceID:  deviceID,
		Nonce:     nonce,
		Signature: protocol.EncodeBase64(ed25519.Sign(k, msg)),
		VaultID:   vaultID,
	}, nil
}

// SignRevokeDevice builds the request that signs deviceID out of sync. The
// server refuses it for the calling device itself.
func (v *Vault) SignRevokeDevice(origin, nonce, deviceID string) (protocol.RevokeDeviceRequest, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return protocol.RevokeDeviceRequest{}, err
	}
	if protocol.ValidateID(deviceID) != nil {
		return protocol.RevokeDeviceRequest{}, invalidArg("Invalid device ID")
	}
	req := protocol.RevokeDeviceRequest{DeviceID: deviceID, Nonce: nonce}
	msg, err := protocol.ActionMessage(origin, v.header.VaultID, nonce, protocol.ActionRevokeDevice, req.SignedBody())
	if err != nil {
		return protocol.RevokeDeviceRequest{}, err
	}
	req.Signature = protocol.EncodeBase64(ed25519.Sign(k, msg))
	return req, nil
}

// SignChangeHeader builds the change-header request for the header that
// ChangePassword returned: the new header and new public key, signed with the
// current (old) login key. newHeader.Rev must be the current rev + 1.
func (v *Vault) SignChangeHeader(origin, nonce string, newHeader Header) (protocol.ChangeHeaderRequest, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return protocol.ChangeHeaderRequest{}, err
	}
	p := v.pending
	if p == nil || !bytes.Equal(p.wrapped, newHeader.WrappedAccountKey) || p.rev != newHeader.Rev ||
		newHeader.VaultID != v.header.VaultID || newHeader.Rev != v.header.Rev+1 {
		return protocol.ChangeHeaderRequest{}, ErrNotPendingHeader
	}
	req := protocol.ChangeHeaderRequest{Header: newHeader.Wire(), Nonce: nonce, PublicKey: publicOf(p.key)}
	msg, err := protocol.ActionMessage(origin, v.header.VaultID, nonce, protocol.ActionChangeHeader, req.SignedBody())
	if err != nil {
		return protocol.ChangeHeaderRequest{}, err
	}
	req.Signature = protocol.EncodeBase64(ed25519.Sign(k, msg))
	return req, nil
}

// SignPush signs a push with the login key, so the server knows an unlocked device
// sent it and not just someone holding an access token.
func (v *Vault) SignPush(origin string, req *protocol.PushRequest) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return err
	}
	msg, err := protocol.PushMessage(origin, v.header.VaultID, req.SignedBody())
	if err != nil {
		return err
	}
	req.Signature = protocol.EncodeBase64(ed25519.Sign(k, msg))
	return nil
}

// SignDeleteVault builds the request that deletes the vault on the server.
func (v *Vault) SignDeleteVault(origin, nonce string) (protocol.DeleteVaultRequest, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, err := v.loginKey()
	if err != nil {
		return protocol.DeleteVaultRequest{}, err
	}
	req := protocol.DeleteVaultRequest{Nonce: nonce}
	msg, err := protocol.ActionMessage(origin, v.header.VaultID, nonce, protocol.ActionDeleteVault, req.SignedBody())
	if err != nil {
		return protocol.DeleteVaultRequest{}, err
	}
	req.Signature = protocol.EncodeBase64(ed25519.Sign(k, msg))
	return req, nil
}

// Wire returns the header in its canonical form, as the server and backups store it.
func (h Header) Wire() string {
	return protocol.EncodeHeader(protocol.Header{
		HeaderRev: h.Rev,
		KDF: protocol.KDF{
			Alg: h.KDF.Alg, MemoryKiB: h.KDF.MemoryKiB, Threads: h.KDF.Threads, Time: h.KDF.Time,
		},
		Salt:              protocol.EncodeBase64(h.KDF.Salt),
		VaultID:           h.VaultID,
		WrappedAccountKey: protocol.EncodeBase64(h.WrappedAccountKey),
	})
}

// HeaderFromWire parses a header from a server. Anything malformed, not
// canonical or outside the KDF limits is TAMPERED.
func HeaderFromWire(s string) (Header, error) {
	p, err := protocol.ParseHeader(s)
	if err != nil {
		return Header{}, tampered(err)
	}
	salt, err1 := p.SaltBytes()
	wk, err2 := p.WrappedAccountKeyBytes()
	if err := errors.Join(err1, err2); err != nil {
		return Header{}, tampered(err)
	}
	h := Header{
		VaultID: p.VaultID,
		KDF: crypto.KDFParams{
			Alg: p.KDF.Alg, Time: p.KDF.Time, MemoryKiB: p.KDF.MemoryKiB, Threads: p.KDF.Threads, Salt: salt,
		},
		WrappedAccountKey: wk,
		Rev:               p.HeaderRev,
	}
	if err := h.KDF.Validate(); err != nil {
		return Header{}, tampered(err)
	}
	if err := checkHeaderShape(h); err != nil {
		return Header{}, err
	}
	return h, nil
}

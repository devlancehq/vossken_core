package protocol

import (
	"errors"
	"time"
)

// Wire types for the sync server API. Struct keys are sorted, so Marshal gives
// canonical bytes. Binary values are standard base64; nonces and tokens base64url.

// Paths. "{id}" is a vault ID.
const (
	PathInfo      = "/v1/info"
	PathHealth    = "/v1/health"
	PathVaults    = "/v1/vaults"               // POST register
	PathVault     = "/v1/vaults/{id}"          // GET header + seq, DELETE vault
	PathPrelogin  = "/v1/vaults/{id}/prelogin" // GET
	PathHeader    = "/v1/vaults/{id}/header"   // PUT change header
	PathItems     = "/v1/vaults/{id}/items"    // GET pull (?since=N&limit=M), POST push
	PathChallenge = "/v1/auth/challenge"       // POST
	PathLogin     = "/v1/auth/login"           // POST
	PathRefresh   = "/v1/auth/refresh"         // POST
	PathLogout    = "/v1/auth/logout"          // POST
	PathDevices   = "/v1/vaults/{id}/devices"  // GET device list
	// PathDeviceRevoke: sign one device out of sync (action revoke-device).
	PathDeviceRevoke = "/v1/vaults/{id}/devices/{device}/revoke"
	QuerySince       = "since"
	QueryLimit       = "limit"
	MaxPullLimit     = 1000 // records per pull page
	ContentTypeJSON  = "application/json"
	AuthScheme       = "Bearer "
	NonceLifetimeSec = 60
)

// InfoResponse: GET /v1/info.
type InfoResponse struct {
	API          int `json:"api"`
	MinClientAPI int `json:"minClientApi"`
}

// RegisterRequest: POST /v1/vaults. Signature covers RegisterMessage; an invite is required.
type RegisterRequest struct {
	Header      string `json:"header"`
	InviteToken string `json:"inviteToken"`
	PublicKey   string `json:"publicKey"`
	Signature   string `json:"signature"`
	VaultID     string `json:"vaultId"`
}

// RegisterResponse: 201, empty object.
type RegisterResponse struct{}

// PreloginResponse: GET /v1/vaults/{id}/prelogin.
type PreloginResponse struct {
	KDF  KDF    `json:"kdf"`
	Salt string `json:"salt"`
}

// ChallengeRequest: POST /v1/auth/challenge.
type ChallengeRequest struct {
	VaultID string `json:"vaultId"`
}

// ChallengeResponse: a single-use nonce, valid until ExpiresAt (RFC 3339, UTC).
type ChallengeResponse struct {
	ExpiresAt string `json:"expiresAt"`
	Nonce     string `json:"nonce"`
}

// LoginRequest: POST /v1/auth/login. The signature covers LoginMessage, which
// includes the device ID; the server refuses a revoked device with DEVICE_REVOKED.
type LoginRequest struct {
	DeviceID  string `json:"deviceId"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
	VaultID   string `json:"vaultId"`
}

// Device is one row of the server's device list. It never has a name (names live
// in encrypted device records). Days are UTC "YYYY-MM-DD".
type Device struct {
	CreatedDay  string `json:"createdDay"`
	DeviceID    string `json:"deviceId"`
	LastSeenDay string `json:"lastSeenDay"`
	Revoked     bool   `json:"revoked"`
}

// DevicesResponse: GET /v1/vaults/{id}/devices, oldest first; never null.
type DevicesResponse struct {
	Devices []Device `json:"devices"`
}

// RevokeDeviceRequest: POST /v1/vaults/{id}/devices/{device}/revoke. DeviceID must
// match the path, and the signature covers it.
type RevokeDeviceRequest struct {
	DeviceID  string `json:"deviceId"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

type revokeDeviceSigned struct {
	DeviceID string `json:"deviceId"`
	Nonce    string `json:"nonce"`
}

// SignedBody is the body without its signature: {"deviceId":"…","nonce":"…"}.
func (r RevokeDeviceRequest) SignedBody() []byte {
	return Marshal(revokeDeviceSigned{DeviceID: r.DeviceID, Nonce: r.Nonce})
}

// TokenResponse: the answer to login and refresh. ExpiresIn is in seconds.
type TokenResponse struct {
	AccessToken  string `json:"accessToken"`
	ExpiresIn    int64  `json:"expiresIn"`
	RefreshToken string `json:"refreshToken"`
}

// RefreshRequest: POST /v1/auth/refresh.
type RefreshRequest struct {
	RefreshToken string `json:"refreshToken"`
}

// VaultResponse: GET /v1/vaults/{id}.
type VaultResponse struct {
	Header string `json:"header"`
	Seq    int64  `json:"seq"`
}

// ChangeHeaderRequest: PUT /v1/vaults/{id}/header. The new header (rev + 1) and
// new public key, signed with the old login key.
type ChangeHeaderRequest struct {
	Header    string `json:"header"`
	Nonce     string `json:"nonce"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

type changeHeaderSigned struct {
	Header    string `json:"header"`
	Nonce     string `json:"nonce"`
	PublicKey string `json:"publicKey"`
}

// SignedBody is the body without its signature.
func (r ChangeHeaderRequest) SignedBody() []byte {
	return Marshal(changeHeaderSigned{Header: r.Header, Nonce: r.Nonce, PublicKey: r.PublicKey})
}

// DeleteVaultRequest: DELETE /v1/vaults/{id} (action delete-vault).
type DeleteVaultRequest struct {
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

type deleteVaultSigned struct {
	Nonce string `json:"nonce"`
}

// SignedBody is the body without its signature: {"nonce":"…"}.
func (r DeleteVaultRequest) SignedBody() []byte {
	return Marshal(deleteVaultSigned{Nonce: r.Nonce})
}

// Record is one record row exactly as the device stores it. VV and ModifiedAt are
// kept byte for byte because they are part of the AAD. The server can't tell
// items, folders and tombstones apart.
type Record struct {
	Blob       string `json:"blob"`
	Deleted    bool   `json:"deleted"`
	ID         string `json:"id"`
	ModifiedAt string `json:"modifiedAt"`
	ModifiedBy string `json:"modifiedBy"`
	VV         string `json:"vv"`
	WrappedKey string `json:"wrappedKey"`
}

// WrappedKeySize is the size of a sealed item key (same layout as the account key).
const WrappedKeySize = WrappedAccountKeySize

// MinBlobSize: version byte + nonce + tag + one byte of plaintext.
const MinBlobSize = 1 + 24 + 16 + 1

// MaxModifiedAtLen bounds the timestamp (RFC3339Nano is at most 30 bytes).
const MaxModifiedAtLen = 35

// ErrBadRecord: a malformed row. It never says which field.
var ErrBadRecord = errors.New("protocol: invalid record")

// Validate checks a row's shape (only devices can check the AEAD) and returns its
// size for quotas.
func (r Record) Validate() (size int, err error) {
	if ValidateID(r.ID) != nil || ValidateID(r.ModifiedBy) != nil || !validModifiedAt(r.ModifiedAt) {
		return 0, ErrBadRecord
	}
	if _, err := ParseVersionVector([]byte(r.VV)); err != nil {
		return 0, ErrBadRecord
	}
	wk, err := DecodeBase64(r.WrappedKey)
	if err != nil || len(wk) != WrappedKeySize {
		return 0, ErrBadRecord
	}
	blob, err := DecodeBase64(r.Blob)
	if err != nil || len(blob) < MinBlobSize {
		return 0, ErrBadRecord
	}
	return len(blob) + len(wk), nil
}

// validModifiedAt accepts exactly time.Now().UTC().Format(time.RFC3339Nano).
func validModifiedAt(s string) bool {
	if len(s) == 0 || len(s) > MaxModifiedAtLen || s[len(s)-1] != 'Z' {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return err == nil && t.UTC().Format(time.RFC3339Nano) == s
}

// PullResponse: GET /v1/vaults/{id}/items?since=N&limit=M. Rows with seq > N in
// order; Seq is the last row's seq (or N); More means another page follows.
type PullResponse struct {
	More    bool     `json:"more"`
	Records []Record `json:"records"`
	Seq     int64    `json:"seq"`
}

// PushRequest: POST /v1/vaults/{id}/items. All or nothing. Signed with the login
// key, so an access token alone can't write.
type PushRequest struct {
	Records   []Record `json:"records"`
	Signature string   `json:"signature"`
}

type pushSigned struct {
	Records []Record `json:"records"`
}

// SignedBody returns the canonical body without the signature.
func (p PushRequest) SignedBody() []byte { return Marshal(pushSigned{Records: p.Records}) }

// ErrBadPush: empty push, a duplicate ID, or a malformed row.
var ErrBadPush = errors.New("protocol: invalid push")

// Validate checks every row and refuses duplicate IDs. It returns each row's size.
func (p PushRequest) Validate() ([]int, error) {
	if len(p.Records) == 0 {
		return nil, ErrBadPush
	}
	seen := make(map[string]struct{}, len(p.Records))
	sizes := make([]int, len(p.Records))
	for i, r := range p.Records {
		n, err := r.Validate()
		if err != nil {
			return nil, ErrBadPush
		}
		if _, dup := seen[r.ID]; dup {
			return nil, ErrBadPush
		}
		seen[r.ID] = struct{}{}
		sizes[i] = n
	}
	return sizes, nil
}

// PushResponse: Accepted lists stored IDs; Conflicts holds the server's newer or
// concurrent rows (the device merges and pushes again); Seq is the vault's seq
// after the push. Lists are never null.
type PushResponse struct {
	Accepted  []string `json:"accepted"`
	Conflicts []Record `json:"conflicts"`
	Seq       int64    `json:"seq"`
}

package sync

import (
	"context"
	"strconv"
	"strings"

	"github.com/devlancehq/vossken_core/protocol"
)

// client is the typed server API over a pinned transport. Requests are canonical
// JSON; answers must be the exact canonical bytes of the expected type, else
// errServerAnswer.
type client struct {
	t *transport
}

// call sends req (nil = no body) and decodes a 2xx answer into out (nil = none).
// Other answers become a *statusError whose code must match its status.
func (c *client) call(ctx context.Context, method, path string, req any, token string, out any) error {
	var body []byte
	if req != nil {
		body = protocol.Marshal(req)
	}
	resp, err := c.t.do(ctx, method, path, body, token)
	if err != nil {
		return err
	}
	if resp.status >= 200 && resp.status < 300 {
		if out == nil {
			if len(resp.body) != 0 {
				return errServerAnswer
			}
			return nil
		}
		if protocol.DecodeStrict(resp.body, out) != nil {
			return errServerAnswer
		}
		return nil
	}
	var e protocol.ErrorResponse
	if protocol.DecodeStrict(resp.body, &e) != nil || !e.Error.Code.Known() || e.Error.Code.Status() != resp.status {
		if resp.status >= 500 {
			return errServer
		}
		return errServerAnswer
	}
	return &statusError{code: e.Error.Code, retryAfter: resp.retryAfter}
}

// vaultPath fills a path template with a vault ID (already validated: hex only).
func vaultPath(tmpl, id string) string { return strings.Replace(tmpl, "{id}", id, 1) }

// HTTP methods as strings: only transport.go may import net/http.
const (
	methodGet    = "GET"
	methodPost   = "POST"
	methodPut    = "PUT"
	methodDelete = "DELETE"
)

func (c *client) info(ctx context.Context) (protocol.InfoResponse, error) {
	var r protocol.InfoResponse
	return r, c.call(ctx, methodGet, protocol.PathInfo, nil, "", &r)
}

func (c *client) prelogin(ctx context.Context, vaultID string) (protocol.PreloginResponse, error) {
	var r protocol.PreloginResponse
	return r, c.call(ctx, methodGet, vaultPath(protocol.PathPrelogin, vaultID), nil, "", &r)
}

func (c *client) challenge(ctx context.Context, vaultID string) (string, error) {
	var r protocol.ChallengeResponse
	if err := c.call(ctx, methodPost, protocol.PathChallenge, protocol.ChallengeRequest{VaultID: vaultID}, "", &r); err != nil {
		return "", err
	}
	if !protocol.ValidNonce(r.Nonce) {
		return "", errServerAnswer
	}
	return r.Nonce, nil
}

func (c *client) login(ctx context.Context, req protocol.LoginRequest) (protocol.TokenResponse, error) {
	var r protocol.TokenResponse
	if err := c.call(ctx, methodPost, protocol.PathLogin, req, "", &r); err != nil {
		return r, err
	}
	return r, checkTokens(r)
}

func (c *client) refresh(ctx context.Context, token string) (protocol.TokenResponse, error) {
	var r protocol.TokenResponse
	if err := c.call(ctx, methodPost, protocol.PathRefresh, protocol.RefreshRequest{RefreshToken: token}, "", &r); err != nil {
		return r, err
	}
	return r, checkTokens(r)
}

func checkTokens(r protocol.TokenResponse) error {
	if !protocol.ValidToken(r.AccessToken) || !protocol.ValidToken(r.RefreshToken) || r.ExpiresIn < 1 {
		return errServerAnswer
	}
	return nil
}

func (c *client) logout(ctx context.Context, token string) error {
	return c.call(ctx, methodPost, protocol.PathLogout, nil, token, nil)
}

func (c *client) register(ctx context.Context, req protocol.RegisterRequest) error {
	var r protocol.RegisterResponse
	return c.call(ctx, methodPost, protocol.PathVaults, req, "", &r)
}

func (c *client) getVault(ctx context.Context, token, vaultID string) (protocol.VaultResponse, error) {
	var r protocol.VaultResponse
	if err := c.call(ctx, methodGet, vaultPath(protocol.PathVault, vaultID), nil, token, &r); err != nil {
		return r, err
	}
	if r.Seq < 0 {
		return r, errServerAnswer
	}
	return r, nil
}

func (c *client) putHeader(ctx context.Context, token, vaultID string, req protocol.ChangeHeaderRequest) error {
	return c.call(ctx, methodPut, vaultPath(protocol.PathHeader, vaultID), req, token, nil)
}

func (c *client) deleteVault(ctx context.Context, token, vaultID string, req protocol.DeleteVaultRequest) error {
	return c.call(ctx, methodDelete, vaultPath(protocol.PathVault, vaultID), req, token, nil)
}

func (c *client) pull(ctx context.Context, token, vaultID string, since int64) (protocol.PullResponse, error) {
	var r protocol.PullResponse
	path := vaultPath(protocol.PathItems, vaultID) + "?" + protocol.QuerySince + "=" + strconv.FormatInt(since, 10)
	return r, c.call(ctx, methodGet, path, nil, token, &r)
}

func (c *client) push(ctx context.Context, token, vaultID string, req protocol.PushRequest) (protocol.PushResponse, error) {
	var r protocol.PushResponse
	return r, c.call(ctx, methodPost, vaultPath(protocol.PathItems, vaultID), req, token, &r)
}

func (c *client) devices(ctx context.Context, token, vaultID string) (protocol.DevicesResponse, error) {
	var r protocol.DevicesResponse
	if err := c.call(ctx, methodGet, vaultPath(protocol.PathDevices, vaultID), nil, token, &r); err != nil {
		return r, err
	}
	seen := make(map[string]bool, len(r.Devices))
	for _, d := range r.Devices {
		if protocol.ValidateID(d.DeviceID) != nil || seen[d.DeviceID] || !validDay(d.CreatedDay) || !validDay(d.LastSeenDay) {
			return r, errServerAnswer
		}
		seen[d.DeviceID] = true
	}
	return r, nil
}

func (c *client) revokeDevice(ctx context.Context, token, vaultID string, req protocol.RevokeDeviceRequest) error {
	path := strings.Replace(vaultPath(protocol.PathDeviceRevoke, vaultID), "{device}", req.DeviceID, 1)
	return c.call(ctx, methodPost, path, req, token, nil)
}

// validDay checks a UTC day, "YYYY-MM-DD".
func validDay(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i := 0; i < 10; i++ {
		if i != 4 && i != 7 && (s[i] < '0' || s[i] > '9') {
			return false
		}
	}
	return true
}

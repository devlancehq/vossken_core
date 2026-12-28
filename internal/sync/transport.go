package sync

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
)

// The sync transport. Only this file and internal/credentials/assetlinks_fetch.go
// may use the network.
//
// Every connection goes to the one origin the user confirmed, and is accepted
// only if the server key matches one of the vault's pins. The pin is the
// server's identity: a self-signed certificate is fine with a matching pin, and a
// public CA certificate is not enough without one (so the CA chain and host name
// are not checked). TLS 1.2+, no redirects, proxy, cookies or compression,
// bounded answers, timeouts everywhere. Only the request body and the access
// token are sent; the User-Agent is a fixed "Vossken".

const (
	dialTimeout     = 10 * time.Second
	handshakeTO     = 10 * time.Second
	headerTimeout   = 30 * time.Second
	requestTimeout  = 120 * time.Second // a whole request, including a 16 MiB answer on a slow line
	maxResponse     = 16 << 20          // the server's pull pages stay below this
	maxErrorBody    = 4 << 10
	maxHeaderBytes  = 16 << 10
	fixedUserAgent  = "Vossken"
	headerRetryWait = "Retry-After"
)

// errPinMismatch: the server key matches no pin. The handshake stops before any request is sent.
var errPinMismatch = errors.New("sync: server key does not match the pin")

// response is one HTTP answer: status, bounded body and Retry-After seconds (0 = none).
type response struct {
	status     int
	body       []byte
	retryAfter int
}

// transport sends requests to one origin over a pinned TLS connection.
type transport struct {
	origin string
	client *http.Client
}

// newTransport returns a transport for a normalized origin and canonical pins.
func newTransport(origin string, pins []string) (*transport, error) {
	if !protocol.ValidOrigin(origin) || len(pins) == 0 {
		return nil, errBadServer
	}
	want := make([][]byte, 0, len(pins))
	for _, p := range pins {
		c, err := protocol.ParsePin(p)
		if err != nil || c != p {
			return nil, errBadServer
		}
		want = append(want, []byte(p))
	}
	verify := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errPinMismatch
		}
		got := []byte(protocol.PinFromSPKI(cs.PeerCertificates[0].RawSubjectPublicKeyInfo))
		ok := 0
		for _, w := range want {
			ok |= subtle.ConstantTimeCompare(got, w)
		}
		if ok != 1 {
			return errPinMismatch
		}
		return nil
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The pin replaces the CA check: VerifyConnection runs on every handshake,
		// resumed ones too, and refuses any key that matches no pin.
		InsecureSkipVerify: true, //nolint:gosec // G402: pinned, see VerifyConnection
		VerifyConnection:   verify,
	}
	return &transport{
		origin: origin,
		client: &http.Client{
			Timeout: requestTimeout,
			Transport: &http.Transport{
				Proxy:                  nil,
				DialContext:            dialer.DialContext,
				TLSClientConfig:        tlsConf,
				TLSHandshakeTimeout:    handshakeTO,
				ResponseHeaderTimeout:  headerTimeout,
				DisableCompression:     true,
				MaxResponseHeaderBytes: maxHeaderBytes,
				MaxIdleConns:           2,
				IdleConnTimeout:        30 * time.Second,
				ForceAttemptHTTP2:      true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Jar:           nil,
		},
	}, nil
}

// do sends one request. body is nil or canonical JSON; token is "" or an access
// token. Connection and TLS failures are typed errors; any status is returned as is.
func (t *transport) do(ctx context.Context, method, path string, body []byte, token string) (response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.origin+path, rd)
	if err != nil {
		return response{}, errBadServer
	}
	req.Header = http.Header{"User-Agent": {fixedUserAgent}, "Accept": {protocol.ContentTypeJSON}}
	if body != nil {
		req.Header.Set("Content-Type", protocol.ContentTypeJSON)
	}
	if token != "" {
		req.Header.Set("Authorization", protocol.AuthScheme+token)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		if errors.Is(err, errPinMismatch) {
			return response{}, errIdentityChanged
		}
		return response{}, errNetwork
	}
	defer func() { _ = resp.Body.Close() }()

	limit := int64(maxResponse)
	if resp.StatusCode >= 300 {
		limit = maxErrorBody
	}
	if resp.ContentLength > limit {
		return response{}, errServerAnswer
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return response{}, errNetwork
	}
	if int64(len(b)) > limit {
		return response{}, errServerAnswer
	}
	if len(b) > 0 {
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mt != protocol.ContentTypeJSON {
			return response{}, errServerAnswer
		}
	}
	r := response{status: resp.StatusCode, body: b}
	if s := resp.Header.Get(headerRetryWait); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 86400 {
			r.retryAfter = n
		}
	}
	return r, nil
}

// close drops idle connections.
func (t *transport) close() { t.client.CloseIdleConnections() }

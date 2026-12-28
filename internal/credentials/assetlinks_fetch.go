package credentials

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// Network code. Only this file and internal/sync/transport.go may use the
// network; nonetwork_test.go enforces it.
//
// GET https://<host>/.well-known/assetlinks.json directly from the site: HTTPS
// only, TLS 1.2+, system roots, no redirects, proxy, cookies or extra headers,
// 5 s, 64 KiB, JSON content type, public IP addresses only. Nothing about the
// user or the vault is sent.

const (
	fetchTimeout  = 5 * time.Second
	maxAssetLinks = 64 << 10
)

var errFetch = errors.New("credentials: assetlinks fetch failed")

// NewFetcher returns the production Fetcher. userAgent is "Vossken/<version>".
func NewFetcher(userAgent string) Fetcher {
	dialer := &net.Dialer{Timeout: fetchTimeout, Control: publicOnly}
	client := &http.Client{
		Timeout: fetchTimeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            dialer.DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    fetchTimeout,
			ResponseHeaderTimeout:  fetchTimeout,
			DisableCompression:     true, // no Accept-Encoding header
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
			ForceAttemptHTTP2:      true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Jar:           nil,
	}
	return func(ctx context.Context, host string) ([]byte, error) {
		site, err := SiteOf(host) // never an IP, localhost or a public suffix
		if err != nil || site.Host != host {
			return nil, errFetch
		}
		ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			"https://"+host+"/.well-known/assetlinks.json", nil)
		if err != nil {
			return nil, errFetch
		}
		req.Header = http.Header{"User-Agent": {userAgent}}
		resp, err := client.Do(req)
		if err != nil {
			return nil, errFetch
		}
		defer func() { _ = resp.Body.Close() }()
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || mt != "application/json" {
			return nil, errFetch
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxAssetLinks+1))
		if err != nil || len(body) > maxAssetLinks {
			return nil, errFetch
		}
		return body, nil
	}
}

// publicOnly refuses loopback, private, link-local, CGNAT, multicast and
// unspecified addresses, so a site's DNS can't point the request into the local network.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errFetch
	}
	if !PublicAddr(ap.Addr()) {
		return errFetch
	}
	return nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// PublicAddr reports whether a is a global unicast address outside private ranges.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() &&
		!a.IsLinkLocalUnicast() && !cgnat.Contains(a)
}

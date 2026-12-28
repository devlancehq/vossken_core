package protocol

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ErrBadOrigin: the server address can't be used as an origin.
var ErrBadOrigin = errors.New("protocol: the server address must be https://host[:port]")

// maxOriginLen leaves room for a 253-byte DNS name plus a port.
const maxOriginLen = 300

// NormalizeOrigin turns a server address into the origin used in signed
// messages: "https://host[:port]", lowercase, without the default port, path,
// query or user info. The app signs the address the user entered, never one the
// server sends.
//
// https only (localhost too). The host is an ASCII DNS name (IDN as punycode), an
// IPv4 address or a bracketed IPv6 address. Odd input is refused, never repaired.
func NormalizeOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxOriginLen {
		return "", ErrBadOrigin
	}
	for i := 0; i < len(raw); i++ {
		// ASCII only; no control characters, no '|' (the message separator) and no '\'.
		if c := raw[i]; c <= 0x20 || c >= 0x7f || c == '|' || c == '\\' {
			return "", ErrBadOrigin
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.Contains(raw, "#") || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return "", ErrBadOrigin
	}
	if strings.ToLower(u.Scheme) != "https" {
		return "", ErrBadOrigin
	}
	if strings.HasSuffix(u.Host, ":") { // "https://host:" (empty port)
		return "", ErrBadOrigin
	}

	host := u.Hostname()
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port[0] == '0' {
			return "", ErrBadOrigin
		}
		if n == 443 {
			port = ""
		}
	}

	var h string
	if strings.HasPrefix(u.Host, "[") {
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() || a.Zone() != "" || a.Is4In6() {
			return "", ErrBadOrigin
		}
		h = "[" + a.String() + "]" // canonical form
	} else if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return "", ErrBadOrigin
		}
		h = a.String()
	} else {
		h = strings.ToLower(host)
		if !validDNSName(h) {
			return "", ErrBadOrigin
		}
	}
	if port != "" {
		h += ":" + port
	}
	return "https://" + h, nil
}

// ValidOrigin reports whether s is already a normalized origin.
func ValidOrigin(s string) bool {
	n, err := NormalizeOrigin(s)
	return err == nil && n == s
}

// validDNSName: lowercase labels of 1–63 bytes, no leading or trailing '-',
// 253 bytes at most, and a last label that isn't all digits.
func validDNSName(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

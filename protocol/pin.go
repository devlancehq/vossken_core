package protocol

import (
	"crypto/sha256"
	"errors"
	"net/url"
	"strings"
)

// A pin is "sha256/<base64 of SHA-256(SubjectPublicKeyInfo)>" of the server's
// leaf certificate. The device checks it on every TLS handshake.
//
// The setup link only pre-fills the app's server form; it never connects by itself:
//
//	vossken://server?url=<origin>&pin=sha256/…[&invite=<token>]

const pinPrefix = "sha256/"

// ErrBadPin: not "sha256/" + standard base64 of 32 bytes.
var ErrBadPin = errors.New("protocol: the pin must be sha256/ followed by 44 base64 characters")

// PinFromSPKI returns the pin of a certificate's RawSubjectPublicKeyInfo.
func PinFromSPKI(spki []byte) string {
	sum := sha256.Sum256(spki)
	return pinPrefix + EncodeBase64(sum[:])
}

// ParsePin checks a pin and returns its canonical form.
func ParsePin(s string) (string, error) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, pinPrefix)
	if !ok {
		return "", ErrBadPin
	}
	b, err := DecodeBase64(rest)
	if err != nil || len(b) != sha256.Size {
		return "", ErrBadPin
	}
	return s, nil
}

const (
	SetupLinkScheme = "vossken"
	SetupLinkHost   = "server"
)

// ErrBadSetupLink: not a valid vossken://server link.
var ErrBadSetupLink = errors.New("protocol: not a valid Vossken server link")

// SetupLink builds a setup link. invite may be empty.
func SetupLink(origin, pin, invite string) (string, error) {
	if !ValidOrigin(origin) {
		return "", ErrBadOrigin
	}
	if p, err := ParsePin(pin); err != nil || p != pin {
		return "", ErrBadPin
	}
	if invite != "" && !ValidToken(invite) {
		return "", ErrBadSetupLink
	}
	link := SetupLinkScheme + "://" + SetupLinkHost + "?url=" + url.QueryEscape(origin) + "&pin=" + url.QueryEscape(pin)
	if invite != "" {
		link += "&invite=" + invite
	}
	return link, nil
}

// SetupLinkFields are the parts of a setup link. Invite is "" when there is none.
type SetupLinkFields struct {
	Origin string
	Pin    string
	Invite string
}

// ParseSetupLink parses a setup link with exactly url, pin and an optional
// invite. The origin comes back normalized.
func ParseSetupLink(link string) (SetupLinkFields, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != SetupLinkScheme || u.Host != SetupLinkHost || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.Fragment != "" || u.Opaque != "" {
		return SetupLinkFields{}, ErrBadSetupLink
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return SetupLinkFields{}, ErrBadSetupLink
	}
	for k, v := range q {
		if (k != "url" && k != "pin" && k != "invite") || len(v) != 1 {
			return SetupLinkFields{}, ErrBadSetupLink
		}
	}
	origin, err := NormalizeOrigin(q.Get("url"))
	if err != nil {
		return SetupLinkFields{}, ErrBadSetupLink
	}
	pin, err := ParsePin(q.Get("pin"))
	if err != nil {
		return SetupLinkFields{}, ErrBadSetupLink
	}
	f := SetupLinkFields{Origin: origin, Pin: pin}
	if inv, ok := q["invite"]; ok {
		if !ValidToken(inv[0]) {
			return SetupLinkFields{}, ErrBadSetupLink
		}
		f.Invite = inv[0]
	}
	return f, nil
}

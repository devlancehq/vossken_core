package vault

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP uses HMAC-SHA1 (most services); not a collision use
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// TOTPValue is a totp field ("2FA code"). The secret is hidden (revealable,
// copyable). Codes are generated here (RFC 6238) and never stored.
type TOTPValue struct {
	Secret    string `json:"secret"` // Base32, upper case, no padding
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"` // seconds
	Issuer    string `json:"issuer,omitempty"`
	Account   string `json:"account,omitempty"`
}

const (
	maxTOTPSecretChars = 1024
	// Periods outside 1–300 s are almost certainly typos (30 is normal, a few services use 60).
	minTOTPPeriod, maxTOTPPeriod = 1, 300
)

var totpAlgorithms = map[string]func() hash.Hash{"SHA1": sha1.New, "SHA256": sha256.New, "SHA512": sha512.New}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func decodeTOTP(v json.RawMessage) (*TOTPValue, error) {
	t := &TOTPValue{}
	err := strictObject(v, []string{"secret", "algorithm", "digits", "period"}, []string{"issuer", "account"},
		func(k string, val json.RawMessage) (err error) {
			switch k {
			case "secret":
				t.Secret, err = decodeString(val)
			case "algorithm":
				t.Algorithm, err = decodeString(val)
			case "digits":
				t.Digits, err = decodeInt(val)
			case "period":
				t.Period, err = decodeInt(val)
			case "issuer":
				t.Issuer, err = decodeString(val)
			case "account":
				t.Account, err = decodeString(val)
			}
			return err
		})
	if err != nil || t.validate() != nil {
		return nil, errUnsupported
	}
	return t, nil
}

func (t *TOTPValue) validate() error {
	if _, ok := totpAlgorithms[t.Algorithm]; !ok {
		return invalidArg("Unknown 2FA algorithm")
	}
	if t.Digits != 6 && t.Digits != 8 {
		return invalidArg("2FA codes must have 6 or 8 digits")
	}
	if t.Period < minTOTPPeriod || t.Period > maxTOTPPeriod {
		return invalidArg("Invalid 2FA period")
	}
	if t.Secret == "" || len(t.Secret) > maxTOTPSecretChars || strings.ToUpper(t.Secret) != t.Secret {
		return invalidArg("Invalid 2FA secret")
	}
	k, err := b32.DecodeString(t.Secret)
	clear(k)
	if err != nil || len(k) == 0 {
		return invalidArg("The 2FA secret is not valid Base32")
	}
	if !utf8.ValidString(t.Issuer) || !utf8.ValidString(t.Account) {
		return invalidArg("The 2FA issuer or account contains invalid characters")
	}
	return nil
}

// normalizeTOTP fills defaults (SHA1, 6 digits, 30 s), cleans up the secret
// (upper case, no spaces, dashes or padding) and checks it.
func normalizeTOTP(in *TOTPValue) (*TOTPValue, error) {
	if in == nil {
		return nil, invalidArg("The 2FA secret is missing")
	}
	t := *in
	t.Secret = strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '=' {
			return -1
		}
		return r
	}, strings.ToUpper(t.Secret))
	t.Algorithm = strings.ToUpper(t.Algorithm)
	if t.Algorithm == "" {
		t.Algorithm = "SHA1"
	}
	if t.Digits == 0 {
		t.Digits = 6
	}
	if t.Period == 0 {
		t.Period = 30
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	return &t, nil
}

// Code returns the code at time at and the seconds until it changes.
func (t *TOTPValue) Code(at time.Time) (code string, remaining int, err error) {
	if err := t.validate(); err != nil {
		return "", 0, err
	}
	unix := at.Unix()
	if unix < 0 {
		return "", 0, invalidArg("Time before 1970")
	}
	key, _ := b32.DecodeString(t.Secret)
	defer crypto.Wipe(key)

	period := int64(t.Period)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/period)) //nolint:gosec // G115: unix >= 0 checked above
	mac := hmac.New(totpAlgorithms[t.Algorithm], key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	defer crypto.Wipe(sum)

	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1_000_000)
	if t.Digits == 8 {
		mod = 100_000_000
	}
	code = strconv.FormatUint(uint64(bin%mod), 10)
	code = strings.Repeat("0", t.Digits-len(code)) + code
	return code, int(period - unix%period), nil
}

// PreviewTOTP returns the current code for a 2FA value that isn't stored yet (a
// setup key or an otpauth:// URI), so the user can compare it with the service.
// Nothing is kept. Known limit: the input is a Go string and can't be wiped.
func PreviewTOTP(input string, at time.Time) (code string, remaining int, err error) {
	t, err := ParseTOTPInput(input)
	if err != nil {
		return "", 0, err
	}
	return t.Code(at)
}

// ParseTOTPInput reads an otpauth://totp/ URI or a Base32 setup key (defaults:
// SHA1, 6 digits, 30 s).
func ParseTOTPInput(input string) (*TOTPValue, error) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(input)), "otpauth:") {
		return ParseOTPAuthURI(input)
	}
	return normalizeTOTP(&TOTPValue{Secret: input})
}

// ParseOTPAuthURI parses an otpauth://totp/ key URI. Unknown parameters are
// ignored; HOTP is refused.
func ParseOTPAuthURI(uri string) (*TOTPValue, error) {
	u, err := url.Parse(strings.TrimSpace(uri))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth") {
		return nil, invalidArg("This is not an otpauth:// link")
	}
	if !strings.EqualFold(u.Host, "totp") {
		return nil, invalidArg("Only time-based (TOTP) 2FA codes are supported")
	}
	q := u.Query()
	t := &TOTPValue{Secret: q.Get("secret"), Algorithm: q.Get("algorithm")}
	label := strings.TrimPrefix(u.Path, "/")
	if i := strings.IndexByte(label, ':'); i >= 0 {
		t.Issuer, t.Account = strings.TrimSpace(label[:i]), strings.TrimSpace(label[i+1:])
	} else {
		t.Account = strings.TrimSpace(label)
	}
	if iss := q.Get("issuer"); iss != "" {
		t.Issuer = iss // the parameter wins over the label
	}
	for name, dst := range map[string]*int{"digits": &t.Digits, "period": &t.Period} {
		if s := q.Get(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil {
				return nil, invalidArg("Invalid 2FA " + name)
			}
			*dst = n
		}
	}
	if t.Secret == "" {
		return nil, invalidArg("The link has no secret")
	}
	return normalizeTOTP(t)
}

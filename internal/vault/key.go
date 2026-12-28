package vault

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// KeyValue is a key field: an API key, a private key or any other key, typed in
// or read from a file. The value is hidden; the file name is visible.
type KeyValue struct {
	Value    string `json:"value"`
	Encoding string `json:"encoding"`           // "text", or "base64" for a file that isn't text
	FileName string `json:"fileName,omitempty"` // only for a key read from a file
}

const (
	maxKeyBytes         = 64 * 1024 // size of the stored value
	maxKeyFileNameBytes = 255
)

func decodeKey(v json.RawMessage) (*KeyValue, error) {
	k := &KeyValue{}
	err := strictObject(v, []string{"value", "encoding"}, []string{"fileName"},
		func(name string, val json.RawMessage) (err error) {
			switch name {
			case "value":
				k.Value, err = decodeString(val)
			case "encoding":
				k.Encoding, err = decodeString(val)
			case "fileName":
				k.FileName, err = decodeString(val)
			}
			return err
		})
	if err != nil || k.check() != nil {
		return nil, errUnsupported
	}
	return k, nil
}

// normalizeKey checks a value being written. The value itself is never changed.
func normalizeKey(in *KeyValue) (*KeyValue, error) {
	if in == nil {
		return nil, invalidArg("The key is missing")
	}
	k := *in
	if k.Encoding == "" {
		k.Encoding = "text"
	}
	if err := k.check(); err != nil {
		return nil, err
	}
	return &k, nil
}

func (k *KeyValue) check() error {
	switch {
	case k.Encoding != "text" && k.Encoding != "base64":
		return invalidArg("Unknown key encoding")
	case len(k.Value) > maxKeyBytes:
		return invalidArg("The key is larger than 64 KiB")
	case !utf8.ValidString(k.Value):
		return invalidArg("The key contains invalid characters")
	case !validKeyFileName(k.FileName):
		return invalidArg("The key's file name is not valid")
	}
	if k.Encoding == "base64" {
		b, err := base64.StdEncoding.Strict().DecodeString(k.Value)
		clear(b)
		// The decoder skips line breaks; only the canonical form is accepted.
		if err != nil || strings.ContainsAny(k.Value, "\r\n") {
			return invalidArg("The key is not valid base64")
		}
	}
	return nil
}

// validKeyFileName accepts "" or a plain file name. The app saves the key under
// this name, so it must never point to another folder.
func validKeyFileName(name string) bool {
	return len(name) <= maxKeyFileNameBytes && utf8.ValidString(name) && name != "." && name != ".." &&
		!strings.ContainsAny(name, `/\`) && !strings.ContainsFunc(name, unicode.IsControl)
}

// Size is the key's length in bytes, as it would be in a file.
func (k *KeyValue) Size() int {
	if k.Encoding != "base64" {
		return len(k.Value)
	}
	return len(k.Value)/4*3 - strings.Count(k.Value, "=")
}

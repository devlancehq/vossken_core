package vault

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Device records hold a device's name and platform. Each syncing device writes
// only its own:
//
//	{"schema":1,"kind":"device","deviceId":<id>,"name":…,"platform":…,"hides":[<id>,…]}
//
// hides (left out when empty) lists signed-out devices that no list shows any
// more, oldest first: the IDs this device had before it joined again and the
// ones the user removed here.
//
// The server sees only that a record exists, never the name. Device records are
// not items: lists, search, counts, autofill, backups and item calls never see
// them.

const (
	MaxDeviceNameRunes = 40
	MaxHiddenDevices   = 200
)

// DeviceInfo is a decoded device record.
type DeviceInfo struct {
	DeviceID string // the device's random ID (its records' modifiedBy)
	Name     string // "" = no name
	Platform string // e.g. "android", "ios", "macos"
	Hides    []string

	extra []member
}

var deviceKeys = map[string]bool{"schema": true, "kind": true, "deviceId": true, "name": true, "platform": true,
	"hides": true}

// NormalizeDeviceName trims and NFC-normalizes a name: at most
// MaxDeviceNameRunes characters, no control or format characters. "" is allowed.
func NormalizeDeviceName(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", invalidArg("The device name contains invalid characters")
	}
	n := strings.TrimSpace(norm.NFC.String(name))
	if utf8.RuneCountInString(n) > MaxDeviceNameRunes {
		return "", invalidArg("The device name can have at most 40 characters")
	}
	for _, r := range n {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", invalidArg("The device name contains invalid characters")
		}
	}
	return n, nil
}

// ValidPlatform: 1–16 lowercase ASCII letters.
func ValidPlatform(p string) bool {
	if len(p) < 1 || len(p) > 16 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 'a' || p[i] > 'z' {
			return false
		}
	}
	return true
}

func validateDevice(d *DeviceInfo) error {
	if crypto.ValidateID(d.DeviceID) != nil {
		return invalidArg("Invalid device ID")
	}
	n, err := NormalizeDeviceName(d.Name)
	if err != nil {
		return err
	}
	if n != d.Name {
		return invalidArg("The device name is not normalised")
	}
	if !ValidPlatform(d.Platform) {
		return invalidArg("Invalid platform")
	}
	if len(d.Hides) > MaxHiddenDevices {
		return invalidArg("Too many hidden devices")
	}
	for _, id := range d.Hides {
		if crypto.ValidateID(id) != nil || id == d.DeviceID {
			return invalidArg("Invalid hidden device ID")
		}
	}
	return nil
}

func decodeDevice(ms []member) (*DeviceInfo, error) {
	get := func(k string) json.RawMessage { v, _ := lookup(ms, k); return v }
	for _, k := range []string{"deviceId", "name", "platform"} {
		if _, ok := lookup(ms, k); !ok {
			return nil, errUnsupported
		}
	}
	d := &DeviceInfo{}
	var err error
	if d.DeviceID, err = decodeString(get("deviceId")); err != nil {
		return nil, err
	}
	if d.Name, err = decodeString(get("name")); err != nil {
		return nil, err
	}
	if d.Platform, err = decodeString(get("platform")); err != nil {
		return nil, err
	}
	if raw, ok := lookup(ms, "hides"); ok {
		if json.Unmarshal(raw, &d.Hides) != nil {
			return nil, errUnsupported
		}
	}
	if validateDevice(d) != nil {
		return nil, errUnsupported // authentic, but a shape this version doesn't accept: kept as is
	}
	d.extra = extraMembers(ms, deviceKeys)
	return d, nil
}

func encodeDevice(d *DeviceInfo) []byte {
	var b bytes.Buffer
	b.WriteString(`{"schema":1,"kind":"device","deviceId":`)
	writeJSON(&b, d.DeviceID)
	b.WriteString(`,"name":`)
	writeJSON(&b, d.Name)
	b.WriteString(`,"platform":`)
	writeJSON(&b, d.Platform)
	if len(d.Hides) > 0 {
		b.WriteString(`,"hides":`)
		writeJSON(&b, d.Hides)
	}
	writeExtra(&b, d.extra)
	b.WriteByte('}')
	return b.Bytes()
}

// NewDeviceRecord creates this device's record. d.DeviceID must equal device.
func (v *Vault) NewDeviceRecord(device string, d DeviceInfo) (SealedRecord, error) {
	in := DeviceInfo{DeviceID: d.DeviceID, Name: d.Name, Platform: d.Platform, Hides: d.Hides}
	if in.DeviceID != device {
		return SealedRecord{}, invalidArg("A device writes only its own record")
	}
	if err := validateDevice(&in); err != nil {
		return SealedRecord{}, err
	}
	return v.sealNew(device, encodeDevice(&in))
}

// UpdateDeviceRecord re-seals this device's record with a new name and platform,
// and with hide added to the hidden devices (over the limit, the oldest go).
// Another device's record gives ErrWrongRecordKind.
func (v *Vault) UpdateDeviceRecord(device string, rec *Record, name, platform string, hide ...string) (SealedRecord, error) {
	if err := editable(rec, RecordDevice); err != nil {
		return SealedRecord{}, err
	}
	if rec.Device.DeviceID != device {
		return SealedRecord{}, ErrWrongRecordKind
	}
	hides := slices.Clone(rec.Device.Hides)
	for _, id := range hide {
		if !slices.Contains(hides, id) {
			hides = append(hides, id)
		}
	}
	hides = hides[max(0, len(hides)-MaxHiddenDevices):]
	out := DeviceInfo{DeviceID: device, Name: name, Platform: platform, Hides: hides, extra: rec.Device.extra}
	if err := validateDevice(&out); err != nil {
		return SealedRecord{}, err
	}
	return v.sealEdit(device, rec, encodeDevice(&out), false)
}

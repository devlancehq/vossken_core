package vault

import (
	"errors"
	"strings"
	"testing"
)

func TestDeviceRecordRoundTrip(t *testing.T) {
	v, _ := mustCreate(t)
	sr, err := v.NewDeviceRecord(dev1, DeviceInfo{DeviceID: dev1, Name: "Pixel 9", Platform: "android"})
	if err != nil {
		t.Fatal(err)
	}
	rec := mustOpen(t, v, sr)
	if rec.Kind != RecordDevice || rec.Item != nil || rec.Folder != nil || rec.Device == nil ||
		rec.Device.DeviceID != dev1 || rec.Device.Name != "Pixel 9" || rec.Device.Platform != "android" {
		t.Fatalf("decoded: %+v %+v", rec, rec.Device)
	}
	want := `{"schema":1,"kind":"device","deviceId":"` + dev1 + `","name":"Pixel 9","platform":"android"}`
	if got := string(plaintextOf(t, v, sr)); got != want {
		t.Fatalf("plaintext %s", got)
	}

	up, err := v.UpdateDeviceRecord(dev1, rec, "", "android")
	if err != nil {
		t.Fatal(err)
	}
	if r := mustOpen(t, v, up); r.Kind != RecordDevice || r.Device.Name != "" || r.Meta.ID != rec.Meta.ID {
		t.Fatalf("updated: %+v", r.Device)
	}
	// Item / folder calls never change a device record; another device never edits it.
	if _, err := v.UpdateItem(dev1, rec, sampleItem()); err == nil {
		t.Fatal("UpdateItem changed a device record")
	}
	if _, err := v.UpdateDeviceRecord(dev2, rec, "x", "ios"); !errors.Is(err, ErrWrongRecordKind) {
		t.Fatalf("another device's edit: %v", err)
	}
	if _, err := v.CopyAsNew(dev1, rec, CopyOptions{}); !errors.Is(err, ErrWrongRecordKind) {
		t.Fatalf("copy of a device record: %v", err)
	}
	// A device record is not an item: the tree leaves it out.
	it, err := v.NewItem(dev1, sampleItem())
	if err != nil {
		t.Fatal(err)
	}
	tr := NewTree([]*Record{rec, mustOpen(t, v, it)})
	items, err := tr.ListItems(nil)
	if err != nil || len(items) != 1 || items[0].ID != it.Meta.ID || tr.Record(rec.Meta.ID) != nil {
		t.Fatalf("tree: %+v %v", items, err)
	}
}

func TestDeviceRecordRules(t *testing.T) {
	v, _ := mustCreate(t)
	for name, d := range map[string]DeviceInfo{
		"other device":   {DeviceID: dev2, Name: "x", Platform: "ios"},
		"bad id":         {DeviceID: "nope", Name: "x", Platform: "ios"},
		"too long":       {DeviceID: dev1, Name: strings.Repeat("a", 41), Platform: "ios"},
		"control char":   {DeviceID: dev1, Name: "a\nb", Platform: "ios"},
		"format char":    {DeviceID: dev1, Name: "a\u200eb", Platform: "ios"},
		"no platform":    {DeviceID: dev1, Name: "x"},
		"upper platform": {DeviceID: dev1, Name: "x", Platform: "iOS"},
		"not normalised": {DeviceID: dev1, Name: " x ", Platform: "ios"},
	} {
		if _, err := v.NewDeviceRecord(dev1, d); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n, err := NormalizeDeviceName("  Mac\u0301 mini  "); err != nil || n != "Ma\u0107 mini" { // NFC, trimmed
		t.Fatalf("normalised %q %v", n, err)
	}
	if n, err := NormalizeDeviceName(strings.Repeat("é", 40)); err != nil || n == "" {
		t.Fatalf("40 characters refused: %v", err)
	}
	// Shapes this version can't read are kept as unsupported records.
	for _, pt := range []string{
		`{"schema":1,"kind":"device","deviceId":"` + dev1 + `","name":"x"}`,
		`{"schema":1,"kind":"device","deviceId":"bad","name":"x","platform":"ios"}`,
		`{"schema":1,"kind":"device","deviceId":"` + dev1 + `","name":5,"platform":"ios"}`,
		`{"schema":1,"kind":"device","deviceId":"` + dev1 + `","name":"x","platform":"ios","hides":"` + dev2 + `"}`,
	} {
		if rec := mustOpen(t, v, sealPlaintext(t, v, pt)); rec.Kind != RecordUnsupported {
			t.Errorf("%s: kind %v", pt, rec.Kind)
		}
	}
	// Hidden IDs are stored, kept across an edit and checked.
	sr, err := v.NewDeviceRecord(dev1, DeviceInfo{DeviceID: dev1, Name: "x", Platform: "ios", Hides: []string{dev2}})
	if err != nil {
		t.Fatal(err)
	}
	sr, err = v.UpdateDeviceRecord(dev1, mustOpen(t, v, sr), "y", "ios")
	if err != nil {
		t.Fatal(err)
	}
	if r := mustOpen(t, v, sr); len(r.Device.Hides) != 1 || r.Device.Hides[0] != dev2 {
		t.Fatalf("hides: %+v", r.Device)
	}
	for _, bad := range [][]string{{"nope"}, {dev1}, make([]string, MaxHiddenDevices+1)} {
		if _, err := v.NewDeviceRecord(dev1, DeviceInfo{DeviceID: dev1, Platform: "ios", Hides: bad}); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("hides %v: %v", bad, err)
		}
	}
	// Unknown keys are kept across an edit.
	pt := `{"schema":1,"kind":"device","deviceId":"` + dev1 + `","name":"x","platform":"ios","zNew":1}`
	rec := mustOpen(t, v, sealPlaintext(t, v, pt))
	if rec.Kind != RecordDevice {
		t.Fatalf("kind %v", rec.Kind)
	}
	up, err := v.UpdateDeviceRecord(dev1, rec, "y", "ios")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, up)); !strings.Contains(got, `"zNew":1`) || !strings.Contains(got, `"name":"y"`) {
		t.Fatalf("edit lost a key: %s", got)
	}
}

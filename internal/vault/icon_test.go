package vault

import "testing"

func TestIconMostSpecificKindWins(t *testing.T) {
	f := func(kinds ...string) []Field {
		out := []Field{}
		for _, k := range kinds {
			out = append(out, Field{Kind: k})
		}
		return out
	}
	for _, tt := range []struct {
		fields []Field
		want   string
	}{
		{nil, IconLabel},
		{f(FieldNote), FieldNote},
		{f(FieldUsername, FieldPassword, FieldURL), FieldPassword},
		{f(FieldPassword, FieldWalletWords), FieldWalletWords},
		{f(FieldTOTP, FieldEmail), FieldTOTP},
		{f(FieldDate, FieldWalletWords, FieldKey), FieldKey},
		{f(FieldText, FieldDate), FieldText},
	} {
		if got := Icon(tt.fields); got != tt.want {
			t.Errorf("%v: %q, want %q", tt.fields, got, tt.want)
		}
	}
}

func TestIconIgnoresUnknownKinds(t *testing.T) {
	unknown := Field{Kind: FieldPassword, raw: []byte(`{}`)} // a newer kind, kept as raw
	if got := Icon([]Field{unknown}); got != IconLabel {
		t.Fatalf("unknown kind counted: %q", got)
	}
	if got := Icon([]Field{unknown, {Kind: FieldURL}}); got != FieldURL {
		t.Fatalf("got %q", got)
	}
}

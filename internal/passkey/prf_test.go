package passkey

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// WebAuthn Level 3, 16.17.1.2: authenticator_cred_random, prf_eval_* and prf_results_*.
func TestPRFVectors(t *testing.T) {
	secret := unhex(t, "437e065e723a98b2f08f39d8baf7c53ecb3c363c5e5104bdaaf5d5ca2e028154")
	first := unhex(t, "576562417574686e20505246207465737420766563746f727302")
	second := unhex(t, "576562417574686e20505246207465737420766563746f727303")
	wantFirst := EncodeID(unhex(t, "3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae"))
	wantSecond := EncodeID(unhex(t, "a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b"))

	out, err := EvalPRF(secret, &PRFInput{First: first})
	if err != nil || out.First != wantFirst || out.Second != "" {
		t.Fatalf("one value: %+v %v", out, err)
	}
	out, err = EvalPRF(secret, &PRFInput{First: first, Second: second})
	if err != nil || out.First != wantFirst || out.Second != wantSecond {
		t.Fatalf("two values: %+v %v", out, err)
	}
	for _, bad := range [][]byte{nil, {}, secret[:31], append(bytes.Clone(secret), 0)} {
		if _, err := EvalPRF(bad, &PRFInput{First: first}); !errors.Is(err, ErrBadInput) {
			t.Errorf("secret of %d bytes accepted", len(bad))
		}
	}
	if _, err := EvalPRF(secret, nil); !errors.Is(err, ErrBadInput) {
		t.Error("no value accepted")
	}
}

func TestParsePRF(t *testing.T) {
	for _, b := range []string{"", "null"} {
		if r, err := ParsePRF([]byte(b), true); r != nil || err != nil {
			t.Errorf("%q: %v %v", b, r, err)
		}
	}
	if r, err := ParsePRF([]byte(`{}`), true); err != nil || r == nil || r.Eval != nil {
		t.Fatalf("asked without a value: %+v %v", r, err)
	}
	r, err := ParsePRF([]byte(`{"eval":{"first":"b25l","second":"dHdv"},"evalByCredential":{"AAE=":{"first":"dGhyZWU"}},"future":1}`), false)
	if err != nil {
		t.Fatal(err)
	}
	if in := r.For("AAE"); string(in.First) != "three" || in.Second != nil {
		t.Fatalf("own value: %+v", in)
	}
	if in := r.For("AAI"); string(in.First) != "one" || string(in.Second) != "two" {
		t.Fatalf("general value: %+v", in)
	}
	if (*PRFRequest)(nil).For("AAE") != nil {
		t.Fatal("value without a request")
	}
	// An empty value is a value.
	if r, err := ParsePRF([]byte(`{"eval":{"first":"","second":""}}`), true); err != nil || r.Eval.First == nil || r.Eval.Second == nil {
		t.Fatalf("empty values: %+v %v", r, err)
	}
	for _, b := range []string{`[]`, `true`, `{`, `{} {}`, `{"eval":{}}`, `{"eval":{"second":"dHdv"}}`, `{"eval":{"first":5}}`,
		`{"eval":{"first":"***"}}`, `{"eval":{"first":"b25l","second":"***"}}`, `{"evalByCredential":{"":{"first":"b25l"}}}`,
		`{"evalByCredential":{"***":{"first":"b25l"}}}`, `{"evalByCredential":{"AAE":null}}`, `{"evalByCredential":{"AAE":{}}}`} {
		if _, err := ParsePRF([]byte(b), false); !errors.Is(err, ErrBadInput) {
			t.Errorf("%s accepted", b)
		}
	}
	if _, err := ParsePRF([]byte(`{"evalByCredential":{"AAE":{"first":"b25l"}}}`), true); !errors.Is(err, ErrBadInput) {
		t.Error("evalByCredential accepted when creating")
	}
}

func TestOptionsWithPRF(t *testing.T) {
	create := func(ext string) (*CreateRequest, error) {
		return ParseCreationOptions([]byte(`{"rp":{},"user":{"id":"dXNlcg"},"challenge":"YQ","extensions":` + ext + `}`))
	}
	get := func(ext string) (*GetRequest, error) {
		return ParseRequestOptions([]byte(`{"challenge":"YQ","extensions":` + ext + `}`))
	}
	const prf = `{"credProps":true,"prf":{"eval":{"first":"b25l"}}}`
	if r, err := create(prf); err != nil || string(r.PRF.Eval.First) != "one" {
		t.Fatalf("create: %+v %v", r, err)
	}
	if r, err := get(prf); err != nil || string(r.PRF.Eval.First) != "one" {
		t.Fatalf("get: %+v %v", r, err)
	}
	// prfAlreadyHashed isn't a standard. Hashing its values again would give wrong keys,
	// so it has to look like a site that didn't ask.
	for _, ext := range []string{`null`, `{}`, `{"prf":null}`, `{"prfAlreadyHashed":{"eval":{"first":"b25l"}}}`} {
		if r, err := create(ext); err != nil || r.PRF != nil {
			t.Errorf("create %s: %+v %v", ext, r, err)
		}
		if r, err := get(ext); err != nil || r.PRF != nil {
			t.Errorf("get %s: %+v %v", ext, r, err)
		}
	}
	if _, err := create(`{"prf":{"eval":{}}}`); err == nil {
		t.Error("create: broken prf accepted")
	}
	if _, err := get(`{"prf":{"eval":{}}}`); err == nil {
		t.Error("get: broken prf accepted")
	}
}

func TestResponsesWithPRF(t *testing.T) {
	c, err := Create("example.com")
	if err != nil {
		t.Fatal(err)
	}
	results := func(b []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var o struct {
			Ext json.RawMessage `json:"clientExtensionResults"`
		}
		if err := json.Unmarshal(b, &o); err != nil {
			t.Fatal(err)
		}
		return string(o.Ext)
	}
	yes := true
	out := &PRFOutput{First: "QQ", Second: "Qg"}
	for _, x := range []struct{ got, want string }{
		{results(RegistrationResponseJSON(c, nil)), `{"credProps":{"rk":true}}`},
		{results(RegistrationResponseJSON(c, &PRFResult{Enabled: &yes})), `{"credProps":{"rk":true},"prf":{"enabled":true}}`},
		{results(RegistrationResponseJSON(c, &PRFResult{Enabled: &yes, Results: out})),
			`{"credProps":{"rk":true},"prf":{"enabled":true,"results":{"first":"QQ","second":"Qg"}}}`},
		{results(AssertionResponseJSON([]byte{1}, nil, nil, nil, nil)), `{}`},
		{results(AssertionResponseJSON([]byte{1}, nil, nil, nil, &PRFResult{Results: &PRFOutput{First: "QQ"}})),
			`{"prf":{"results":{"first":"QQ"}}}`},
	} {
		if x.got != x.want {
			t.Errorf("got %s, want %s", x.got, x.want)
		}
	}
}

func TestPRFSecretIsRandom(t *testing.T) {
	a, b := NewPRFSecret(), NewPRFSecret()
	if len(a) != PRFSecretSize || bytes.Equal(a, b) || bytes.Equal(a, make([]byte, PRFSecretSize)) {
		t.Fatal("bad secret")
	}
}

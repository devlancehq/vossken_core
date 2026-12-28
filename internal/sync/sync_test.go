package sync

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
	"github.com/devlancehq/vossken_core/protocol"
)

// tlsServer starts a TLS test server and returns its origin and pin.
func tlsServer(t *testing.T, h http.HandlerFunc) (origin, pin string, srv *httptest.Server) {
	t.Helper()
	srv = httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	origin, err := protocol.NormalizeOrigin(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return origin, protocol.PinFromSPKI(srv.Certificate().RawSubjectPublicKeyInfo), srv
}

func jsonAnswer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

const goodInfo = `{"api":1,"minClientApi":1}`

func TestCheckServer(t *testing.T) {
	var got *http.Request
	origin, pin, _ := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		got = r
		jsonAnswer(200, goodInfo)(w, r)
	})
	ctx := context.Background()
	srv, err := CheckServer(ctx, " "+origin+"/ ", " "+pin+" ")
	if err != nil || srv.Origin != origin || srv.Pin != pin || srv.API != 1 {
		t.Fatalf("%+v %v", srv, err)
	}
	// Nothing about the device goes out: fixed User-Agent, no cookies, no auth.
	if got.URL.Path != protocol.PathInfo || got.UserAgent() != "Vossken" || got.Header.Get("Cookie") != "" ||
		got.Header.Get("Authorization") != "" || got.Header.Get("Accept-Encoding") != "" {
		t.Fatalf("request %s %v", got.URL, got.Header)
	}

	other := "sha256/" + protocol.EncodeBase64(make([]byte, 32))
	if _, err := CheckServer(ctx, origin, other); vault.CodeOf(err) != vault.CodeServerIdentityChanged {
		t.Fatalf("wrong pin: %v", err)
	}
	for _, bad := range []struct{ url, pin string }{
		{strings.Replace(origin, "https", "http", 1), pin},
		{origin + "/path", pin},
		{origin, "sha1/abc"},
		{origin, ""},
	} {
		if _, err := CheckServer(ctx, bad.url, bad.pin); vault.CodeOf(err) != vault.CodeInvalidArgument {
			t.Errorf("%q %q: %v", bad.url, bad.pin, err)
		}
	}
	if _, err := CheckServer(ctx, "https://127.0.0.1:1", pin); vault.CodeOf(err) != vault.CodeNetwork {
		t.Fatalf("closed port: %v", err)
	}
}

func TestCheckServerAPIVersions(t *testing.T) {
	for body, want := range map[string]vault.Code{
		`{"api":1,"minClientApi":1}`:       "",
		`{"api":2,"minClientApi":1}`:       "", // newer server that still serves v1
		`{"api":2,"minClientApi":2}`:       vault.CodeServerUnsupported,
		`{"api":0,"minClientApi":0}`:       vault.CodeServerUnsupported,
		`{"api":1,"minClientApi":2}`:       vault.CodeServerUnsupported,
		`{"minClientApi":1,"api":1}`:       vault.CodeServerError, // not canonical
		`{"api":1,"minClientApi":1,"x":1}`: vault.CodeServerError,
	} {
		origin, pin, _ := tlsServer(t, jsonAnswer(200, body))
		if _, err := CheckServer(context.Background(), origin, pin); vault.CodeOf(err) != want {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}

func TestTransportRules(t *testing.T) {
	ctx := context.Background()
	t.Run("no redirects", func(t *testing.T) {
		hit := false
		origin, pin, srv := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				hit = true
			}
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		})
		_ = srv
		if _, err := CheckServer(ctx, origin, pin); vault.CodeOf(err) != vault.CodeServerError || hit {
			t.Fatalf("redirect followed? %v %v", err, hit)
		}
	})
	t.Run("answer too big", func(t *testing.T) {
		origin, pin, _ := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"api":1,"minClientApi":1,"pad":"`))
			_, _ = w.Write([]byte(strings.Repeat("a", maxResponse)))
		})
		if _, err := CheckServer(ctx, origin, pin); vault.CodeOf(err) != vault.CodeServerError {
			t.Fatalf("%v", err)
		}
	})
	t.Run("not json", func(t *testing.T) {
		origin, pin, _ := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(goodInfo))
		})
		if _, err := CheckServer(ctx, origin, pin); vault.CodeOf(err) != vault.CodeServerError {
			t.Fatalf("%v", err)
		}
	})
	t.Run("tls 1.1 refused", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(jsonAnswer(200, goodInfo))
		srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		pin := protocol.PinFromSPKI(srv.Certificate().RawSubjectPublicKeyInfo)
		if _, err := CheckServer(ctx, srv.URL, pin); vault.CodeOf(err) != vault.CodeNetwork {
			t.Fatalf("%v", err)
		}
	})
	t.Run("error answers", func(t *testing.T) {
		for body, want := range map[string]error{
			`{"error":{"code":"TOO_MANY_REQUESTS","message":"Too many requests. Try again later."}}`: errTooMany,
			`{"error":{"code":"UNAUTHORIZED","message":"Login needed."}}`:                            errServerAnswer, // 429 with another code
			`<html>`: errServerAnswer,
		} {
			origin, pin, _ := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == protocol.PathInfo {
					jsonAnswer(200, goodInfo)(w, r)
					return
				}
				w.Header().Set("Retry-After", "7")
				jsonAnswer(429, body)(w, r)
			})
			tr, _ := newTransport(origin, []string{pin})
			c := &client{t: tr}
			_, err := c.prelogin(ctx, strings.Repeat("a", 32))
			if body[0] == '{' && strings.Contains(body, "TOO_MANY") {
				var se *statusError
				if !isCode(err, protocol.CodeTooManyRequests) || !asStatus(err, &se) || se.retryAfter != 7 {
					t.Fatalf("%v", err)
				}
			}
			if got := userError(err); !errors.Is(got, want) {
				t.Errorf("%s: %v", body, got)
			}
		}
	})
}

func asStatus(err error, se **statusError) bool {
	return errors.As(err, se)
}

func TestCheckPage(t *testing.T) {
	rec := []protocol.Record{{}}
	for _, c := range []struct {
		pr    protocol.PullResponse
		since int64
		ok    bool
	}{
		{protocol.PullResponse{Seq: 5}, 5, true},
		{protocol.PullResponse{Seq: 6, Records: rec}, 5, true},
		{protocol.PullResponse{Seq: 4}, 5, false},               // went back
		{protocol.PullResponse{Seq: 5, Records: rec}, 5, false}, // rows without progress
		{protocol.PullResponse{Seq: 5, More: true}, 5, false},   // endless pages
		{protocol.PullResponse{Seq: 9, More: true, Records: rec}, 5, true},
	} {
		if err := checkPage(c.pr, c.since); (err == nil) != c.ok {
			t.Errorf("%+v since %d: %v", c.pr, c.since, err)
		}
	}
}

func TestServerHeaderRules(t *testing.T) {
	local := vault.Header{VaultID: strings.Repeat("ab", 16), Rev: 3, WrappedAccountKey: make([]byte, protocol.WrappedAccountKeySize)}
	local.KDF.Alg, local.KDF.Time, local.KDF.MemoryKiB, local.KDF.Threads = "argon2id", 3, 65536, 4
	local.KDF.Salt = make([]byte, 16)
	with := func(f func(h *vault.Header)) string { h := local.Clone(); f(&h); return h.Wire() }

	if err := checkServerHeader(local.Wire(), local); err != nil {
		t.Fatal(err)
	}
	if err := checkServerHeader(with(func(h *vault.Header) { h.Rev = 4; h.WrappedAccountKey[0] = 1 }), local); !errors.Is(err, errLoginNeeded) {
		t.Fatalf("newer: %v", err)
	}
	for name, w := range map[string]string{
		"older":       with(func(h *vault.Header) { h.Rev = 2 }),
		"same rev":    with(func(h *vault.Header) { h.WrappedAccountKey[0] = 1 }),
		"other vault": with(func(h *vault.Header) { h.VaultID = strings.Repeat("cd", 16); h.Rev = 9 }),
	} {
		if err := checkServerHeader(w, local); vault.CodeOf(err) != vault.CodeTampered {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkServerHeader(`{"x":1}`, local); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("garbage: %v", err)
	}
}

func TestFromWire(t *testing.T) {
	good := protocol.Record{
		Blob: protocol.EncodeBase64(make([]byte, protocol.MinBlobSize)), ID: strings.Repeat("a", 32),
		ModifiedAt: "2026-12-17T10:00:00.123Z", ModifiedBy: strings.Repeat("b", 32),
		VV: `{"` + strings.Repeat("b", 32) + `":1}`, WrappedKey: protocol.EncodeBase64(make([]byte, protocol.WrappedKeySize)),
	}
	r := fromWire(good)
	if r.Bad != "" || toWire(r.Sealed) != good {
		t.Fatalf("round trip: %+v", r)
	}
	for name, f := range map[string]func(r *protocol.Record){
		"bad id":       func(r *protocol.Record) { r.ID = "x|y" },
		"short blob":   func(r *protocol.Record) { r.Blob = "AA==" },
		"vv spaced":    func(r *protocol.Record) { r.VV = `{ "` + strings.Repeat("b", 32) + `":1}` },
		"time not utc": func(r *protocol.Record) { r.ModifiedAt = "2026-12-17T10:00:00+01:00" },
		"key not b64":  func(r *protocol.Record) { r.WrappedKey = "!!" },
	} {
		w := good
		f(&w)
		if r := fromWire(w); r.Bad != store.QuarantineFormat || len(r.Raw) == 0 {
			t.Errorf("%s: %+v", name, r.Bad)
		}
	}
}

func TestBatches(t *testing.T) {
	mk := func(n int) vault.SealedRecord {
		return vault.SealedRecord{Meta: vault.RecordMeta{ID: strings.Repeat("a", 32)}, Blob: make([]byte, n), WrappedKey: make([]byte, 72)}
	}
	var rows []vault.SealedRecord
	for range 1200 {
		rows = append(rows, mk(100))
	}
	b := batches(rows)
	if len(b) != 3 || len(b[0]) != pushBatchRows {
		t.Fatalf("%d batches", len(b))
	}
	big := batches([]vault.SealedRecord{mk(10), mk(pushBatchBytes), mk(10)})
	if len(big) != 3 {
		t.Fatalf("big row: %d batches", len(big))
	}
	if batches(nil) != nil {
		t.Fatal("empty")
	}
}

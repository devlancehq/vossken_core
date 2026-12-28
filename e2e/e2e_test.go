//go:build e2e

// Package e2e runs the device's sync client (internal/sync, internal/vault/store, the real
// vault crypto) against the real server (api, auth, the SQLite store of vossken_server) over
// pinned TLS on 127.0.0.1. Run with `make e2e`; it needs the go.work described in go.mod.
package e2e

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	vsync "github.com/devlancehq/vossken_core/internal/sync"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/api"
	"github.com/devlancehq/vossken_server/auth"
	"github.com/devlancehq/vossken_server/invite"
	"github.com/devlancehq/vossken_server/policy"
	serverstore "github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/sqlite"
)

var (
	pw1 = []byte("first long master password")
	pw2 = []byte("second long master password")
	pw3 = []byte("third long master password")
)

type server struct {
	origin, pin string
	invites     *invite.Service
	hs          *httptest.Server
	requests    atomic.Int64 // every HTTP request the server got (proof of "no network call")
	// rewrite, when set, may replace the body of a 200 answer (a hostile or broken server).
	rewrite atomic.Pointer[func(r *http.Request, body []byte) []byte]
}

type serverOpt func(*serverstore.Limits)

func withMaxRecords(n int64) serverOpt { return func(l *serverstore.Limits) { l.MaxRecords = n } }

// newServer starts the real API over TLS (httptest's certificate: self-signed, pinned).
func newServer(t *testing.T, opts ...serverOpt) *server {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var handler http.Handler
	out := &server{}
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.requests.Add(1)
		rw := out.rewrite.Load()
		if rw == nil {
			handler.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		body := rec.Body.Bytes()
		if rec.Code == http.StatusOK {
			body = (*rw)(r, body)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.Header().Del("Content-Length")
		w.WriteHeader(rec.Code)
		_, _ = w.Write(body)
	}))
	hs.StartTLS()
	t.Cleanup(hs.Close)
	origin, err := protocol.NormalizeOrigin(hs.URL)
	if err != nil {
		t.Fatal(err)
	}

	limits := serverstore.Limits{MaxRecords: 50_000, MaxRecordBytes: 256 << 10, MaxVaultBytes: 100 << 20}
	for _, o := range opts {
		o(&limits)
	}
	pol, err := policy.New(policy.SignUpInvite, limits)
	if err != nil {
		t.Fatal(err)
	}
	au, err := auth.New(st, auth.Config{Origin: origin, AccessTTL: 15 * time.Minute, RefreshTTL: 720 * time.Hour}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	srv, err := api.New(api.Options{
		Store: st, Auth: au, Policy: pol, Secret: secret, MaxBodyBytes: 8 << 20, MaxPullBytes: 8 << 20,
		RatePerIP: 100_000, RatePerVault: 100_000, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler()
	out.origin, out.pin = origin, protocol.PinFromSPKI(hs.Certificate().RawSubjectPublicKeyInfo)
	out.invites, out.hs = invite.New(st, time.Now), hs
	return out
}

func (s *server) invite(t *testing.T) string {
	t.Helper()
	c, err := s.invites.Create(context.Background(), 24*time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	return c[0].Token
}

// device is one vault file with its sync session (one app install).
type device struct {
	t    *testing.T
	path string
	sk   []byte
	st   *store.Store
	s    *vsync.Session
}

var ctx = context.Background()

func newDevice(t *testing.T) *device {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.vault")
	st, sk, err := store.Create(path, pw1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &device{t: t, path: path, sk: sk, st: st, s: vsync.NewSession(st)}
}

// online: a new vault with sync turned on (register with a fresh invite) and a first sync.
func online(t *testing.T, srv *server) *device {
	t.Helper()
	d := newDevice(t)
	if err := d.s.Enable(ctx, srv.origin, srv.pin, srv.invite(t)); err != nil {
		t.Fatal(err)
	}
	d.sync()
	return d
}

func (d *device) join(srv *server, pw []byte) *device {
	d.t.Helper()
	path := filepath.Join(d.t.TempDir(), "b.vault")
	st, s, err := vsync.Join(ctx, path, srv.origin, srv.pin, d.st.Vault().Header().VaultID, pw, d.sk)
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(func() { _ = st.Close() })
	return &device{t: d.t, path: path, sk: d.sk, st: st, s: s}
}

func (d *device) sync() vsync.Result {
	d.t.Helper()
	r, err := d.s.Sync(ctx)
	if err != nil {
		d.t.Fatalf("sync: %v", err)
	}
	return r
}

func (d *device) add(name string) string {
	d.t.Helper()
	id, err := d.st.AddItem(vault.Item{Name: name})
	if err != nil {
		d.t.Fatal(err)
	}
	return id
}

func (d *device) rename(id, name string) {
	d.t.Helper()
	rec, err := d.st.Get(id)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := d.st.UpdateItem(id, vault.Rev(rec), func(*vault.Item) (vault.Item, error) { return vault.Item{Name: name}, nil }); err != nil {
		d.t.Fatal(err)
	}
}

// names lists the live item names, sorted.
func (d *device) names() []string {
	d.t.Helper()
	all, _, err := d.st.All()
	if err != nil {
		d.t.Fatal(err)
	}
	var out []string
	for _, r := range all {
		if r.Kind == vault.RecordItem {
			out = append(out, r.Item.Name)
		}
	}
	slices.Sort(out)
	return out
}

func code(err error) vault.Code { return vault.CodeOf(err) }

// ---------------------------------------------------------------------------

func TestTwoDevicesAndConflicts(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	shared := a.add("mail")
	f, err := a.st.AddFolder("Work", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := a.sync(); r.Pushed != 2 || r.Pending != 0 {
		t.Fatalf("A push: %+v", r)
	}

	b := a.join(srv, pw1)
	if got := b.names(); !slices.Equal(got, []string{"mail"}) {
		t.Fatalf("joined: %v", got)
	}
	if b.st.DeviceID() == a.st.DeviceID() {
		t.Fatal("same device ID after join")
	}
	tree, _, _ := b.st.Tree()
	if len(tree.ListTree()) != 1 || tree.ListTree()[0].ID != f {
		t.Fatal("folder not joined")
	}

	// New item on B → A.
	b.add("bank")
	b.sync()
	a.sync()
	if got := a.names(); !slices.Equal(got, []string{"bank", "mail"}) {
		t.Fatalf("A after B's add: %v", got)
	}

	// Concurrent edits of the same item: the newest wins everywhere, the other is a conflict
	// copy, and both devices end with the same items.
	a.rename(shared, "mail (A)")
	time.Sleep(2 * time.Millisecond)
	b.rename(shared, "mail (B)")
	a.sync()
	r := b.sync() // B pulls A's version: concurrent → merged edit + copy, pushed
	if r.Pulled.ConflictCopies != 1 || r.Pending != 0 {
		t.Fatalf("B conflict: %+v", r)
	}
	a.sync()
	want := []string{"bank", "mail (A) (conflict copy)", "mail (B)"}
	if got := a.names(); !slices.Equal(got, want) {
		t.Fatalf("A: %v", got)
	}
	if got := b.names(); !slices.Equal(got, want) {
		t.Fatalf("B: %v", got)
	}

	// A sees the conflict B merged, resolves it, and B follows.
	tree, _, _ = a.st.Tree()
	cs := tree.Conflicts()
	if len(cs) != 1 || cs[0].Copy.Item.Conflict == nil || cs[0].Copy.Item.Conflict.Kept.Device != b.st.DeviceID() ||
		cs[0].Copy.Item.Conflict.Other.Device != a.st.DeviceID() {
		t.Fatalf("conflicts on A: %+v", cs)
	}
	if err := a.st.ResolveConflict(cs[0].Copy.Meta.ID, vault.Rev(cs[0].Copy), vault.Rev(cs[0].Item), store.KeepOther); err != nil {
		t.Fatal(err)
	}
	a.sync()
	b.sync()
	for _, d := range []*device{a, b} {
		if got := d.names(); !slices.Equal(got, []string{"bank", "mail (A)"}) {
			t.Fatalf("after resolving: %v", got)
		}
	}

	// Edit beats delete.
	rec, _ := a.st.Get(shared)
	if err := a.st.DeleteItem(shared, vault.Rev(rec)); err != nil {
		t.Fatal(err)
	}
	b.rename(shared, "mail (B2)")
	a.sync()
	b.sync()
	a.sync()
	for _, d := range []*device{a, b} {
		if got := d.names(); !slices.Contains(got, "mail (B2)") {
			t.Fatalf("edit lost to a delete: %v", got)
		}
	}
	// Nothing left to do: a sync with no changes pushes nothing.
	if r := a.sync(); r.Pushed != 0 || r.Pending != 0 {
		t.Fatalf("idle sync: %+v", r)
	}
	if st, _ := a.s.Status(); !st.On || st.Pending != 0 || st.Quarantined != 0 || st.Origin != srv.origin {
		t.Fatalf("status %+v", st)
	}
}

// Password change on A → B gets LOGIN_NEEDED → B enters the new password and adopts the new
// header (unlocked, and on another device while locked).
func TestPasswordChangeElsewhere(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("x")
	a.sync()
	b := a.join(srv, pw1)
	c := a.join(srv, pw1)

	if err := a.s.ChangePassword(ctx, pw2); err != nil {
		t.Fatal(err)
	}
	a.add("after change")
	a.sync() // A logged in again with its new key

	if _, err := b.s.Sync(ctx); code(err) != vault.CodeLoginNeeded {
		t.Fatalf("B with the old key: %v", err)
	}
	if err := b.s.Relogin(ctx, pw1, nil); code(err) != vault.CodeWrongPassword {
		t.Fatalf("B relogin with the old password: %v", err)
	}
	if err := b.s.Relogin(ctx, pw2, nil); err != nil {
		t.Fatal(err)
	}
	b.sync()
	if !slices.Contains(b.names(), "after change") {
		t.Fatal("B did not sync after relogin")
	}
	b.st.Lock()
	if err := b.st.Unlock(pw1, b.sk); code(err) != vault.CodeWrongPassword {
		t.Fatalf("old password still opens B: %v", err)
	}
	if err := b.st.Unlock(pw2, b.sk); err != nil {
		t.Fatal(err)
	}

	// C saw a refused sync, then was locked with the old header (only with the "login
	// needed" flag): the new password + Secret Key adopt and unlock.
	if _, err := c.s.Sync(ctx); code(err) != vault.CodeLoginNeeded {
		t.Fatalf("C with the old key: %v", err)
	}
	c.st.Lock()
	c.s.Forget()
	if err := c.s.Relogin(ctx, pw2, c.sk); err != nil {
		t.Fatal(err)
	}
	if c.st.Vault().IsLocked() || c.st.Vault().Header().Rev != a.st.Vault().Header().Rev {
		t.Fatal("C not adopted")
	}
	c.sync()
}

// The server took the new header, but the app stopped before saving it.
// The file still has the old header (the old password still opens it), the old login key gets
// 401, the new password adopts the server's header.
func TestCrashAfterServerTookHeader(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("x")
	a.sync()
	if err := a.st.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(pw1, a.sk); err != nil {
		t.Fatal(err)
	}
	if err := vsync.NewSession(st).ChangePassword(ctx, pw2); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	// "Crash": the vault file is as it was before the save.
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(a.path + suffix)
	}
	if err := os.WriteFile(a.path, before, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err = store.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(pw1, a.sk); err != nil {
		t.Fatalf("old password: %v", err)
	}
	s := vsync.NewSession(st)
	if _, err := s.Sync(ctx); code(err) != vault.CodeLoginNeeded {
		t.Fatalf("old key: %v", err)
	}
	if err := s.Relogin(ctx, pw2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	st.Lock()
	if err := st.Unlock(pw2, a.sk); err != nil {
		t.Fatalf("new password after adoption: %v", err)
	}
}

// Two devices change the password at the same time: the server takes the first (rev + 1);
// the second gets CONFLICT and nothing changes on it.
func TestConcurrentPasswordChange(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	b := a.join(srv, pw1)
	if err := a.s.ChangePassword(ctx, pw2); err != nil {
		t.Fatal(err)
	}
	err := b.s.ChangePassword(ctx, pw3)
	if c := code(err); c != vault.CodeConflict && c != vault.CodeLoginNeeded {
		t.Fatalf("second change: %v", err)
	}
	b.st.Lock()
	if err := b.st.Unlock(pw1, b.sk); err != nil {
		t.Fatalf("B changed despite the refusal: %v", err)
	}
}

func TestPinMismatch(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	// httptest servers all share one certificate: another pin is a random one.
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	otherPin := "sha256/" + protocol.EncodeBase64(key)
	// The server's key changed (another key at the same address): sync stops, nothing is sent.
	if err := a.st.SetPins([]string{otherPin}); err != nil {
		t.Fatal(err)
	}
	a.s.Forget()
	if _, err := a.s.Sync(ctx); code(err) != vault.CodeServerIdentityChanged {
		t.Fatalf("sync with a wrong pin: %v", err)
	}
	if err := a.s.SetPin(ctx, otherPin); code(err) != vault.CodeServerIdentityChanged {
		t.Fatalf("set a pin the server doesn't match: %v", err)
	}
	if err := a.s.SetPin(ctx, srv.pin); err != nil {
		t.Fatal(err)
	}
	a.sync()
	if _, _, err := vsync.Join(ctx, filepath.Join(t.TempDir(), "x.vault"), srv.origin, otherPin,
		a.st.Vault().Header().VaultID, pw1, a.sk); code(err) != vault.CodeServerIdentityChanged {
		t.Fatalf("join with a wrong pin: %v", err)
	}
}

func TestInvites(t *testing.T) {
	srv := newServer(t)
	inv := srv.invite(t)
	a := newDevice(t)
	if err := a.s.Enable(ctx, srv.origin, srv.pin, ""); code(err) != vault.CodeSignUpNotAllowed {
		t.Fatalf("no invite: %v", err)
	}
	if err := a.s.Enable(ctx, srv.origin, srv.pin, inv); err != nil {
		t.Fatal(err)
	}
	b := newDevice(t)
	if err := b.s.Enable(ctx, srv.origin, srv.pin, inv); code(err) != vault.CodeSignUpNotAllowed {
		t.Fatalf("used invite: %v", err)
	}
	if st, _ := b.st.SyncState(); st.Mode != store.ModeOffline {
		t.Fatal("sync on after a refused register")
	}
	// Turning sync on again for a vault the server has needs no invite (it logs in).
	if err := a.s.Disable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.s.Enable(ctx, srv.origin, srv.pin, ""); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	a.sync()
	// Joining never needs an invite (done in the other tests); a wrong password or an unknown
	// vault read the same.
	if _, _, err := vsync.Join(ctx, filepath.Join(t.TempDir(), "x.vault"), srv.origin, srv.pin,
		a.st.Vault().Header().VaultID, pw2, a.sk); code(err) != vault.CodeWrongPassword {
		t.Fatalf("join with a wrong password: %v", err)
	}
	if _, _, err := vsync.Join(ctx, filepath.Join(t.TempDir(), "y.vault"), srv.origin, srv.pin,
		strings.Repeat("ab", 16), pw1, a.sk); code(err) != vault.CodeWrongPassword {
		t.Fatalf("join an unknown vault: %v", err)
	}
}

func TestQuotaFull(t *testing.T) {
	srv := newServer(t, withMaxRecords(3))
	a := online(t, srv)
	for i := range 5 {
		a.add(strings.Repeat("x", i+1))
	}
	if _, err := a.s.Sync(ctx); code(err) != vault.CodeQuotaExceeded {
		t.Fatalf("over quota: %v", err)
	}
	if st, _ := a.s.Status(); st.Pending != 5 {
		t.Fatalf("all or nothing: %d pending", st.Pending)
	}
}

func TestDeleteVaultOnServer(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("x")
	a.sync()
	b := a.join(srv, pw1)
	if err := a.s.Disable(ctx, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.st.SyncState(); st.Mode != store.ModeOffline || a.s.RefreshToken() != "" {
		t.Fatal("A still online")
	}
	if got := a.names(); !slices.Equal(got, []string{"x"}) {
		t.Fatalf("local data lost: %v", got)
	}
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeLoginNeeded {
		t.Fatalf("B after the delete: %v", err)
	}
	// B can still turn sync off without the server.
	if err := b.s.Disable(ctx, false); err != nil {
		t.Fatal(err)
	}
	srv.hs.Close()
	if _, err := a.s.Sync(ctx); code(err) != vault.CodeSyncOff {
		t.Fatalf("sync while off: %v", err)
	}
}

func TestRefreshTokenAcrossRestarts(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	tok := a.s.RefreshToken()
	if !protocol.ValidToken(tok) {
		t.Fatal("no refresh token after enable")
	}
	// A new session (app restart) with the stored token; it rotates on use.
	s2 := vsync.NewSession(a.st)
	s2.UseRefreshToken(tok)
	if _, err := s2.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s2.RefreshToken() == tok || !protocol.ValidToken(s2.RefreshToken()) {
		t.Fatal("refresh token not rotated")
	}
	// The old token again (reuse): the server refuses it, the device logs in with its key.
	s3 := vsync.NewSession(a.st)
	s3.UseRefreshToken(tok)
	if _, err := s3.Sync(ctx); err != nil {
		t.Fatalf("reused token: %v", err)
	}
}

func TestServerUnreachable(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("x")
	srv.hs.Close()
	a.s.Forget()
	if _, err := a.s.Sync(ctx); code(err) != vault.CodeNetwork {
		t.Fatalf("server down: %v", err)
	}
	if err := a.s.ChangePassword(ctx, pw2); code(err) != vault.CodeNetwork {
		t.Fatalf("password change offline: %v", err)
	}
	a.st.Lock()
	if err := a.st.Unlock(pw1, a.sk); err != nil {
		t.Fatalf("password changed while the server was down: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Password changed elsewhere while locked: the "login needed" flag.

func loginNeeded(d *device) bool {
	d.t.Helper()
	st, err := d.s.Status()
	if err != nil {
		d.t.Fatal(err)
	}
	return st.LoginNeeded
}

// lockedDevice locks d like the app does on lock: keys and tokens gone.
func lockedDevice(d *device) {
	d.st.Lock()
	d.s.Forget()
}

func TestLoginNeededFlagAndLockedRelogin(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("x")
	a.sync()
	b := a.join(srv, pw1)

	// No flag: a locked Relogin is "wrong password" and sends NOTHING (not even /v1/info).
	lockedDevice(b)
	before := srv.requests.Load()
	for _, pw := range [][]byte{pw1, pw2, pw3} {
		if err := b.s.Relogin(ctx, pw, b.sk); code(err) != vault.CodeWrongPassword {
			t.Fatalf("locked relogin without the flag: %v", err)
		}
	}
	if n := srv.requests.Load() - before; n != 0 {
		t.Fatalf("locked relogin without the flag made %d requests", n)
	}
	if !b.st.Vault().IsLocked() {
		t.Fatal("unlocked without the flag")
	}
	if err := b.st.Unlock(pw1, b.sk); err != nil {
		t.Fatal(err)
	}

	// The password changes on A; B's next sync is refused: LOGIN_NEEDED saves the flag.
	if err := a.s.ChangePassword(ctx, pw2); err != nil {
		t.Fatal(err)
	}
	a.add("after change")
	a.sync()
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeLoginNeeded {
		t.Fatalf("B with the old key: %v", err)
	}
	if !loginNeeded(b) {
		t.Fatal("flag not saved after LOGIN_NEEDED")
	}

	// Locked with the flag (also after a reopen: the flag is in the file, readable locked).
	lockedDevice(b)
	if !loginNeeded(b) {
		t.Fatal("flag not readable while locked")
	}
	rev := b.st.Vault().Header().Rev
	// A password that is neither the old nor the new one: WRONG_PASSWORD, nothing changes.
	if err := b.s.Relogin(ctx, pw3, b.sk); code(err) != vault.CodeWrongPassword {
		t.Fatalf("wrong password with the flag: %v", err)
	}
	if !b.st.Vault().IsLocked() || b.st.Vault().Header().Rev != rev || !loginNeeded(b) {
		t.Fatal("a wrong password changed something")
	}
	// The new password: Relogin adopts the server's header and unlocks.
	if err := b.s.Relogin(ctx, pw2, b.sk); err != nil {
		t.Fatal(err)
	}
	if b.st.Vault().IsLocked() || b.st.Vault().Header().Rev != a.st.Vault().Header().Rev {
		t.Fatal("B not adopted / not unlocked")
	}
	if !loginNeeded(b) {
		t.Fatal("flag cleared before a sync went through (cleared only by a sync or turning off)")
	}
	b.sync()
	if loginNeeded(b) {
		t.Fatal("flag still set after a good sync")
	}
	if !slices.Contains(b.names(), "after change") {
		t.Fatal("B did not sync after relogin")
	}
	// The old password no longer opens B; the new one does (offline).
	b.st.Lock()
	if err := b.st.Unlock(pw1, b.sk); code(err) != vault.CodeWrongPassword {
		t.Fatalf("old password still opens B: %v", err)
	}
}

// A server that answers the relogin with ANOTHER vault's (newer) header: refused, nothing changes.
func TestLockedReloginRefusesHeaderOfAnotherVault(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("x")
	a.sync()
	b := a.join(srv, pw1)
	w := online(t, srv) // another vault on the same server, same password
	if err := w.s.ChangePassword(ctx, pw2); err != nil {
		t.Fatal(err)
	}
	if err := w.s.ChangePassword(ctx, pw3); err != nil {
		t.Fatal(err)
	}
	if err := a.s.ChangePassword(ctx, pw2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeLoginNeeded || !loginNeeded(b) {
		t.Fatalf("B: %v", err)
	}
	lockedDevice(b)
	vid, other := b.st.Vault().Header().VaultID, w.st.Vault().Header().Wire()
	rw := func(r *http.Request, body []byte) []byte {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/vaults/"+vid {
			return body
		}
		var vr protocol.VaultResponse
		if err := json.Unmarshal(body, &vr); err != nil {
			t.Error(err)
			return body
		}
		vr.Header = other
		out, _ := json.Marshal(vr)
		return out
	}
	srv.rewrite.Store(&rw)
	rev := b.st.Vault().Header().Rev
	if err := b.s.Relogin(ctx, pw2, b.sk); code(err) != vault.CodeTampered {
		t.Fatalf("another vault's header: %v", err)
	}
	if !b.st.Vault().IsLocked() || b.st.Vault().Header().Rev != rev || b.st.Vault().Header().VaultID != vid {
		t.Fatal("B changed after a refused header")
	}
	// The honest server again: the same password works.
	srv.rewrite.Store(nil)
	if err := b.s.Relogin(ctx, pw2, b.sk); err != nil {
		t.Fatal(err)
	}
}

// Turning sync off (also while the server is gone) clears the flag.
func TestTurnOffClearsLoginNeeded(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	b := a.join(srv, pw1)
	if err := a.s.Disable(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeLoginNeeded || !loginNeeded(b) {
		t.Fatalf("B after the server delete: %v", err)
	}
	srv.hs.Close()
	if err := b.s.Disable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if loginNeeded(b) {
		t.Fatal("flag kept after turning sync off")
	}
}

// ---------------------------------------------------------------------------
// Devices: names, the server's list, sign-out, Join again, the new-device notice.

func (d *device) devices() []vsync.Device {
	d.t.Helper()
	ds, err := d.s.Devices(ctx)
	if err != nil {
		d.t.Fatalf("devices: %v", err)
	}
	return ds
}

func (d *device) status() vsync.Status {
	d.t.Helper()
	st, err := d.s.Status()
	if err != nil {
		d.t.Fatal(err)
	}
	return st
}

func TestDevicesSignOutAndJoinAgain(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	if err := a.s.RenameDevice("Mac", "macos"); err != nil {
		t.Fatal(err)
	}
	a.sync()
	b := a.join(srv, pw1)
	if err := b.s.RenameDevice("Pixel", "android"); err != nil {
		t.Fatal(err)
	}
	b.add("from b")
	b.sync()
	if r := a.sync(); r.Pulled.Added != 1 { // the item; B's name record is not counted
		t.Fatalf("A pulled %+v", r.Pulled)
	}
	if got := a.names(); !slices.Equal(got, []string{"from b"}) {
		t.Fatalf("A's items: %v", got)
	}

	today := time.Now().UTC().Format(time.DateOnly)
	ds := a.devices()
	if len(ds) != 2 || !ds[0].ThisDevice || ds[0].Name != "Mac" || ds[0].Platform != "macos" ||
		ds[1].DeviceID != b.st.DeviceID() || ds[1].Name != "Pixel" || ds[1].Platform != "android" ||
		ds[1].Revoked || ds[1].LastSeenDay != today || ds[1].CreatedDay != today {
		t.Fatalf("A's list: %+v", ds)
	}
	// New-device notice: B is new on A (seen after A's first list); B's first list was its seed.
	if n := a.status().NewDevices; n != 1 {
		t.Fatalf("A new devices: %d", n)
	}
	if n := b.status().NewDevices; n != 0 {
		t.Fatalf("B new devices: %d", n)
	}
	if err := a.s.AckNewDevices(); err != nil || a.status().NewDevices != 0 {
		t.Fatalf("ack: %v", err)
	}

	// Not this device, not an unknown one.
	if err := a.s.RevokeDevice(ctx, a.st.DeviceID()); code(err) != vault.CodeInvalidArgument {
		t.Fatalf("revoke self: %v", err)
	}
	if err := a.s.RevokeDevice(ctx, "0123456789abcdef0123456789abcdef"); code(err) != vault.CodeNotFound {
		t.Fatalf("revoke unknown: %v", err)
	}

	// A signs B out. B still holds a refresh token: its next sync is refused and saved.
	oldB := b.st.DeviceID()
	if err := a.s.RevokeDevice(ctx, oldB); err != nil {
		t.Fatal(err)
	}
	if ds := a.devices(); len(ds) != 2 || !ds[1].Revoked || ds[1].Name != "Pixel" {
		t.Fatalf("after sign-out: %+v", ds)
	}
	tok := b.s.RefreshToken()
	b.add("written after sign-out")
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeSignedOut {
		t.Fatalf("B sync: %v", err)
	}
	if st := b.status(); !st.SignedOut || st.LoginNeeded {
		t.Fatalf("B status: %+v", st)
	}
	if b.s.RefreshToken() != "" {
		t.Fatal("B kept its refresh token")
	}
	// B keeps its items; nothing more goes to the server, not even with the old token.
	if got := b.names(); !slices.Equal(got, []string{"from b", "written after sign-out"}) {
		t.Fatalf("B's items: %v", got)
	}
	before := srv.requests.Load()
	s2 := vsync.NewSession(b.st)
	s2.UseRefreshToken(tok)
	if _, err := s2.Sync(ctx); code(err) != vault.CodeSignedOut {
		t.Fatalf("restart sync: %v", err)
	}
	if _, err := b.s.Devices(ctx); code(err) != vault.CodeSignedOut {
		t.Fatalf("devices while signed out: %v", err)
	}
	if srv.requests.Load() != before {
		t.Fatal("a signed-out device talked to the server")
	}
	a.sync()
	if got := a.names(); !slices.Equal(got, []string{"from b"}) {
		t.Fatalf("A got an upload from the signed-out device: %v", got)
	}

	// Join again: the master password first, then a new device ID; the edit made meanwhile
	// is uploaded and the name record is written again.
	if err := b.s.Rejoin([]byte("wrong password!")); code(err) != vault.CodeWrongPassword {
		t.Fatalf("rejoin wrong password: %v", err)
	}
	if err := b.s.Rejoin(pw1); err != nil {
		t.Fatal(err)
	}
	if b.st.DeviceID() == oldB || b.status().SignedOut {
		t.Fatal("rejoin kept the old ID or the flag")
	}
	b.sync()
	a.sync()
	if got := a.names(); !slices.Equal(got, []string{"from b", "written after sign-out"}) {
		t.Fatalf("A after rejoin: %v", got)
	}
	ds = a.devices()
	if len(ds) != 2 || ds[1].DeviceID != b.st.DeviceID() || ds[1].Name != "Pixel" || ds[1].Revoked {
		t.Fatalf("A's list after rejoin: %+v", ds)
	}
	if n := a.status().NewDevices; n != 1 {
		t.Fatalf("A new devices after rejoin: %d", n)
	}

	// A new name doesn't bring the old row back.
	if err := b.s.RenameDevice("Phone", "android"); err != nil {
		t.Fatal(err)
	}
	b.sync()
	a.sync()
	if ds := a.devices(); len(ds) != 2 || ds[1].Name != "Phone" {
		t.Fatalf("A's list after the rename: %+v", ds)
	}

	// Turn off works while signed out, and keeps the items.
	if err := a.s.RevokeDevice(ctx, b.st.DeviceID()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeSignedOut {
		t.Fatalf("second sign-out: %v", err)
	}
	if err := b.s.Disable(ctx, true); code(err) != vault.CodeSignedOut {
		t.Fatalf("delete from server while signed out: %v", err)
	}
	if err := b.s.Disable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if st := b.status(); st.On || st.SignedOut || len(b.names()) != 2 {
		t.Fatalf("after turn off: %+v %v", st, b.names())
	}
}

// A second sign-out and join: still one row. A join from scratch replaces the
// signed-out row with the same name, but never a device that can still sync.
func TestDeviceListShowsEachDeviceOnce(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	b := a.join(srv, pw1)
	rename := func(d *device, name string) {
		t.Helper()
		if err := d.s.RenameDevice(name, "ios"); err != nil {
			t.Fatal(err)
		}
		d.sync()
		a.sync()
	}
	rename(b, "iPhone")
	for range 2 {
		if err := a.s.RevokeDevice(ctx, b.st.DeviceID()); err != nil {
			t.Fatal(err)
		}
		if _, err := b.s.Sync(ctx); code(err) != vault.CodeSignedOut {
			t.Fatalf("sync: %v", err)
		}
		if ds := a.devices(); len(ds) != 2 || !ds[1].Revoked {
			t.Fatalf("signed out: %+v", ds)
		}
		if err := b.s.Rejoin(pw1); err != nil {
			t.Fatal(err)
		}
		b.sync()
		a.sync()
		if ds := a.devices(); len(ds) != 2 || ds[1].Revoked || ds[1].DeviceID != b.st.DeviceID() {
			t.Fatalf("joined again: %+v", ds)
		}
	}

	c := a.join(srv, pw1) // the same name while B can still sync: both stay
	rename(c, "iPhone")
	if ds := a.devices(); len(ds) != 3 {
		t.Fatalf("two phones: %+v", ds)
	}
	if err := a.s.RevokeDevice(ctx, c.st.DeviceID()); err != nil {
		t.Fatal(err)
	}
	if ds := a.devices(); len(ds) != 3 || !ds[2].Revoked { // B joined before C, so it can't be C
		t.Fatalf("C signed out: %+v", ds)
	}
	d := a.join(srv, pw1)
	rename(d, "iPhone")
	if ds := a.devices(); len(ds) != 3 || ds[2].DeviceID != d.st.DeviceID() || ds[1].Revoked {
		t.Fatalf("joined from scratch: %+v", ds)
	}
}

// Removing takes a signed-out device off every list, never one that can still
// sync, and it can join again.
func TestRemoveSignedOutDevice(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	b := a.join(srv, pw1)
	c := a.join(srv, pw1)
	if err := b.s.RenameDevice("Phone", "ios"); err != nil {
		t.Fatal(err)
	}
	b.sync()
	c.sync()
	a.sync()
	lost := b.st.DeviceID()
	if err := a.s.RemoveDevice(a.st.DeviceID(), "macos"); code(err) != vault.CodeInvalidArgument {
		t.Fatalf("remove self: %v", err)
	}
	if err := a.s.RemoveDevice(lost, "macos"); err != nil {
		t.Fatal(err)
	}
	if ds := a.devices(); len(ds) != 3 {
		t.Fatalf("an active device was hidden: %+v", ds)
	}
	if err := a.s.RevokeDevice(ctx, lost); err != nil {
		t.Fatal(err)
	}
	a.sync()
	c.sync()
	for _, d := range []*device{a, c} {
		if ds := d.devices(); len(ds) != 2 || ds[1].Revoked {
			t.Fatalf("still listed: %+v", ds)
		}
	}
	if _, err := b.s.Sync(ctx); code(err) != vault.CodeSignedOut {
		t.Fatalf("removed device synced: %v", err)
	}
	if err := b.s.Rejoin(pw1); err != nil {
		t.Fatal(err)
	}
	b.sync()
	a.sync()
	if ds := a.devices(); len(ds) != 3 || ds[2].Name != "Phone" || ds[2].Revoked {
		t.Fatalf("joined again: %+v", ds)
	}
}

// A device whose vault is deleted signs itself out; a new join takes its row.
func TestSignOutBeforeDeletingTheVault(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	b := a.join(srv, pw1)
	if err := b.s.RenameDevice("Phone", "ios"); err != nil {
		t.Fatal(err)
	}
	b.sync()
	if err := b.s.SignOut(ctx); err != nil {
		t.Fatal(err)
	}
	if st := b.status(); !st.SignedOut || b.s.RefreshToken() != "" {
		t.Fatalf("status: %+v", st)
	}
	a.sync()
	if ds := a.devices(); len(ds) != 2 || !ds[1].Revoked {
		t.Fatalf("signed out: %+v", ds)
	}
	c := a.join(srv, pw1)
	if err := c.s.RenameDevice("Phone", "ios"); err != nil {
		t.Fatal(err)
	}
	c.sync()
	a.sync()
	if ds := a.devices(); len(ds) != 2 || ds[1].Revoked || ds[1].DeviceID != c.st.DeviceID() {
		t.Fatalf("joined again: %+v", ds)
	}
}

// A device that writes no name record still shows up (as unnamed) and counts as new: it
// can't hide by skipping its record.
func TestDeviceWithoutRecordIsListed(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	c := a.join(srv, pw1) // no RenameDevice
	c.sync()
	a.sync()
	ds := a.devices()
	if len(ds) != 2 || ds[1].DeviceID != c.st.DeviceID() || ds[1].Name != "" || ds[1].Platform != "" {
		t.Fatalf("list: %+v", ds)
	}
	if n := a.status().NewDevices; n != 1 {
		t.Fatalf("new devices: %d", n)
	}
}

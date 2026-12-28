// Package sync is the device side of sync: a pinned transport (transport.go, the
// only network code here), the typed API client, and the flows the app calls:
// check a server, turn sync on, join from another device, sync now, relogin after
// a password change elsewhere, change the password, set a new pin, and turn sync
// off.
//
// Keys never leave package vault; this package only asks it for signatures.
// Records are verified by vault/store before they are applied, and bad rows go
// to the quarantine. The refresh token goes to the app and is never written to
// the vault file.
package sync

import (
	"context"
	"errors"
	stdsync "sync"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
	"github.com/devlancehq/vossken_core/protocol"
)

// Limits.
const (
	maxConflictRounds = 5
	pushBatchBytes    = 1 << 20 // per push body; the server accepts at least 1 MiB
	pushBatchRows     = 500
	maxPullPages      = 100000 // cut off a server that never ends its pages
	accessMargin      = 30 * time.Second
	logoutTimeout     = 5 * time.Second
)

// Server is a checked server: normalized origin, canonical pin and its API version.
type Server struct {
	Origin string
	Pin    string
	API    int
}

// CheckServer normalizes the address, connects with the pin and asks GET
// /v1/info. A wrong pin is SERVER_IDENTITY_CHANGED; an unknown API is
// SERVER_UNSUPPORTED. Nothing about the vault is sent.
func CheckServer(ctx context.Context, rawURL, pin string) (Server, error) {
	origin, err := protocol.NormalizeOrigin(rawURL)
	if err != nil {
		return Server{}, errBadServer
	}
	p, err := protocol.ParsePin(pin)
	if err != nil {
		return Server{}, errBadServer
	}
	t, err := newTransport(origin, []string{p})
	if err != nil {
		return Server{}, err
	}
	defer t.close()
	api, err := checkInfo(ctx, &client{t: t})
	if err != nil {
		return Server{}, err
	}
	return Server{Origin: origin, Pin: p, API: api}, nil
}

// checkInfo asks GET /v1/info and refuses a server whose API version this app doesn't speak.
func checkInfo(ctx context.Context, c *client) (int, error) {
	info, err := c.info(ctx)
	if err != nil {
		return 0, userError(err)
	}
	if info.MinClientAPI < 1 || info.API < info.MinClientAPI ||
		info.MinClientAPI > protocol.APIVersion || info.API < protocol.APIVersion {
		return 0, errUnsupported
	}
	return info.API, nil
}

// Session is the sync state of one open vault: the transport, the access token
// (memory only) and the current refresh token. Calls run one at a time.
type Session struct {
	mu  stdsync.Mutex
	st  *store.Store
	now func() time.Time

	c       *client
	origin  string
	pinsKey string

	access      string
	accessUntil time.Time
	refresh     string
}

// NewSession returns the session for an open store.
func NewSession(st *store.Store) *Session {
	return &Session{st: st, now: time.Now}
}

// UseRefreshToken hands the session the app's stored refresh token, for example
// after a restart. A token the session already holds is newer (it rotates on
// every use), so the app's copy is taken only if there is none; an old copy
// would trigger the server's reuse detection.
func (s *Session) UseRefreshToken(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refresh == "" && protocol.ValidToken(tok) {
		s.refresh = tok
	}
}

// RefreshToken returns the current refresh token ("" = none). The app stores it
// after every call because it rotates on every use.
func (s *Session) RefreshToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refresh
}

// Forget drops the access token and the connection (on lock or close). The
// refresh token stays, so the next call needs no key login.
func (s *Session) Forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked(false)
}

func (s *Session) dropLocked(refreshToo bool) {
	s.access, s.accessUntil = "", time.Time{}
	if refreshToo {
		s.refresh = ""
	}
	if s.c != nil {
		s.c.t.close()
	}
	s.c, s.origin, s.pinsKey = nil, "", ""
}

// connect points the client at the vault's server with its current pins and
// checks /v1/info once per connection. Sync off gives SYNC_OFF.
func (s *Session) connect(ctx context.Context) error {
	st, err := s.st.SyncState()
	if err != nil {
		return err
	}
	if st.Mode != store.ModeOnline {
		s.dropLocked(true)
		return store.ErrSyncOff
	}
	if st.SignedOut { // nothing goes to the server any more
		s.dropLocked(true)
		return errSignedOut
	}
	key := pinsKey(st.Pins)
	if s.c != nil && s.origin == st.Origin && s.pinsKey == key {
		return nil
	}
	s.dropLocked(s.origin != "" && s.origin != st.Origin)
	t, err := newTransport(st.Origin, st.Pins)
	if err != nil {
		return err
	}
	c := &client{t: t}
	if _, err := checkInfo(ctx, c); err != nil {
		t.close()
		return err
	}
	s.c, s.origin, s.pinsKey = c, st.Origin, key
	return nil
}

func pinsKey(p []string) string {
	k := ""
	for _, x := range p {
		k += x + "\n"
	}
	return k
}

// Tokens

func (s *Session) setTokens(r protocol.TokenResponse) {
	s.access = r.AccessToken
	s.accessUntil = s.now().Add(time.Duration(r.ExpiresIn)*time.Second - accessMargin)
	s.refresh = r.RefreshToken
}

// loginWithKey logs in with the vault's login key as this device (unlocked only).
// 401 means the key was refused (password changed elsewhere, or vault deleted):
// LOGIN_NEEDED. DEVICE_REVOKED means another device signed this one out:
// SIGNED_OUT.
func (s *Session) loginWithKey(ctx context.Context) error {
	v := s.st.Vault()
	id := v.Header().VaultID
	nonce, err := s.c.challenge(ctx, id)
	if err != nil {
		return userError(err)
	}
	req, err := v.SignLogin(s.origin, nonce, s.st.DeviceID())
	if err != nil {
		return err // LOCKED
	}
	tr, err := s.c.login(ctx, req)
	if isCode(err, protocol.CodeDeviceRevoked) {
		return s.signedOut()
	}
	if err != nil {
		return userError(err)
	}
	s.setTokens(tr)
	return nil
}

// signedOut saves the signed-out flag and drops the tokens. If saving fails, the
// next login is refused again and retries.
func (s *Session) signedOut() error {
	_ = s.st.SetSignedOut()
	s.dropLocked(true)
	return errSignedOut
}

// token returns an access token: the cached one, else a refresh, else a key login.
func (s *Session) token(ctx context.Context) (string, error) {
	if s.access != "" && s.now().Before(s.accessUntil) {
		return s.access, nil
	}
	s.access = ""
	if s.refresh != "" {
		tr, err := s.c.refresh(ctx, s.refresh)
		switch {
		case err == nil:
			s.setTokens(tr)
			return s.access, nil
		case isCode(err, protocol.CodeUnauthorized):
			s.refresh = "" // expired, revoked or reused: log in with the key
		default:
			return "", userError(err)
		}
	}
	if err := s.loginWithKey(ctx); err != nil {
		return "", err
	}
	return s.access, nil
}

// authed runs fn with an access token. A 401 gets one key login and one retry; a
// second 401 is LOGIN_NEEDED.
func (s *Session) authed(ctx context.Context, fn func(token string) error) error {
	tok, err := s.token(ctx)
	if err != nil {
		return err
	}
	err = fn(tok)
	if !isCode(err, protocol.CodeUnauthorized) {
		return err
	}
	s.access, s.refresh = "", ""
	if err := s.loginWithKey(ctx); err != nil {
		return err
	}
	err = fn(s.access)
	if isCode(err, protocol.CodeUnauthorized) {
		return errLoginNeeded
	}
	return err
}

// Turn on sync, Join

// Enable turns sync on for this unlocked vault on a checked server. It logs in if
// the server already has the vault (a retry), else registers it with the invite.
// The server's header must then match this vault exactly. Only then is sync
// turned on in the file, with every record dirty so the next Sync uploads
// everything.
func (s *Session) Enable(ctx context.Context, rawURL, pin, invite string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.st.Vault()
	if v.IsLocked() {
		return vault.ErrLocked
	}
	if st, err := s.st.SyncState(); err != nil {
		return err
	} else if st.Mode == store.ModeOnline {
		return errAlreadyOn
	}
	srv, err := CheckServer(ctx, rawURL, pin)
	if err != nil {
		return err
	}
	t, err := newTransport(srv.Origin, []string{srv.Pin})
	if err != nil {
		return err
	}
	s.dropLocked(true)
	s.c, s.origin, s.pinsKey = &client{t: t}, srv.Origin, pinsKey([]string{srv.Pin})
	ok := false
	defer func() {
		if !ok {
			s.dropLocked(true)
		}
	}()

	err = s.loginWithKey(ctx)
	if errors.Is(err, errLoginNeeded) { // not there (or another vault's ID): register
		if !protocol.ValidToken(invite) {
			return errSignUp
		}
		req, rerr := v.SignRegister(srv.Origin)
		if rerr != nil {
			return rerr
		}
		req.InviteToken = invite
		switch rerr := s.c.register(ctx, req); {
		case isCode(rerr, protocol.CodeConflict):
			return errVaultTaken // the ID is taken and our key is refused
		case rerr != nil:
			return userError(rerr)
		}
		err = s.loginWithKey(ctx) // sets the outer err, checked below
	}
	if err != nil {
		return err
	}
	var vr protocol.VaultResponse
	if err := s.authed(ctx, func(tok string) (e error) {
		vr, e = s.c.getVault(ctx, tok, v.Header().VaultID)
		return e
	}); err != nil {
		return userError(err)
	}
	if vr.Header != v.Header().Wire() {
		return errRollback
	}
	if err := s.st.EnableSync(srv.Origin, []string{srv.Pin}); err != nil {
		return err
	}
	ok = true
	return nil
}

// Join creates a new vault file at path from a vault on the server. It checks
// the server's KDF params, logs in with the key from password and Secret Key (a
// 401 is WRONG_PASSWORD), opens the header, pulls and verifies every record, and
// writes the file in one transaction with a new device ID. Returns the unlocked
// store and its session.
func Join(ctx context.Context, path, rawURL, pin, vaultID string, password, secretKey []byte) (*store.Store, *Session, error) {
	if protocol.ValidateID(vaultID) != nil {
		return nil, nil, vault.NewError(vault.CodeInvalidArgument, "The vault ID is malformed", nil)
	}
	deviceID := crypto.NewID()
	srv, err := CheckServer(ctx, rawURL, pin)
	if err != nil {
		return nil, nil, err
	}
	t, err := newTransport(srv.Origin, []string{srv.Pin})
	if err != nil {
		return nil, nil, err
	}
	c := &client{t: t}
	fail := func(err error) (*store.Store, *Session, error) { t.close(); return nil, nil, err }

	pre, err := c.prelogin(ctx, vaultID)
	if err != nil {
		return fail(userError(err))
	}
	kdf, err := vault.KDFFromProtocol(pre.KDF, pre.Salt)
	if err != nil || kdf.Validate() != nil {
		return fail(errUnsafeKDF)
	}
	k, err := vault.BeginJoin(vaultID, kdf, password, secretKey)
	if err != nil {
		return fail(err)
	}
	defer k.Wipe()
	nonce, err := c.challenge(ctx, vaultID)
	if err != nil {
		return fail(userError(err))
	}
	req, err := k.SignLogin(srv.Origin, nonce, deviceID)
	if err != nil {
		return fail(err)
	}
	tr, err := c.login(ctx, req)
	if isCode(err, protocol.CodeUnauthorized) {
		return fail(vault.ErrWrongPassword)
	} else if err != nil {
		return fail(userError(err))
	}
	vr, err := c.getVault(ctx, tr.AccessToken, vaultID)
	if err != nil {
		return fail(userError(err))
	}
	h, err := vault.HeaderFromWire(vr.Header)
	if err != nil {
		return fail(err)
	}
	v, err := k.FinishJoin(h)
	if err != nil {
		return fail(err)
	}
	rows, manifest, q, seq, err := pullAll(ctx, c, tr.AccessToken, vaultID, v)
	if err != nil {
		v.Lock()
		return fail(err)
	}
	st, err := store.CreateFromServer(path, deviceID, v, rows, store.SyncState{
		Mode: store.ModeOnline, Origin: srv.Origin, Pins: []string{srv.Pin}, LastSeq: seq,
	}, q)
	if err != nil {
		v.Lock()
		return fail(err)
	}
	s := NewSession(st)
	s.c, s.origin, s.pinsKey = c, srv.Origin, pinsKey([]string{srv.Pin})
	s.setTokens(tr)
	// Best effort: a shard not kept now comes back as a conflict on the first push.
	if _, bad, err := s.keepShards(manifest); err == nil && len(bad) > 0 {
		_, _ = s.st.ApplyRemote(bad, -1)
	}
	return st, s, nil
}

// pullAll pulls every page for a join and verifies each row with v. A row that
// appears again on a later page replaces the earlier one. Manifest shards are
// returned apart, unchecked.
func pullAll(ctx context.Context, c *client, token, vaultID string, v *vault.Vault) ([]vault.SealedRecord, []protocol.Record, []store.Quarantined, int64, error) {
	ids, err := v.ManifestIDs()
	if err != nil {
		return nil, nil, nil, 0, err
	}
	shards := make(map[string]int, len(ids))
	for n, id := range ids {
		shards[id] = n
	}
	manifest := map[string]protocol.Record{}
	byID := map[string]vault.SealedRecord{}
	bad := map[string]store.Quarantined{}
	var order []string
	since := int64(0)
	for page := 0; ; page++ {
		if page >= maxPullPages {
			return nil, nil, nil, 0, errServerAnswer
		}
		pr, err := c.pull(ctx, token, vaultID, since)
		if err != nil {
			return nil, nil, nil, 0, userError(err)
		}
		if err := checkPage(pr, since); err != nil {
			return nil, nil, nil, 0, err
		}
		rows, shardRows := splitShards(pr.Records, shards)
		for _, w := range shardRows {
			manifest[w.ID] = w
		}
		for _, w := range rows {
			r := fromWire(w)
			if _, seen := byID[r.ID]; !seen {
				if _, seenBad := bad[r.ID]; !seenBad {
					order = append(order, r.ID)
				}
			}
			if r.Bad != "" {
				delete(byID, r.ID)
				bad[r.ID] = store.Quarantined{ID: r.ID, Reason: r.Bad, Raw: r.Raw}
				continue
			}
			if _, err := v.OpenRecord(r.Sealed); vault.CodeOf(err) == vault.CodeTampered {
				delete(byID, r.ID)
				bad[r.ID] = store.Quarantined{ID: r.ID, Reason: store.QuarantineVerify, Raw: r.Raw}
				continue
			} else if err != nil {
				return nil, nil, nil, 0, err
			}
			delete(bad, r.ID)
			byID[r.ID] = r.Sealed
		}
		since = pr.Seq
		if !pr.More {
			break
		}
	}
	rows := make([]vault.SealedRecord, 0, len(byID))
	var q []store.Quarantined
	for _, id := range order {
		if sr, ok := byID[id]; ok {
			rows = append(rows, sr)
		} else if b, ok := bad[id]; ok {
			q = append(q, b)
		}
	}
	shardList := make([]protocol.Record, 0, len(manifest))
	for _, w := range manifest {
		shardList = append(shardList, w)
	}
	return rows, shardList, q, since, nil
}

// checkPage: seq never goes back, a page with rows moves it, and "more" needs progress.
func checkPage(pr protocol.PullResponse, since int64) error {
	if pr.Seq < since || (len(pr.Records) > 0 && pr.Seq == since) || (pr.More && pr.Seq == since) ||
		len(pr.Records) > protocol.MaxPullLimit {
		return errServerAnswer
	}
	return nil
}

// Sync now

// Result says what one Sync did.
type Result struct {
	Pulled      store.ApplyResult // from pulls and conflict answers
	Pushed      int               // rows the server accepted
	Pending     int               // dirty rows left
	ServerReset bool              // the server lost data, so everything was sent again
	// Withheld: versions the vault manifest lists that the server did not send.
	// Pulled.RolledBack counts the older versions it sent instead of newer ones.
	Withheld int
}

// Sync pulls everything new, then pushes every dirty row. The vault must be
// unlocked. The server's header must match this vault's: a newer one means the
// password changed elsewhere (LOGIN_NEEDED); an older or different one stops
// sync (TAMPERED). LOGIN_NEEDED sets the "login needed" flag; a successful sync
// clears it.
func (s *Session) Sync(ctx context.Context) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.sync(ctx)
	switch {
	case err == nil:
		st, err := s.st.SyncState()
		if err != nil {
			return res, err
		}
		if st.LoginNeeded {
			if err := s.st.SetLoginNeeded(false); err != nil {
				return res, err
			}
		}
	case vault.CodeOf(err) == vault.CodeLoginNeeded:
		// Best effort: if it isn't saved, the next sync after an unlock reports LOGIN_NEEDED again.
		_ = s.st.SetLoginNeeded(true)
	}
	return res, err
}

func (s *Session) sync(ctx context.Context) (Result, error) {
	var res Result
	v := s.st.Vault()
	if v.IsLocked() {
		return res, vault.ErrLocked
	}
	if err := s.connect(ctx); err != nil {
		return res, err
	}
	h := v.Header()
	id := h.VaultID

	var vr protocol.VaultResponse
	if err := s.authed(ctx, func(tok string) (e error) {
		vr, e = s.c.getVault(ctx, tok, id)
		return e
	}); err != nil {
		return res, userError(err)
	}
	if err := checkServerHeader(vr.Header, h); err != nil {
		return res, err
	}
	st, err := s.st.SyncState()
	if err != nil {
		return res, err
	}
	if vr.Seq < st.LastSeq {
		if err := s.st.ResetServerSeq(); err != nil {
			return res, err
		}
		res.ServerReset = true
		st.LastSeq = 0
	}

	shards, err := s.shardIDs()
	if err != nil {
		return res, err
	}

	// Pull: one transaction per page. Manifest shards are kept apart from records.
	since := st.LastSeq
	for page := 0; ; page++ {
		if page >= maxPullPages {
			return res, errServerAnswer
		}
		var pr protocol.PullResponse
		if err := s.authed(ctx, func(tok string) (e error) {
			pr, e = s.c.pull(ctx, tok, id, since)
			return e
		}); err != nil {
			return res, userError(err)
		}
		if err := checkPage(pr, since); err != nil {
			return res, err
		}
		rows, manifest := splitShards(pr.Records, shards)
		rb, bad, err := s.keepShards(manifest)
		if err != nil {
			return res, err
		}
		res.Pulled.RolledBack += rb
		ar, err := s.st.ApplyRemote(append(remotes(rows), bad...), pr.Seq)
		if err != nil {
			return res, err
		}
		res.Pulled.Add(ar)
		since = pr.Seq
		if !pr.More {
			break
		}
	}

	if res.Withheld, err = s.checkManifest(); err != nil {
		return res, err
	}
	if res.Withheld > 0 {
		if err := s.st.PullAllAgain(); err != nil {
			return res, err
		}
	}

	// Push, with conflict rounds.
	for round := 0; round < maxConflictRounds; round++ {
		dirty, err := s.st.Dirty()
		if err != nil {
			return res, err
		}
		if len(dirty) == 0 {
			break
		}
		conflicts := false
		for _, batch := range batches(dirty) {
			n, c, err := s.pushBatch(ctx, id, batch, &res)
			res.Pushed += n
			if err != nil {
				return res, err
			}
			conflicts = conflicts || c
		}
		if !conflicts {
			break
		}
	}
	if res.Pending, err = s.st.DirtyCount(); err != nil {
		return res, err
	}
	if res.Pending == 0 {
		if err := s.pushManifest(ctx, id, &res); err != nil {
			return res, err
		}
	}
	if _, err := s.devices(ctx, id); err != nil {
		return res, err
	}
	return res, nil
}

// checkServerHeader compares the server's header with ours (exact bytes).
func checkServerHeader(wire string, local vault.Header) error {
	if wire == local.Wire() {
		return nil
	}
	sh, err := vault.HeaderFromWire(wire)
	if err != nil {
		return err
	}
	if sh.VaultID == local.VaultID && sh.Rev > local.Rev {
		return errLoginNeeded // password changed elsewhere; Relogin adopts it
	}
	return errRollback
}

func remotes(rows []protocol.Record) []store.Remote {
	out := make([]store.Remote, len(rows))
	for i, r := range rows {
		out[i] = fromWire(r)
	}
	return out
}

// batches splits dirty rows into push bodies of at most pushBatchBytes /
// pushBatchRows. A bigger row goes alone.
func batches(rows []vault.SealedRecord) [][]vault.SealedRecord {
	var out [][]vault.SealedRecord
	var cur []vault.SealedRecord
	size := 0
	for _, r := range rows {
		n := wireSize(toWire(r))
		if len(cur) > 0 && (size+n > pushBatchBytes || len(cur) >= pushBatchRows) {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, r)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// pushBatch sends one batch of records. Accepted rows are marked clean (if
// unchanged since); conflicts are applied like pulled rows and pushed in the
// next round. Returns how many were accepted and whether there were conflicts.
func (s *Session) pushBatch(ctx context.Context, vaultID string, batch []vault.SealedRecord, res *Result) (int, bool, error) {
	accepted, conflicts, err := s.send(ctx, vaultID, batch)
	if err != nil {
		return 0, false, err
	}
	if err := s.st.MarkPushed(accepted); err != nil {
		return 0, false, err
	}
	if len(conflicts) > 0 {
		ar, err := s.st.ApplyRemote(remotes(conflicts), -1)
		res.Pulled.Add(ar)
		if err != nil {
			return len(accepted), true, err
		}
	}
	return len(accepted), len(conflicts) > 0, nil
}

// send signs and pushes one batch. Every sent ID must come back once, accepted
// or as a conflict (the server's newer or concurrent row).
func (s *Session) send(ctx context.Context, vaultID string, batch []vault.SealedRecord) ([]vault.SealedRecord, []protocol.Record, error) {
	req := protocol.PushRequest{Records: make([]protocol.Record, len(batch))}
	sent := make(map[string]int, len(batch))
	for i, r := range batch {
		req.Records[i] = toWire(r)
		sent[r.Meta.ID] = i
	}
	if err := s.st.Vault().SignPush(s.origin, &req); err != nil {
		return nil, nil, err
	}
	var pr protocol.PushResponse
	if err := s.authed(ctx, func(tok string) (e error) {
		pr, e = s.c.push(ctx, tok, vaultID, req)
		return e
	}); err != nil {
		if isCode(err, protocol.CodeForbidden) {
			return nil, nil, s.pushRefused(ctx, vaultID)
		}
		return nil, nil, userError(err)
	}
	seen := make(map[string]bool, len(batch))
	accepted := make([]vault.SealedRecord, 0, len(pr.Accepted))
	for _, id := range pr.Accepted {
		i, ok := sent[id]
		if !ok || seen[id] {
			return nil, nil, errServerAnswer
		}
		seen[id] = true
		accepted = append(accepted, batch[i])
	}
	for _, r := range pr.Conflicts {
		if _, ok := sent[r.ID]; !ok || seen[r.ID] {
			return nil, nil, errServerAnswer
		}
		seen[r.ID] = true
	}
	if len(seen) != len(batch) || pr.Seq < 0 {
		return nil, nil, errServerAnswer
	}
	return accepted, pr.Conflicts, nil
}

// pushRefused explains a refused push signature. The usual cause is a password
// changed on another device since this sync read the header: then LOGIN_NEEDED.
func (s *Session) pushRefused(ctx context.Context, vaultID string) error {
	var vr protocol.VaultResponse
	if err := s.authed(ctx, func(tok string) (e error) {
		vr, e = s.c.getVault(ctx, tok, vaultID)
		return e
	}); err != nil {
		return userError(err)
	}
	if err := checkServerHeader(vr.Header, s.st.Vault().Header()); err != nil {
		return err
	}
	return errServerAnswer
}

// Password changed elsewhere (relogin), and password change with sync on

// Relogin answers LOGIN_NEEDED with the vault's new password. It checks the
// server's KDF params, logs in (401 is WRONG_PASSWORD), fetches the server's
// header and adopts it under the rules of vault.AdoptHeader. It also works while
// locked (secretKey needed; the vault ends up unlocked), but only if the "login
// needed" flag is set; otherwise it returns WRONG_PASSWORD without any network.
func (s *Session) Relogin(ctx context.Context, password, secretKey []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Vault().IsLocked() {
		st, err := s.st.SyncState()
		if err != nil {
			return err
		}
		if !st.LoginNeeded {
			return vault.ErrWrongPassword
		}
	}
	if err := s.connect(ctx); err != nil {
		return err
	}
	v := s.st.Vault()
	h := v.Header()
	pre, err := s.c.prelogin(ctx, h.VaultID)
	if err != nil {
		return userError(err)
	}
	kdf, err := vault.KDFFromProtocol(pre.KDF, pre.Salt)
	if err != nil || kdf.Validate() != nil {
		return errUnsafeKDF
	}
	k, err := v.BeginRelogin(kdf, password, secretKey)
	if err != nil {
		return err
	}
	defer k.Wipe()
	nonce, err := s.c.challenge(ctx, h.VaultID)
	if err != nil {
		return userError(err)
	}
	req, err := k.SignLogin(s.origin, nonce, s.st.DeviceID())
	if err != nil {
		return err
	}
	tr, err := s.c.login(ctx, req)
	if isCode(err, protocol.CodeUnauthorized) {
		return vault.ErrWrongPassword
	} else if isCode(err, protocol.CodeDeviceRevoked) {
		return s.signedOut()
	} else if err != nil {
		return userError(err)
	}
	vr, err := s.c.getVault(ctx, tr.AccessToken, h.VaultID)
	if err != nil {
		return userError(err)
	}
	if vr.Header == h.Wire() {
		// Nothing to adopt (only the session had ended): the key from this password was
		// accepted, so it is the current password. Unlock a locked vault with it.
		if v.IsLocked() {
			if err := s.st.Unlock(password, secretKey); err != nil {
				return err
			}
		}
		s.setTokens(tr)
		return nil
	}
	sh, err := vault.HeaderFromWire(vr.Header)
	if err != nil {
		return err
	}
	if err := s.st.AdoptRemoteHeader(k, sh); err != nil {
		return err
	}
	s.setTokens(tr)
	return nil
}

// ChangePassword changes the master password of a synced vault. The new header
// goes to the server first (accepted only at rev + 1), then into the file. If the
// server is unreachable or refuses, nothing changes. If the app stops in between,
// the old key is refused and Relogin adopts the new header.
func (s *Session) ChangePassword(ctx context.Context, newPassword []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.connect(ctx); err != nil {
		return err
	}
	v := s.st.Vault()
	id := v.Header().VaultID
	publish := func(nh vault.Header) error {
		err := s.authed(ctx, func(tok string) error {
			nonce, err := s.c.challenge(ctx, id)
			if err != nil {
				return err
			}
			req, err := v.SignChangeHeader(s.origin, nonce, nh)
			if err != nil {
				return err
			}
			return s.c.putHeader(ctx, tok, id, req)
		})
		if isCode(err, protocol.CodeConflict) {
			return errHeaderConflict
		}
		return userError(err)
	}
	if err := s.st.ChangePasswordPublishing(newPassword, publish); err != nil {
		return err
	}
	s.access, s.refresh = "", "" // the server ended every session of this vault
	_ = s.loginWithKey(ctx)      // best effort
	return nil
}

// New pin, status, Turn off sync

// SetPin replaces the server's pin after its key changed. The server must present
// the new pin before it is saved.
func (s *Session) SetPin(ctx context.Context, pin string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.st.SyncState()
	if err != nil {
		return err
	}
	if st.Mode != store.ModeOnline {
		return store.ErrSyncOff
	}
	srv, err := CheckServer(ctx, st.Origin, pin)
	if err != nil {
		return err
	}
	if err := s.st.SetPins([]string{srv.Pin}); err != nil {
		return err
	}
	s.dropLocked(false)
	return nil
}

// Status is the sync part of the vault status.
type Status struct {
	On          bool
	Origin      string
	Pin         string
	LastSeq     int64
	Pending     int
	Quarantined int
	LoginNeeded bool // a refused sync left the flag
	SignedOut   bool // another device signed this one out
	NewDevices  int  // devices seen since sync was turned on and not yet acknowledged
}

// Status reads the sync state. No network, no unlock.
func (s *Session) Status() (Status, error) {
	st, err := s.st.SyncState()
	if err != nil {
		return Status{}, err
	}
	out := Status{On: st.Mode == store.ModeOnline, Origin: st.Origin, LastSeq: st.LastSeq,
		LoginNeeded: st.LoginNeeded, SignedOut: st.SignedOut}
	if len(st.Pins) > 0 {
		out.Pin = st.Pins[0]
	}
	if out.Pending, err = s.st.DirtyCount(); err != nil {
		return Status{}, err
	}
	if out.Quarantined, err = s.st.QuarantineCount(); err != nil {
		return Status{}, err
	}
	if out.On {
		ids, err := s.st.NewDevices()
		if err != nil {
			return Status{}, err
		}
		out.NewDevices = len(ids)
	}
	return out, nil
}

// Disable turns sync off. With deleteFromServer the vault is deleted on the
// server first, and if that fails nothing changes. Otherwise the session logs
// out (best effort), so sync can be turned off even when the server is gone.
// Local data always stays.
func (s *Session) Disable(ctx context.Context, deleteFromServer bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.st.Vault()
	id := v.Header().VaultID
	if deleteFromServer {
		if v.IsLocked() {
			return vault.ErrLocked
		}
		if err := s.connect(ctx); err != nil {
			return err
		}
		err := s.authed(ctx, func(tok string) error {
			nonce, err := s.c.challenge(ctx, id)
			if err != nil {
				return err
			}
			req, err := v.SignDeleteVault(s.origin, nonce)
			if err != nil {
				return err
			}
			return s.c.deleteVault(ctx, tok, id, req)
		})
		if err != nil {
			return userError(err)
		}
	} else if s.c != nil && s.access != "" { // never connect just to log out
		lctx, cancel := context.WithTimeout(ctx, logoutTimeout)
		_ = s.c.logout(lctx, s.access) // best effort
		cancel()
	}
	if err := s.st.DisableSync(); err != nil {
		return err
	}
	s.dropLocked(true)
	return nil
}

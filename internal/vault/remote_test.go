package vault

import (
	"bytes"
	"errors"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

var pwNew = []byte("a brand new master password")

// twoDevices returns device A (unlocked) and device B: the same vault opened from A's
// header and unlocked with the same password + Secret Key.
func twoDevices(t *testing.T) (a, b *Vault, sk []byte) {
	t.Helper()
	a, sk = mustCreate(t)
	b, err := Open(a.Header())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	return a, b, sk
}

// changeOn changes the password on v and applies it (what the server then holds).
func changeOn(t *testing.T, v *Vault, pw []byte) Header {
	t.Helper()
	nh, err := v.ChangePassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ApplyHeader(nh); err != nil {
		t.Fatal(err)
	}
	return nh
}

func noSave(t *testing.T) func(Header) error {
	return func(Header) error { t.Fatal("save called for a refused header"); return nil }
}

func TestJoin(t *testing.T) {
	a, sk := mustCreate(t)
	h := a.Header()
	k, err := BeginJoin(h.VaultID, h.KDF, pw1, sk)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	if pub, _ := k.LoginPublicKey(); pub != loginPub(t, a) {
		t.Fatal("joining key differs from the vault's login key")
	}
	// A header that doesn't match the prelogin answer (other salt) or another vault → TAMPERED.
	other := h.Clone()
	other.KDF.Salt[0] ^= 1
	if _, err := k.FinishJoin(other); CodeOf(err) != CodeTampered {
		t.Fatalf("other salt: %v", err)
	}
	c, _ := mustCreate(t)
	if _, err := k.FinishJoin(c.Header()); CodeOf(err) != CodeTampered {
		t.Fatalf("other vault: %v", err)
	}
	b, err := k.FinishJoin(h)
	if err != nil {
		t.Fatal(err)
	}
	if b.IsLocked() || !bytes.Equal(accountKeyOf(b), accountKeyOf(a)) || loginPub(t, b) != loginPub(t, a) {
		t.Fatal("joined vault differs")
	}
	k.Wipe()
	if allZero(loginKeyRef(b)) || b.IsLocked() {
		t.Fatal("wiping the joining key touched the vault")
	}
	if _, err := k.FinishJoin(h); !errors.Is(err, ErrLocked) {
		t.Fatal("wiped key still usable")
	}
	// The server's prelogin params go through the KDF limits before Argon2id.
	weak := h.KDF
	weak.MemoryKiB = 1024
	n := countKDF(t)
	if _, err := BeginJoin(h.VaultID, weak, pw1, sk); CodeOf(err) != CodeInvalidArgument || *n != 0 {
		t.Fatalf("weak params: %v (kdf runs %d)", err, *n)
	}
}

// Adopting a server header needs the same vault, a higher rev, and the
// same account key (constant-time compare); everything else is TAMPERED.
func TestAdoptHeaderUnlocked(t *testing.T) {
	a, b, _ := twoDevices(t)
	nh := changeOn(t, a, pwNew)

	k, err := b.BeginRelogin(nh.KDF, pwNew, nil) // unlocked: the held Secret Key is used
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	if pub, _ := k.LoginPublicKey(); pub != loginPub(t, a) {
		t.Fatal("relogin key differs from the new login key")
	}

	// A header from ANOTHER vault with a higher rev is refused.
	c, _ := mustCreate(t)
	changeOn(t, c, pwNew)
	ch := changeOn(t, c, pw1) // rev 3
	if err := b.AdoptHeader(k, ch, nil, noSave(t)); CodeOf(err) != CodeTampered {
		t.Fatalf("other vault: %v", err)
	}
	// Same vault ID, higher rev, opens with the typed password — but to ANOTHER account key.
	forged := forgeHeader(t, k, nh)
	if err := b.AdoptHeader(k, forged, nil, noSave(t)); CodeOf(err) != CodeTampered {
		t.Fatalf("other account key: %v", err)
	}
	// Not newer.
	if err := b.AdoptHeader(k, b.Header(), nil, noSave(t)); CodeOf(err) != CodeTampered {
		t.Fatalf("same rev: %v", err)
	}
	// Prelogin and header disagree.
	odd := nh.Clone()
	odd.KDF.Time++
	if err := b.AdoptHeader(k, odd, nil, noSave(t)); CodeOf(err) != CodeTampered {
		t.Fatalf("kdf mismatch: %v", err)
	}
	// save fails → nothing changes.
	boom := errors.New("disk full")
	if err := b.AdoptHeader(k, nh, nil, func(Header) error { return boom }); !errors.Is(err, boom) || b.Header().Rev != 1 {
		t.Fatalf("save error: %v rev %d", err, b.Header().Rev)
	}

	var saved Header
	if err := b.AdoptHeader(k, nh, nil, func(h Header) error { saved = h; return nil }); err != nil {
		t.Fatal(err)
	}
	if saved.Rev != 2 || b.Header().Rev != 2 || !bytes.Equal(b.Header().WrappedAccountKey, nh.WrappedAccountKey) {
		t.Fatal("header not adopted")
	}
	if loginPub(t, b) != loginPub(t, a) {
		t.Fatal("login key not swapped")
	}
	// After adopting, the new password unlocks and the old one doesn't.
	b.Lock()
	if err := b.Unlock(pw1, mustSK(t, a)); !errors.Is(err, ErrWrongPassword) {
		t.Fatal("old password still opens")
	}
}

// the "login needed" unlock screen: the vault is locked; the user types the NEW password. A stored record proves the
// account key, and the vault ends up unlocked.
func TestAdoptHeaderLocked(t *testing.T) {
	a, b, sk := twoDevices(t)
	sample := must(b.NewItem(dev1, Item{Name: "x"}))
	nh := changeOn(t, a, pwNew)
	b.Lock()

	if _, err := b.BeginRelogin(nh.KDF, pwNew, nil); CodeOf(err) != CodeInvalidArgument {
		t.Fatalf("locked without Secret Key: %v", err)
	}
	k, err := b.BeginRelogin(nh.KDF, pwNew, sk)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	// No record to prove the key, or a record of another vault → refused.
	if err := b.AdoptHeader(k, nh, nil, noSave(t)); CodeOf(err) != CodeTampered {
		t.Fatalf("no sample: %v", err)
	}
	c, _ := mustCreate(t)
	foreign := must(c.NewItem(dev1, Item{Name: "y"}))
	if err := b.AdoptHeader(k, nh, &foreign, noSave(t)); CodeOf(err) != CodeTampered {
		t.Fatalf("foreign sample: %v", err)
	}
	if !b.IsLocked() {
		t.Fatal("unlocked by a refused header")
	}
	if err := b.AdoptHeader(k, nh, &sample, func(Header) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if b.IsLocked() || !bytes.Equal(accountKeyOf(b), accountKeyOf(a)) || loginPub(t, b) != loginPub(t, a) {
		t.Fatal("locked adopt did not unlock with the same keys")
	}
	if _, err := b.OpenRecord(sample); err != nil {
		t.Fatal(err)
	}
}

// The unlocked vault changed (lock + unlock) between BeginRelogin and AdoptHeader.
func TestAdoptHeaderStale(t *testing.T) {
	a, b, sk := twoDevices(t)
	nh := changeOn(t, a, pwNew)
	k, err := b.BeginRelogin(nh.KDF, pwNew, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	b.Lock()
	if err := b.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	if err := b.AdoptHeader(k, nh, nil, noSave(t)); !errors.Is(err, ErrConcurrentChange) {
		t.Fatalf("stale: %v", err)
	}
	// A join key can't adopt, a relogin key can't finish a join.
	if _, err := k.FinishJoin(nh); !errors.Is(err, ErrLocked) {
		t.Fatal("relogin key finished a join")
	}
}

// forgeHeader builds a header of k's vault with the next rev that opens with k's password but
// to a NEW random account key (what a server could build if it knew the master key — it
// can't, but the device must not rely on that).
func forgeHeader(t *testing.T, k *RemoteKey, base Header) Header {
	t.Helper()
	h := base.Clone()
	h.Rev++
	other := crypto.RandomBytes(crypto.KeySize)
	wrapped, err := sealAccountKeyWithMaster(k.master, h, other)
	if err != nil {
		t.Fatal(err)
	}
	h.WrappedAccountKey = wrapped
	return h
}

func mustSK(t *testing.T, v *Vault) []byte {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil {
		t.Fatal("locked")
	}
	return bytes.Clone(v.keys.secretKey)
}

package vault

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

var (
	pw1 = []byte("correct horse battery staple")
	pw2 = []byte("a different password")
)

// countKDF replaces runKDF with a counting wrapper for the test's duration.
func countKDF(t *testing.T) *int {
	t.Helper()
	n := new(int)
	orig := runKDF
	runKDF = func(pw []byte, p crypto.KDFParams) ([]byte, error) {
		*n++
		return orig(pw, p)
	}
	t.Cleanup(func() { runKDF = orig })
	return n
}

func mustCreate(t *testing.T) (*Vault, []byte) {
	t.Helper()
	v, sk, err := Create(pw1)
	if err != nil {
		t.Fatal(err)
	}
	return v, sk
}

func accountKeyOf(v *Vault) []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil {
		return nil
	}
	return bytes.Clone(v.keys.accountKey)
}

func TestCreateLockUnlockRoundTrip(t *testing.T) {
	v, sk := mustCreate(t)
	if v.IsLocked() {
		t.Fatal("new vault must be unlocked")
	}
	if len(sk) != crypto.SecretKeySize {
		t.Fatalf("Secret Key has %d bytes", len(sk))
	}
	h := v.Header()
	if crypto.ValidateID(h.VaultID) != nil || h.Rev != 1 || h.KDF.Validate() != nil ||
		len(h.WrappedAccountKey) != crypto.BlobOverhead+crypto.KeySize {
		t.Fatalf("bad header: %+v", h)
	}
	ak := accountKeyOf(v)

	v.Lock()
	if !v.IsLocked() || accountKeyOf(v) != nil {
		t.Fatal("Lock did not lock")
	}
	v.Lock() // locking twice is fine

	if err := v.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(accountKeyOf(v), ak) {
		t.Fatal("different account key after unlock")
	}

	// A fresh Vault from the stored header (as after restarting the app).
	v2, err := Open(h)
	if err != nil {
		t.Fatal(err)
	}
	if !v2.IsLocked() {
		t.Fatal("Open must return a locked vault")
	}
	if err := v2.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(accountKeyOf(v2), ak) {
		t.Fatal("different account key after reopen")
	}
}

func TestCreateIsRandom(t *testing.T) {
	a, skA := mustCreate(t)
	b, skB := mustCreate(t)
	ha, hb := a.Header(), b.Header()
	if ha.VaultID == hb.VaultID || bytes.Equal(ha.KDF.Salt, hb.KDF.Salt) || bytes.Equal(skA, skB) ||
		bytes.Equal(accountKeyOf(a), accountKeyOf(b)) {
		t.Fatal("two vaults share random values")
	}
}

func TestReturnedSecretKeyIsACopy(t *testing.T) {
	v, sk := mustCreate(t)
	saved := bytes.Clone(sk)
	crypto.Wipe(sk) // the app wipes its copy after storing it
	v.Lock()
	if err := v.Unlock(pw1, saved); err != nil {
		t.Fatalf("vault depended on the caller's Secret Key slice: %v", err)
	}
}

func TestWrongCredentialsIdenticalErrors(t *testing.T) {
	v, sk := mustCreate(t)
	h := v.Header()
	v.Lock()

	wrongSK := bytes.Clone(sk)
	wrongSK[15] ^= 0x01

	otherSalt := h.Clone()
	otherSalt.KDF.Salt[0] ^= 0x01
	otherID := h.Clone()
	otherID.VaultID = crypto.NewID()
	flipped := h.Clone()
	flipped.WrappedAccountKey[len(flipped.WrappedAccountKey)-1] ^= 0x01

	cases := []struct {
		name string
		h    Header
		pw   []byte
		sk   []byte
	}{
		{"wrong password", h, pw2, sk},
		{"wrong Secret Key", h, pw1, wrongSK},
		{"both wrong", h, pw2, wrongSK},
		{"password with extra char", h, append(bytes.Clone(pw1), '!'), sk},
		{"modified salt", otherSalt, pw1, sk},
		{"modified vault ID", otherID, pw1, sk},
		{"modified wrapped key", flipped, pw1, sk},
	}
	var first error
	for _, c := range cases {
		vv, err := Open(c.h)
		if err != nil {
			t.Fatal(err)
		}
		err = vv.Unlock(c.pw, c.sk)
		if !errors.Is(err, ErrWrongPassword) || CodeOf(err) != CodeWrongPassword {
			t.Fatalf("%s: got %v (%s)", c.name, err, CodeOf(err))
		}
		if first == nil {
			first = err
		} else if err.Error() != first.Error() || CodeOf(err) != CodeOf(first) {
			t.Fatalf("%s: %q differs from %q", c.name, err, first)
		}
		if !vv.IsLocked() {
			t.Fatalf("%s: vault unlocked after failure", c.name)
		}
	}
}

func TestUnknownBlobVersionIsTampered(t *testing.T) {
	v, sk := mustCreate(t)
	h := v.Header()
	h.WrappedAccountKey[0] = 0x02
	vv, err := Open(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := vv.Unlock(pw1, sk); CodeOf(err) != CodeTampered || !errors.Is(err, ErrTampered) {
		t.Fatalf("got %v (%s)", err, CodeOf(err))
	}
}

func TestOpenRejectsMalformedHeader(t *testing.T) {
	v, _ := mustCreate(t)
	good := v.Header()
	for name, mod := range map[string]func(*Header){
		"bad vault ID":      func(h *Header) { h.VaultID = "not-an-id" },
		"pipe in vault ID":  func(h *Header) { h.VaultID = "0123456789abcdef|123456789abcdef" },
		"short wrapped key": func(h *Header) { h.WrappedAccountKey = h.WrappedAccountKey[:10] },
		"long wrapped key":  func(h *Header) { h.WrappedAccountKey = append(h.WrappedAccountKey, 0) },
		"no wrapped key":    func(h *Header) { h.WrappedAccountKey = nil },
	} {
		h := good.Clone()
		mod(&h)
		if _, err := Open(h); CodeOf(err) != CodeTampered {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// KDF parameters from a modified header must be refused BEFORE Argon2id
// runs: too weak would make guessing cheap, too big could hang the device.
func TestUnlockRefusesBadKDFWithoutRunningArgon2(t *testing.T) {
	v, sk := mustCreate(t)
	good := v.Header()
	calls := countKDF(t)

	cases := map[string]func(*crypto.KDFParams){
		"weak memory":  func(p *crypto.KDFParams) { p.MemoryKiB = 8 * 1024 },
		"huge memory":  func(p *crypto.KDFParams) { p.MemoryKiB = 4*1024*1024 - 1 }, // ~4 GiB
		"one pass":     func(p *crypto.KDFParams) { p.Time = 1 },
		"huge time":    func(p *crypto.KDFParams) { p.Time = 1 << 30 },
		"zero threads": func(p *crypto.KDFParams) { p.Threads = 0 },
		"many threads": func(p *crypto.KDFParams) { p.Threads = 255 },
		"other alg":    func(p *crypto.KDFParams) { p.Alg = "argon2i" },
		"short salt":   func(p *crypto.KDFParams) { p.Salt = p.Salt[:8] },
		"no salt":      func(p *crypto.KDFParams) { p.Salt = nil },
	}
	for name, mod := range cases {
		h := good.Clone()
		mod(&h.KDF)
		vv, err := Open(h)
		if err != nil {
			t.Fatal(err)
		}
		err = vv.Unlock(pw1, sk)
		if CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: got %v (%s)", name, err, CodeOf(err))
		}
	}
	// A malformed Secret Key is also refused before any KDF work.
	vv, _ := Open(good)
	for _, bad := range [][]byte{nil, make([]byte, 15), make([]byte, 17)} {
		if err := vv.Unlock(pw1, bad); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("Secret Key of %d bytes: got %v", len(bad), err)
		}
	}
	if *calls != 0 {
		t.Fatalf("Argon2id ran %d times on refused input", *calls)
	}
	// Sanity check that the hook really counts.
	if err := vv.Unlock(pw1, sk); err != nil || *calls != 1 {
		t.Fatalf("hook not counting: calls=%d err=%v", *calls, err)
	}
}

func TestChangePassword(t *testing.T) {
	v, sk := mustCreate(t)
	old := v.Header()
	ak := accountKeyOf(v)

	nh, err := v.ChangePassword(pw2)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing changed yet.
	if cur := v.Header(); cur.Rev != old.Rev || !bytes.Equal(cur.WrappedAccountKey, old.WrappedAccountKey) {
		t.Fatal("ChangePassword modified the vault before ApplyHeader")
	}
	// New header: same vault, new salt, new wrapped key, next revision.
	if nh.VaultID != old.VaultID || nh.Rev != old.Rev+1 || bytes.Equal(nh.KDF.Salt, old.KDF.Salt) ||
		bytes.Equal(nh.WrappedAccountKey, old.WrappedAccountKey) || nh.KDF.Validate() != nil {
		t.Fatalf("bad new header: %+v", nh)
	}

	// New header: new password + same Secret Key → same account key.
	vn, _ := Open(nh)
	if err := vn.Unlock(pw2, sk); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(accountKeyOf(vn), ak) {
		t.Fatal("account key changed")
	}
	vn.Lock()
	if err := vn.Unlock(pw1, sk); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password on new header: %v", err)
	}

	// After the store saved it: apply, then only the new password works.
	if err := v.ApplyHeader(nh); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if err := v.Unlock(pw1, sk); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password still works: %v", err)
	}
	if err := v.Unlock(pw2, sk); err != nil {
		t.Fatal(err)
	}

	// ApplyHeader refuses stale or foreign headers.
	if err := v.ApplyHeader(nh); !errors.Is(err, ErrHeaderMismatch) {
		t.Fatalf("same rev applied twice: %v", err)
	}
	other, _ := mustCreate(t)
	oh := other.Header()
	oh.Rev = 99
	if err := v.ApplyHeader(oh); !errors.Is(err, ErrHeaderMismatch) {
		t.Fatalf("foreign header applied: %v", err)
	}
}

func TestChangePasswordWhenLocked(t *testing.T) {
	v, _ := mustCreate(t)
	v.Lock()
	calls := countKDF(t)
	if _, err := v.ChangePassword(pw2); !errors.Is(err, ErrLocked) || CodeOf(err) != CodeLocked {
		t.Fatalf("got %v", err)
	}
	if *calls != 0 {
		t.Fatal("Argon2id ran on a locked vault")
	}
}

func TestLockWipesKeys(t *testing.T) {
	v, _ := mustCreate(t)
	// Keep references to the actual slices the vault holds.
	ak, sk := v.keys.accountKey, v.keys.secretKey
	if allZero(ak) || allZero(sk) {
		t.Fatal("keys are zero before Lock")
	}
	v.Lock()
	if !allZero(ak) || !allZero(sk) {
		t.Fatal("keys not wiped by Lock")
	}
	if v.keys != nil {
		t.Fatal("keys reference not dropped")
	}
}

func TestHeaderIsACopy(t *testing.T) {
	v, _ := mustCreate(t)
	h := v.Header()
	h.KDF.Salt[0] ^= 0xff
	h.WrappedAccountKey[5] ^= 0xff
	if g := v.Header(); g.KDF.Salt[0] == h.KDF.Salt[0] || g.WrappedAccountKey[5] == h.WrappedAccountKey[5] {
		t.Fatal("Header() shares memory with the vault")
	}
}

// Run with -race: Lock / IsLocked / Header during an Unlock must be safe.
func TestConcurrentLockUnlock(t *testing.T) {
	v, sk := mustCreate(t)
	v.Lock()
	var wg sync.WaitGroup
	wg.Go(func() { _ = v.Unlock(pw1, sk) })
	for range 3 {
		wg.Go(func() {
			for range 50 {
				v.Lock()
				_ = v.IsLocked()
				_ = v.Header()
			}
		})
	}
	wg.Wait()
}

func TestCodeOf(t *testing.T) {
	tests := []struct {
		err  error
		want Code
	}{
		{nil, ""},
		{ErrLocked, CodeLocked},
		{ErrWrongPassword, CodeWrongPassword},
		{tampered(errors.New("x")), CodeTampered},
		{crypto.ErrInvalidArgument, CodeInvalidArgument},
		{crypto.ErrNeedsNewerVersion, CodeInvalidArgument},
		{crypto.ErrAuthFailed, CodeTampered},
		{crypto.ErrUnknownBlobVersion, CodeTampered},
		{ErrInvalidVersionVector, CodeTampered},
		{errors.New("something else"), CodeInternal},
	}
	for _, tt := range tests {
		if got := CodeOf(tt.err); got != tt.want {
			t.Errorf("CodeOf(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
	if !errors.Is(tampered(errors.New("cause")), ErrTampered) {
		t.Error("tampered() does not match ErrTampered")
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

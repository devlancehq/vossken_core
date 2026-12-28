package vault

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

func TestNewPasswordRules(t *testing.T) {
	tests := []struct {
		name string
		pw   string
		want error // nil = accepted
	}{
		{"empty", "", ErrPasswordTooShort},
		{"9 code points", "123456789", ErrPasswordTooShort},
		{"10 code points", "1234567890", nil},
		// 9 runes but 18 bytes: the minimum counts code points, not bytes.
		{"9 two-byte runes", "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9", ErrPasswordTooShort},
		{"10 two-byte runes", "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9", nil},
		// "e" + U+0301 ×5 is 10 code points before NFC but 5 after.
		{"short after NFC", strings.Repeat("e\u0301", 5), ErrPasswordTooShort},
		{"1024 bytes", strings.Repeat("a", 1024), nil},
		{"1025 bytes", strings.Repeat("a", 1025), ErrPasswordTooLong},
		// 1,026 bytes decomposed, 684 bytes after NFC → accepted (limit applies after NFC).
		{"long only before NFC", strings.Repeat("e\u0301", 342), nil},
		{"invalid UTF-8", "1234567890\xff", ErrPasswordNotUTF8},
		{"lone surrogate bytes", "1234567890\xed\xa0\x80", ErrPasswordNotUTF8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := normalizeNewPassword([]byte(tt.pw))
			if tt.want == nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.want) || CodeOf(err) != CodeInvalidArgument || n != nil {
				t.Fatalf("got %v (%s), want %v", err, CodeOf(err), tt.want)
			}
		})
	}
}

func TestNewPasswordRulesAppliedBeforeArgon2(t *testing.T) {
	calls := countKDF(t)
	if _, _, err := Create([]byte("short")); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("Create: %v", err)
	}
	if *calls != 0 {
		t.Fatal("Argon2id ran for a refused password")
	}
	v, _ := mustCreate(t)
	*calls = 0
	if _, err := v.ChangePassword([]byte(strings.Repeat("x", 2000))); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("ChangePassword: %v", err)
	}
	if *calls != 0 {
		t.Fatal("Argon2id ran for a refused password")
	}
}

// "é" as one code point (U+00E9) and as "e" + U+0301 must open the same
// vault — different keyboards and OSes produce either.
func TestPasswordNFC(t *testing.T) {
	composed := []byte("caf\u00e9-passwort-123")
	decomposed := []byte("cafe\u0301-passwort-123")
	if bytes.Equal(composed, decomposed) {
		t.Fatal("test inputs must differ as bytes")
	}

	v, sk, err := Create(decomposed)
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if err := v.Unlock(composed, sk); err != nil {
		t.Fatalf("composed form did not open a vault created with the decomposed form: %v", err)
	}
	if err := v.VerifyPassword(decomposed); err != nil {
		t.Fatalf("VerifyPassword decomposed: %v", err)
	}

	// And the other way round, through a password change.
	nh, err := v.ChangePassword(composed)
	if err != nil {
		t.Fatal(err)
	}
	vn, _ := Open(nh)
	if err := vn.Unlock(decomposed, sk); err != nil {
		t.Fatal(err)
	}
}

// Unlock only normalises: a password that would not be accepted as a NEW
// password is still just tried (and fails as WRONG_PASSWORD).
func TestUnlockDoesNotApplyNewPasswordRules(t *testing.T) {
	v, sk := mustCreate(t)
	v.Lock()
	for _, pw := range []string{"", "short", "1234567890\xff", strings.Repeat("a", 2000)} {
		if err := v.Unlock([]byte(pw), sk); !errors.Is(err, ErrWrongPassword) {
			t.Errorf("Unlock(%q...): %v", pw[:min(len(pw), 12)], err)
		}
	}
}

func TestUnlockWhenAlreadyUnlocked(t *testing.T) {
	v, sk := mustCreate(t)
	ak := v.keys.accountKey
	calls := countKDF(t)
	for _, pw := range [][]byte{pw1, pw2} { // right and wrong password
		if err := v.Unlock(pw, sk); !errors.Is(err, ErrAlreadyUnlocked) || CodeOf(err) != CodeInvalidArgument {
			t.Fatalf("got %v", err)
		}
	}
	if *calls != 0 {
		t.Fatal("Argon2id ran on an unlocked vault")
	}
	if v.IsLocked() || !bytes.Equal(v.keys.accountKey, ak) || allZero(ak) {
		t.Fatal("state changed")
	}
}

func TestVerifyPassword(t *testing.T) {
	v, sk := mustCreate(t)
	if err := v.VerifyPassword(pw1); err != nil {
		t.Fatalf("right password: %v", err)
	}
	for _, pw := range [][]byte{pw2, nil, append(bytes.Clone(pw1), ' ')} {
		err := v.VerifyPassword(pw)
		if !errors.Is(err, ErrWrongPassword) || CodeOf(err) != CodeWrongPassword {
			t.Fatalf("wrong password: %v", err)
		}
		if v.IsLocked() {
			t.Fatal("failed VerifyPassword locked the vault")
		}
	}
	// Uses the CURRENT header after a password change.
	nh, err := v.ChangePassword(pw2)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ApplyHeader(nh); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyPassword(pw2); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := v.VerifyPassword(pw1); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password: %v", err)
	}
	// Locked → LOCKED, no Argon2id.
	v.Lock()
	calls := countKDF(t)
	if err := v.VerifyPassword(pw2); !errors.Is(err, ErrLocked) || *calls != 0 {
		t.Fatalf("locked: %v, calls %d", err, *calls)
	}
	_ = sk
}

// pauseKDF makes runKDF block until release is closed; started receives
// once Argon2id has begun.
func pauseKDF(t *testing.T) (started chan struct{}, release chan struct{}) {
	t.Helper()
	started, release = make(chan struct{}, 4), make(chan struct{})
	orig := runKDF
	runKDF = func(pw []byte, p crypto.KDFParams) ([]byte, error) {
		started <- struct{}{}
		<-release
		return orig(pw, p)
	}
	t.Cleanup(func() { runKDF = orig })
	return started, release
}

// lockReturnsQuickly runs v.Lock and fails if it takes longer than a
// generous bound (it must not wait for the paused Argon2id at all).
func lockReturnsQuickly(t *testing.T, v *Vault) {
	t.Helper()
	done := make(chan struct{})
	go func() { v.Lock(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Lock waited for Argon2id")
	}
}

func TestLockDuringUnlock(t *testing.T) {
	v, sk := mustCreate(t)
	v.Lock()
	started, release := pauseKDF(t)

	result := make(chan error, 1)
	go func() { result <- v.Unlock(pw1, sk) }()
	<-started // Argon2id is now "running" (paused)

	lockReturnsQuickly(t, v)
	close(release)

	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("Unlock after Lock: %v", err)
	}
	if !v.IsLocked() || v.keys != nil {
		t.Fatal("vault must end locked")
	}
}

func TestLockDuringChangePassword(t *testing.T) {
	v, _ := mustCreate(t)
	before := v.Header()
	started, release := pauseKDF(t)

	result := make(chan error, 1)
	go func() { _, err := v.ChangePassword(pw2); result <- err }()
	<-started

	lockReturnsQuickly(t, v)
	close(release)

	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("ChangePassword after Lock: %v", err)
	}
	if !v.IsLocked() || v.Header().Rev != before.Rev {
		t.Fatal("state changed")
	}
}

func TestLockDuringVerifyPassword(t *testing.T) {
	v, _ := mustCreate(t)
	started, release := pauseKDF(t)

	result := make(chan error, 1)
	go func() { result <- v.VerifyPassword(pw1) }()
	<-started

	lockReturnsQuickly(t, v)
	close(release)

	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("VerifyPassword after Lock: %v", err)
	}
	if !v.IsLocked() {
		t.Fatal("vault must stay locked")
	}
}

// Lock + Unlock again while an older Unlock is still in Argon2id: the old
// result must be discarded, the newer state kept.
func TestStaleUnlockAfterRelockAndUnlock(t *testing.T) {
	v, sk := mustCreate(t)
	v.Lock()
	started, release := pauseKDF(t)

	first := make(chan error, 1)
	go func() { first <- v.Unlock(pw1, sk) }()
	<-started

	v.Lock()
	second := make(chan error, 1)
	go func() { second <- v.Unlock(pw1, sk) }()
	<-started

	close(release) // both continue; whichever finishes first wins the race

	errs := []error{<-first, <-second}
	ok, refused := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrLocked), errors.Is(err, ErrAlreadyUnlocked):
			refused++
		default:
			t.Fatalf("unexpected: %v", err)
		}
	}
	// The first one was started before the Lock: it can never succeed.
	if errs[0] == nil {
		t.Fatal("Unlock started before Lock succeeded")
	}
	if ok != 1 || refused != 1 || v.IsLocked() {
		t.Fatalf("ok=%d refused=%d locked=%v", ok, refused, v.IsLocked())
	}
}

// Header change during VerifyPassword → discarded with ErrConcurrentChange.
func TestApplyHeaderDuringVerifyPassword(t *testing.T) {
	v, _ := mustCreate(t)
	nh, err := v.ChangePassword(pw2) // computed before pausing
	if err != nil {
		t.Fatal(err)
	}
	started, release := pauseKDF(t)
	result := make(chan error, 1)
	go func() { result <- v.VerifyPassword(pw1) }()
	<-started
	if err := v.ApplyHeader(nh); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrConcurrentChange) {
		t.Fatalf("got %v", err)
	}
	if v.IsLocked() {
		t.Fatal("vault must stay unlocked")
	}
}

// Many goroutines hammering every call at once (run with -race).
func TestConcurrentEverything(t *testing.T) {
	v, sk := mustCreate(t)
	var wg sync.WaitGroup
	wg.Go(func() { _ = v.Unlock(pw1, sk) })
	wg.Go(func() { _ = v.VerifyPassword(pw1) })
	wg.Go(func() { _, _ = v.ChangePassword(pw2) })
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

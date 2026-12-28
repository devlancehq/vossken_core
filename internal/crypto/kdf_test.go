package crypto

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
)

func validKDF() KDFParams {
	return KDFParams{
		Alg:       KDFAlgArgon2id,
		Time:      MinKDFTime,
		MemoryKiB: MinKDFMemoryKiB,
		Threads:   MinKDFThreads,
		Salt:      make([]byte, MinKDFSaltSize),
	}
}

func TestKDFParamsValidate(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*KDFParams)
		ok   bool
	}{
		{"all minimums", func(p *KDFParams) {}, true},
		{"defaults", func(p *KDFParams) { *p = NewKDFParams() }, true},
		{"all maximums", func(p *KDFParams) {
			p.Time, p.MemoryKiB, p.Threads = MaxKDFTime, MaxKDFMemoryKiB, MaxKDFThreads
		}, true},
		{"long salt", func(p *KDFParams) { p.Salt = make([]byte, 64) }, true},

		{"alg empty", func(p *KDFParams) { p.Alg = "" }, false},
		{"alg argon2i", func(p *KDFParams) { p.Alg = "argon2i" }, false},
		{"alg upper case", func(p *KDFParams) { p.Alg = "Argon2id" }, false},
		{"time 0", func(p *KDFParams) { p.Time = 0 }, false},
		{"time below min", func(p *KDFParams) { p.Time = MinKDFTime - 1 }, false},
		{"time above max", func(p *KDFParams) { p.Time = MaxKDFTime + 1 }, false},
		{"memory below min", func(p *KDFParams) { p.MemoryKiB = MinKDFMemoryKiB - 1 }, false},
		{"memory above max", func(p *KDFParams) { p.MemoryKiB = MaxKDFMemoryKiB + 1 }, false},
		{"memory max uint32", func(p *KDFParams) { p.MemoryKiB = ^uint32(0) }, false},
		{"threads 0", func(p *KDFParams) { p.Threads = 0 }, false},
		{"threads above max", func(p *KDFParams) { p.Threads = MaxKDFThreads + 1 }, false},
		{"threads 255", func(p *KDFParams) { p.Threads = 255 }, false},
		{"salt nil", func(p *KDFParams) { p.Salt = nil }, false},
		{"salt 15 bytes", func(p *KDFParams) { p.Salt = make([]byte, 15) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := validKDF()
			tt.mod(&p)
			err := p.Validate()
			if tt.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tt.ok {
				if !errors.Is(err, ErrInvalidArgument) {
					t.Fatalf("want ErrInvalidArgument, got %v", err)
				}
				// DerivePasswordKey must refuse the same params without running.
				if _, err := DerivePasswordKey([]byte("pw"), p); !errors.Is(err, ErrInvalidArgument) {
					t.Fatalf("DerivePasswordKey: want ErrInvalidArgument, got %v", err)
				}
			}
		})
	}
}

func TestNewKDFParams(t *testing.T) {
	a, b := NewKDFParams(), NewKDFParams()
	if a.Alg != "argon2id" || a.Time != 3 || a.MemoryKiB != 64*1024 || a.Threads != 4 || len(a.Salt) != 16 {
		t.Fatalf("unexpected defaults: %+v", a)
	}
	if bytes.Equal(a.Salt, b.Salt) {
		t.Fatal("salts must be random per vault")
	}
}

// Reference vectors from phc-winner-argon2 src/test.c (Argon2id, v=0x13, no
// secret, no associated data, 32-byte output). m is given there as log2(KiB).
// They use parameters below our minimums, so they go through argon2idRaw: they
// check the parameter mapping (KiB, lanes) and the dependency, not the limits.
func TestArgon2idReferenceVectors(t *testing.T) {
	tests := []struct {
		t, mLog2 uint32
		p        uint8
		pwd      string
		salt     string
		want     string
		slow     bool
	}{
		{2, 16, 1, "password", "somesalt", "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7", false},
		{2, 18, 1, "password", "somesalt", "78fe1ec91fb3aa5657d72e710854e4c3d9b9198c742f9616c2f085bed95b2e8c", true},
		{2, 8, 1, "password", "somesalt", "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe", false},
		{2, 8, 2, "password", "somesalt", "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037", false},
		{1, 16, 1, "password", "somesalt", "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98", false},
		{4, 16, 1, "password", "somesalt", "9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c", false},
		{2, 16, 1, "differentpassword", "somesalt", "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde", false},
		{2, 16, 1, "password", "diffsalt", "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c", false},
	}
	for _, tt := range tests {
		if tt.slow && testing.Short() {
			continue
		}
		got := argon2idRaw([]byte(tt.pwd), []byte(tt.salt), tt.t, 1<<tt.mLog2, tt.p)
		if !bytes.Equal(got, unhex(t, tt.want)) {
			t.Errorf("t=%d m=2^%d p=%d %s/%s: got %x", tt.t, tt.mLog2, tt.p, tt.pwd, tt.salt, got)
		}
	}
}

func TestDerivePasswordKeyReleasesMemory(t *testing.T) {
	p := NewKDFParams()
	for range 2 {
		if _, err := DerivePasswordKey([]byte("pw"), p); err != nil {
			t.Fatal(err)
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		held := m.HeapSys - m.HeapReleased
		if limit := uint64(p.MemoryKiB) * 1024 / 2; held > limit {
			t.Fatalf("heap still holds %d MiB after the run", held>>20)
		}
	}
}

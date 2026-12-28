//go:build vossken_selftest

package main

// Test-only exports, built only with -tags vossken_selftest. Release builds never contain them.

/*
#include <stdint.h>
#include <stdlib.h>

void vossken_wipe(char *p); // wipe.c
*/
import "C"

import (
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// vossken_selftest_panic panics, to check that it comes back as INTERNAL without the panic value.
//
//export vossken_selftest_panic
func vossken_selftest_panic() *C.char {
	return callExport(func(*inputs) fn {
		return func() (any, error) { panic("boom: SECRET-IN-PANIC-VALUE") }
	})
}

// vossken_selftest_wipe runs the wipe of vossken_free_string without freeing.
//
//export vossken_selftest_wipe
func vossken_selftest_wipe(p *C.char) { C.vossken_wipe(p) }

// vossken_selftest_put_plaintext writes a new record with the given plaintext,
// for content the API can't create (such as a passkey field) → {"id"}.
//
//export vossken_selftest_put_plaintext
func vossken_selftest_put_plaintext(h C.int64_t, pt *C.uint8_t, ptLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		b := in.bytes(pt, ptLen)
		return func() (any, error) {
			return unlocked(int64(h), func(s *store.Store) (any, error) {
				sr, err := s.Vault().SelftestSealNew(s.DeviceID(), b)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": sr.Meta.ID}, s.Put(sr)
			})
		}
	})
}

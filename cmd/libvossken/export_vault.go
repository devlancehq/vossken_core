package main

// Exports: vault lifecycle, password and biometric unlock.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

//export vossken_version
func vossken_version() *C.char { return callExport(func(*inputs) fn { return apiVersion }) }

//export vossken_create
func vossken_create(path *C.char, pw *C.uint8_t, pwLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		p, w := in.str(path), in.bytes(pw, pwLen)
		return func() (any, error) { return apiCreate(p, w) }
	})
}

//export vossken_open
func vossken_open(path *C.char) *C.char {
	return callExport(func(in *inputs) fn { p := in.str(path); return func() (any, error) { return apiOpen(p) } })
}

//export vossken_status
func vossken_status(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiStatus(int64(h)) } })
}

//export vossken_unlock
func vossken_unlock(h C.int64_t, pw *C.uint8_t, pwLen C.size_t, sk *C.uint8_t, skLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		w, k := in.bytes(pw, pwLen), in.bytes(sk, skLen)
		return func() (any, error) { return apiUnlock(int64(h), w, k) }
	})
}

//export vossken_lock
func vossken_lock(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiLock(int64(h)) } })
}

//export vossken_close
func vossken_close(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiClose(int64(h)) } })
}

//export vossken_damaged
func vossken_damaged(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiDamaged(int64(h)) } })
}

//export vossken_verify_password
func vossken_verify_password(h C.int64_t, pw *C.uint8_t, pwLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		w := in.bytes(pw, pwLen)
		return func() (any, error) { return apiVerifyPassword(int64(h), w) }
	})
}

// vossken_biometric_key checks the master password and writes the 32-byte master
// key into out (outLen must be 32). out is zeroed first, and stays zero on error.
//
//export vossken_biometric_key
func vossken_biometric_key(h C.int64_t, pw *C.uint8_t, pwLen C.size_t, out *C.uint8_t, outLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		w := in.bytes(pw, pwLen)
		if out == nil || outLen != C.size_t(crypto.KeySize) {
			in.bad = true
			return nil
		}
		dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(outLen))
		clear(dst)
		return func() (any, error) {
			key, err := apiBiometricKey(int64(h), w)
			defer crypto.Wipe(key)
			if err != nil {
				return nil, err
			}
			if len(key) != len(dst) {
				return nil, errBadInput
			}
			copy(dst, key)
			return nil, nil
		}
	})
}

// vossken_unlock_with_master_key unlocks with the master key from the
// hardware-protected copy and the stored Secret Key.
//
//export vossken_unlock_with_master_key
func vossken_unlock_with_master_key(h C.int64_t, mk *C.uint8_t, mkLen C.size_t, sk *C.uint8_t, skLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		m, k := in.bytes(mk, mkLen), in.bytes(sk, skLen)
		return func() (any, error) { return apiUnlockWithMasterKey(int64(h), m, k) }
	})
}

//export vossken_change_password
func vossken_change_password(h C.int64_t, pw *C.uint8_t, pwLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		w := in.bytes(pw, pwLen)
		return func() (any, error) { return apiChangePassword(int64(h), w) }
	})
}

package main

// Exports: autofill and passkeys for the platform credential providers (see credentials.go).

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

//export vossken_cred_candidates
func vossken_cred_candidates(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiCredCandidates(int64(h), r) }
	})
}

//export vossken_cred_identities
func vossken_cred_identities(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiCredIdentities(int64(h)) } })
}

//export vossken_cred_fill
func vossken_cred_fill(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiCredFill(int64(h), r) }
	})
}

//export vossken_cred_save_matches
func vossken_cred_save_matches(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiCredSaveMatches(int64(h), r) }
	})
}

//export vossken_cred_save
func vossken_cred_save(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiCredSave(int64(h), r) }
	})
}

//export vossken_passkey_create
func vossken_passkey_create(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiPasskeyCreate(int64(h), r) }
	})
}

//export vossken_passkey_list
func vossken_passkey_list(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiPasskeyList(int64(h), r) }
	})
}

//export vossken_passkey_get
func vossken_passkey_get(h C.int64_t, req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiPasskeyGet(int64(h), r) }
	})
}

//export vossken_assetlinks_check
func vossken_assetlinks_check(req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiAssetLinksCheck(r) }
	})
}

//export vossken_bio_rules
func vossken_bio_rules(req *C.uint8_t, reqLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		r := in.bytes(req, reqLen)
		return func() (any, error) { return apiBioRules(r) }
	})
}

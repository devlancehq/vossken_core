// Command libvossken is the C API of Vossken core for the apps. Build with:
//
//	go build -buildmode=c-shared -tags sqlite_omit_load_extension -o libvossken.so ./cmd/libvossken
//
// Rules (details in docs/c-api.md):
//   - Every function except vossken_free_string returns a malloc'd JSON string;
//     free it with vossken_free_string, which zeroes it first.
//   - Secrets come in as (ptr, len) buffers. They are copied, and the copy is
//     wiped after the call. The caller wipes its own buffer.
//   - Open vaults are integer handles, never reused. Calls are thread-safe.
//   - Error messages are fixed texts; a panic becomes INTERNAL.
//   - No pointers are kept across the boundary after a call returns.
package main

/*
#include <stdint.h>
#include <stdlib.h>

void vossken_wipe(char *p); // wipe.c
*/
import "C"

import "unsafe"

func main() {} // required by -buildmode=c-shared / c-archive

// maxInputBytes caps secret and JSON inputs.
const maxInputBytes = 16 << 20

// inBytes copies a (ptr, len) input. The caller wipes the result. NULL with len 0 is empty.
func inBytes(p *C.uint8_t, n C.size_t) ([]byte, bool) {
	if n == 0 {
		return []byte{}, true
	}
	if p == nil || uint64(n) > maxInputBytes {
		return nil, false
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n)), true
}

// inString reads a non-secret C string. NULL returns false.
func inString(p *C.char) (string, bool) {
	if p == nil {
		return "", false
	}
	return C.GoString(p), true
}

// optString maps NULL to nil (for example folderId = top level).
func optString(p *C.char) *string {
	if p == nil {
		return nil
	}
	s := C.GoString(p)
	return &s
}

// toC copies JSON into a new malloc'd C string and wipes the Go copy.
func toC(b []byte) *C.char {
	p := C.malloc(C.size_t(len(b) + 1))
	buf := unsafe.Slice((*byte)(p), len(b)+1)
	copy(buf, b)
	buf[len(b)] = 0
	clear(b)
	return (*C.char)(p)
}

// vossken_free_string zeroes the string, then frees it. NULL is fine.
//
//export vossken_free_string
func vossken_free_string(p *C.char) {
	if p == nil {
		return
	}
	C.vossken_wipe(p)
	C.free(unsafe.Pointer(p))
}

// Exports are thin wrappers around the api*.go functions, which tests call
// directly. Each export copies its inputs first; a NULL or oversized input is
// INVALID_ARGUMENT. The copies are wiped at the end.

type inputs struct {
	owned [][]byte
	bad   bool
}

func (in *inputs) bytes(p *C.uint8_t, n C.size_t) []byte {
	b, ok := inBytes(p, n)
	if !ok {
		in.bad = true
		return nil
	}
	in.owned = append(in.owned, b)
	return b
}

func (in *inputs) str(p *C.char) string {
	s, ok := inString(p)
	if !ok {
		in.bad = true
	}
	return s
}

// callExport reads the inputs, runs the call, and wraps the result in the
// envelope. It turns panics into INTERNAL and wipes every input copy.
func callExport(build func(in *inputs) func() (any, error)) *C.char {
	in := &inputs{}
	defer func() {
		for _, b := range in.owned {
			clear(b)
		}
	}()
	return toC(call(func() (any, error) {
		do := build(in)
		if in.bad {
			return nil, errBadInput
		}
		return do()
	}))
}

type fn = func() (any, error)

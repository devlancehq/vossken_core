package main

// Exports: conflict copies.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

//export vossken_list_conflicts
func vossken_list_conflicts(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiListConflicts(int64(h)) } })
}

//export vossken_get_conflict
func vossken_get_conflict(h C.int64_t, copyID *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		c := in.str(copyID)
		return func() (any, error) { return apiGetConflict(int64(h), c) }
	})
}

// keep is "current", "other" or "both".
//
//export vossken_resolve_conflict
func vossken_resolve_conflict(h C.int64_t, copyID, copyRev, itemRev, keep *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		c, cr, ir, k := in.str(copyID), in.str(copyRev), in.str(itemRev), in.str(keep)
		return func() (any, error) { return apiResolveConflict(int64(h), c, cr, ir, k) }
	})
}

package main

// Exports: items, folders, lists, search, multi-select and the password generator.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

//export vossken_generate_password
func vossken_generate_password(opts *C.uint8_t, optsLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		o := in.bytes(opts, optsLen)
		return func() (any, error) { return apiGeneratePassword(o) }
	})
}

//export vossken_add_item
func vossken_add_item(h C.int64_t, item *C.uint8_t, itemLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		j := in.bytes(item, itemLen)
		return func() (any, error) { return apiAddItem(int64(h), j) }
	})
}

//export vossken_get_item
func vossken_get_item(h C.int64_t, id *C.char) *C.char {
	return callExport(func(in *inputs) fn { i := in.str(id); return func() (any, error) { return apiGetItem(int64(h), i) } })
}

//export vossken_update_item
func vossken_update_item(h C.int64_t, id, rev *C.char, item *C.uint8_t, itemLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		i, r, j := in.str(id), in.str(rev), in.bytes(item, itemLen)
		return func() (any, error) { return apiUpdateItem(int64(h), i, r, j) }
	})
}

//export vossken_delete_item
func vossken_delete_item(h C.int64_t, id, rev *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, r := in.str(id), in.str(rev)
		return func() (any, error) { return apiDeleteItem(int64(h), i, r) }
	})
}

// vossken_duplicate_item copies an item inside the core. The name isn't secret.
//
//export vossken_duplicate_item
func vossken_duplicate_item(h C.int64_t, id, name *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, n := in.str(id), in.str(name)
		return func() (any, error) { return apiDuplicateItem(int64(h), i, n) }
	})
}

//export vossken_reveal
func vossken_reveal(h C.int64_t, itemID, fieldID, part *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, f, p := in.str(itemID), in.str(fieldID), in.str(part)
		return func() (any, error) { return apiPart(int64(h), i, f, p, false) }
	})
}

//export vossken_copy
func vossken_copy(h C.int64_t, itemID, fieldID, part *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, f, p := in.str(itemID), in.str(fieldID), in.str(part)
		return func() (any, error) { return apiPart(int64(h), i, f, p, true) }
	})
}

//export vossken_totp_code
func vossken_totp_code(h C.int64_t, itemID, fieldID *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, f := in.str(itemID), in.str(fieldID)
		return func() (any, error) { return apiTOTPCode(int64(h), i, f) }
	})
}

//export vossken_totp_preview
func vossken_totp_preview(value *C.uint8_t, valueLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		v := in.bytes(value, valueLen)
		return func() (any, error) { return apiTOTPPreview(v) }
	})
}

//export vossken_list_tree
func vossken_list_tree(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiListTree(int64(h)) } })
}

//export vossken_list_items
func vossken_list_items(h C.int64_t, folderID *C.char) *C.char {
	return callExport(func(*inputs) fn {
		f := optString(folderID)
		return func() (any, error) { return apiListItems(int64(h), f) }
	})
}

//export vossken_search
func vossken_search(h C.int64_t, query *C.uint8_t, queryLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		q := in.bytes(query, queryLen)
		return func() (any, error) { return apiSearch(int64(h), q) }
	})
}

//export vossken_add_folder
func vossken_add_folder(h C.int64_t, name *C.char, parentID *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		n, p := in.str(name), optString(parentID)
		return func() (any, error) { return apiAddFolder(int64(h), n, p) }
	})
}

//export vossken_rename_folder
func vossken_rename_folder(h C.int64_t, id, rev, name *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, r, n := in.str(id), in.str(rev), in.str(name)
		return func() (any, error) { return apiRenameFolder(int64(h), i, r, n) }
	})
}

//export vossken_move
func vossken_move(h C.int64_t, id, rev, newParentID *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, r, p := in.str(id), in.str(rev), optString(newParentID)
		return func() (any, error) { return apiMove(int64(h), i, r, p) }
	})
}

//export vossken_folder_stats
func vossken_folder_stats(h C.int64_t, id *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i := in.str(id)
		return func() (any, error) { return apiFolderStats(int64(h), i) }
	})
}

//export vossken_delete_folder
func vossken_delete_folder(h C.int64_t, id *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i := in.str(id)
		return func() (any, error) { return apiDeleteFolder(int64(h), i) }
	})
}

// Multi-select: ids is a JSON array of record IDs. Only counts and folder names come back.

//export vossken_move_records
func vossken_move_records(h C.int64_t, ids, targetFolderID *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i, t := in.str(ids), optString(targetFolderID)
		return func() (any, error) { return apiMoveRecords(int64(h), i, t) }
	})
}

//export vossken_delete_preview
func vossken_delete_preview(h C.int64_t, ids *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i := in.str(ids)
		return func() (any, error) { return apiDeletePreview(int64(h), i) }
	})
}

//export vossken_delete_records
func vossken_delete_records(h C.int64_t, ids *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		i := in.str(ids)
		return func() (any, error) { return apiDeleteRecords(int64(h), i) }
	})
}

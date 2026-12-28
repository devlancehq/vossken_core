package main

// Exports: backups and import from other password managers. File passwords are
// secret (ptr, len) inputs.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

//export vossken_export
func vossken_export(h C.int64_t, backupPath *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		p := in.str(backupPath)
		return func() (any, error) { return apiExport(int64(h), p) }
	})
}

//export vossken_restore
func vossken_restore(vaultPath, backupPath *C.char, pw *C.uint8_t, pwLen C.size_t, sk *C.uint8_t, skLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		v, b, w, k := in.str(vaultPath), in.str(backupPath), in.bytes(pw, pwLen), in.bytes(sk, skLen)
		return func() (any, error) { return apiRestore(v, b, w, k) }
	})
}

//export vossken_import
func vossken_import(h C.int64_t, backupPath *C.char, pw *C.uint8_t, pwLen C.size_t, sk *C.uint8_t, skLen C.size_t, mode *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		b, w, k, m := in.str(backupPath), in.bytes(pw, pwLen), in.bytes(sk, skLen), in.str(mode)
		return func() (any, error) { return apiImport(int64(h), b, w, k, m) }
	})
}

//export vossken_backup_info
func vossken_backup_info(h C.int64_t, backupPath *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		b := in.str(backupPath)
		return func() (any, error) { return apiBackupInfo(int64(h), b) }
	})
}

//export vossken_import_restore_deleted
func vossken_import_restore_deleted(h C.int64_t, action *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		a := in.str(action)
		return func() (any, error) { return apiImportRestoreDeleted(int64(h), a) }
	})
}

//export vossken_import_progress
func vossken_import_progress(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn {
		return func() (any, error) { return apiImportProgress(int64(h)) }
	})
}

// Import from other password managers (see import_foreign.go).

//export vossken_import_foreign_preview
func vossken_import_foreign_preview(h C.int64_t, source, format *C.char, opts *C.uint8_t, optsLen C.size_t,
	filePw *C.uint8_t, filePwLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		s, f, o, w := in.str(source), in.str(format), in.bytes(opts, optsLen), in.bytes(filePw, filePwLen)
		return func() (any, error) { return apiImportForeignPreview(int64(h), s, f, o, w) }
	})
}

//export vossken_import_foreign_commit
func vossken_import_foreign_commit(h C.int64_t, source, format *C.char, opts *C.uint8_t, optsLen C.size_t,
	fileSha256 *C.char, filePw *C.uint8_t, filePwLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		s, f, o, sum, w := in.str(source), in.str(format), in.bytes(opts, optsLen), in.str(fileSha256),
			in.bytes(filePw, filePwLen)
		return func() (any, error) { return apiImportForeignCommit(int64(h), s, f, o, sum, w) }
	})
}

//export vossken_import_received_preview
func vossken_import_received_preview(h C.int64_t, data *C.uint8_t, dataLen C.size_t,
	opts *C.uint8_t, optsLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		d, o := in.bytes(data, dataLen), in.bytes(opts, optsLen)
		return func() (any, error) { return apiImportReceivedPreview(int64(h), d, o) }
	})
}

//export vossken_import_received_commit
func vossken_import_received_commit(h C.int64_t, data *C.uint8_t, dataLen C.size_t,
	opts *C.uint8_t, optsLen C.size_t, dataSha256 *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		d, o, sum := in.bytes(data, dataLen), in.bytes(opts, optsLen), in.str(dataSha256)
		return func() (any, error) { return apiImportReceivedCommit(int64(h), d, o, sum) }
	})
}

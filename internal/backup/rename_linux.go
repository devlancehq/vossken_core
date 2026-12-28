//go:build linux

package backup

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// renameNoReplace uses renameat2(RENAME_NOREPLACE) (also on Android). If the
// kernel, file system or sandbox refuses it, it returns errNoReplaceUnsupported.
// Not called on Android below API 30 (see renameat2Allowed).
func renameNoReplace(oldpath, newpath string) error {
	if !renameat2Allowed() {
		return errNoReplaceUnsupported
	}
	err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return &os.LinkError{Op: "renameat2", Old: oldpath, New: newpath, Err: os.ErrExist}
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL), errors.Is(err, unix.EOPNOTSUPP),
		errors.Is(err, unix.EPERM):
		return errNoReplaceUnsupported
	}
	return &os.LinkError{Op: "renameat2", Old: oldpath, New: newpath, Err: err}
}

//go:build darwin

package backup

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// renameNoReplace uses renamex_np(RENAME_EXCL) (also on iOS). If the file system
// doesn't support it, it returns errNoReplaceUnsupported.
func renameNoReplace(oldpath, newpath string) error {
	err := unix.RenamexNp(oldpath, newpath, unix.RENAME_EXCL)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return &os.LinkError{Op: "renamex_np", Old: oldpath, New: newpath, Err: os.ErrExist}
	case errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EINVAL):
		return errNoReplaceUnsupported
	}
	return &os.LinkError{Op: "renamex_np", Old: oldpath, New: newpath, Err: err}
}

// usePlaceholder is true only on Android below API 30.
func usePlaceholder() bool { return false }

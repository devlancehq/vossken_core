package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

// errNoReplaceUnsupported: no atomic rename that refuses an existing target here.
var errNoReplaceUnsupported = errors.New("rename without replace not supported")

// fsOps are the ways writeNew can move the finished temp file into place.
// renameNoReplace and link must fail with os.ErrExist if path exists. A variable
// only so tests can inject failures.
type fsOps struct {
	renameNoReplace func(oldpath, newpath string) error // errNoReplaceUnsupported if unavailable
	link            func(oldpath, newpath string) error
	usePlaceholder  func() bool                         // true only on Android below API 30
	rename          func(oldpath, newpath string) error // plain rename(2); only over our own placeholder
}

var ops = fsOps{renameNoReplace: renameNoReplace, link: os.Link, usePlaceholder: usePlaceholder, rename: os.Rename}

// writeNew writes data to a new file at path atomically, never replacing an
// existing file:
//  1. write a temp file in the same directory (0600) and fsync it;
//  2. rename it into place without replacing (renameat2 / renamex_np);
//  3. if that isn't supported: hard link it into place, then remove the temp name;
//  4. if neither works: IO_ERROR (a plain rename could replace a file);
//  5. fsync the directory (best effort).
//
// The temp file is removed on every error. An existing path gives ErrExists.
// On Android below API 30, steps 2–3 use placeholderRename instead, because
// link() is denied and renameat2 may be blocked.
func writeNew(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vossken-backup-*.tmp") // O_CREATE|O_EXCL, 0600
	if err != nil {
		return ioErr(err)
	}
	tmpName := tmp.Name()
	placed := false // true once the temp file became path: nothing to remove
	defer func() {
		if !placed {
			_ = os.Remove(tmpName) // on every error path, and the temp name after a link
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close() // already failing
		return ioErr(err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // already failing
		return ioErr(err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // already failing
		return ioErr(err)
	}
	if err := tmp.Close(); err != nil {
		return ioErr(err)
	}

	if ops.usePlaceholder() {
		if err := placeholderRename(tmpName, path); err != nil {
			return err
		}
		placed = true
		syncDir(dir)
		return nil
	}

	switch err := ops.renameNoReplace(tmpName, path); {
	case err == nil:
		placed = true
	case errors.Is(err, os.ErrExist):
		return ErrExists
	case errors.Is(err, errNoReplaceUnsupported):
		if err := ops.link(tmpName, path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return ErrExists
			}
			return ioErr(err) // e.g. link() denied by SELinux on Android
		}
	default:
		return ioErr(err)
	}

	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // best effort, see writeNew
		_ = d.Close()
	}
}

// placeholderRename (Android below API 30 only) creates path empty with O_EXCL,
// then renames the temp file over it, so a file that existed before is never
// replaced.
//
// Remaining race: between creating the placeholder and the rename, a process
// running as the app's own user could swap the placeholder. The directory is
// app-private, so no other app can.
//
// On failure the placeholder is removed only if it is still our empty file.
func placeholderRename(tmpName, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ioErr(err) // including "exists": never replace a file that was already there
	}
	ph, statErr := f.Stat()
	_ = f.Close() // empty, nothing written
	if statErr != nil {
		removeIfPlaceholder(path, nil)
		return ioErr(statErr)
	}
	if err := ops.rename(tmpName, path); err != nil {
		removeIfPlaceholder(path, ph)
		return ioErr(err)
	}
	return nil
}

// removeIfPlaceholder removes path only if it is still the empty file ph (nil: leave it).
func removeIfPlaceholder(path string, ph os.FileInfo) {
	if ph == nil {
		return
	}
	if cur, err := os.Lstat(path); err == nil && os.SameFile(ph, cur) && cur.Size() == 0 {
		_ = os.Remove(path)
	}
}

// minAndroidSDKForRenameat2: renameat2 is allowed for apps from API 30.
const minAndroidSDKForRenameat2 = 30

// sdkAtLeast parses the SDK version strictly; anything unexpected counts as too old.
func sdkAtLeast(prop string, min int) bool {
	if prop == "" || len(prop) > 4 {
		return false
	}
	for _, c := range prop {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(prop)
	return err == nil && n >= min
}

//go:build !linux && !darwin

package backup

// renameNoReplace is not available here; writeNew falls back to a hard link.
func renameNoReplace(oldpath, newpath string) error { return errNoReplaceUnsupported }

// usePlaceholder is true only on Android below API 30.
func usePlaceholder() bool { return false }

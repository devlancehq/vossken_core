//go:build linux && !android

package backup

// renameat2Allowed: plain Linux never kills the process for it (an old kernel returns ENOSYS).
func renameat2Allowed() bool { return true }

// usePlaceholder is true only on Android below API 30.
func usePlaceholder() bool { return false }

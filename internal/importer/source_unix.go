//go:build unix

package importer

import (
	"os"
	"syscall"
)

// dupFD duplicates the caller's descriptor so the core can close its own copy.
func dupFD(fd int) (*os.File, error) {
	nfd, err := fcntlDupCloexec(fd)
	if err != nil {
		return nil, ErrUnread
	}
	return os.NewFile(uintptr(nfd), "import"), nil
}

func fcntlDupCloexec(fd int) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, 0)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

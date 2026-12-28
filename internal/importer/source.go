package importer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

// Source is where the export file is read, in place (never copied into app storage):
//   - "/abs/path": Apple, the path from the document picker.
//   - "fd:<n>": Android, a file descriptor from the system picker.
//
// The caller owns the descriptor and closes it. The core reads a dup of it with
// pread from offset 0, so the caller's offset doesn't move and the same
// descriptor can be used for preview and commit. It must be a regular file.
type Source struct {
	path string
	fd   int
	isFD bool
	data []byte
}

// ParseSource parses the source string. Paths must be absolute; fd must be a
// non-negative number.
func ParseSource(s string) (Source, error) {
	if n, ok := strings.CutPrefix(s, "fd:"); ok {
		fd, err := strconv.Atoi(n)
		if err != nil || fd < 0 || strconv.Itoa(fd) != n {
			return Source{}, ErrBadOptions
		}
		return Source{fd: fd, isFD: true}, nil
	}
	if !strings.HasPrefix(s, "/") || strings.ContainsRune(s, 0) {
		return Source{}, ErrBadOptions
	}
	return Source{path: s}, nil
}

// DataSource is data already in memory. The caller wipes it.
func DataSource(b []byte) Source { return Source{data: b} }

// PathSource is a Source for a path.
func PathSource(p string) Source { return Source{path: p} }

// readAll reads the whole file (at most maxFileBytes) and its SHA-256. The caller
// wipes the bytes.
func (s Source) readAll() ([]byte, [32]byte, error) {
	if s.data != nil {
		if int64(len(s.data)) > maxFileBytes {
			return nil, [32]byte{}, ErrFileTooLarge
		}
		return bytes.Clone(s.data), sha256.Sum256(s.data), nil
	}
	f, err := s.open()
	if err != nil {
		return nil, [32]byte{}, err
	}
	defer func() { _ = f.Close() }() // our own file or dup; read-only
	st, err := f.Stat()
	if err != nil {
		return nil, [32]byte{}, ErrUnread
	}
	if !st.Mode().IsRegular() {
		return nil, [32]byte{}, ErrNotRegular
	}
	if st.Size() > maxFileBytes {
		return nil, [32]byte{}, ErrFileTooLarge
	}
	// Read one byte more than the size to catch a file that grew after Stat.
	buf := make([]byte, st.Size()+1)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		clear(buf)
		return nil, [32]byte{}, ErrUnread
	}
	if int64(n) > maxFileBytes {
		clear(buf)
		return nil, [32]byte{}, ErrFileTooLarge
	}
	if int64(n) > st.Size() { // it grew while we read it
		clear(buf)
		return nil, [32]byte{}, ErrChanged
	}
	data := buf[:n]
	return data, sha256.Sum256(data), nil
}

func (s Source) open() (*os.File, error) {
	if s.isFD {
		return dupFD(s.fd)
	}
	f, err := os.Open(s.path) // the path the user picked
	if err != nil {
		return nil, ErrUnread
	}
	return f, nil
}

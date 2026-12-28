package credentials

import (
	"errors"
	"os"
	"path/filepath"
)

// writeAtomic writes a device-only file (0600) through a temp file and rename,
// so a crash never leaves half a file.
func writeAtomic(path string, b []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vossken-cred-*") // 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if _, err = tmp.Write(b); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// readSmall reads a device-only file, refusing anything over max bytes.
func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the app's own file next to settings.json
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || fi.Size() > max {
		return nil, errors.New("credentials: file too large")
	}
	b := make([]byte, fi.Size())
	_, err = f.ReadAt(b, 0)
	if err != nil && fi.Size() > 0 {
		return nil, err
	}
	return b, nil
}

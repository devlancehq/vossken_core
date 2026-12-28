//go:build !unix

package importer

import "os"

// dupFD: file descriptors are only passed on Android.
func dupFD(int) (*os.File, error) { return nil, ErrUnread }

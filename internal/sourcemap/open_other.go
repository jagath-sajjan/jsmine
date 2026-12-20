//go:build !unix

package sourcemap

import (
	"errors"
	"os"
)

func openWriteNoFollow(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("refusing to write through symlink")
		}
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
}

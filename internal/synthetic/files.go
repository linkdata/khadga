package synthetic

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/linkdata/khadga/internal/localfile"
)

func openDir(parent *os.File, name string, create bool) (*os.File, error) {
	if create {
		if err := syscall.Mkdirat(int(parent.Fd()), name, 0700); err != nil {
			return nil, err
		}
		if err := parent.Sync(); err != nil {
			return nil, err
		}
	}
	return localfile.OpenAt(parent, name, syscall.O_DIRECTORY)
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// The initial inventory is empty. The only permitted addition is the one
// declared export. Distinguish an empty inventory from a missing directory.
func inventory(base *os.File) (string, error) {
	dir, err := localfile.OpenAt(base, "exports", syscall.O_DIRECTORY)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(2)
	if err == io.EOF && len(names) == 0 {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(names) != 1 || names[0] != outputName {
		return "", errors.New("unexpected file in exports")
	}
	data, err := localfile.Read(dir, outputName, int64(len(expected)))
	if err != nil {
		return "", err
	}
	return digest(data), nil
}

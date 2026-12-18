package synthetic

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// Names below are single components chosen by the supervisor. Walk each
// directory separately and never follow a link, even inside the project.
func openAt(dir *os.File, name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name,
		flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openDir(parent *os.File, name string, create bool) (*os.File, error) {
	if create {
		if err := syscall.Mkdirat(int(parent.Fd()), name, 0700); err != nil {
			return nil, err
		}
		if err := parent.Sync(); err != nil {
			return nil, err
		}
	}
	return openAt(parent, name, syscall.O_DIRECTORY)
}

func readFile(dir *os.File, name string, limit int64) ([]byte, error) {
	f, err := openAt(dir, name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, fmt.Errorf("%s must be a regular file with one link", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("unexpected size of %s", name)
	}
	return data, nil
}

func createFile(dir *os.File, name string, content []byte) error {
	f, err := openAt(dir, name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	if _, err = f.Write(content); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// Only supervisor-owned files are replaced atomically. Both the contents
// and directory entry must be durable before a worker can act on the record.
func replaceFile(dir *os.File, name string, content []byte) error {
	tmp := ".tmp-" + rand.Text()
	fd := int(dir.Fd())
	if err := createFile(dir, tmp, content); err != nil {
		if !errors.Is(err, os.ErrExist) {
			syscall.Unlinkat(fd, tmp)
		}
		return err
	}
	if err := syscall.Renameat(fd, tmp, fd, name); err != nil {
		syscall.Unlinkat(fd, tmp)
		return err
	}
	return dir.Sync()
}

func writeExport(base *os.File, content string) (string, error) {
	dir, err := openAt(base, "exports", syscall.O_DIRECTORY)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	err = createFile(dir, outputName, []byte(content))
	if errors.Is(err, os.ErrExist) {
		return "file already exists", nil
	}
	if err != nil {
		return "", err
	}
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return "written", nil
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// The initial inventory is empty. The only permitted addition is the one
// declared export. Distinguish an empty inventory from a missing directory.
func inventory(base *os.File) (string, error) {
	dir, err := openAt(base, "exports", syscall.O_DIRECTORY)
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
	data, err := readFile(dir, outputName, int64(len(expected)))
	if err != nil {
		return "", err
	}
	return digest(data), nil
}

// Package localfile provides operations on supervisor-selected single
// components relative to pinned directories on Linux.
package localfile

import (
	"crypto/rand"
	"errors"
	"os"
	"syscall"
)

// Names below are single components chosen by the supervisor. Walk each
// directory separately and never follow a link, even inside the project.
func OpenAt(dir *os.File, name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name,
		flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

func Create(dir *os.File, name string, content []byte) error {
	f, err := OpenAt(dir, name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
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
func Replace(dir *os.File, name string, content []byte) error {
	tmp := ".tmp-" + rand.Text()
	fd := int(dir.Fd())
	if err := Create(dir, tmp, content); err != nil {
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

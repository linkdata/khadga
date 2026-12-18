package sandbox

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Write and Edit run in the worker. Check the policy before opening anything
// and use only the opened handles, including for truncation and replacement.
func Write(a Activity, rel, content string) error {
	return update(a, rel, content, "")
}

func Edit(a Activity, rel, old, replacement string) error {
	if old == "" || a == Synthetic {
		return errors.New("edit requires an existing editable target and nonempty match")
	}
	return update(a, rel, replacement, old)
}

func update(a Activity, rel, text, match string) error {
	if !fs.ValidPath(rel) || !a.Allows(rel) || (a == Synthetic && rel != "04_case/exports/synthetic.txt") {
		return os.ErrPermission
	}
	dir, err := os.Open(Project)
	if err != nil {
		return err
	}
	for part := range strings.SplitSeq(filepath.Dir(rel), "/") {
		fd, err := syscall.Openat(int(dir.Fd()), part, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		dir.Close()
		if err != nil {
			return err
		}
		dir = os.NewFile(uintptr(fd), part)
	}
	defer dir.Close()

	flags := syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if match != "" {
		flags |= os.O_RDWR
	} else {
		flags |= os.O_WRONLY | os.O_CREATE
		if a == Synthetic {
			flags |= os.O_EXCL
		}
	}
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(rel), flags, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), rel)
	err = replaceContent(f, text, match)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return dir.Sync()
}

func replaceContent(f *os.File, text, match string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("expected a regular file with one link")
	}
	if match != "" {
		// Editing is for bounded text notes. Exports themselves have no size limit.
		const maxEdit = 1 << 20
		data, err := io.ReadAll(io.LimitReader(f, maxEdit+1))
		if err != nil {
			return err
		}
		content := string(data)
		if len(data) > maxEdit || strings.Index(content, match) < 0 || strings.Index(content, match) != strings.LastIndex(content, match) {
			return errors.New("edit needs a single exact match in a small text file")
		}
		text = strings.Replace(content, match, text, 1)
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		return err
	}
	return f.Sync()
}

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

// Editing is for bounded notes. Exports themselves have no size limit.
const maxEdit = 1 << 20

// ExactEdit returns the proposed bytes or a safe request for a fresh read.
func ExactEdit(content, old, replacement string) (string, error) {
	if old == "" {
		return "", errors.New("empty match, read the file again before editing")
	}
	if len(content) > maxEdit {
		return "", errors.New("file exceeds 1 MiB, read the file again before editing")
	}
	i := strings.Index(content, old)
	if i < 0 {
		return "", errors.New("no exact match, read the file again before editing")
	}
	// Count would miss overlapping matches such as "aa" in "aaa".
	if i != strings.LastIndex(content, old) {
		return "", errors.New("ambiguous match, read the file again before editing")
	}
	if replacement == old {
		return "", errors.New("unchanged replacement, read the file again before editing")
	}
	if len(replacement) > maxEdit-(len(content)-len(old)) {
		return "", errors.New("result exceeds 1 MiB, read the file again before editing")
	}
	return content[:i] + replacement + content[i+len(old):], nil
}

// Write and Edit run in the worker. Check the policy before opening anything
// and use only the opened handles, including for truncation and replacement.
func Write(a Activity, rel, content string) error {
	return update(a, rel, content, "")
}

func Edit(a Activity, rel, before, old, replacement string) error {
	if a == Synthetic {
		return os.ErrPermission
	}
	text, err := ExactEdit(before, old, replacement)
	if err != nil {
		return err
	}
	// A nonempty match guarantees before is nonempty for every edit.
	return update(a, rel, text, before)
}

func update(a Activity, rel, text, before string) error {
	if !fs.ValidPath(rel) || !a.Allows(rel) || (a == Synthetic && rel != "case/exports/synthetic.txt") {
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
	if before != "" {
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
	err = replaceContent(f, text, before)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return dir.Sync()
}

func replaceContent(f *os.File, text, before string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("expected a regular file with one link")
	}
	if before != "" {
		data, err := io.ReadAll(io.LimitReader(f, int64(len(before)+1)))
		if err != nil {
			return err
		}
		if string(data) != before {
			return errors.New("edit target changed since read")
		}
	}
	// Direct writes can tear on interruption. The supervisor stops on any
	// content other than the saved original or the authorized result.
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		return err
	}
	return f.Sync()
}

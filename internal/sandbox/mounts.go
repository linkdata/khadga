package sandbox

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const Project = "/project"

type Activity string

const (
	Synthetic Activity = "synthetic"
	Probe     Activity = "probe"
	Analysis  Activity = "analysis"
	Draft     Activity = "draft"
	Fix       Activity = "fix"
	Review    Activity = "review"
	Validate  Activity = "validate"
	Finalize  Activity = "finalize"
)

// Bind the project first, then grant only the needed exceptions. A nested
// read-only file mount protects the supervisor's manifest against replacement
// as well as truncation, even while the rest of the report is writable.
type binding struct {
	path     string
	dir      bool
	readOnly bool
}

func (a Activity) bindings() []binding {
	base := []binding{{path: ".", dir: true, readOnly: true}}
	exports := binding{path: "04_case/exports", dir: true}
	switch a {
	case Synthetic:
		return append(base, exports)
	case Probe:
		return append(base, binding{path: "04_case/findings.md"})
	case Analysis:
		return append(base, binding{path: "04_case/log.md"}, binding{path: "04_case/findings.md"}, exports)
	case Draft, Fix:
		return append(base, binding{path: "05_report", dir: true},
			binding{path: "05_report/cited-files.sha256", readOnly: true})
	case Review:
		return append(base, binding{path: "04_case/review.md"})
	case Validate, Finalize:
		return base
	default:
		return nil
	}
}

// Allows checks the lexical write policy for a project-relative file.
// The caller must still reject links while opening it.
func (a Activity) Allows(rel string) bool {
	if !fs.ValidPath(rel) || strings.ContainsAny(rel, "\x00\\") {
		return false
	}
	// The last matching mount wins, just as it does in the worker.
	b := a.bindings()
	for i := len(b) - 1; i >= 0; i-- {
		if rel == b[i].path {
			return !b[i].dir && !b[i].readOnly
		}
		if strings.HasPrefix(rel, b[i].path+"/") {
			return b[i].dir && !b[i].readOnly
		}
	}
	return false
}

// mounts returns bubblewrap arguments and pinned descriptors for cmd.ExtraFiles
// (starting at fd 3). The caller closes the descriptors after starting bwrap.
func mounts(project string, activity Activity) (args []string, files []*os.File, err error) {
	plan := activity.bindings()
	if len(plan) == 0 {
		return nil, nil, fmt.Errorf("unknown sandbox activity %q", activity)
	}
	if !filepath.IsAbs(project) || project == "/" || filepath.Clean(project) != project {
		return nil, nil, fmt.Errorf("expected a clean absolute project directory")
	}
	root, err := os.Open("/")
	if err != nil {
		return nil, nil, err
	}
	for part := range strings.SplitSeq(project[1:], "/") {
		next, err := openChild(root, part, pathOnly|syscall.O_DIRECTORY)
		root.Close()
		if err != nil {
			return nil, nil, err
		}
		root = next
	}

	pins := make(map[string]*os.File)
	defer func() {
		if err != nil {
			for _, f := range pins {
				f.Close()
			}
		}
	}()
	if err := inspect(root, ".", plan, pins); err != nil {
		return nil, nil, err
	}
	for i, b := range plan {
		f := pins[b.path]
		if f == nil {
			return nil, nil, fmt.Errorf("missing mount target %q", b.path)
		}
		flag := "--bind-fd"
		if b.readOnly {
			flag = "--ro-bind-fd"
		}
		args = append(args, flag, strconv.Itoa(i+3), filepath.Join(Project, b.path))
		files = append(files, f)
	}
	return args, files, nil
}

// Linux O_PATH on amd64 and arm64. Inspect metadata without opening the
// contents of a file, FIFO, device or socket.
const pathOnly = 0x200000

func openChild(parent *os.File, name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(parent.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

// inspect takes ownership of f. Keep only the actual bind sources. Walk
// read-only trees too: a read-only mount still permits Unix socket connects.
func inspect(f *os.File, rel string, plan []binding, pins map[string]*os.File) error {
	defer func() {
		if pins[rel] != f {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() && (!info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		return fmt.Errorf("link or special file in project: %q", rel)
	}
	for _, b := range plan {
		if b.path == rel {
			if b.dir != info.IsDir() || pins[rel] != nil {
				return fmt.Errorf("invalid mount target %q", rel)
			}
			pins[rel] = f
		}
	}
	if !info.IsDir() {
		return nil
	}
	dir, err := openChild(f, ".", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		names, err := dir.Readdirnames(128)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			child, err := openChild(dir, name, pathOnly)
			if err != nil {
				return err
			}
			if err := inspect(child, filepath.Join(rel, name), plan, pins); err != nil {
				return err
			}
		}
	}
}

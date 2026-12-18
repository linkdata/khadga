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
const ImagePath = Project + "/evidence/image.raw"
const DissectPython = "/opt/python/bin/python3"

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

// Scratch runs bind their whole tree and grant only the needed exceptions. A nested
// read-only file mount protects the supervisor's manifest against replacement
// as well as truncation, even while the rest of the report is writable.
type binding struct {
	path     string
	dir      bool
	readOnly bool
}

func (a Activity) bindings() []binding {
	base := []binding{{path: ".", dir: true, readOnly: true}}
	exports := binding{path: "case/exports", dir: true}
	switch a {
	case Synthetic:
		return append(base, exports)
	case Probe:
		return append(base, binding{path: "case/findings.md"})
	case Analysis:
		return append(base, binding{path: "case/log.md"}, binding{path: "case/findings.md"}, exports)
	case Draft, Fix:
		return append(base, binding{path: "report", dir: true},
			binding{path: "report/cited-files.sha256", readOnly: true})
	case Review:
		return append(base, binding{path: "case/review.md"})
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
func (cfg Config) mounts() (args []string, files []*os.File, err error) {
	project := cfg.Project
	plan := cfg.Activity.bindings()
	if len(plan) == 0 {
		return nil, nil, fmt.Errorf("unknown sandbox activity %q", cfg.Activity)
	}
	// A real project also holds private state and examiner files. Never bind
	// its root, even temporarily. Review receives cited records via stdin.
	if cfg.ProjectMode {
		switch cfg.Activity {
		case Validate, Probe:
			plan[0].path = "evidence"
		case Review:
			plan = plan[1:]
		default:
			return nil, nil, fmt.Errorf("unsupported project activity %q", cfg.Activity)
		}
		args = append(args, "--dir", Project+"/case")
	}
	if cfg.Image != "" {
		if !cfg.ProjectMode || cfg.Activity != Validate || cfg.Socket != "" || !fs.ValidPath(cfg.Image) || cfg.Image == "." {
			return nil, nil, fmt.Errorf("invalid isolated image mount")
		}
		plan[0] = binding{path: "evidence/" + cfg.Image, readOnly: true}
	}
	if !filepath.IsAbs(project) || project == "/" || filepath.Clean(project) != project {
		return nil, nil, fmt.Errorf("expected a clean absolute project directory")
	}
	host, err := os.Open("/")
	if err != nil {
		return nil, nil, err
	}
	defer host.Close()
	root, err := pinPath(host, project[1:])
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()

	pins := make(map[string]*os.File)
	defer func() {
		if err != nil {
			for _, f := range pins {
				f.Close()
			}
		}
	}()
	for _, b := range plan {
		f, err := pinPath(root, b.path)
		if err != nil {
			return nil, nil, err
		}
		if err := inspect(f, b.path, plan, pins); err != nil {
			return nil, nil, err
		}
		if b.path == "." {
			break // inspecting the scratch root already pinned every nested mount
		}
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
		dest := filepath.Join(Project, b.path)
		if i == 0 && cfg.Image != "" {
			dest = ImagePath
		}
		args = append(args, flag, strconv.Itoa(i+3), dest)
		files = append(files, f)
	}
	if cfg.Kit != "" {
		if !cfg.ProjectMode || cfg.Activity != Validate || cfg.Socket != "" {
			return nil, nil, fmt.Errorf("forensic tools require isolated project validation")
		}
		if !filepath.IsAbs(cfg.Kit) || filepath.Clean(cfg.Kit) != cfg.Kit || cfg.Kit == "/" {
			return nil, nil, fmt.Errorf("expected a clean absolute tool kit directory")
		}
		// A trusted kit can supply Dissect, Sleuth Kit, or both. Pin the
		// interpreter separately since it may be outside the environment.
		type mount struct{ src, dst string }
		var mounts []mount
		python, err := filepath.EvalSymlinks(filepath.Join(cfg.Kit, "venv/bin/python3"))
		if err == nil {
			bin := filepath.Dir(python)
			if filepath.Base(bin) != "bin" || !strings.HasPrefix(filepath.Base(python), "python3") {
				return nil, nil, fmt.Errorf("unexpected Dissect interpreter")
			}
			mounts = append(mounts, mount{python, DissectPython},
				mount{filepath.Join(filepath.Dir(bin), "lib"), "/opt/python/lib"},
				mount{filepath.Join(cfg.Kit, "venv/lib"), "/opt/venv/lib"})
		} else if !os.IsNotExist(err) {
			return nil, nil, err
		}
		if _, err := os.Lstat(filepath.Join(cfg.Kit, "root/usr")); err == nil {
			mounts = append(mounts, mount{filepath.Join(cfg.Kit, "root/usr/bin"), "/opt/kit/bin"},
				mount{filepath.Join(cfg.Kit, "root/usr/lib"), "/opt/kit/lib"})
		} else if !os.IsNotExist(err) {
			return nil, nil, err
		}
		if len(mounts) == 0 {
			return nil, nil, fmt.Errorf("no tool installation found under -kit")
		}
		for _, m := range mounts {
			if strings.HasPrefix(m.src+"/", project+"/") || strings.HasPrefix(project+"/", m.src+"/") {
				return nil, nil, fmt.Errorf("tool mounts must be separate from the project")
			}
			f, err := pinPath(host, m.src[1:])
			if err != nil {
				return nil, nil, err
			}
			pins[m.dst] = f
			info, err := f.Stat()
			if err != nil {
				return nil, nil, err
			}
			valid := info.IsDir()
			if m.dst == DissectPython {
				valid = info.Mode().IsRegular() && info.Mode()&0111 != 0
			}
			if !valid {
				return nil, nil, fmt.Errorf("invalid tool mount for %s", m.dst)
			}
			args = append(args, "--ro-bind-fd", strconv.Itoa(3+len(files)), m.dst)
			files = append(files, f)
		}
	}
	return args, files, nil
}

// Linux O_PATH on amd64 and arm64. Inspect metadata without opening the
// contents of a file, FIFO, device or socket.
const pathOnly = 0x200000

// Each openat handles one component so O_NOFOLLOW also covers ancestors.
func pinPath(root *os.File, path string) (*os.File, error) {
	f := root
	for part := range strings.SplitSeq(path, "/") {
		next, err := openChild(f, part, pathOnly)
		if f != root {
			f.Close()
		}
		if err != nil {
			return nil, err
		}
		f = next
	}
	return f, nil
}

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

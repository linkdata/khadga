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

	"github.com/linkdata/khadga/internal/settings"
)

const Project = "/project"
const Evidence = Project + "/evidence"
const workPath = ".khadga/work"
const kitPython = "/opt/python/bin/python3"

// Input ties a command's pinned file to the file hashed during this run.
type Input struct {
	Name     string
	Dev, Ino uint64
	Size     int64
	Changed  syscall.Timespec
}

func Identify(name string, info os.FileInfo) Input {
	st := info.Sys().(*syscall.Stat_t)
	return Input{name, uint64(st.Dev), uint64(st.Ino), info.Size(), st.Ctim}
}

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
	pin      *os.File // Optional supervisor-owned directory to match before dispatch.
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

func (cfg Config) toolProbe() bool {
	return len(cfg.Args) == 1 && cfg.Args[0] == "triage-tools"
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
	worker := len(cfg.Args) == 1 && cfg.Args[0] == "triage-worker"
	if cfg.toolProbe() {
		if !cfg.ProjectMode || cfg.Activity != Validate || cfg.Socket != "" || len(cfg.Inputs) != 0 {
			return nil, nil, fmt.Errorf("invalid forensic tool probe")
		}
		plan = nil // Probe the analysis environment without any project files.
	} else if worker || len(cfg.Inputs) != 0 {
		if !worker || !cfg.ProjectMode || cfg.Activity != Validate || cfg.Socket != "" || len(cfg.Inputs) == 0 {
			return nil, nil, fmt.Errorf("invalid isolated evidence mounts")
		}
		plan = nil
		for _, input := range cfg.Inputs {
			if !fs.ValidPath(input.Name) || input.Name == "." {
				return nil, nil, fmt.Errorf("invalid evidence path")
			}
			plan = append(plan, binding{path: "evidence/" + input.Name, readOnly: true})
		}
	}
	if cfg.Work != nil || cfg.Exports != nil || cfg.Reviews != nil || cfg.ExportIndex != nil {
		if !worker {
			return nil, nil, fmt.Errorf("working files require an isolated evidence command")
		}
		for _, b := range []binding{
			{path: workPath, dir: true, pin: cfg.Work},
			{path: "case/exports", dir: true, pin: cfg.Exports, readOnly: true},
			{path: "case/reviews", dir: true, pin: cfg.Reviews, readOnly: true},
		} {
			if b.pin != nil {
				plan = append(plan, b)
			}
		}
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
		if i < len(cfg.Inputs) {
			input := cfg.Inputs[i]
			info, err := f.Stat()
			if err != nil || Identify(input.Name, info) != input {
				return nil, nil, fmt.Errorf("evidence S%d changed since inventory. Check the original files before resuming", i+1)
			}
			dest = fmt.Sprintf("%s/S%d", Evidence, i+1)
		}
		if b.pin != nil {
			info, err := b.pin.Stat()
			current, statErr := f.Stat()
			if err != nil || statErr != nil || !os.SameFile(info, current) ||
				info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
				return nil, nil, fmt.Errorf("expected the original private directory %s", b.path)
			}
		}
		if b.path == workPath {
			dest = "/work"
		}
		args = append(args, flag, strconv.Itoa(i+3), dest)
		files = append(files, f)
	}
	if cfg.Kit != "" {
		destinations, err := cfg.pinKit(host, pins)
		if err != nil {
			return nil, nil, err
		}
		for _, dst := range destinations {
			args = append(args, "--ro-bind-fd", strconv.Itoa(3+len(files)), dst)
			files = append(files, pins[dst])
		}
	}
	return args, files, nil
}

func (cfg Config) pinKit(host *os.File, pins map[string]*os.File) ([]string, error) {
	if !cfg.ProjectMode || cfg.Activity != Validate || cfg.Socket != "" {
		return nil, fmt.Errorf("forensic tools require isolated project validation")
	}
	if !settings.ValidMountPath(cfg.Kit) {
		return nil, fmt.Errorf("expected a clean absolute tool kit directory")
	}
	overlaps := func(src string) bool {
		return strings.HasPrefix(src+"/", cfg.Project+"/") || strings.HasPrefix(cfg.Project+"/", src+"/")
	}
	if overlaps(cfg.Kit) {
		return nil, fmt.Errorf("tool kit must be separate from the project")
	}

	// Both environments share one interpreter and standard library. The
	// interpreter link can point to a dedicated runtime outside the kit.
	type mount struct{ src, dst string }
	var required []mount
	var python string
	for _, name := range []string{"venv", "volatility3"} {
		env := filepath.Join(cfg.Kit, name)
		if _, err := os.Lstat(env); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		exe, err := filepath.EvalSymlinks(filepath.Join(env, "bin/python3"))
		if err != nil {
			return nil, err
		}
		if python == "" {
			bin := filepath.Dir(exe)
			if filepath.Base(bin) != "bin" || !strings.HasPrefix(filepath.Base(exe), "python3") {
				return nil, fmt.Errorf("unexpected kit interpreter")
			}
			python = exe
			// A system venv uses the existing /usr/bin and /usr/lib mounts.
			// Avoid binding and fingerprinting all of /usr/lib a second time.
			system, _ := filepath.EvalSymlinks("/usr/bin/python3")
			if exe != system {
				required = append(required, mount{python, kitPython},
					mount{filepath.Join(filepath.Dir(bin), "lib"), "/opt/python/lib"})
			}
		} else if python != exe {
			return nil, fmt.Errorf("kit environments require the same Python interpreter")
		}
		required = append(required, mount{filepath.Join(env, "lib"), "/opt/" + name + "/lib"})
	}
	usr := filepath.Join(cfg.Kit, "root/usr")
	if _, err := os.Lstat(usr); err == nil {
		required = append(required, mount{usr + "/bin", "/opt/kit/bin"}, mount{usr + "/lib", "/opt/kit/lib"})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	isf := filepath.Join(cfg.Kit, "linux-isf")
	plan := append(required,
		mount{isf + "/scripts", "/opt/isf/scripts"},
		mount{isf + "/bin/dwarf2json", "/opt/isf/bin/dwarf2json"},
		mount{isf + "/root/usr", "/opt/isf/root/usr"},
		mount{isf + "/source", "/opt/isf/source"},
		mount{filepath.Join(cfg.Kit, "symbols"), "/opt/symbols"},
		mount{isf + "/tests/validate_isf.py", "/opt/isf/tests/validate_isf.py"})

	var destinations []string
	for i, m := range plan {
		if overlaps(m.src) {
			return nil, fmt.Errorf("tool mounts must be separate from the project")
		}
		f, err := pinPath(host, m.src[1:])
		if i >= len(required) && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		pins[m.dst] = f
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		switch m.dst {
		case kitPython, "/opt/isf/bin/dwarf2json", "/opt/isf/tests/validate_isf.py":
			if !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
				return nil, fmt.Errorf("invalid tool executable for %s", m.dst)
			}
		default:
			if !info.IsDir() {
				return nil, fmt.Errorf("invalid tool directory for %s", m.dst)
			}
			if err := checkKitDir(f); err != nil {
				return nil, err
			}
		}
		destinations = append(destinations, m.dst)
	}
	if len(destinations) == 0 {
		return nil, fmt.Errorf("no tool installation found in the selected kit directory")
	}
	return destinations, nil
}

// Walk the pinned directory without following package aliases. A read-only
// bind would still allow connections to host sockets.
func checkKitDir(f *os.File) error {
	root, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !d.Type().IsRegular() && d.Type() != fs.ModeSymlink {
			return fmt.Errorf("special file in tool kit: %q", path)
		}
		return err
	})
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
	// Only the sandbox resolves links left by tools inside the pinned work tree.
	if info.Mode()&os.ModeSymlink != 0 && pins[workPath] != nil && strings.HasPrefix(rel, workPath+"/") {
		return nil
	}
	if !info.IsDir() && (!info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		return fmt.Errorf("link or special file in project: %q", rel)
	}
	for _, b := range plan {
		if b.pin != nil && b.readOnly && info.IsDir() && filepath.Dir(rel) == b.path {
			return fmt.Errorf("unexpected directory in working files: %q", rel)
		}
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

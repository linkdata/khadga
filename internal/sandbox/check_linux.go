package sandbox

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// SelfTest runs before handling the task or starting the model relay.
// Inspect the actual namespace and mount flags, not just the requested plan.
func SelfTest(a Activity, relay bool) error {
	return selfTest(a, relay, false)
}

func ImageSelfTest(probe bool) error {
	if err := selfTest(Validate, false, true); err != nil {
		return err
	}
	if probe {
		if _, err := os.Lstat(Project + "/evidence"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("unexpected evidence in tool probe")
		}
		return nil
	}
	entries, err := os.ReadDir(Evidence)
	if err != nil || len(entries) == 0 {
		return errors.New("missing analysis inputs")
	}
	for i := range entries {
		path := fmt.Sprintf("%s/S%d", Evidence, i+1)
		info, err := os.Lstat(path)
		var stat syscall.Statfs_t
		if err != nil || !info.Mode().IsRegular() || syscall.Statfs(path, &stat) != nil || stat.Flags&1 == 0 {
			return fmt.Errorf("expected read-only analysis input %s", path)
		}
	}
	return nil
}

func selfTest(a Activity, relay, image bool) error {
	wd, err := os.Getwd()
	if err != nil || wd != Project || os.Getppid() != 1 || os.Getpid() != 2 || len(a.bindings()) == 0 ||
		os.Getenv("HOME") != "/home/worker" || os.Getenv("PATH") != "/usr/bin:/bin" {
		return errors.New("worker is outside its expected sandbox")
	}
	tmp := []string{"/home/worker", "/tmp", "/var/tmp", "/run"}
	if image {
		tmp = []string{"/run"}
		for _, name := range []string{"/work", "/tmp", "/home/worker"} {
			var stat syscall.Statfs_t
			if syscall.Statfs(name, &stat) != nil || stat.Flags&1 != 0 {
				return fmt.Errorf("missing writable directory at %s", name)
			}
		}
	}
	for _, path := range tmp {
		var stat syscall.Statfs_t
		const tmpfs = 0x01021994
		if err := syscall.Statfs(path, &stat); err != nil || stat.Type != tmpfs {
			return fmt.Errorf("expected temporary filesystem at %s", path)
		}
	}
	if image {
		if entries, err := os.ReadDir("/proc"); err != nil || len(entries) != 0 {
			return errors.New("expected empty proc in analysis worker")
		}
	} else if err := checkDescriptors(); err != nil {
		return err
	}
	if err := checkNamespace(os.Getenv("KHADGA_OUTER_NET")); err != nil {
		return err
	}
	info, err := os.Lstat(SocketPath)
	if relay {
		if err != nil || info.Mode()&os.ModeSocket == 0 || a == Validate || a == Finalize {
			return errors.New("incorrect relay mount")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("unexpected relay mount")
	}
	if _, err := os.Lstat(".khadga"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("private supervisor state exposed")
	}
	for _, path := range []string{"/", "/run", kitPython, "/opt/python/lib", "/opt/venv/lib", "/opt/volatility3/lib", "/opt/symbols",
		"/opt/isf/scripts", "/opt/isf/bin/dwarf2json", "/opt/isf/tests/validate_isf.py", "/opt/isf/root/usr", "/opt/isf/source", "/opt/kit/bin", "/opt/kit/lib",
		Project, "case", "case-brief.md", "evidence", "venv",
		"case/progress.md", "case/REPORT_DONE", "case/log.md", "case/findings.md",
		"case/exports", "case/reviews", "case/review.md", "report", "report/cited-files.sha256"} {
		var stat syscall.Statfs_t
		err := syscall.Statfs(path, &stat)
		writable := a.Allows(path)
		switch path {
		case "case/exports":
			writable = a == Analysis || a == Synthetic
		case "report":
			writable = a == Draft || a == Fix
		}
		manifest := path == "report/cited-files.sha256" && (a == Draft || a == Fix)
		if err == syscall.ENOENT && !manifest && !writable && path != "case" && path != Project {
			continue
		}
		const readOnly = 1 // ST_RDONLY
		if err != nil || (stat.Flags&readOnly == 0) != writable {
			return fmt.Errorf("unexpected mount permissions on %s", path)
		}
	}
	return nil
}

func checkDescriptors() error {
	// No mount source, host directory, or log descriptor should survive
	// bubblewrap's exec. Runtime event descriptors are anonymous inodes.
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, fd := range fds {
		f, err := os.Stat("/proc/self/fd/" + fd.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue // the descriptor used by ReadDir has closed
		}
		if err != nil || f.IsDir() || f.Mode().IsRegular() || f.Mode()&os.ModeSocket != 0 {
			return errors.New("unexpected inherited file, directory or socket descriptor")
		}
	}
	return nil
}

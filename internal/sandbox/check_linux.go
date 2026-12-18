package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// SelfTest runs before handling the task or starting the model relay.
// Inspect the actual namespace and mount flags, not just the requested plan.
func SelfTest(a Activity, relay bool) error {
	wd, err := os.Getwd()
	if err != nil || wd != Project || os.Getppid() != 1 || os.Getpid() != 2 || len(a.bindings()) == 0 ||
		os.Getenv("HOME") != "/home/worker" || os.Getenv("PATH") != "/usr/bin:/bin" {
		return errors.New("worker is outside its expected sandbox")
	}
	for _, path := range []string{"/home/worker", "/tmp", "/var/tmp", "/run"} {
		var stat syscall.Statfs_t
		const tmpfs = 0x01021994
		if err := syscall.Statfs(path, &stat); err != nil || stat.Type != tmpfs {
			return fmt.Errorf("expected temporary filesystem at %s", path)
		}
	}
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
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !strings.Contains(string(status), "NoNewPrivs:\t1\n") || !strings.Contains(string(status), "CapEff:\t0000000000000000\n") {
		return errors.New("worker privileges not dropped")
	}
	outer := os.Getenv("KHADGA_OUTER_NET")
	netns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || outer == "" || outer == netns {
		return errors.New("network namespace was not isolated")
	}
	dev, err := os.ReadFile("/proc/net/dev")
	if err != nil || !strings.Contains(string(dev), "lo:") || strings.Count(string(dev), ":") != 1 {
		return errors.New("expected loopback only")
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
	for _, path := range []string{"/", "/run", DissectPython, "/opt/python/lib", "/opt/venv/lib", "/opt/kit/bin", "/opt/kit/lib",
		Project, "case", "case-brief.md", "evidence", "venv",
		"case/progress.md", "case/REPORT_DONE", "case/log.md", "case/findings.md",
		"case/exports", "case/review.md", "report", "report/cited-files.sha256"} {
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

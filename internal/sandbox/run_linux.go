// Package sandbox starts a fresh, unprivileged Linux worker for one activity.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type Config struct {
	Binary, Project, Socket string
	Kit                     string // Trusted forensic tools for project validation only.
	Image                   string // Single evidence item shown under a neutral name.
	ProjectMode             bool
	Activity                Activity
	Args                    []string
	Stdin                   io.Reader
	Stdout, Stderr          io.Writer
}

// Run only passes explicitly selected descriptors and a fresh environment.
// The namespace's PID 1 reaps children. Killing the outer bwrap process
// tears down the namespace via --die-with-parent, including detached jobs.
func Run(ctx context.Context, cfg Config) error {
	if !filepath.IsAbs(cfg.Binary) {
		return errors.New("worker executable must be absolute")
	}
	if cfg.Socket != "" && (cfg.Activity == Validate || cfg.Activity == Finalize) {
		return errors.New("independent checks cannot have a model relay")
	}
	plan, files, err := cfg.mounts()
	if err != nil {
		return err
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	binary, err := os.Open(cfg.Binary)
	if err != nil {
		return err
	}
	files = append(files, binary)
	outer, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	args := []string{
		"--unshare-all", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
		"--die-with-parent", "--new-session", "--cap-drop", "ALL", "--hostname", "khadga",
		"--clearenv", "--setenv", "HOME", "/home/worker", "--setenv", "PATH", "/usr/bin:/bin",
		"--setenv", "LANG", "C", "--setenv", "TZ", "UTC", "--setenv", "KHADGA_OUTER_NET", outer,
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/var/tmp",
		"--tmpfs", "/home", "--dir", "/home/worker", "--tmpfs", "/run",
		"--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
		"--ro-bind-try", "/usr/lib64", "/usr/lib64",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--ro-bind-fd", strconv.Itoa(2 + len(files)), "/khadga",
	}
	if cfg.Socket != "" {
		info, err := os.Lstat(cfg.Socket)
		if err != nil || !filepath.IsAbs(cfg.Socket) || info.Mode()&os.ModeSocket == 0 {
			return errors.New("expected a private relay socket")
		}
		args = append(args, "--ro-bind", cfg.Socket, SocketPath)
	}
	args = append(args, plan...)
	args = append(args, "--remount-ro", "/run", "--remount-ro", "/", "--chdir", Project, "--", "/khadga")
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", append(args, cfg.Args...)...)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = cfg.Stdin, cfg.Stdout, cfg.Stderr
	cmd.ExtraFiles = files
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bubblewrap: %w", errors.Join(ctx.Err(), err))
	}
	return nil
}

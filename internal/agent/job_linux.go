package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/limits"
)

var ErrCommandTimeout = errors.New("shell command deadline expired")

// Only the trusted runbook can designate a long-running job. Shorter item
// and case deadlines remain in force through the parent context.
func commandContext(parent context.Context, long bool) (context.Context, context.CancelFunc) {
	budget := limits.Command
	if long {
		budget = limits.LongCommand
	}
	return context.WithTimeoutCause(parent, budget, ErrCommandTimeout)
}

// runJob is for a dedicated worker with one command at a time. Linux's
// subreaper setting is process-wide. The worker must adopt and wait for
// orphaned children instead of leaving them to the host's init process.
func runJob(ctx context.Context, cmd *exec.Cmd) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	const prSetChildSubreaper = 36
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0); errno != 0 {
		return os.NewSyscallError("prctl(PR_SET_CHILD_SUBREAPER)", errno)
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = new(syscall.SysProcAttr)
	}
	cmd.SysProcAttr.Setsid = true
	cmd.WaitDelay = time.Second // bound the final drain of inherited pipes
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	// Either cancellation or shell exit triggers group shutdown. Join
	// both paths before Wait releases the leader's PID for reuse.
	terminate := sync.OnceValue(func() error {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != syscall.ESRCH {
			return err
		}
		return nil
	})
	stop := context.AfterFunc(ctx, func() { terminate() })
	waitErr := waitForExit(pid)
	stop()
	killErr := terminate()
	exitErr := cmd.Wait()
	reapErr := reapGroup(pid)
	return errors.Join(context.Cause(ctx), waitErr, killErr, exitErr, reapErr)
}

func waitForExit(pid int) error {
	// Linux waitid accepts a nil siginfo pointer when only waiting for
	// readiness. WNOWAIT leaves the exit status for os/exec.
	const pPID = 1
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, pPID, uintptr(pid), 0, syscall.WEXITED|syscall.WNOWAIT, 0, 0)
		if errno == 0 {
			return nil
		}
		if errno != syscall.EINTR {
			return os.NewSyscallError("waitid", errno)
		}
	}
}

func reapGroup(group int) error {
	deadline := time.Now().Add(time.Second)
	for {
		pid, err := syscall.Wait4(-group, nil, syscall.WNOHANG, nil)
		switch {
		case err == syscall.ECHILD:
			return nil
		case err != nil && err != syscall.EINTR:
			return os.NewSyscallError("wait4", err)
		case time.Now().After(deadline):
			return errors.New("command group did not exit")
		case pid == 0:
			time.Sleep(time.Millisecond)
		}
	}
}

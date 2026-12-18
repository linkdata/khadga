package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

type jobOutput struct {
	data   bytes.Buffer
	cancel context.CancelFunc
}

func (out *jobOutput) Write(p []byte) (int, error) {
	n, err := out.data.Write(p)
	if bytes.IndexByte(out.data.Bytes(), '\n') >= 0 {
		out.cancel()
	}
	return n, err
}

func TestCancelJobWithChildren(t *testing.T) {
	// Isolate the worker's subreaper flag and process table checks.
	if os.Getenv("KHADGA_TEST_JOB_WORKER") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		worker := exec.CommandContext(ctx, exe, "-test.run=^TestCancelJobWithChildren$")
		worker.Dir = t.TempDir()
		worker.Env = []string{"KHADGA_TEST_JOB_WORKER=1"}
		if output, err := worker.CombinedOutput(); err != nil {
			t.Fatalf("worker: %v\n%s", err, output)
		}
		return
	}

	// Both children inherit the output pipe. Cancel on the shell's ready
	// line so the test cannot pass by killing it before either fork.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	output := &jobOutput{cancel: cancel}
	cmd := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", `
		trap '' TERM
		/bin/sleep 15 & first=$!
		/bin/sleep 15 & second=$!
		printf '%s %s %s\n' "$$" "$first" "$second"
		wait
	`)
	cmd.Env = []string{}
	cmd.Stdout, cmd.Stderr = output, output
	err := runJob(ctx, cmd)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v, output %q", err, output.data.String())
	}
	var shell, first, second int
	if _, err := fmt.Fscan(&output.data, &shell, &first, &second); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []int{shell, first, second} {
		if pid <= 1 || syscall.Kill(pid, 0) != syscall.ESRCH {
			t.Errorf("PID %d was not terminated and reaped", pid)
		}
	}

	// If the shell itself exits first, its background child still holds
	// the output pipe. Preserve the shell status and drain its last bytes.
	var tail bytes.Buffer
	early := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", "/bin/sleep 15 & printf done >&2")
	early.Env = []string{}
	early.Stdout, early.Stderr = &tail, &tail
	if err := runJob(t.Context(), early); err != nil || tail.String() != "done" {
		t.Errorf("shell exit: %v, output %q", err, tail.String())
	}
	if _, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil); err != syscall.ECHILD {
		t.Errorf("worker still has children, wait4 returned %v", err)
	}
}

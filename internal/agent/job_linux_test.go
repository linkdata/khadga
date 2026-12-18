package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestCommandDeadlines(t *testing.T) {
	itemExpired := errors.New("item deadline expired")
	for _, tc := range []struct {
		name       string
		long       bool
		item, want time.Duration
		cause      error
	}{
		{"ordinary", false, time.Hour, 15 * time.Minute, ErrCommandTimeout},
		{"long", true, 12 * time.Hour, 4 * time.Hour, ErrCommandTimeout},
		{"earlier parent", true, 10 * time.Minute, 10 * time.Minute, itemExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				item, stop := context.WithTimeoutCause(t.Context(), tc.item, itemExpired)
				defer stop()
				ctx, cancel := commandContext(item, tc.long)
				defer cancel()
				time.Sleep(tc.want - time.Nanosecond)
				if err := ctx.Err(); err != nil {
					t.Fatalf("premature cancellation: %v", err)
				}
				<-ctx.Done()
				if elapsed := time.Since(start); elapsed != tc.want || !errors.Is(context.Cause(ctx), tc.cause) {
					t.Fatalf("stopped after %v: %v", elapsed, context.Cause(ctx))
				}
			})
		})
	}
}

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

// Isolate the worker's process-wide subreaper flag and process table checks.
func inJobWorker(t *testing.T) bool {
	t.Helper()
	if os.Args[len(os.Args)-1] == "sandbox-job" {
		if err := sandbox.SelfTest(sandbox.Synthetic, false); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if os.Getenv("KHADGA_TEST_JOB_WORKER") == "1" {
		return true
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	filter := "-test.run=^" + t.Name() + "$"
	if os.Getenv("KHADGA_SANDBOX_TEST") == "1" {
		project := t.TempDir()
		if err := os.MkdirAll(filepath.Join(project, "case/exports"), 0700); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := sandbox.Run(ctx, sandbox.Config{
			Project: project, Binary: exe, Activity: sandbox.Synthetic,
			Args: []string{filter, "--", "sandbox-job"}, Stdout: &output, Stderr: &output,
		}); err != nil {
			t.Fatalf("sandboxed job: %v\n%s", err, output.Bytes())
		}
		return false
	}
	worker := exec.CommandContext(ctx, exe, filter)
	worker.Dir = t.TempDir()
	worker.Env = []string{"KHADGA_TEST_JOB_WORKER=1"}
	if output, err := worker.CombinedOutput(); err != nil {
		t.Fatalf("worker: %v\n%s", err, output)
	}
	return false
}

func TestCancelJobWithChildren(t *testing.T) {
	if !inJobWorker(t) {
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

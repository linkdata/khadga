package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestCancelDetachedDescendant(t *testing.T) {
	const filter = "-test.run=^TestCancelDetachedDescendant$"
	const hold = "case/exports/hold"
	switch os.Args[len(os.Args)-1] {
	case "teardown-worker":
		if err := SelfTest(Synthetic, false); err != nil {
			t.Fatal(err)
		}
		child := exec.Command("/khadga", filter, "--", "detached-child")
		child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		t.Fatalf("descendant exited before teardown: %v", child.Run())
	case "detached-child":
		wd, err := os.Getwd()
		if err != nil || wd != Project || os.Getppid() != 2 || syscall.Getpgrp() != os.Getpid() {
			t.Fatal("expected a detached session inside the worker namespace")
		}
		file, err := os.OpenFile(hold, os.O_RDWR|syscall.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		fmt.Println("locked")
		time.Sleep(15 * time.Second) // backstop well beyond the parent's deadline
		t.Fatal("descendant survived teardown")
	}

	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 to run bubblewrap tests")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	path := filepath.Join(project, hold)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	tryLock := func() error { return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		defer writer.Close()
		done <- Run(ctx, Config{
			Project: project, Activity: Synthetic, Binary: binary,
			Args: []string{filter, "--", "teardown-worker"}, Stdout: writer, Stderr: writer,
		})
	}()
	// Only the detached process holds this lock. Prove contention before
	// canceling, so early startup failure cannot masquerade as cleanup.
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil || line != "locked\n" {
		t.Fatalf("child did not signal readiness: %q, %v", line, err)
	}
	if err := tryLock(); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("expected live descendant to hold lock, got %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("worker cancellation: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker teardown timed out")
	}
	if err := tryLock(); err != nil {
		t.Fatalf("detached descendant still holds lock: %v", err)
	}
}

func TestRemoveScratch(t *testing.T) {
	outside, scratch := t.TempDir(), t.TempDir()
	dir := filepath.Join(scratch, "work", "locked")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("private"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0000); err != nil {
		t.Fatal(err)
	}
	if err := removeScratch(scratch); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(scratch); !os.IsNotExist(err) {
		t.Fatalf("scratch remained: %v", err)
	}
	if info, err := os.Stat(outside); err != nil || info.Mode().Perm() != 0750 {
		t.Fatal("cleanup followed a link")
	}
}

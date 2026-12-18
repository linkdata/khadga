package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestCommandPreviewLimits(t *testing.T) {
	full := strings.Repeat("x", 16<<10)
	lines := strings.Repeat("x\n", 200)
	both := strings.Repeat("\n", 199) + full[:len(full)-200] + "\n"
	for _, tc := range []struct {
		name, preview, extra string
	}{
		{"below bytes", full[:len(full)-1], ""},
		{"exact bytes", full, ""},
		{"over bytes", full, "x"},
		{"below lines", lines[:len(lines)-2], ""},
		{"exact lines", lines, ""},
		{"over lines", lines, "x"},
		{"line limit first", lines, full},
		{"byte limit first", full, lines},
		{"both exact", both, ""},
		{"both over", both, "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.preview + tc.extra
			for _, step := range []int{1, 73, len(data)} {
				var saved bytes.Buffer
				out := &commandOutput{dst: &saved}
				for start := 0; start < len(data); start += step {
					part := data[start:min(start+step, len(data))]
					if n, err := io.WriteString(out, part); n != len(part) || err != nil {
						t.Fatalf("wrote %d of %d: %v", n, len(part), err)
					}
				}
				if saved.String() != data || string(out.text) != tc.preview || out.truncated != (tc.extra != "") {
					t.Fatalf("chunk size %d: exported %d, preview %d, truncated %t", step, saved.Len(), len(out.text), out.truncated)
				}
			}
		})
	}
}

func TestCommandOutputConcurrent(t *testing.T) {
	var saved bytes.Buffer
	out := &commandOutput{dst: &saved}
	var wg sync.WaitGroup
	for _, chunk := range []string{"stdout\n", "stderr\n"} {
		wg.Go(func() {
			for range 250 {
				if _, err := io.WriteString(out, chunk); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if !out.truncated || !bytes.HasPrefix(saved.Bytes(), out.text) || bytes.Count(out.text, []byte("\n")) != 200 ||
		bytes.Count(saved.Bytes(), []byte("stdout\n")) != 250 || bytes.Count(saved.Bytes(), []byte("stderr\n")) != 250 {
		t.Fatal("preview and export do not agree")
	}
}

type shortExport struct{}

func (shortExport) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestShortExportStopsJob(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	out := &commandOutput{dst: shortExport{}, cancel: cancel}
	n, err := io.WriteString(out, "output")
	if n != 5 || !errors.Is(err, io.ErrShortWrite) || !errors.Is(context.Cause(ctx), io.ErrShortWrite) {
		t.Fatalf("wrote %d: %v, job cancellation: %v", n, err, context.Cause(ctx))
	}
}

func TestCommandExport(t *testing.T) {
	if !inJobWorker(t) {
		return
	}
	shell := func(script string) *exec.Cmd {
		cmd := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", script)
		cmd.Env = []string{}
		return cmd
	}
	file, err := os.CreateTemp(t.TempDir(), "export-")
	if err != nil {
		t.Fatal(err)
	}
	cmd := shell(`printf '%016383d' 0; printf '\342\202\254'; printf 'tail\n' >&2`)
	got, err := runCommand(t.Context(), cmd, file, false)
	if err != nil {
		t.Fatal(err)
	}
	prefix := strings.Repeat("0", 16383)
	if !got.Truncated || got.Text != prefix+"?" || got.Path != file.Name() {
		t.Fatalf("unexpected preview of %d bytes, truncated %t, path %q", len(got.Text), got.Truncated, got.Path)
	}
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("export still open: %v", err)
	}
	saved, err := os.ReadFile(file.Name())
	if err != nil || string(saved) != prefix+"€tail\n" {
		t.Fatalf("export damaged: %d bytes, %v", len(saved), err)
	}
	readOnly, err := os.Open(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	got, err = runCommand(t.Context(), shell("printf missing"), readOnly, false)
	if !errors.Is(err, syscall.EBADF) || got != (commandPreview{}) {
		t.Fatalf("unverified export: %+v, %v", got, err)
	}
	// A silent command still needs a successful sync and close.
	got, err = runCommand(t.Context(), shell(":"), file, false)
	if !errors.Is(err, os.ErrClosed) || got != (commandPreview{}) {
		t.Fatalf("failed sync or close: %+v, %v", got, err)
	}
}

package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/linkdata/khadga/internal/limits"
)

type commandPreview struct {
	Path, Text string
	Truncated  bool
}

// runCommand takes ownership of a newly created export in the worker.
// The caller chooses both the command and the file. A failed job can leave
// a partial export, but never returns it as a successful tool result.
func runCommand(ctx context.Context, cmd *exec.Cmd, export *os.File, long bool) (commandPreview, error) {
	ctx, stop := commandContext(ctx, long)
	defer stop()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	out := &commandOutput{dst: export, cancel: cancel}
	cmd.Stdout, cmd.Stderr = out, out
	err := runJob(ctx, cmd)
	err = errors.Join(err, export.Sync(), export.Close())
	if err != nil {
		return commandPreview{}, err
	}
	if err := context.Cause(ctx); err != nil { // expired during sync or close
		return commandPreview{}, err
	}
	return commandPreview{
		Path: export.Name(),
		// Replace invalid or split UTF-8 only in the preview.
		Text:      strings.ToValidUTF8(string(out.text), "?"),
		Truncated: out.truncated,
	}, nil
}

type commandOutput struct {
	mu        sync.Mutex
	dst       io.Writer
	cancel    context.CancelCauseFunc
	text      []byte
	lines     int
	truncated bool
}

func (out *commandOutput) Write(p []byte) (int, error) {
	out.mu.Lock()
	defer out.mu.Unlock()
	n, err := out.dst.Write(p)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		// Stop the command group even if a child ignores broken pipes.
		out.cancel(err)
		return n, err
	}
	// Only a byte beyond the limit counts as truncation. Continue
	// streaming every chunk to disk after the preview fills up.
	for _, b := range p {
		if len(out.text) == limits.PreviewBytes || out.lines == limits.PreviewLines {
			out.truncated = true
			break
		}
		out.text = append(out.text, b)
		if b == '\n' {
			out.lines++
		}
	}
	return n, nil
}

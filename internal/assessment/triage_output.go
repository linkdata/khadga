package assessment

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
)

const (
	triageOutputLimit  = 128 << 20
	triagePreviewBytes = 1350
	triagePreviewLines = 40
)

var errTriageOutputLimit = errors.New("triage output exceeds 128 MiB")

// Keep the export descriptor in the supervisor. os/exec serializes writes
// to the same comparable stdout/stderr writer.
type triageCapture struct {
	dst    io.Writer
	size   int
	cancel context.CancelFunc
	err    error
}

func (c *triageCapture) Write(p []byte) (int, error) {
	want := min(len(p), triageOutputLimit-c.size)
	n, err := c.dst.Write(p[:want])
	c.size += n
	if err == nil && n != want {
		err = io.ErrShortWrite
	}
	if err == nil && n < len(p) {
		err = errTriageOutputLimit
	}
	if err != nil {
		c.err = err
		c.cancel()
	}
	return n, err
}

func runTriageTool(ctx context.Context, cfg sandbox.Config, exports *os.File, turn int, match string, start int) (preview string, success bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if start < 0 {
		return "Invalid start line. Use 1 for the first line.", false, nil
	}
	var re *regexp.Regexp
	if match != "" {
		re, err = regexp.Compile(match)
		if err != nil {
			return "Invalid match. Use a Go regular expression.", false, nil
		}
	}
	name := fmt.Sprintf("turn-%03d.out", turn)
	f, err := localfile.OpenAt(exports, name, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return "", false, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	cmdCtx, cancel := context.WithTimeout(ctx, limits.Command)
	defer cancel()
	digest := sha256.New()
	out := &triageCapture{dst: io.MultiWriter(f, digest), cancel: cancel}
	cfg.Stdout, cfg.Stderr = out, out
	runErr := sandbox.Run(cmdCtx, cfg)
	timedOut := cmdCtx.Err() == context.DeadlineExceeded
	if err := errors.Join(f.Sync(), exports.Sync(), ctx.Err()); err != nil {
		return "", false, err
	}
	var failure string
	switch {
	case out.err == errTriageOutputLimit:
		failure = out.err.Error()
	case out.err != nil:
		return "", false, out.err
	case timedOut:
		failure = "command deadline exceeded"
	case runErr != nil:
		exit, ok := errors.AsType[*exec.ExitError](runErr)
		if !ok {
			return "", false, runErr
		}
		failure = exit.Error()
	}
	status := "success partial=false"
	if failure != "" {
		status = "failed (" + failure + ") partial=true"
		re, start = nil, 1 // Always show diagnostics on failure.
	}
	body, err := triagePreview(ctx, io.NewSectionReader(f, 0, int64(out.size)), re, start)
	if err != nil {
		return "", false, err
	}
	return fmt.Sprintf("case/exports/%s %s bytes=%d sha256=%x\n%s", name, status, out.size, digest.Sum(nil), body), failure == "", nil
}

// Some tools force terminal styling even on pipes. Remove just SGR sequences
// from the display. The original bytes and their digest stay untouched.
var terminalStyle = regexp.MustCompile("\\x1b\\[[0-9;:]*m")

func triagePreview(ctx context.Context, src io.Reader, match *regexp.Regexp, start int) (string, error) {
	r := bufio.NewReaderSize(src, 64<<10)
	var body strings.Builder
	var line, shown, skipped int
	var continuation, styled bool
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		row, err := r.ReadSlice('\n')
		if err == io.EOF && len(row) == 0 {
			break
		}
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return "", err
		}
		tail := continuation
		continuation = err == bufio.ErrBufferFull
		if tail {
			continue
		}
		line++
		if line < start {
			continue
		}
		row = bytes.TrimSuffix(bytes.TrimSuffix(row, []byte("\n")), []byte("\r"))
		if bytes.IndexByte(row, 0x1b) >= 0 {
			plain := terminalStyle.ReplaceAll(row, nil)
			styled = styled || len(plain) != len(row)
			row = plain
		}
		if match != nil {
			if continuation { // A partial line can produce false regexp matches.
				skipped++
				continue
			}
			if !match.Match(row) {
				continue
			}
		}
		if !utf8.Valid(row) || bytes.IndexByte(row, 0) >= 0 {
			row = []byte("[binary, see export]")
		} else if bytes.IndexFunc(row, func(r rune) bool { return r != '\t' && !unicode.IsPrint(r) }) >= 0 {
			row = []byte("[escaped] " + strconv.Quote(string(row)))
		}
		prefix := fmt.Sprintf("%d: ", line)
		room := triagePreviewBytes - body.Len() - len(prefix) - 1
		if shown == triagePreviewLines || shown > 0 && len(row) > room {
			fmt.Fprintf(&body, "[preview truncated, continue with start=%d]\n", line)
			break
		}
		body.WriteString(prefix)
		if len(row) > room {
			const clip = " [line clipped, see export]"
			row = row[:room-len(clip)]
			for !utf8.Valid(row) {
				row = row[:len(row)-1]
			}
			body.Write(row)
			body.WriteString(clip)
		} else {
			body.Write(row)
		}
		body.WriteByte('\n')
		shown++
	}
	if skipped > 0 {
		fmt.Fprintf(&body, "[filter skipped %d lines of 64 KiB or longer]\n", skipped)
	}
	if body.Len() == 0 {
		return "[no lines selected]\n", nil
	}
	if styled {
		body.WriteString("[terminal formatting removed in preview]\n")
	}
	return body.String(), nil
}

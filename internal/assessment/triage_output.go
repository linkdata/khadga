package assessment

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
)

const triageOutputLimit = 128 << 20
const maxLineBytes = 1 << 20
const completeLinesHeader = "complete lines="

// Keep the room available on the original turn to reproduce the result later.
type outputBudget struct {
	Bytes       int `json:"bytes"`
	Tokens      int `json:"tokens"`
	header      string
	diagnostics string
	endLine     int
	readOnly    bool // A saved record lookup can page even failed output.
}

func (b outputBudget) fits(text string) bool {
	raw, err := json.Marshal(text)
	return err == nil && len(raw)-2 <= b.Bytes && estimateTokens(string(raw[1:len(raw)-1])) <= b.Tokens
}

var errTriageOutputLimit = errors.New("triage output exceeds 128 MiB")
var errPreviewSpace = errors.New("no room for the tool result header")
var triageExportID = regexp.MustCompile(`^turn-[0-9]{3,}$`)

type triageExport struct {
	ID       string `json:"id"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	Failure  string `json:"failure,omitempty"`
	Guide    bool   `json:"guide,omitempty"`
	verified *syscall.Stat_t
}

type triageView struct {
	Text     string `json:"-"` // The chat retains the preview. Checkpoints retain its hash.
	Lines    []int  `json:"lines"`
	Complete []int  `json:"complete"` // Text displayed in full, excluding binary and clipped rows.
}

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

func captureTriage(ctx context.Context, cfg sandbox.Config, dir *os.File, id string, execute func(context.Context, sandbox.Config) error) (x triageExport, err error) {
	if err := ctx.Err(); err != nil {
		return x, err
	}
	if !triageExportID.MatchString(id) {
		return x, errors.New("invalid triage export ID")
	}
	dest := fmt.Sprintf("/proc/self/fd/%d/%s.out", cfg.Exports.Fd(), id)
	if _, err := os.Lstat(dest); err == nil {
		return x, os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return x, err
	}
	// Keep the in-flight output out of the worker mount. Its presence on
	// restart means effects on /work are uncertain and must not be repeated.
	const pending = "pending.out"
	f, err := localfile.OpenAt(dir, pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return x, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := dir.Sync(); err != nil {
		return x, errors.Join(err, syscall.Unlinkat(int(dir.Fd()), pending))
	}

	cmdCtx, cancel := context.WithTimeout(ctx, limits.LongCommand)
	defer cancel()
	digest := sha256.New()
	out := &triageCapture{dst: io.MultiWriter(f, digest), cancel: cancel}
	cfg.Stdout, cfg.Stderr = out, out
	runErr := execute(cmdCtx, cfg)
	timedOut := cmdCtx.Err() == context.DeadlineExceeded
	if err := errors.Join(f.Sync(), ctx.Err()); err != nil {
		return x, err
	}
	var failure string
	switch {
	case out.err == errTriageOutputLimit:
		failure = out.err.Error()
	case out.err != nil:
		return x, out.err
	case timedOut:
		failure = "command deadline exceeded"
	case runErr != nil:
		exit, ok := errors.AsType[*exec.ExitError](runErr)
		if !ok {
			return x, runErr
		}
		failure = exit.Error()
	}
	// Link without replacing anything. A crash before both directories
	// are synced leaves a pending file or an export without a receipt.
	if err := os.Link(fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), pending), dest); err != nil {
		return x, err
	}
	if err := cfg.Exports.Sync(); err != nil {
		return x, err
	}
	if err := syscall.Unlinkat(int(dir.Fd()), pending); err != nil {
		return x, err
	}
	if err := dir.Sync(); err != nil {
		return x, err
	}
	return triageExport{ID: id, Bytes: out.size, SHA256: fmt.Sprintf("%x", digest.Sum(nil)), Failure: failure}, nil
}

func (x triageExport) view(ctx context.Context, exports *os.File, match string, start int, budget outputBudget) (triageView, error) {
	if !triageExportID.MatchString(x.ID) || x.Bytes < 0 || x.Bytes > triageOutputLimit || start < 0 {
		return triageView{}, errors.New("invalid triage export or preview")
	}
	f, err := localfile.OpenAt(exports, x.ID+".out", os.O_RDONLY)
	if err != nil {
		return triageView{}, err
	}
	defer f.Close()
	var re *regexp.Regexp
	path := "/project/case/exports/" + x.ID + ".out"
	status := "success partial=false"
	if x.Failure != "" {
		status = "failed (" + x.Failure + ") partial=true [Cite only the failure or limitation. Verify on original evidence.]"
		if !budget.readOnly {
			budget.diagnostics = path
			start, match = 1, "" // Show diagnostics on the original failure.
		}
	}
	if match != "" {
		re, err = regexp.Compile(match)
		if err != nil {
			return triageView{}, err
		}
	}

	if x.Guide {
		status += " skill mounted"
	}
	budget.header += fmt.Sprintf("%s %s bytes=%d sha256=%s ", path, status, x.Bytes, x.SHA256) + completeLinesHeader
	var v triageView
	err = x.verifyBytes(ctx, f, func(r io.Reader) error {
		var err error
		v, err = triagePreview(ctx, r, re, start, budget)
		return err
	})
	if err != nil {
		return triageView{}, err
	}
	return v, nil
}

// lineRanges formats the ascending line numbers in a verified preview.
func lineRanges(lines []int) string {
	if len(lines) == 0 {
		return "none"
	}
	var b strings.Builder
	for i := 0; i < len(lines); i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		first := lines[i]
		b.WriteString(strconv.Itoa(first))
		for i+1 < len(lines) && lines[i+1] == lines[i]+1 {
			i++
		}
		if lines[i] != first {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(lines[i]))
		}
	}
	return b.String()
}

// Verify the exact bytes used for display and the unseen tail in one
// pass, independently of any earlier verification at mount time.
func (x triageExport) verifyBytes(ctx context.Context, f *os.File, display func(io.Reader) error) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || x.Bytes < 0 || x.Bytes > triageOutputLimit || info.Size() != int64(x.Bytes) {
		return fmt.Errorf("invalid triage export %s", x.ID)
	}
	src := io.NewSectionReader(f, 0, int64(x.Bytes)+1)
	digest := sha256.New()
	if display != nil {
		if err := display(io.TeeReader(src, digest)); err != nil {
			return err
		}
	}
	if _, err := io.Copy(digest, src); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := src.Seek(0, io.SeekCurrent)
	if err != nil || n != int64(x.Bytes) || fmt.Sprintf("%x", digest.Sum(nil)) != x.SHA256 {
		return fmt.Errorf("triage export %s changed", x.ID)
	}
	return nil
}

// Some tools force terminal styling even on pipes. Remove just SGR sequences
// from the display. The original bytes and their digest stay untouched.
var terminalStyle = regexp.MustCompile("\\x1b\\[[0-9;:]*m")

func triagePreview(ctx context.Context, src io.Reader, match *regexp.Regexp, start int, budget outputBudget) (triageView, error) {
	r := bufio.NewReaderSize(src, maxLineBytes)
	var ends []int
	var v triageView
	var body strings.Builder
	var line, skipped, tokens int
	var continuation, styled, outsideRange bool
	for {
		if err := ctx.Err(); err != nil {
			return triageView{}, err
		}
		row, err := r.ReadSlice('\n')
		if err == io.EOF && len(row) == 0 {
			break
		}
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return triageView{}, err
		}
		tail := continuation
		continuation = err == bufio.ErrBufferFull
		if tail {
			continue
		}
		line++
		if budget.endLine > 0 && line > budget.endLine {
			outsideRange = true
			break
		}
		if line < start {
			outsideRange = true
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
		binary := !utf8.Valid(row) || bytes.IndexByte(row, 0) >= 0
		if binary {
			row = []byte("[binary, see export]")
		} else if bytes.IndexFunc(row, func(r rune) bool { return r != '\t' && !unicode.IsPrint(r) }) >= 0 {
			row = []byte("[escaped] " + strconv.Quote(string(row)))
		}
		if continuation {
			row = []byte("[line clipped, see export]")
		}
		offset := body.Len()
		fmt.Fprintf(&body, "%d: %s\n", line, row)
		tokens += estimateTokens(body.String()[offset:])
		ends = append(ends, body.Len())
		v.Lines = append(v.Lines, line)
		if !binary && !continuation {
			v.Complete = append(v.Complete, line)
		}
		// A clipped first row still needs the next selected line for continuation.
		if len(ends) > 1 && (tokens > budget.Tokens || body.Len() > budget.Bytes) {
			break
		}
	}
	var notices string
	if skipped > 0 {
		notices = fmt.Sprintf("[filter skipped %d lines of 1 MiB or longer]\n", skipped)
	}
	if styled {
		notices += "[terminal formatting removed in preview]\n"
	}

	// Account for the line ranges, continuation notice and JSON escaping.
	page := func(n int) triageView {
		view := triageView{Lines: v.Lines[:n]}
		if n > 0 {
			k, _ := slices.BinarySearch(v.Complete, v.Lines[n-1]+1)
			view.Complete = v.Complete[:k]
			view.Text = body.String()[:ends[n-1]]
		}
		if n < len(ends) {
			if budget.diagnostics != "" {
				view.Text += "[preview truncated, read " + budget.diagnostics + " for diagnostics]\n"
			} else if budget.endLine > 0 {
				view.Text += fmt.Sprintf("[preview truncated, continue with start=%d end=%d]\n", v.Lines[n], budget.endLine)
			} else {
				view.Text += fmt.Sprintf("[preview truncated, continue with start=%d]\n", v.Lines[n])
			}
		}
		if budget.header != "" {
			view.Text = budget.header + lineRanges(view.Complete) + "\n" + view.Text
		}
		view.Text += notices
		return view
	}
	if len(ends) == 0 && skipped == 0 {
		if match != nil && outsideRange {
			hint := page(0)
			hint.Text += "[no lines selected in range. Omit line bounds to search all lines.]\n"
			if budget.fits(hint.Text) {
				return hint, nil
			}
		}
		notices = "[no lines selected]\n" + notices
	}
	full := page(len(ends))
	if budget.fits(full.Text) {
		return full, nil
	}
	n := sort.Search(len(ends), func(i int) bool { return !budget.fits(page(i + 1).Text) })
	if n > 0 {
		return page(n), nil
	}
	if len(ends) > 0 {
		// Never present a fragment as a complete record.
		v.Complete = nil
		body.Reset()
		fmt.Fprintf(&body, "%d: [line clipped, see export]\n", v.Lines[0])
		ends[0] = body.Len()
		if clipped := page(1); budget.fits(clipped.Text) {
			return clipped, nil
		}
	}
	return triageView{}, errPreviewSpace
}

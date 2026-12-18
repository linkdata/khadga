package assessment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestTriagePreview(t *testing.T) {
	preview := func(text string, match *regexp.Regexp, start int) string {
		t.Helper()
		got, err := triagePreview(t.Context(), strings.NewReader(text), match, start)
		if err != nil || !utf8.ValidString(got) {
			t.Fatalf("invalid preview: %.120q %v", got, err)
		}
		return got
	}
	re := regexp.MustCompile("^hit$")
	if got := preview("hit\nskip\nhit\r\nhit", re, 2); got != "3: hit\n4: hit\n" {
		t.Fatal(got)
	}
	if got := preview("skip\n", re, 0); !strings.Contains(got, "no lines selected") {
		t.Fatal(got)
	}
	text := strings.Repeat("x\n", 40)
	if got := preview(text, nil, 1); strings.Contains(got, "truncated") || !strings.HasSuffix(got, "40: x\n") {
		t.Fatal(got)
	}
	if got := preview(text+"y", nil, 1); !strings.Contains(got, "start=41") {
		t.Fatal(got)
	}
	wide := strings.Repeat("∑", 500)
	if got := preview(wide, nil, 0); !strings.Contains(got, "line clipped") || len(got) > triagePreviewBytes {
		t.Fatal(got)
	}
	if got := preview("x\n"+wide, nil, 0); !strings.Contains(got, "start=2") {
		t.Fatal(got)
	}
	huge := strings.Repeat("a", 1<<20) + "hit\nhit"
	if got := preview(huge, re, 0); !strings.HasPrefix(got, "2: hit\n") || !strings.Contains(got, "skipped 1") {
		t.Fatal(got)
	}
	if got := preview("\xff\n\x00\n\x1b[2J warning\nsafe", nil, 0); strings.Count(got, "[binary") != 2 || !strings.Contains(got, `3: [escaped] "\x1b[2J warning"`) || !strings.HasSuffix(got, "4: safe\n") {
		t.Fatal(got)
	}
	colored := "\x1b[2mdate\x1b[0m [\x1b[33m\x1b[1mwarning\x1b[0m] \x1b[1mreader unavailable\x1b[0m\nsecond\n"
	for _, filter := range []*regexp.Regexp{nil, regexp.MustCompile(`\[warning\] reader`)} {
		got := preview(colored, filter, 0)
		if !strings.HasPrefix(got, "1: date [warning] reader unavailable\n") || !strings.Contains(got, "formatting removed") || strings.Contains(got, "\x1b") {
			t.Fatalf("lost warning: %q", got)
		}
	}
}

func TestTriageOutputLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var data bytes.Buffer
	out := triageCapture{dst: &data, size: triageOutputLimit - 3, cancel: cancel}
	if n, err := out.Write([]byte("abc")); n != 3 || err != nil || ctx.Err() != nil {
		t.Fatalf("exact limit: %d %v", n, err)
	}
	if n, err := out.Write([]byte("d")); n != 0 || err != errTriageOutputLimit || ctx.Err() == nil || out.err != err || data.String() != "abc" {
		t.Fatalf("overflow: %d %v", n, err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	r, w := io.Pipe()
	r.Close()
	out = triageCapture{dst: w, cancel: cancel}
	if _, err := out.Write([]byte("a")); !errors.Is(err, io.ErrClosedPipe) || ctx.Err() == nil || out.err != err {
		t.Fatalf("storage error: %v", err)
	}
}

func TestTriageRejectsBeforeLaunch(t *testing.T) {
	for _, invalid := range []struct {
		match string
		start int
	}{{"(", 0}, {"", -1}} {
		msg, ok, err := runTriageTool(t.Context(), sandbox.Config{}, nil, 1, invalid.match, invalid.start)
		if ok || err != nil || !strings.Contains(msg, "Invalid") {
			t.Fatalf("invalid filter: %q %v", msg, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok, err := runTriageTool(ctx, sandbox.Config{}, nil, 1, "", 1); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled parent: %v", err)
	}
}

func TestTriageOutputSandbox(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires bubblewrap")
	}
	project := t.TempDir()
	ev := filepath.Join(project, "evidence")
	if err := os.Mkdir(ev, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ev, "image.raw"), []byte("ABC"), 0600); err != nil {
		t.Fatal(err)
	}
	exports, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer exports.Close()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := sandbox.Config{
		Binary: binary, Project: project, Activity: sandbox.Validate, ProjectMode: true,
		Args: []string{"triage-worker"}, Stdin: strings.NewReader(`{"program":"od","args":["-An","-tx1","evidence/image.raw"]}`),
	}
	run := func(turn int) (string, bool, error) {
		return runTriageTool(t.Context(), cfg, exports, turn, "never", 42)
	}
	got, ok, err := run(1)
	path := filepath.Join(exports.Name(), "turn-001.out")
	data, readErr := os.ReadFile(path)
	if err != nil || !ok || readErr != nil || strings.TrimSpace(string(data)) != "41 42 43" ||
		!strings.Contains(got, fmt.Sprintf("success partial=false bytes=%d sha256=%s", len(data), hash(string(data)))) ||
		!strings.Contains(got, "no lines selected") {
		t.Fatalf("%q %v %v", got, err, readErr)
	}
	if _, _, err := run(1); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate accepted: %v", err)
	}
	cfg.Stdin = strings.NewReader(`{"program":"od","args":["missing"]}`)
	got, ok, err = run(2)
	if err != nil || ok || !strings.Contains(got, "partial=true") || !strings.Contains(got, "missing") {
		t.Fatalf("expected diagnostics: %q %v", got, err)
	}
}

package assessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/sandbox"
)

func TestTriagePreview(t *testing.T) {
	budget := outputBudget{Bytes: maxRequestBytes, Tokens: 65_536}
	preview := func(text string, match *regexp.Regexp, start int) string {
		t.Helper()
		got, err := triagePreview(t.Context(), strings.NewReader(text), match, start, budget)
		if err != nil || !utf8.ValidString(got.Text) {
			t.Fatalf("invalid preview: %.120q %v", got.Text, err)
		}
		return got.Text
	}
	re := regexp.MustCompile("^hit$")
	if got := preview("hit\nskip\nhit\r\nhit", re, 2); got != "3: hit\n4: hit\n" {
		t.Fatal(got)
	}
	if got := preview("skip\n", re, 0); !strings.Contains(got, "no lines selected") {
		t.Fatal(got)
	}
	budget.Bytes = 24
	if got := preview("hit\nskip\n", re, 2); got != "[no lines selected]\n" {
		t.Fatal(got)
	}
	budget.Bytes = maxRequestBytes
	wide := strings.Repeat("a", 70_000) + "hit"
	if got := preview(wide+"\nlast", regexp.MustCompile("hit$"), 0); got != "1: "+wide+"\n" {
		t.Fatalf("matching line split or clipped: %.120q", got)
	}
	huge := strings.Repeat("a", maxLineBytes) + "hit\nhit"
	if got := preview("hit\n"+strings.Repeat("a", maxLineBytes+1), re, 2); !strings.Contains(got, "skipped 1") || strings.Contains(got, "Omit line bounds") {
		t.Fatal(got)
	}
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
	budget = outputBudget{Bytes: 512, Tokens: 1024}
	wide = strings.Repeat("∑", 300)
	if got := preview(wide, nil, 0); !strings.Contains(got, "line clipped") || len(got) > budget.Bytes {
		t.Fatal(got)
	}
	if got := preview("x\n"+wide, nil, 0); !strings.Contains(got, "start=2") {
		t.Fatal(got)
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

func TestTriageVerifiedViews(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var raw strings.Builder
	for i := range 48 {
		fmt.Fprintf(&raw, "%02x\n", i)
	}
	run := func(_ context.Context, cfg sandbox.Config) error {
		_, err := io.WriteString(cfg.Stdout, raw.String())
		return err
	}
	x, err := captureTriage(t.Context(), sandbox.Config{Exports: dir}, dir, "turn-001", limits.Command, run)
	if err != nil || x.Failure != "" || x.ID != "turn-001" || x.Bytes != raw.Len() ||
		x.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(raw.String()))) {
		t.Fatalf("receipt %+v: %v", x, err)
	}
	budget := outputBudget{Bytes: maxRequestBytes, Tokens: 65_536}
	for _, tt := range []struct {
		start, first, last    int
		match, want, complete string
	}{
		{0, 1, 48, "", "48: 2f\n", "1-48"},
		{41, 41, 48, "", "41: 28\n", "41-48"},
		{0, 41, 41, "^28$", "41: 28\n", "41"},
	} {
		view, err := x.view(t.Context(), dir, tt.match, tt.start, budget)
		if err != nil || !strings.Contains(view.Text, tt.want) || strings.Contains(view.Text, x.SHA256) ||
			!strings.Contains(view.Text, " complete lines="+tt.complete+"\n") ||
			len(view.Lines) != tt.last-tt.first+1 || !slices.Equal(view.Complete, view.Lines) {
			t.Fatalf("preview %+v: %v", view, err)
		}
		for i, n := range view.Lines {
			if n != tt.first+i {
				t.Fatalf("unexpected line %d at index %d", n, i)
			}
		}

	}
}

func TestTriagePageBudget(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	// Escaping quotes doubles their cost on the wire.
	raw := strings.Repeat(strings.Repeat(`"`, 80)+"\n", 90)
	x := triageExport{ID: "turn-001", Bytes: len(raw), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))}
	if err := os.WriteFile(filepath.Join(dir.Name(), x.ID+".out"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	for _, budget := range []outputBudget{
		{Bytes: maxRequestBytes, Tokens: 65_536},
		{Bytes: 2400, Tokens: 65_536},
		{Bytes: maxRequestBytes, Tokens: 1200},
	} {
		start, pages := 1, 0
		for start <= 90 {
			v, err := x.view(t.Context(), dir, "", start, budget)
			if err != nil || len(v.Lines) == 0 || !slices.Equal(v.Lines, v.Complete) {
				t.Fatalf("incomplete page at %d: %v", start, err)
			}
			encoded, err := json.Marshal(v.Text)
			if err != nil || len(encoded)-2 > budget.Bytes || estimateTokens(string(encoded[1:len(encoded)-1])) > budget.Tokens {
				t.Fatalf("page exceeds budget %+v: %v", budget, err)
			}
			for _, line := range v.Lines {
				if line != start {
					t.Fatalf("expected line %d, got %d", start, line)
				}
				start++
			}
			if start <= 90 && !strings.Contains(v.Text, fmt.Sprintf("start=%d]", start)) {
				t.Fatalf("missing continuation at %d", start)
			}
			pages++
		}
		if (pages == 1) != (budget.Bytes == maxRequestBytes && budget.Tokens == 65_536) {
			t.Fatalf("unexpected %d pages for budget %+v", pages, budget)
		}
	}
	x.Failure = "exit status 1"
	v, err := x.view(t.Context(), dir, "never", 10, outputBudget{Bytes: 1024, Tokens: 1024})
	if err != nil || len(v.Lines) == 0 || !slices.Equal(v.Complete, v.Lines) || !strings.Contains(v.Text, "read /project/case/exports/turn-001.out for diagnostics") ||
		!strings.Contains(v.Text, "Cite only the failure or limitation") || strings.Contains(v.Text, "start=") {
		t.Fatalf("invalid failure notice: %s (%v)", v.Text, err)
	}
}

func TestTriageChangedExport(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	// Change only the last byte, beyond the displayed page.
	budget := outputBudget{Bytes: 1024, Tokens: 1024}
	raw := strings.Repeat("x\n", 1<<20)
	x := triageExport{ID: "turn-001", Bytes: len(raw), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))}
	path := filepath.Join(dir.Name(), x.ID+".out")
	if err := os.WriteFile(path, []byte(raw[:len(raw)-1]+"y"), 0600); err != nil {
		t.Fatal(err)
	}
	if view, err := x.view(t.Context(), dir, "", 1, budget); err == nil || view.Text != "" || len(view.Complete) > 0 {
		t.Fatal("returned a preview from a changed export")
	}
	if _, err := x.view(t.Context(), dir, "", 1, budget); err == nil {
		t.Fatal("accepted a changed export")
	}
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := x.view(t.Context(), dir, "", 1, budget); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := x.view(t.Context(), dir, "", 1, budget); err == nil {
		t.Fatal("accepted a multiply linked export")
	}
}

func TestTriageCompleteLines(t *testing.T) {
	budget := outputBudget{Bytes: 1024, Tokens: 1024}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for _, tt := range []struct {
		raw, match, failure string
		lines, complete     []int
		want                string
	}{
		{"safe\n\xff\n\x00\nlast", "", "", []int{1, 2, 3, 4}, []int{1, 4}, "1,4"},
		{strings.Repeat("x", budget.Bytes) + "\nlast", "", "", []int{1}, nil, "none"},
		{"safe\n" + strings.Repeat("x", budget.Bytes), "", "", []int{1}, []int{1}, "1"},
		{strings.Repeat("\x1b[m", maxLineBytes/3+1) + "\nlast", "", "", []int{1, 2}, []int{2}, "2"},
		{"a\na\na\nb\na", "a", "", []int{1, 2, 3, 5}, []int{1, 2, 3, 5}, "1-3,5"},
		{"a", "b", "", nil, nil, "none"},
		{"error", "never", "exit status 1", []int{1}, []int{1}, "1"},
	} {
		data := []byte(tt.raw)
		x := triageExport{ID: "turn-001", Bytes: len(data), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Failure: tt.failure}
		if err := os.WriteFile(filepath.Join(dir.Name(), x.ID+".out"), data, 0600); err != nil {
			t.Fatal(err)
		}
		view, err := x.view(t.Context(), dir, tt.match, 1, budget)
		header, _, _ := strings.Cut(view.Text, "\n")
		if err != nil || !slices.Equal(view.Lines, tt.lines) || !slices.Equal(view.Complete, tt.complete) ||
			!strings.HasSuffix(header, " complete lines="+tt.want) {
			t.Fatalf("preview %+v: %v", view, err)
		}
	}
}

func TestTriageRejectsBeforeLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := captureTriage(ctx, sandbox.Config{}, nil, "turn-001", limits.Command, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled parent: %v", err)
	}
	if _, err := captureTriage(t.Context(), sandbox.Config{}, nil, "../turn-001", limits.Command, nil); err == nil {
		t.Fatal("accepted a path as an export ID")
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
	if err := os.WriteFile(filepath.Join(ev, "capture.bin"), []byte("ABC"), 0600); err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(project, "case/exports")
	if err := os.MkdirAll(exportDir, 0700); err != nil {
		t.Fatal(err)
	}
	exports, err := os.Open(exportDir)
	if err != nil {
		t.Fatal(err)
	}
	defer exports.Close()
	dir, err := os.Open(filepath.Join(project, "case"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := sandbox.Config{
		Binary: binary, Project: project, Exports: exports, Activity: sandbox.Validate, ProjectMode: true,
		Args: []string{"triage-worker"}, Stdin: strings.NewReader(`{"command":"od -An -tx1 /project/evidence/S1"}`),
	}
	cfg.Inputs = testInputs(t, cfg.Project)
	x, err := captureTriage(t.Context(), cfg, dir, "turn-001", limits.Command, sandbox.Run)
	if err != nil || x.Failure != "" {
		t.Fatalf("capture %+v: %v", x, err)
	}
	budget := outputBudget{Bytes: maxRequestBytes, Tokens: 65_536}
	got, err := x.view(t.Context(), exports, "never", 42, budget)
	path := filepath.Join(exports.Name(), "turn-001.out")
	data, readErr := os.ReadFile(path)
	if err != nil || readErr != nil || strings.TrimSpace(string(data)) != "41 42 43" ||
		x.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) ||
		!strings.Contains(got.Text, fmt.Sprintf("success partial=false bytes=%d ", len(data))) ||
		!strings.Contains(got.Text, "no lines selected") || len(got.Lines) != 0 {
		t.Fatalf("%+v %v %v", got, err, readErr)
	}
	if _, err := captureTriage(t.Context(), cfg, dir, "turn-001", limits.Command, sandbox.Run); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate accepted: %v", err)
	}
	cfg.Stdin = strings.NewReader(`{"command":"od missing"}`)
	x, err = captureTriage(t.Context(), cfg, dir, "turn-002", limits.Command, sandbox.Run)
	if err != nil || x.Failure == "" {
		t.Fatalf("expected failure %+v: %v", x, err)
	}
	got, err = x.view(t.Context(), exports, "never", 42, budget)
	if err != nil || !slices.Equal(got.Complete, got.Lines) || !strings.Contains(got.Text, "partial=true") || !strings.Contains(got.Text, "missing") {
		t.Fatalf("expected diagnostics: %+v %v", got, err)
	}
}

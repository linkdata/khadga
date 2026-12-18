package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

const sample = "Å one\nβ two\nC three\nD four\n"

func TestProbeRanges(t *testing.T) {
	split := strings.Index(sample, "C")
	for _, tc := range []struct {
		turn, offset int
		text         string
		more         bool
	}{
		{1, 0, sample[:split], true}, {2, split, sample[split:], false},
	} {
		got, err := readPage(sample, tc.turn, tc.offset)
		var p page
		if err != nil || json.Unmarshal([]byte(got), &p) != nil || p.Offset != tc.offset || p.Next != tc.offset+len(tc.text) || p.Truncated != tc.more || p.Text != tc.text {
			t.Fatalf("bad range %q: %v", got, err)
		}
	}
	for _, args := range [][2]int{{0, 0}, {1, 1}, {2, 0}, {2, split - 1}, {2, split + 1}, {2, math.MaxInt}, {3, len(sample)}} {
		if _, err := readPage(sample, args[0], args[1]); err == nil {
			t.Errorf("accepted unexpected read %v", args)
		}
	}
	for _, text := range []string{"", "one\n", "a\n\nb", "a\n \n", "a\nb\x00", "a\nb\xff", "a\nb\r\n", strings.Repeat("x\n", 201), strings.Repeat("x", 8191) + "\ny", strings.Repeat(`"`, 8190) + "\ny", "a\nb\u202e"} {
		if _, err := pages(text); err == nil {
			t.Errorf("accepted invalid %d-byte export", len(text))
		}
	}
	for _, text := range []string{strings.Repeat("x\n", 200), strings.Repeat("x", 8190) + "\ny"} {
		if _, err := pages(text); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProbeCitation(t *testing.T) {
	want := fmt.Sprintf("Source: %s\nRange 0: β two\nRange %d: C three\nFinding: Example\nLimitation: Partial\n", sourcePath, strings.Index(sample, "C"))
	if err := checkFinding(sample, want); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{sourcePath, "other"}, {"Range 0", "Range 1"}, {"β two", "C three"}, {"C three", "three"}, {"C three", "invented"}, {"Example", " "}, {"Partial", ""}, {"Limitation", "Conclusion"}} {
		if checkFinding(sample, strings.Replace(want, change[0], change[1], 1)) == nil {
			t.Errorf("accepted changed citation %v", change)
		}
	}
}

func startProbe(t *testing.T, label string) (string, record) {
	t.Helper()
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 for Linux namespace tests")
	}
	root := privateRoot(t)
	src := filepath.Join(t.TempDir(), "private-name.txt")
	if err := os.WriteFile(src, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := Run(ctx, root, "", settings.Defaults(), Options{Export: src, Monitor: cancelAt{label, cancel}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected interruption at %s: %v", label, err)
	}
	return root, checkpointFile(t, root, nil)
}

func TestSandboxProbeReplay(t *testing.T) {
	root, r := startProbe(t, `turn 1] "tool"`)
	cfg := settings.Defaults()
	if len(r.Replay) != 1 || r.Sessions[0].Requests != 1 || !r.Metrics.Probe || r.Metrics.Limits["calls"] != 3 || r.Metrics.Limits["turns"] != 5 {
		t.Fatal("missing first receipt or incorrect probe budget")
	}
	project := filepath.Join(root, "project")
	path := filepath.Join(project, findingPath)
	for i, label := range []string{`turn 2] "tool"`, `turn 3] "call write`, `turn 3] "tool"`} {
		ctx, cancel := context.WithCancel(t.Context())
		_, err := Run(ctx, root, "", cfg, Options{Resume: true, Monitor: cancelAt{label, cancel}})
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: %v", label, err)
		}
		next := checkpointFile(t, root, nil)
		if !next.Sessions[0].Deadline.Equal(r.Sessions[0].Deadline) || next.Sessions[0].Requests != min(i+2, 3) || len(next.Replay) != min(i+2, 3) {
			t.Fatal("changed deadline or repeated a call")
		}
		data, err := os.ReadFile(path)
		if err != nil || (len(data) > 0) != (i == 2) {
			t.Fatalf("unexpected write: %v", err)
		}
	}
	stamp := time.Unix(1, 0)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := Run(t.Context(), root, "", cfg, Options{Resume: true})
		if err != nil || got.Outcome != probePassed || len(got.Phases) != 2 || len(got.Phases[1].Turns) != 4 || len(got.Phases[1].Calls) != 3 {
			t.Fatalf("resume: %v, %+v", err, got)
		}
	}
	last := checkpointFile(t, root, nil)
	if len(last.Replay) != 0 || last.Sessions[0].Requests != 4 || checkFinding(sample, last.Sessions[0].Content) != nil {
		t.Fatal("missing verified finding")
	}
	if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(stamp) {
		t.Fatal("repeated write")
	}
	if _, err := os.Stat(filepath.Join(project, marker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("probe created a release marker")
	}
	chat, err := os.ReadFile(filepath.Join(root, "chat.jsonl"))
	if err != nil || bytes.Contains(chat, []byte("private-name")) || bytes.Count(chat, []byte(`"role":"call"`)) != 3 || bytes.Count(chat, []byte(`"role":"tool"`)) != 3 || bytes.Count(chat, []byte(`"role":"interruption"`)) != 4 {
		t.Fatal("missing or duplicate chat events")
	}
	if err := os.WriteFile(path, []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := Run(t.Context(), root, "", cfg, Options{Resume: true}); err == nil || got.Outcome == probePassed {
		t.Fatal("accepted changed finding")
	}
}

func TestSandboxProbeInvalidReplay(t *testing.T) {
	for name, mutate := range map[string]func(*record){
		"changed data":     func(r *record) { r.Replay[1].Result += " " },
		"missing exchange": func(r *record) { r.Replay = r.Replay[:1] },
		"misordered":       func(r *record) { r.Replay[0], r.Replay[1] = r.Replay[1], r.Replay[0] },
		"duplicate ID":     func(r *record) { r.Phases[1].Calls[1].ID = r.Phases[1].Calls[0].ID },
		"wrong offset":     func(r *record) { r.Phases[1].Calls[1].Offset++ },
		"source":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			root, _ := startProbe(t, `turn 2] "tool"`)
			if mutate != nil {
				checkpointFile(t, root, mutate)
			} else if err := os.WriteFile(filepath.Join(root, "project", sourcePath), []byte(sample+"extra\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Run(t.Context(), root, "", settings.Defaults(), Options{Resume: true}); err == nil {
				t.Fatal("resumed unverified exchange")
			}
			if info, err := os.Stat(filepath.Join(root, "project", findingPath)); err != nil || info.Size() != 0 {
				t.Fatal("unexpected write")
			}
		})
	}
}

func TestSandboxProbeDisconnect(t *testing.T) {
	root, r := startProbe(t, `turn 3] "tool"`)
	// Drop the stream after an accepted write, before the final answer.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {")
	}))
	defer server.Close()
	relay, err := sandbox.StartRelay(t.Context(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	cfg := settings.Defaults()
	s := run{record: r, socket: relay.Socket, project: filepath.Join(root, "project"), model: modelTask{ID: "synthetic", Turns: 5, FirstOutput: int64(time.Second), Port: cfg.Model.InnerPort}}
	s.binary, err = os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s.root, err = fixtureDir(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.root.Close()
	s.log, err = resumeTranscript(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.submit(t.Context(), cfg.Limits.Item, sandbox.Probe, "probe", probePrompt)
	s.log.close()
	if err == nil || s.Stopped || len(s.Phases[1].Disconnects) != 1 || s.Sessions[0].Requests != 4 {
		t.Fatalf("lost disconnect or request: %v", err)
	}
	got, err := Run(t.Context(), root, "", cfg, Options{Resume: true})
	if err != nil || got.Outcome != probePassed || len(got.Phases[1].Calls) != 3 || checkpointFile(t, root, nil).Sessions[0].Requests != 5 {
		t.Fatalf("resume after disconnect: %v", err)
	}
}

func TestProbeBudget(t *testing.T) {
	cfg := settings.Defaults()
	cfg.Limits.Turns = 3
	root := privateRoot(t)
	if _, err := Run(t.Context(), root, "", cfg, Options{Export: "unused"}); err == nil || !strings.Contains(err.Error(), "four model turns") {
		t.Fatalf("started impossible probe: %v", err)
	}
	if names, err := os.ReadDir(root); err != nil || len(names) != 0 {
		t.Fatal("created files despite insufficient turns")
	}
}

func TestProbeRefusesUncitedWrite(t *testing.T) {
	root, r := startProbe(t, `turn 2] "tool"`)
	s := run{record: r}
	var err error
	s.root, err = fixtureDir(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.root.Close()
	s.log, err = resumeTranscript(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.close()
	var proposal result
	if err := json.Unmarshal([]byte(`{"call_id":"third","stats":{},"output":[{"type":"function_call","call_id":"third","name":"write","arguments":"{\"path\":\"04_case/findings.md\",\"content\":\"unsupported\"}"}]}`), &proposal); err != nil {
		t.Fatal(err)
	}
	if content, err := s.checkpoint(proposal); err == nil || content != "" || s.Sessions[0].ID != "" || len(s.Replay) != 2 {
		t.Fatal("authorized an uncited finding")
	}
}

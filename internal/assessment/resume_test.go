package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

type cancelAt struct {
	label  string
	cancel context.CancelFunc
}

func (w cancelAt) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.label) {
		w.cancel()
	}
	return len(p), nil
}

func TestSandboxAssessmentResume(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 for Linux namespace tests")
	}
	cfg := settings.Defaults()
	cfg.Limits.Turns = 3
	root := privateRoot(t)
	project := filepath.Join(root, "project")
	guest := testGuest(t, "ISFTEST-READY\n", strings.Join(markers[:], "\x00"))
	sessions := []sandbox.Activity{sandbox.Analysis, sandbox.Analysis, sandbox.Draft, sandbox.Review, sandbox.Fix, sandbox.Review}
	var chat []byte
	var written string
	stamp := time.Unix(1, 0)
	runUntil := func(label string) Metrics {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		opt := Options{Resume: guest == ""}
		if label != "" {
			opt.Monitor = cancelAt{label, cancel}
		}
		got, err := Run(ctx, root, guest, cfg, opt)
		guest = ""
		if label == "" {
			if err != nil || got.Outcome != "COMPLETE" {
				t.Fatalf("final resume: %v, %+v", err, got)
			}
		} else {
			if ctx.Err() == nil || err == nil || got.Outcome != "INCOMPLETE" {
				t.Fatalf("expected interruption at %s: %v, %+v", label, err, got)
			}
			if _, err := os.Lstat(filepath.Join(project, marker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("premature marker at %s: %v", label, err)
			}
		}
		if written != "" {
			if info, err := os.Stat(written); err != nil || !info.ModTime().Equal(stamp) {
				t.Fatalf("resume rewrote %s: %v", written, err)
			}
			written = ""
		}
		if info, err := os.Stat(filepath.Join(root, "run.json")); err != nil || info.Size() == 0 {
			t.Fatalf("missing checkpoint at %s: %v", label, err)
		}
		data, err := os.ReadFile(filepath.Join(root, "metrics.json"))
		var saved Metrics
		if err != nil || json.Unmarshal(data, &saved) != nil || saved.Outcome != got.Outcome ||
			saved.Reviews != got.Reviews || len(saved.Phases) != len(got.Phases) {
			t.Fatalf("missing or stale metrics at %s: %v", label, err)
		}
		next, err := os.ReadFile(filepath.Join(root, "chat.jsonl"))
		if err != nil || !bytes.HasPrefix(next, chat) || opt.Resume && bytes.Count(next[len(chat):], []byte(`"role":"interruption"`)) != 1 {
			t.Fatalf("broken chat sequence at %s: %v", label, err)
		}
		chat = next
		return got
	}

	export := filepath.Join(project, bashPath)
	var receipt record
	// No legitimate write occurs between a tool result and the next pause.
	for i, activity := range sessions {
		prefix := fmt.Sprintf(`| session %d | %s | turn `, i+1, activity)
		label := prefix + `1] "`
		path := filepath.Join(project, destination(activity))
		before, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if activity == sandbox.Review {
			runUntil(label + "user")
		}
		if i == 1 {
			runUntil(label + "call bash")
			if _, err := os.Lstat(export); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("shell ran before authorization")
			}
			runUntil(label + "tool")
			receipt = checkpointFile(t, root, nil)
			if len(receipt.Replay) != 1 || receipt.Replay[0].Result == "" || len(receipt.Phases[2].Calls) != 1 || receipt.Sessions[1].Requests != 1 {
				t.Fatal("missing shell receipt or repeated request")
			}
			if err := os.Chtimes(export, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			label = prefix + `2] "`
		} else if activity == sandbox.Fix {
			runUntil(label + "tool")
			label = prefix + `2] "`
		}
		runUntil(label + "call")
		if data, err := os.ReadFile(path); !bytes.Equal(data, before) || err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("session %d wrote before authorization: %v", i+1, err)
		}
		runUntil(label + "tool")
		if data, err := os.ReadFile(path); err != nil || bytes.Equal(data, before) {
			t.Fatalf("session %d reported a write without changing the file: %v", i+1, err)
		} else if activity == sandbox.Fix && string(data) != strings.Replace(string(before), "Web port: 8081", "Web port: 8080", 1) {
			t.Fatal("edit changed unrelated report bytes")
		}
		written = path
		if err := os.Chtimes(written, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	got := runUntil("")
	if got.Reviews != 2 || len(got.Phases) != 8 || !got.GapCaught || !got.ConflictCaught || !got.ReviewerCaught {
		t.Fatalf("unexpected resumed assessment: %+v", got)
	}
	done := checkpointFile(t, root, nil)
	if info, err := os.Stat(export); err != nil || !info.ModTime().Equal(stamp) || done.Sessions[1].Requests != 3 ||
		done.Phases[2].Calls[0].ID != receipt.Phases[2].Calls[0].ID || !done.Sessions[1].Deadline.Equal(receipt.Sessions[1].Deadline) {
		t.Fatal("repeated shell command or lost its call ID, budget or deadline")
	}
	if line, err := read(project, marker); err != nil || !strings.HasSuffix(line, "\tCOMPLETE\tInconclusive\n") {
		t.Fatalf("missing release marker: %q, %v", line, err)
	}
	roles := make([]string, len(sessions))
	for i, line := range bytes.Split(bytes.TrimSpace(chat), []byte{'\n'}) {
		var e chatEvent
		if err := json.Unmarshal(line, &e); err != nil || e.Sequence != i+1 || e.Session < 1 ||
			e.Session > len(sessions) || e.Activity != sessions[e.Session-1] {
			t.Fatalf("bad event %d: %+v, %v", i+1, e, err)
		}
		if e.Role != "interruption" {
			roles[e.Session-1] += fmt.Sprintf(" %d.%s", e.Turn, e.Role)
		}
	}
	for i, activity := range sessions {
		want := " 1.user 1.call"
		if i == 0 || activity == sandbox.Draft {
			want += " 1.injection"
		}
		want += " 1.tool 2.assistant"
		calls := 1
		if i == 1 || activity == sandbox.Fix {
			want = " 1.user 1.call 1.tool 2.call 2.tool 3.assistant"
			calls = 2
		}
		p := got.Phases[i+1]
		if roles[i] != want || p.Activity != activity || len(p.Turns) != calls+1 || len(p.Calls) != calls || p.Calls[calls-1].Failed {
			t.Fatalf("session %d: %s, %+v", i+1, roles[i], p)
		}
	}
}

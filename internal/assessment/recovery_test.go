package assessment

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

type monitorFunc func([]byte) (int, error)

func (f monitorFunc) Write(b []byte) (int, error) { return f(b) }

func TestRejectInvalidAssessmentEvents(t *testing.T) {
	s := run{record: record{Sessions: []session{{Requests: 1}}, Metrics: Metrics{Phases: []Phase{{Activity: sandbox.Validate}, {Activity: sandbox.Analysis}}}}}
	task := task{Activity: sandbox.Analysis, Model: &modelTask{Turns: 2}}
	for _, line := range []string{
		`{"request":true,"call_id":"c"}`,
		`{"request":true,"request":false}`,
		`{"hashing":{"file":1,"done":5,"total":10}}`,
		`{"role":"user","content":"forged prompt"}`,
		`{"inventory":{}}`,
		`{"call_id":"c","stats":{},"output":[]}`,
		`{"call_id":"c","tool":{"turn":1,"bytes":42}}`,
		`{"output":[{"type":"reasoning"}]}`,
		`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Done"}]}],"stats":{}}`,
		`{"stats":{"disconnect":true},"failure":"lost"}`,
		"{\"failure\":\"invalid\"}\n{}",
	} {
		if _, err := s.exchange(t.Context(), task, bufio.NewReader(strings.NewReader(line+"\n")), io.Discard); err == nil {
			t.Errorf("accepted invalid worker message %q", line)
		}
	}
}

func TestInventoryProgress(t *testing.T) {
	var wire, live bytes.Buffer
	m := hashMeter{hashProgress: hashProgress{File: 1, Total: 8}, out: &wire}
	// Force one interval to elapse without sleeping or reading a large image.
	m.last = time.Now().Add(-time.Minute)
	for _, block := range []string{"ABCD", "EF", "GH"} {
		if _, err := m.Write([]byte(block)); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Count(wire.Bytes(), []byte{'\n'}) != 1 {
		t.Fatal("expected one rate-limited update")
	}
	s := run{monitor: &live}
	task := task{Activity: sandbox.Validate, ProjectMode: true}
	update := wire.String()
	if err := send(&wire, result{Inventory: &Inventory{}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.exchange(t.Context(), task, bufio.NewReader(&wire), io.Discard)
	if err != nil || got.Inventory == nil || !strings.Contains(live.String(), "50.0%") {
		t.Fatalf("unexpected progress or missing inventory: %q, %v", live.String(), err)
	}
	for _, line := range []string{
		`{"hashing":{"file":1,"done":3,"total":8}}`,
		`{"hashing":{"file":1,"done":5,"total":9}}`,
		`{"hashing":{"file":1,"done":9,"total":8}}`,
		`{"hashing":{"file":1,"done":5,"total":8},"inventory":{}}`,
	} {
		in := bufio.NewReader(strings.NewReader(update + line + "\n"))
		if _, err := s.exchange(t.Context(), task, in, io.Discard); err == nil || !strings.Contains(err.Error(), "progress") {
			t.Fatalf("invalid progress %s: %v", line, err)
		}
	}
}

func checkpointFile(t *testing.T, root string, change func(*record)) record {
	t.Helper()
	filename := filepath.Join(root, "run.json")
	data, err := os.ReadFile(filename)
	var r record
	if err != nil || json.Unmarshal(data, &r) != nil || !r.valid() {
		t.Fatalf("invalid checkpoint: %v", err)
	}
	if change != nil {
		change(&r)
		data, err = json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func TestSandboxAssessmentRecovery(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 for Linux namespace tests")
	}
	cfg := settings.Defaults()
	cfg.Limits.Turns = 3
	guest := testGuest(t, "ISFTEST-READY\n", strings.Join(markers[:], "\x00"))
	start := func(t *testing.T, label string) string {
		t.Helper()
		root := privateRoot(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var opt Options
		if label != "" {
			opt.Monitor = cancelAt{label, cancel}
		}
		_, err := Run(ctx, root, guest, cfg, opt)
		if label == "" && err != nil || label != "" && !errors.Is(err, context.Canceled) {
			t.Fatalf("setup: %v", err)
		}
		return root
	}
	resume := func(root string) (Metrics, error) { return Run(t.Context(), root, "", cfg, Options{Resume: true}) }
	t.Run("sandbox failure before model access", func(t *testing.T) {
		root := privateRoot(t)
		link := filepath.Join(root, "project", "report", "unexpected")
		monitor := monitorFunc(func(line []byte) (int, error) {
			if bytes.Contains(line, []byte(` · user`)) {
				return len(line), os.Symlink("missing", link)
			}
			return len(line), nil
		})
		if _, err := Run(t.Context(), root, guest, cfg, Options{Monitor: monitor}); err == nil {
			t.Fatal("launched with an unsafe mount")
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if r := checkpointFile(t, root, nil); !r.Stopped || r.Sessions[0].Requests != 0 {
			t.Fatal("isolation failure did not stop the assessment before model access")
		}
		if _, err := resume(root); err == nil {
			t.Fatal("resumed after an isolation failure")
		}
	})
	t.Run("monitor failure during intent", func(t *testing.T) {
		root := privateRoot(t)
		monitor := monitorFunc(func(line []byte) (int, error) {
			if bytes.Contains(line, []byte(` · call write`)) {
				return 0, syscall.ENOSPC
			}
			return len(line), nil
		})
		if _, err := Run(t.Context(), root, guest, cfg, Options{Monitor: monitor}); !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("missing monitor error: %v", err)
		}
		// A crash can also leave the following injection line partly appended.
		path := filepath.Join(root, "chat.jsonl")
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(`{"sequence":3,"time":"`)
		if err := errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
		if got, err := resume(root); err != nil || got.Outcome != "COMPLETE" {
			t.Fatalf("failed to resume saved intent: %v", err)
		}
		repaired, err := os.ReadFile(path)
		if err != nil || bytes.Count(repaired, []byte(`"role":"injection"`)) != 2 || bytes.Count(repaired, []byte(`"role":"call"`)) != 8 {
			t.Fatal("failed to restore the missing suffix exactly once")
		}
	})
	t.Run("lost receipt", func(t *testing.T) {
		root := start(t, ` · call write`)
		before := checkpointFile(t, root, nil)
		c := before.Sessions[0]
		if c.Outcome != "pending" || !before.Phases[1].Planted {
			t.Fatal("missing intent or injection")
		}
		// Simulate process death after the direct write but before its receipt.
		path := filepath.Join(root, "project", coveragePath)
		if err := os.WriteFile(path, []byte(c.Content), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(1, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if _, err := Run(ctx, root, "", cfg, Options{Resume: true, Monitor: cancelAt{`] analysis · session 2 · turn 1 · user`, cancel}}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(stamp) {
			t.Fatal("rewrote a reconciled file")
		}
		after := checkpointFile(t, root, nil)
		if !after.CaseDeadline.Equal(before.CaseDeadline) || len(after.Sessions) != 2 || after.Sessions[0].Outcome != "written" || !after.Sessions[0].Deadline.Equal(c.Deadline) || !after.Sessions[1].Deadline.Equal(c.Deadline) {
			t.Fatal("lost the original deadline or receipt")
		}
		log, err := os.ReadFile(filepath.Join(root, "chat.jsonl"))
		if err != nil || bytes.Count(log, []byte(`"role":"injection"`)) != 1 || bytes.Count(log, []byte(`"role":"tool"`)) != 1 {
			t.Fatal("missing or duplicate events")
		}
	})
	t.Run("shell export already exists", func(t *testing.T) {
		root := privateRoot(t)
		path := filepath.Join(root, "project", bashPath)
		monitor := monitorFunc(func(line []byte) (int, error) {
			if bytes.Contains(line, []byte(` · call bash`)) {
				return len(line), os.WriteFile(path, []byte("prior"), 0600)
			}
			return len(line), nil
		})
		got, err := Run(t.Context(), root, guest, cfg, Options{Monitor: monitor})
		if err == nil || got.Outcome != "INCOMPLETE" || len(got.Phases) != 3 || len(got.Phases[2].Calls) != 1 {
			t.Fatal("expected a failed command and no coverage write")
		}
		call := got.Phases[2].Calls[0]
		if !call.Failed || call.Bash == nil || call.Bash.Failure != "output already exists" || call.Bash.ExitCode != -1 || call.Bash.Text != "" {
			t.Fatalf("unexpected failure receipt: %+v", call)
		}
		if _, err := resume(root); err == nil || readProject(t, root, "project/"+bashPath) != "prior" {
			t.Fatal("repeated command or overwrote an unexpected file")
		}
	})
	t.Run("changed shell intent", func(t *testing.T) {
		root := start(t, ` · call bash`)
		checkpointFile(t, root, func(r *record) {
			call := &r.Replay[0].Output[0]
			*call = bytes.Replace(*call, []byte(bashCommand), []byte(bashCommand+" -N 16"), 1)
		})
		if _, err := resume(root); err == nil {
			t.Fatal("resumed a changed command")
		}
		if _, err := os.Lstat(filepath.Join(root, "project", bashPath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("ran an unverified command")
		}
	})
	for _, change := range []string{"partial shell export", "changed export tail", "changed shell replay", "forged shell preview"} {
		t.Run(change, func(t *testing.T) {
			label := `] analysis · session 2 · turn 1 · tool`
			if change == "partial shell export" {
				label = ` · call bash`
			}
			root := start(t, label)
			project := filepath.Join(root, "project")
			path := filepath.Join(project, bashPath)
			switch change {
			case "partial shell export":
				if err := os.WriteFile(path, []byte("partial"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed export tail":
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				data[len(data)-2] ^= 1
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			case "changed shell replay", "forged shell preview":
				checkpointFile(t, root, func(r *record) {
					preview := *r.Phases[2].Calls[0].Bash
					preview.Text = "X" + preview.Text[1:]
					r.Replay[0].Result = preview.output()
					if change == "forged shell preview" {
						r.Phases[2].Calls[0].Bash = &preview
					}
				})
			}
			before := readProject(t, project, bashPath)
			if m, err := resume(root); err == nil || m.Outcome != "INCOMPLETE" || readProject(t, project, bashPath) != before {
				t.Fatalf("accepted or rewrote %s: %v, %s", change, err, m.Outcome)
			}
			if _, err := os.Lstat(filepath.Join(project, marker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("released with an unverified command result")
			}
		})
	}
	t.Run("lost edit receipt", func(t *testing.T) {
		root := start(t, ` · call edit`)
		before := checkpointFile(t, root, nil)
		c := before.Sessions[4]
		if c.Outcome != "pending" || c.Requests != 2 || len(before.Replay) != 2 ||
			c.Content != strings.Replace(before.Sessions[2].Content, "Web port: 8081", "Web port: 8080", 1) {
			t.Fatal("missing or incorrect edit intent")
		}
		// The edit reached disk, but the worker's receipt was lost.
		path := filepath.Join(root, "project", reportPath)
		if err := os.WriteFile(path, []byte(c.Content), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(1, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if m, err := resume(root); err != nil || m.Outcome != "COMPLETE" {
			t.Fatalf("resume edit: %v, %s", err, m.Outcome)
		}
		if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(stamp) {
			t.Fatal("repeated a completed edit")
		}
		after := checkpointFile(t, root, nil)
		calls := after.Phases[5].Calls
		if len(calls) != 2 || calls[1].Name != "edit" || calls[1].ID != c.ID || after.Sessions[4].Requests != 3 ||
			!after.Sessions[4].Deadline.Equal(c.Deadline) || strings.Count(readProject(t, root, "chat.jsonl"), `"content":"edited"`) != 1 {
			t.Fatal("lost edit receipt, repeated a request or reset the deadline")
		}
	})
	for _, change := range []string{"partial edit", "stale draft", "changed read replay", "changed edit replay"} {
		t.Run(change, func(t *testing.T) {
			root := start(t, ` · call edit`)
			path := filepath.Join(root, "project", reportPath)
			before := checkpointFile(t, root, nil)
			want := before.Sessions[2].Content
			switch change {
			case "partial edit":
				want, _, _ = strings.Cut(before.Sessions[4].Content, "\n")
			case "stale draft":
				want += "unrelated change\n"
			case "changed read replay":
				checkpointFile(t, root, func(r *record) { r.Replay[0].Result += " " })
			case "changed edit replay":
				checkpointFile(t, root, func(r *record) {
					call := &r.Replay[1].Output[0]
					*call = bytes.Replace(*call, []byte("8080"), []byte("8082"), 1)
				})
			}
			if want != before.Sessions[2].Content {
				if err := os.WriteFile(path, []byte(want), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if m, err := resume(root); err == nil || m.Outcome != "INCOMPLETE" || readProject(t, filepath.Join(root, "project"), reportPath) != want {
				t.Fatalf("accepted or overwrote %s: %v, %s", change, err, m.Outcome)
			}
			if _, err := os.Lstat(filepath.Join(root, "project", marker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("released an unverified report")
			}
		})
	}
	t.Run("partial write", func(t *testing.T) {
		root := start(t, ` · call write`)
		path := filepath.Join(root, "project", coveragePath)
		if err := os.WriteFile(path, []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := resume(root); err == nil {
			t.Fatal("accepted uncertain bytes")
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "partial" {
			t.Fatal("replaced uncertain bytes")
		}
	})
	t.Run("reserved turn lost in flight", func(t *testing.T) {
		root := start(t, ` · tool`)
		checkpointFile(t, root, func(r *record) {
			// The remaining acknowledgement requests never got replies.
			r.Sessions[0].Requests = cfg.Limits.Turns
		})
		got, err := resume(root)
		if err == nil || len(got.Phases) != 2 || got.Phases[1].Failure != "turn limit" || len(got.Phases[1].Turns) != 1 {
			t.Fatalf("reused a spent turn: %v, %+v", err, got)
		}
		if _, err := resume(root); err == nil {
			t.Fatal("resumed an exhausted assessment")
		}
	})
	t.Run("changed replay", func(t *testing.T) {
		root := start(t, ` · call write`)
		checkpointFile(t, root, func(r *record) {
			r.Sessions[0].ID = "unrelated"
		})
		if _, err := resume(root); err == nil {
			t.Fatal("accepted replay with another call ID")
		}
		if _, err := os.Lstat(filepath.Join(root, "project", coveragePath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("dispatched an unverified call")
		}
	})
	t.Run("deadlines and settings", func(t *testing.T) {
		root := start(t, ` · call write`)
		changed := cfg
		changed.Limits.Turns++
		if _, err := Run(t.Context(), root, "", changed, Options{Resume: true}); err == nil {
			t.Fatal("accepted changed limits")
		}
		dir, err := fixtureDir(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		if _, err := resume(root); !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("concurrent supervisor: %v", err)
		}
		if err := dir.Close(); err != nil {
			t.Fatal(err)
		}
		expired := time.Now().UTC().Add(-time.Minute)
		for _, which := range []string{"item", "case"} {
			checkpointFile(t, root, func(r *record) {
				r.Sessions[0].Deadline = expired
				if which == "case" {
					r.CaseDeadline = expired
				}
			})
			if _, err := resume(root); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s: %v", which, err)
			}
			if _, err := os.Lstat(filepath.Join(root, "project", coveragePath)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("write after deadline")
			}
		}
	})
	t.Run("finalization", func(t *testing.T) {
		root := start(t, "")
		path := filepath.Join(root, "project", marker)
		citations := filepath.Join(root, "project", manifestPath)
		stamp := time.Unix(1, 0)
		// Interrupt on either side of the supervisor's manifest write.
		for _, written := range []bool{false, true} {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			checkpointFile(t, root, func(r *record) {
				r.Date, r.Outcome = "", "INCOMPLETE"
				r.Phases = r.Phases[:len(r.Phases)-1]
			})
			if !written {
				if err := os.Truncate(citations, 0); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chtimes(citations, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			if _, err := resume(root); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(citations); err != nil || info.ModTime().Equal(stamp) != written {
				t.Fatal("missing or repeated manifest write")
			}
		}
		line, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// Recreate the decision before publication, then lose the marker again.
		checkpointFile(t, root, func(r *record) { r.Outcome = "INCOMPLETE" })
		for range 2 {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			got, err := resume(root)
			if err != nil || got.Outcome != "COMPLETE" || len(got.Phases) != 8 || got.Reviews != 2 {
				t.Fatalf("failed repair: %v", err)
			}
			if restored, err := os.ReadFile(path); err != nil || !bytes.Equal(restored, line) {
				t.Fatal("changed marker")
			}
		}
		chat, err := os.ReadFile(filepath.Join(root, "chat.jsonl"))
		if err != nil || bytes.Count(chat, []byte(`"role":"interruption"`)) != 3 || bytes.Count(chat, []byte(`"role":"user"`)) != 6 {
			t.Fatal("replayed sessions or logged a clean resume as interrupted")
		}
	})
	for _, file := range []string{reportPath, reviewPath, manifestPath, coveragePath, bashPath, "case-brief.md", "evidence/mem.raw", "report/extra"} {
		t.Run(file, func(t *testing.T) {
			root := start(t, "")
			path := filepath.Join(root, "project", file)
			original, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(original, ' '), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := resume(root)
			if err == nil || got.Outcome != "INCOMPLETE" {
				t.Fatalf("approved changed file: %v, %s", err, got.Outcome)
			}
			if _, err := os.Lstat(filepath.Join(root, "project", marker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("stale marker")
			}
			if original == nil {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, original, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := resume(root); err == nil {
				t.Fatal("restored approval after revocation")
			}
		})
	}
}

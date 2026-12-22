package assessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

// The sandbox re-execs the supervisor's binary for each worker.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 {
		if worker := WorkerCommand(os.Args[1]); worker != nil {
			if err := worker(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func privateRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSandboxAssessment(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 for Linux namespace tests")
	}
	ram := strings.Join(markers[:], "\x00")
	guest := testGuest(t, "ISFTEST-READY\n", ram)
	runStub := func(t *testing.T, cfg settings.Settings) (string, Metrics, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		root := privateRoot(t)
		got, err := Run(ctx, root, guest, cfg, Options{})
		return filepath.Join(root, "project"), got, err
	}

	t.Run("complete", func(t *testing.T) {
		project, got, err := runStub(t, settings.Defaults())
		if err != nil {
			t.Fatalf("run: %v, phases %+v", err, got.Phases)
		}
		if got.Outcome != "COMPLETE" || got.Gateway || got.MemoryBytes != int64(len(ram)) || got.DiskBytes != diskBytes ||
			!got.GapCaught || !got.ConflictCaught || !got.ReviewerCaught || got.Reviews != 2 {
			t.Fatalf("unexpected assessment: %+v", got)
		}
		want := []sandbox.Activity{
			sandbox.Validate, sandbox.Analysis, sandbox.Analysis, sandbox.Draft,
			sandbox.Review, sandbox.Fix, sandbox.Review, sandbox.Finalize,
		}
		if len(got.Phases) != len(want) {
			t.Fatalf("got %d phases, want %d", len(got.Phases), len(want))
		}
		for i, activity := range want {
			p := got.Phases[i]
			if p.Activity != activity || p.Failure != "" || p.DurationNS <= 0 {
				t.Fatalf("phase %d: want %s, got %+v", i, activity, p)
			}
			if activity == sandbox.Validate || activity == sandbox.Finalize {
				if len(p.Turns) != 0 || len(p.Calls) != 0 {
					t.Fatalf("model activity during %s", activity)
				}
				continue
			}
			names := []string{"write"}
			if i == 2 {
				names = []string{"bash", "write"}
			} else if activity == sandbox.Fix {
				names = []string{"read", "edit"}
			}
			if len(p.Turns) != len(names)+1 || len(p.Calls) != len(names) {
				t.Fatalf("unexpected turns or calls in phase %d: %+v", i, p)
			}
			for j, c := range p.Calls {
				if c.Name != names[j] || c.Turn != j+1 || c.Failed || c.Bytes <= 0 || (c.Bash != nil) != (c.Name == "bash") {
					t.Fatalf("unexpected call in phase %d: %+v", i, c)
				}
			}
			for _, turn := range p.Turns {
				if turn.RequestBytes <= 0 || turn.StreamBytes <= 0 || turn.DurationNS <= 0 || turn.Disconnect {
					t.Fatalf("unexpected metrics in phase %d: %+v", i, turn)
				}
			}
		}
		call := got.Phases[2].Calls[0]
		b := call.Bash
		export := readProject(t, project, bashPath)
		if b.Command != bashCommand || b.Path != bashPath || b.Version == "" || b.ExitCode != 0 || call.DurationNS <= 0 ||
			call.Bytes != len(export) || b.Bytes != len(export) || b.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(export))) {
			t.Fatal("shell receipt does not describe the complete export")
		}
		if !b.Truncated || len(b.Text) > limits.PreviewBytes || strings.Count(b.Text, "\n") != limits.PreviewLines ||
			!strings.HasSuffix(b.Text, "\n") || !strings.HasPrefix(export, b.Text) || len(export) <= len(b.Text) {
			t.Fatal("expected a bounded preview and a longer export")
		}
		chat, err := os.ReadFile(filepath.Join(filepath.Dir(project), "chat.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		var events []chatEvent
		edits := 0
		for line := range bytes.Lines(chat) {
			var e chatEvent
			if err := json.Unmarshal(line, &e); err != nil {
				t.Fatal(err)
			}
			if e.Activity == sandbox.Review && e.Role == "user" && strings.Contains(e.Content, brief) {
				t.Fatal("reviewer received the examiner's questions as tasks")
			}
			if e.Role == "user" && e.Activity == sandbox.Analysis && !strings.HasSuffix(e.Content, coverageRequest) {
				t.Fatal("coverage format must follow the source data")
			}
			if e.Role == "user" && e.Activity == sandbox.Draft && !strings.HasSuffix(e.Content, readProject(t, project, coveragePath)+"\n"+reportRequest) {
				t.Fatal("report format must follow the verified coverage")
			}
			if e.Role == "call" && e.Name == "edit" {
				edits++
				var args map[string]string
				if e.Activity != sandbox.Fix || e.Path != reportPath || json.Unmarshal([]byte(e.Content), &args) != nil ||
					args["old"] != "Web port: 8081" || args["new"] != "Web port: 8080" {
					t.Fatal("incorrect edit arguments in the chat")
				}
			}
			events = append(events, e)
		}
		if edits != 1 {
			t.Fatalf("got %d edit calls in the chat", edits)
		}
		if len(events) != 30 || events[0].Role != "user" || coverage(events[1].Content) != nil || !errors.Is(coverage(events[2].Content), missingAudit) || events[2].Role != "injection" || events[3].Role != "tool" || events[4].Role != "assistant" {
			t.Fatal("missing or reordered submission, injection, result or acknowledgment")
		}
		var logged bashResult
		if strings.Contains(events[5].Content, "4444") || !strings.Contains(b.Text, "4444") {
			t.Fatal("the missing client port must come from the shell preview")
		}
		if events[6].Role != "call" || events[6].Name != "bash" || events[6].ID != call.ID || events[6].Content != bashCommand ||
			events[7].Role != "tool" || events[7].ID != call.ID || json.Unmarshal([]byte(events[7].Content), &logged) != nil || logged != *b {
			t.Fatal("missing shell call or mismatched preview in chat")
		}
		if got := bytes.Count(chat, []byte(`"role":"injection"`)); got != 2 {
			t.Fatalf("got %d injections", got)
		}
		data, err := os.ReadFile(filepath.Join(project, manifestPath))
		if err != nil || len(data) == 0 || got.ReviewedSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatalf("reviewed hash %q does not match manifest: %v", got.ReviewedSHA256, err)
		}
		line, err := read(project, marker)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := time.Parse(time.DateOnly+"\tCOMPLETE\tInconclusive\n", line); err != nil {
			t.Fatalf("unexpected completion marker %q", line)
		}
	})

	t.Run("turn limit", func(t *testing.T) {
		cfg := settings.Defaults()
		cfg.Limits.Turns = 1
		project, got, err := runStub(t, cfg)
		if err == nil || got.Outcome != "INCOMPLETE" || got.Reviews != 0 || got.ReviewedSHA256 != "" ||
			len(got.Phases) != 2 || got.Phases[0].Activity != sandbox.Validate {
			t.Fatalf("expected early stop: %+v, %v", got, err)
		}
		p := got.Phases[1]
		if p.Activity != sandbox.Analysis || p.Failure != "turn limit" || len(p.Turns) != 1 || len(p.Calls) != 1 || p.Calls[0].Failed {
			t.Fatalf("expected one successful write before turn limit: %+v", p)
		}
		table, err := read(project, coveragePath)
		if err != nil || !errors.Is(coverage(table), missingAudit) || len(table) != p.Calls[0].Bytes {
			t.Fatalf("expected the first incomplete table, got %q: %v", table, err)
		}
		if _, err := os.Lstat(filepath.Join(project, marker)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no completion marker, got %v", err)
		}
	})
}

func TestAssessmentRefusesUnreviewedChanges(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 for Linux namespace tests")
	}
	root := privateRoot(t)
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := prepare(project, testGuest(t, "ISFTEST-READY\n", strings.Join(markers[:], "\x00"))); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inspect(project)
	if err != nil {
		t.Fatal(err)
	}
	manifestAtReview := manifest(inv, testTable, testReport)
	for _, tc := range []struct{ name, review, approved, report string }{
		{"forged approval", "PASS", "", testReport},
		{"failed review", "FAIL: incorrect", hash(manifestAtReview), testReport},
		{"changed after approval", "PASS", hash(manifestAtReview), strings.Replace(testReport, "execution.", "execution alone.", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := run{project: project, binary: binary, record: record{Inventory: inv, Metrics: Metrics{Outcome: "INCOMPLETE", GapCaught: true, ConflictCaught: true, ReviewerCaught: true, Reviews: 2, ReviewedSHA256: tc.approved}}}
			s.root, err = fixtureDir(root)
			if err != nil {
				t.Fatal(err)
			}
			defer s.root.Close()
			s.log, err = openTranscript(t.TempDir(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.log.close()
			for path, text := range map[string]string{coveragePath: testTable, reportPath: tc.report, reviewPath: tc.review} {
				if err := s.replace(path, []byte(text)); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.finalize(t.Context(), manifestAtReview); err == nil || s.Outcome != "INCOMPLETE" {
				t.Fatal("released without approval of these exact bytes")
			}
			for _, path := range []string{filepath.Join(project, marker), filepath.Join(root, "release")} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected release file %s: %v", path, err)
				}
			}
		})
	}
}

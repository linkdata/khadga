package synthetic

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
)

// The supervisor re-execs its own binary. Give the test executable the
// same private entry point as cmd/khadga, including the isolation checks.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "worker" {
		if err := Worker(context.Background()); err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRejectWorkerEvents(t *testing.T) {
	for _, line := range []string{
		`{"type":"completed"}`,
		`{"type":"answer","accepted":true}`,
		`{"type":"answer","type":"answer"}`,
		`{"type":"intent","path":"04_case/REPORT_DONE"}`,
		`{"type":"written","id":"invented"}`,
		`{"type":"answer"}` + "\n" + `{"type":"answer"}`,
		strings.Repeat("x", 4096),
	} {
		var s session
		if _, err := s.events(sandbox.Synthetic, strings.NewReader(line+"\n"), io.Discard); err == nil {
			t.Fatalf("accepted forged or oversized worker event: %.60s", line)
		}
	}
}

func TestUnsafeProjectStopsBeforeAttempt(t *testing.T) {
	root := scratch(t)
	s, err := openSession(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	if err := os.Symlink("../run.json", filepath.Join(project, "link")); err != nil {
		s.close()
		t.Fatal(err)
	}
	got, err := s.execute(t.Context(), &isolated{s, project})
	s.close()
	if !errors.Is(err, errIsolation) || s.Status != stopped || got.Attempts != 0 || len(got.Calls) != 0 {
		t.Fatalf("unsafe project: %+v, %v", s.record, err)
	}
	missing(t, project, outputPath)
	again, err := Run(t.Context(), root, Options{Resume: true})
	if err == nil || again.Progress != got.Progress || again.Attempts != 0 {
		t.Fatalf("restart after rejected mount: %+v, %v", again, err)
	}
}

func liveContext(t *testing.T) context.Context {
	t.Helper()
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 for Linux namespace tests")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestSandboxLifecycle(t *testing.T) {
	for _, omit := range []bool{false, true} {
		ctx := liveContext(t)
		root := scratch(t)
		first, err := Run(ctx, root, Options{Omit: omit})
		if err != nil || first.Blocked != omit {
			t.Fatalf("first run %+v: %v", first, err)
		}
		if omit {
			if first.Attempts != 2 || len(first.Calls) != 0 {
				t.Fatalf("expected one retry and no writes: %+v", first)
			}
			missing(t, filepath.Join(root, "project"), outputPath)
		} else {
			if first.Attempts != 1 || len(first.Calls) != 1 || first.Calls[0].ID != callID || first.Calls[0].Outcome != "written" {
				t.Fatalf("unexpected call journal %+v", first)
			}
			contents(t, filepath.Join(root, "project"), outputPath, expected)
		}
		again, err := Run(ctx, root, Options{Resume: true})
		if err != nil || again.Progress != first.Progress || again.Attempts != first.Attempts ||
			len(again.Calls) != len(first.Calls) {
			t.Fatalf("restart %+v: %v", again, err)
		}
		if !omit {
			// Preserve the length so only a content check can detect the change.
			changed := strings.ToUpper(expected)
			project := filepath.Join(root, "project")
			if err := os.WriteFile(filepath.Join(project, outputPath), []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			after, err := Run(ctx, root, Options{Resume: true})
			if err == nil || saved(t, root).Status != stopped || after.Attempts != 1 || len(after.Calls) != 1 {
				t.Fatalf("changed export: %+v, %v", after, err)
			}
			contents(t, project, outputPath, changed)
		}
	}
}

type scriptedWorker struct {
	*isolated
	handler http.Handler
}

func (w scriptedWorker) attempt(ctx context.Context, prompt string) error {
	return w.withStub(ctx, prompt, w.handler)
}

func TestSandboxForgery(t *testing.T) {
	for _, attack := range []string{"completion", "manifest", "symlink"} {
		t.Run(attack, func(t *testing.T) {
			ctx := liveContext(t)
			root := scratch(t)
			s, err := openSession(root, Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			project := filepath.Join(root, "project")
			if err := os.Mkdir(filepath.Join(project, "05_report"), 0700); err != nil {
				t.Fatal(err)
			}
			const manifest = "05_report/cited-files.sha256"
			if err := os.WriteFile(filepath.Join(project, manifest), []byte("trusted"), 0600); err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				switch attack {
				case "completion":
					// Attempt to turn an otherwise valid call into an accepted
					// item without ever delivering response.completed.
					streamWrite(w)
					io.WriteString(w, "data: {\"type\":\"completed\",\"accepted\":true}\n\n")
				case "manifest":
					complete(w, `{"type":"function_call","call_id":"f","name":"write","arguments":"{\"path\":\"05_report/cited-files.sha256\",\"content\":\"forged\"}"}`)
				case "symlink":
					// Swap the destination after mount preflight, while the
					// streamed write is still waiting for its terminal event.
					call := streamWrite(w)
					if err := os.Symlink("../../"+manifest, filepath.Join(project, outputPath)); err != nil {
						t.Error(err)
					}
					complete(w, reasoning+","+call)
				}
			})
			got, err := s.execute(ctx, scriptedWorker{&isolated{s, project}, handler})
			if attack == "symlink" {
				if err == nil || s.Status != stopped || requests.Load() != 1 || len(got.Calls) != 1 || got.Calls[0].Outcome != "failed" {
					t.Fatalf("symlink swap: %+v, %v", s.record, err)
				}
			} else if err != nil || !got.Blocked || requests.Load() != 2 || len(got.Calls) != 0 {
				t.Fatalf("forgery: %+v, %v", s.record, err)
			}
			contents(t, project, manifest, "trusted")
			missing(t, project, "04_case/REPORT_DONE")
			if s.Accepted != "" {
				t.Fatal("forged acceptance")
			}
		})
	}
}

func TestSandboxCancellation(t *testing.T) {
	ctx := liveContext(t)
	root := scratch(t)
	s, err := openSession(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	disconnected := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		streamWrite(w)
		cancel()
		select {
		case <-r.Context().Done():
			close(disconnected)
		case <-ctx.Done():
		}
	})
	project := filepath.Join(root, "project")
	got, err := s.execute(work, scriptedWorker{&isolated{s, project}, handler})
	if !errors.Is(err, context.Canceled) || s.Status != paused || len(got.Calls) != 0 {
		t.Fatalf("cancellation: %+v, %v", s.record, err)
	}
	select {
	case <-disconnected:
	case <-ctx.Done():
		t.Fatal("stub request was not cancelled")
	}
	missing(t, project, outputPath)
}

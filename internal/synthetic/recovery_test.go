package synthetic

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/localfile"
)

func saved(t *testing.T, root string) record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r record
	if err := json.Unmarshal(data, &r, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return r
}

func noRequests(t *testing.T) agent.Model {
	return testModel(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("restart made an unexpected model request")
		w.WriteHeader(http.StatusBadRequest)
	}))
}

func retryModel(t *testing.T) agent.Model {
	var requests atomic.Int32
	return testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stub{omit: requests.Add(1) == 1}.ServeHTTP(w, r)
	}))
}

func TestInterruptedDirectWrite(t *testing.T) {
	const crash = 49
	const prefix = "Synthetic"
	if root := os.Getenv("KHADGA_TEST_WRITE_CRASH"); root != "" {
		s, err := openSession(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		// Interrupt the real attempt after its intent is committed but
		// before the file is closed or a tool result can be recorded.
		interrupted := func(base *os.File, content string) (string, error) {
			dir, err := localfile.OpenAt(base, "exports", syscall.O_DIRECTORY)
			if err != nil {
				t.Fatal(err)
			}
			f, err := localfile.OpenAt(dir, outputName, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(content[:len(prefix)]); err != nil {
				t.Fatal(err)
			}
			os.Exit(crash)
			panic("unreachable")
		}
		t.Fatal("expected process exit", s.run(t.Context(), localWorkers{s, retryModel(t), interrupted}))
	}

	root := scratch(t)
	project := filepath.Join(root, "project")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestInterruptedDirectWrite$")
	cmd.Env = []string{"KHADGA_TEST_WRITE_CRASH=" + root}
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != crash {
		t.Fatalf("crash helper: %v\n%s", err, output)
	}
	before := saved(t, root)
	if before.Status != running || before.Attempts != 2 || len(before.Calls) != 1 ||
		before.Calls[0].Outcome != "pending" || before.Calls[0].Digest != digest([]byte(expected)) {
		t.Fatalf("missing write intent on retry: %+v", before)
	}
	contents(t, project, outputPath, prefix)
	missing(t, project, progressPath)
	// Neither a partial file nor removing the file resolves the uncertainty.
	for i := range 2 {
		if i == 1 {
			if err := os.Remove(filepath.Join(project, outputPath)); err != nil {
				t.Fatal(err)
			}
		}
		got, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t))
		after := saved(t, root)
		if err == nil || after.Status != paused || after.Accepted != "" || got.Attempts != 2 ||
			len(got.Calls) != 1 || got.Calls[0] != before.Calls[0] {
			t.Fatalf("restart replayed or accepted the write: %+v, %v", after, err)
		}
		contents(t, project, progressPath, "- [!] S.1 PAUSED: interrupted or unverified write\n")
		if i == 0 {
			contents(t, project, outputPath, prefix)
		} else {
			missing(t, project, outputPath)
		}
	}
}

func TestMissingFinalTurn(t *testing.T) {
	root := scratch(t)
	var requests atomic.Int32
	model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			stub{}.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: [DONE]\n\n"))
	}))
	if _, err := runItem(t.Context(), root, model); err == nil || requests.Load() != 2 {
		t.Fatalf("unfinished turn: %v, %d requests", err, requests.Load())
	}
	contents(t, filepath.Join(root, "project"), outputPath, expected)
	got, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t))
	after := saved(t, root)
	if err == nil || after.Status != paused || after.Accepted != "" || got.Attempts != 1 ||
		len(got.Calls) != 1 || got.Calls[0].Outcome != "written" {
		t.Fatalf("accepted or repeated unverified work: %+v, %v", after, err)
	}
}

func TestAcceptedExportChanged(t *testing.T) {
	for _, change := range []string{"overwrite", "remove", "extra file", "link"} {
		t.Run(change, func(t *testing.T) {
			root := scratch(t)
			project := filepath.Join(root, "project")
			path := filepath.Join(project, outputPath)
			if _, err := runItem(t.Context(), root, retryModel(t)); err != nil {
				t.Fatal(err)
			}
			before := saved(t, root)
			if before.Status != accepted || before.Attempts != 2 || before.Accepted != digest([]byte(expected)) {
				t.Fatalf("expected verified export on retry: %+v", before)
			}
			contents(t, project, progressPath, "- [x] S.1 "+outputPath+"\n")
			replacement := strings.Repeat("x", len(expected))
			var err error
			switch change {
			case "overwrite":
				err = os.WriteFile(path, []byte(replacement), 0600)
			case "remove":
				err = os.Remove(path)
			case "extra file":
				err = os.WriteFile(path+".extra", []byte("unexpected"), 0600)
			case "link":
				if err := os.Rename(path, filepath.Join(root, "other")); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(filepath.Join(root, "other"), path)
			}
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				got, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t))
				after := saved(t, root)
				if err == nil || after.Status != stopped || after.Accepted != "" || after.Attempts != 2 ||
					len(got.Calls) != 1 || got.Calls[0] != before.Calls[0] || !strings.HasPrefix(got.Progress, "- [!] S.1 STOPPED:") {
					t.Fatalf("stale acceptance after %s: %+v, %v", change, after, err)
				}
				contents(t, project, progressPath, got.Progress+"\n")
				missing(t, project, "04_case/REPORT_DONE")
			}
			if change == "overwrite" {
				contents(t, project, outputPath, replacement)
			}
		})
	}
}

func TestRestoreProgress(t *testing.T) {
	for _, omit := range []bool{false, true} {
		root := scratch(t)
		project := filepath.Join(root, "project")
		got, err := execute(t.Context(), root, Options{Omit: omit}, testModel(t, stub{omit: omit}))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, progressPath), []byte("- [x] forged"), 0600); err != nil {
			t.Fatal(err)
		}
		restart, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t))
		if err != nil || restart.Progress != got.Progress || restart.Attempts != got.Attempts || restart.Blocked != omit {
			t.Fatalf("restart: %+v, %v", restart, err)
		}
		contents(t, project, progressPath, got.Progress+"\n")
	}
}

func TestResumeBeforeWrite(t *testing.T) {
	root := scratch(t)
	unavailable := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	if _, err := runItem(t.Context(), root, unavailable); err == nil {
		t.Fatal("unreachable model did not pause")
	}
	before := saved(t, root)
	got, err := execute(t.Context(), root, Options{Resume: true}, testModel(t, stub{}))
	after := saved(t, root)
	if err != nil || before.Status != paused || before.Attempts != 1 || after.Status != accepted ||
		got.Attempts != 2 || len(got.Calls) != 1 || got.Calls[0].Attempt != 2 || !after.Deadline.Equal(before.Deadline) {
		t.Fatalf("before: %+v, after: %+v, error: %v", before, after, err)
	}
}

func TestInterruptedAttemptBudget(t *testing.T) {
	for _, tc := range []struct {
		attempts  int
		remaining time.Duration
		reason    string
	}{
		{1, -time.Minute, "item deadline expired"},
		{2, time.Hour, "last attempt interrupted"},
	} {
		root := scratch(t)
		s, err := openSession(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		s.Attempts, s.Status = tc.attempts, running
		s.Deadline = time.Now().Add(tc.remaining)
		err = s.save()
		s.close()
		if err != nil {
			t.Fatal(err)
		}
		got, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t))
		if err != nil || !got.Blocked || got.Attempts != tc.attempts || saved(t, root).Reason != tc.reason {
			t.Fatalf("unexpected restart: %+v, %v", got, err)
		}
	}
}

func TestPrivateRecordAndLock(t *testing.T) {
	root := scratch(t)
	s, err := openSession(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	s.Status, s.Attempts = running, 1
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	if _, err := openSession(root, Options{Resume: true}); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("second supervisor: %v", err)
	}
	s.close()
	path := filepath.Join(root, "run.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private record mode: %v, %v", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"{",
		`{"attempts":2,` + string(data[1:]),
		strings.Replace(string(data), s.Revision, "different revision", 1),
		strings.Replace(string(data), `"attempts":1`, `"attempts":0`, 1),
		strings.Replace(string(data), `"calls":[],`, "", 1),
		strings.Replace(string(data), `"calls":[]`, `"calls":null`, 1),
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t)); err == nil {
			t.Fatal("accepted inconsistent state")
		}
	}
	missing(t, filepath.Join(root, "project"), outputPath)
}

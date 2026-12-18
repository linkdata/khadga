package synthetic

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/responses"
)

const progressPath = "04_case/progress.md"

func scratch(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp(t.TempDir(), "khadga-synthetic-")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func runItem(ctx context.Context, root string, model agent.Model) (Result, error) {
	return execute(ctx, root, Options{}, model)
}

func testModel(t *testing.T, handler http.Handler) *responses.Client {
	server := httptest.NewTestServer(t, handler)
	transport := server.Client().Transport // starts the in-memory listener
	return responses.New(server.URL, modelID, transport)
}

func missing(t *testing.T, project, name string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(project, name)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected no %s, got %v", name, err)
	}
}

func contents(t *testing.T, project, name, want string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(project, name))
	if err != nil || string(data) != want {
		t.Errorf("%s = %q, %v; want %q", name, data, err, want)
	}
}

func TestStreamedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := scratch(t)
		project := filepath.Join(root, "project")
		var requests int
		var call string
		model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			missing(t, project, progressPath)
			var req struct {
				Input []jsontext.Value `json:"input"`
				Tools []struct {
					Name        string         `json:"name"`
					Type        string         `json:"type"`
					Strict      bool           `json:"strict"`
					Description string         `json:"description"`
					Parameters  jsontext.Value `json:"parameters"`
				} `json:"tools"`
				Model  string `json:"model"`
				Store  *bool  `json:"store"`
				Stream bool   `json:"stream"`
			}
			if err := json.UnmarshalRead(r.Body, &req, json.RejectUnknownMembers(true)); err != nil {
				t.Error(err)
				return
			}
			if r.Method != "POST" || r.URL.RequestURI() != "/v1/responses" || r.Header.Get("Authorization") != "" ||
				req.Model != modelID || !req.Stream || req.Store == nil || *req.Store ||
				len(req.Tools) != 1 || req.Tools[0].Name != "write" || req.Tools[0].Type != "function" || !req.Tools[0].Strict {
				t.Errorf("unexpected model request: %+v", req)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			switch requests {
			case 1:
				if len(req.Input) != 1 || !bytes.Contains(req.Input[0], []byte(outputPath)) {
					t.Errorf("unexpected first prompt: %s", req.Input)
				}
				call = streamWrite(w)
				// Let the client consume even the complete output_item.done,
				// then check the live path while it waits for the terminal event.
				synctest.Wait()
				missing(t, project, outputPath)
				complete(w, reasoning+","+call)
			case 2:
				contents(t, project, outputPath, expected)
				if len(req.Input) != 4 || string(req.Input[1]) != reasoning || string(req.Input[2]) != call {
					t.Errorf("unexpected history: %s", req.Input)
					return
				}
				var got map[string]string
				if err := json.Unmarshal(req.Input[3], &got); err != nil || got["type"] != "function_call_output" ||
					got["call_id"] != callID || got["output"] != "written" {
					t.Errorf("wrong tool result: %s", req.Input[3])
				}
				complete(w, answer)
			default:
				t.Errorf("extra request %d", requests)
			}
		}))
		got, err := runItem(t.Context(), root, model)

		if err != nil || got.Blocked || got.Attempts != 1 || requests != 2 || len(got.Calls) != 1 || got.Calls[0].ID != callID ||
			got.Calls[0].Attempt != 1 || got.Calls[0].Turn != 1 || got.Calls[0].Path != outputPath || got.Calls[0].Outcome != "written" {
			t.Fatalf("got %+v, %v (%d requests)", got, err, requests)
		}
		contents(t, project, progressPath, "- [x] S.1 04_case/exports/synthetic.txt\n")
		missing(t, project, "04_case/REPORT_DONE")
	})
}

func TestMissingExport(t *testing.T) {
	for _, recover := range []bool{false, true} {
		name := "blocked"
		if recover {
			name = "retry succeeds"
		}
		t.Run(name, func(t *testing.T) {
			root := scratch(t)
			project := filepath.Join(root, "project")
			var requests int
			model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				missing(t, project, progressPath)
				if requests == 2 {
					data, err := io.ReadAll(r.Body)
					var req struct {
						Input []struct {
							Role    string `json:"role"`
							Content string `json:"content"`
						} `json:"input"`
					}
					if err != nil || json.Unmarshal(data, &req) != nil || len(req.Input) != 1 ||
						req.Input[0].Role != "user" || !strings.Contains(req.Input[0].Content, "missing "+outputPath) {
						t.Errorf("retry must name the missing file in a fresh context: %s", data)
					}
					r.Body = io.NopCloser(bytes.NewReader(data))
				}
				stub{omit: !recover || requests == 1}.ServeHTTP(w, r)
			}))
			got, err := runItem(t.Context(), root, model)
			if err != nil || got.Attempts != 2 || got.Blocked == recover {
				t.Fatalf("got %+v, %v", got, err)
			}
			if recover {
				if requests != 3 || len(got.Calls) != 1 || got.Calls[0].Attempt != 2 {
					t.Fatalf("got %+v (%d requests)", got, requests)
				}
				contents(t, project, outputPath, expected)
				contents(t, project, progressPath, "- [x] S.1 "+outputPath+"\n")
			} else {
				if requests != 2 || len(got.Calls) != 0 {
					t.Fatalf("got %+v (%d requests)", got, requests)
				}
				missing(t, project, outputPath)
				contents(t, project, progressPath, "- [!] S.1 BLOCKED: missing "+outputPath+"\n")
			}
			missing(t, project, "04_case/REPORT_DONE")
		})
	}
}

func TestRecheckAfterWrite(t *testing.T) {
	root := scratch(t)
	project := filepath.Join(root, "project")
	requests := 0
	model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 2 {
			// Damage the export after a successful tool result. Neither
			// the result nor the final response can authorize progress.
			if err := os.WriteFile(filepath.Join(project, outputPath), []byte(expected+"extra"), 0600); err != nil {
				t.Error(err)
			}
		}
		stub{}.ServeHTTP(w, r)
	}))
	got, err := runItem(t.Context(), root, model)
	if err == nil || got.Attempts != 1 || len(got.Calls) != 1 || requests != 2 {
		t.Fatalf("got %+v, %v (%d requests)", got, err, requests)
	}
	contents(t, project, progressPath, got.Progress+"\n")
}

func TestModelUnavailable(t *testing.T) {
	root := scratch(t)
	project := filepath.Join(root, "project")
	model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	got, err := runItem(t.Context(), root, model)
	if !errors.Is(err, responses.ErrUnavailable) || got.Attempts != 1 || got.Blocked {
		t.Fatalf("got %+v, %v", got, err)
	}
	contents(t, project, progressPath, got.Progress+"\n")
}

func TestExportLinks(t *testing.T) {
	for name, link := range map[string]func(string, string) error{
		"symlink":   os.Symlink,
		"hard link": os.Link,
	} {
		t.Run(name, func(t *testing.T) {
			project := t.TempDir()
			target := filepath.Join(project, "target")
			if err := os.WriteFile(target, []byte(expected), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(project, "exports"), 0700); err != nil {
				t.Fatal(err)
			}
			base, err := os.Open(project)
			if err != nil {
				t.Fatal(err)
			}
			defer base.Close()
			if err := link(target, filepath.Join(project, "exports", outputName)); err != nil {
				t.Fatal(err)
			}
			if result, err := writeExport(base, "replacement"); err != nil || result == "written" {
				t.Fatalf("write to link: %q, %v", result, err)
			}
			contents(t, project, "target", expected)
			if _, err := inventory(base); err == nil {
				t.Fatal("accepted a link with matching contents")
			}
		})
	}
}

// Unit tests inject a model over an in-memory transport. This adapter is
// absent from the CLI, including when namespace creation fails.
type localWorkers struct {
	*session
	model agent.Model
	write func(*os.File, string) (string, error)
}

func execute(ctx context.Context, root string, opt Options, model agent.Model) (Result, error) {
	s, err := openSession(root, opt)
	if err != nil {
		return Result{}, err
	}
	defer s.close()
	return s.execute(ctx, localWorkers{s, model, writeExport})
}

func (w localWorkers) inspect(context.Context) (string, error) {
	return inventory(w.base)
}

func (w localWorkers) attempt(ctx context.Context, task string) error {
	return agent.Attempt(ctx, w.model, task, outputPath, func(call agent.Write) (string, error) {
		if err := w.intent(call.ID, digest([]byte(call.Content)), call.Turn); err != nil {
			return "", err
		}
		outcome, err := w.write(w.base, call.Content)
		if err != nil {
			outcome = "failed"
		}
		return outcome, errors.Join(err, w.outcome(outcome))
	})
}

func writeExport(base *os.File, content string) (string, error) {
	dir, err := localfile.OpenAt(base, "exports", syscall.O_DIRECTORY)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	err = localfile.Create(dir, outputName, []byte(content))
	if errors.Is(err, os.ErrExist) {
		return "file already exists", nil
	}
	if err != nil {
		return "", err
	}
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return "written", nil
}

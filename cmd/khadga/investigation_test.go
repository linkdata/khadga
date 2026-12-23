package main

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSandboxBareInvestigation(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	t.Run("keyless", func(t *testing.T) { bareInvestigation(t, false) })
	t.Run("bearer", func(t *testing.T) { bareInvestigation(t, true) })
}

func bareInvestigation(t *testing.T, bearer bool) {
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if err := os.Mkdir("evidence", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("evidence/test.raw", []byte("ABC"), 0600); err != nil {
		t.Fatal(err)
	}

	const survey = "Initial survey complete."
	const draft = "No records examined."
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		auth := ""
		if bearer {
			auth = "Bearer fixture-first"
			if n > 2 {
				auth = "Bearer fixture-rotated"
			}
		}
		var body struct {
			Model string `json:"model"`
		}
		if err := json.UnmarshalRead(r.Body, &body); err != nil || body.Model != "test-analyst" ||
			r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != auth {
			t.Errorf("unexpected model request to %s for %q: %v", r.URL.Path, body.Model, err)
		}
		answer := draft
		switch n {
		case 1:
			answer = survey
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, `data: {"id":"a","choices":[{"index":0,"delta":{"content":%q},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n", answer)
	}))
	defer server.Close()
	addr := netip.MustParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
	path := filepath.Join(os.Getenv("HOME"), ".config/khadga/khadga.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	configure := func(auth string) {
		cfg := fmt.Sprintf(`{"model":{"scheme":"http",%s,"host":%q,"port":%d,"id":"test-analyst"}}`, auth, addr.Addr().String(), addr.Port())
		if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if bearer {
		configure(`"token":"fixture-first"`)
	} else {
		configure(`"auth":"none"`)
	}

	first, err := exec.Command(os.Args[0], "khadga").CombinedOutput()
	if err == nil || requests.Load() != 2 || !strings.Contains(string(first), survey) {
		t.Fatalf("expected interruption after survey, got %q, %v", first, err)
	}
	startup := string(first)
	for _, step := range []string{"Starting a new investigation", "Hashing evidence/", "Hashed 3 bytes", "Checking forensic tools", "Preparing the model connection", survey} {
		var ok bool
		if _, startup, ok = strings.Cut(startup, step); !ok {
			t.Fatalf("missing or out-of-order startup step %q", step)
		}
	}
	if bearer {
		configure(`"token":"fixture-rotated"`)
	}
	out, diagnostics := cliOutput(t)
	if !strings.Contains(out, "Loading the saved investigation") || !strings.Contains(out, "Verifying the saved inventory") ||
		!strings.Contains(out, "Rechecking evidence and tools") || strings.Contains(out, "Starting a new investigation") {
		t.Fatal("expected progress on resume and final verification")
	}
	if !strings.Contains(out, draft) || !strings.HasSuffix(out, "\nTRIAGE_DRAFT\n") || requests.Load() != 3 {
		t.Fatalf("expected resume without repeating survey, got %q", out)
	}
	if data, err := os.ReadFile("case/triage.md"); err != nil || !strings.Contains(string(data), draft) {
		t.Fatalf("missing draft: %q, %v", data, err)
	}
	if strings.Contains(string(first)+out+diagnostics, "fixture-") {
		t.Fatal("credential in CLI output")
	}
	for _, name := range []string{"chat.jsonl", "metrics.json", "run.json"} {
		if data, err := os.ReadFile(filepath.Join(".khadga", name)); err != nil ||
			strings.Contains(string(data), "fixture-") || strings.Contains(string(data), "Hashing evidence/") {
			t.Fatalf("missing %s or leaked credential or startup text", name)
		}
	}
	out, _ = cliOutput(t)
	if requests.Load() != 3 || strings.Contains(out, draft) || !strings.HasSuffix(out, "\nTRIAGE_DRAFT\n") ||
		!strings.Contains(out, "Verified the completed investigation") || strings.Contains(out, "Preparing the model connection") {
		t.Fatalf("completed project should resume without new turns, got %q", out)
	}
}

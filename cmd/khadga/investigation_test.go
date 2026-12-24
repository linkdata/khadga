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
	t.Run("keyless", func(t *testing.T) { bareInvestigation(t, false, "") })
	t.Run("bearer", func(t *testing.T) { bareInvestigation(t, true, "") })
	t.Run("configured kit", func(t *testing.T) {
		kit := t.TempDir()
		bin := filepath.Join(kit, "linux-isf/bin")
		if err := os.MkdirAll(bin, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, "dwarf2json"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		bareInvestigation(t, false, kit)
	})
}

func bareInvestigation(t *testing.T, bearer bool, kit string) {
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
	configure := func(auth, dir string) {
		var sandbox string
		if dir != "" {
			sandbox = fmt.Sprintf(`,"sandbox":{"kit":%q}`, dir)
		}
		cfg := fmt.Sprintf(`{"model":{"scheme":"http",%s,"host":%q,"port":%d,"id":"test-analyst"}%s}`, auth, addr.Addr().String(), addr.Port(), sandbox)
		if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if bearer {
		configure(`"token":"fixture-first"`, kit)
	} else {
		configure(`"auth":"none"`, kit)
	}

	first, err := exec.Command(os.Args[0], "khadga").CombinedOutput()
	if err == nil || requests.Load() != 2 || !strings.Contains(string(first), survey) ||
		!strings.Contains(string(first), "investigation interrupted") || !strings.Contains(string(first), "same khadga command") {
		t.Fatalf("expected interruption after survey, got %q, %v", first, err)
	}
	checkStartup := func(output, start, result string) {
		t.Helper()
		steps := []string{start, "Checking forensic tools", "Available tools ("}
		_, summary, _ := strings.Cut(output, "Available tools (")
		line, _, _ := strings.Cut(summary, "\n")
		ratio, tools, _ := strings.Cut(line, ") · ")
		found := 1 + strings.Count(tools, ", ")
		total := found
		const unavailable = "Unavailable in the sandbox: "
		if _, rest, ok := strings.Cut(output, unavailable); ok {
			steps = append(steps, unavailable)
			missing, _, _ := strings.Cut(rest, "\n")
			total += 1 + strings.Count(missing, ", ")
		}
		if tools == "" || ratio != fmt.Sprintf("%d/%d", found, total) {
			t.Fatalf("tool count does not match the listed commands: %q", line)
		}
		if kit != "" && !strings.Contains(tools, "dwarf2json") {
			t.Fatalf("configured tool missing from %q", line)
		}
		for _, step := range append(steps, "Hashing evidence/", "Hashed 3 bytes", "Preparing the model connection", result) {
			var ok bool
			if _, output, ok = strings.Cut(output, step); !ok {
				t.Fatalf("missing or out-of-order startup step %q", step)
			}
		}
	}
	checkStartup(string(first), "Starting a new investigation", survey)
	var resume []string
	if bearer {
		configure(`"token":"fixture-rotated"`, kit)
	}
	if kit != "" {
		// The override must win over the new default, including for resume identity.
		configure(`"auth":"none"`, t.TempDir())
		failed, err := exec.Command(os.Args[0], "khadga").CombinedOutput()
		msg := strings.ToLower(string(failed))
		if err == nil || requests.Load() != 2 || strings.Contains(msg, "hashing evidence/") || !strings.Contains(msg, "no tool installation found") ||
			!strings.Contains(msg, "new project") || !(strings.Contains(msg, "sandbox.kit") || strings.Contains(msg, "-kit")) {
			t.Fatalf("expected kit recovery instructions before model access, got %q", failed)
		}
		resume = []string{"-kit", kit}
	}
	out, diagnostics := cliOutput(t, resume...)
	checkStartup(out, "interrupted", draft)
	_, final, _ := strings.Cut(out, "Rechecking evidence and tools")
	_, afterHash, _ := strings.Cut(final, "Hashed 3 bytes")
	if !strings.Contains(out, "Verifying the saved inventory") ||
		strings.Count(out, "Available tools (") != 1 ||
		!strings.Contains(afterHash, "Checking forensic tools") || strings.Contains(out, "Starting a new investigation") {
		t.Fatal("expected progress on resume and final verification")
	}
	if !strings.HasSuffix(out, "\nTRIAGE_DRAFT\n") || requests.Load() != 3 {
		t.Fatalf("expected resume without repeating survey, got %q", out)
	}
	const report = "case/triage.md"
	if data, err := os.ReadFile(report); err != nil || !strings.Contains(string(data), draft) {
		t.Fatalf("missing draft: %q, %v", data, err)
	}
	if strings.Contains(string(first)+out+diagnostics, "fixture-") {
		t.Fatal("credential in CLI output")
	}
	saved := make(map[string]string)
	for _, name := range []string{"chat.jsonl", "metrics.json", "run.json"} {
		data, err := os.ReadFile(filepath.Join(".khadga", name))
		if err != nil || strings.Contains(string(data), "fixture-") || strings.Contains(string(data), "Hashing evidence/") {
			t.Fatalf("missing %s or leaked credential or startup text", name)
		}
		saved[name] = string(data)
	}

	// Reviewing a completed project needs neither the original settings nor the image.
	t.Setenv("HOME", t.TempDir())
	if err := os.Rename("evidence", filepath.Join(t.TempDir(), "evidence")); err != nil {
		t.Fatal(err)
	}
	out, _ = cliOutput(t)
	if requests.Load() != 3 || strings.Contains(out, draft) || !strings.HasSuffix(out, "\nTRIAGE_DRAFT\n") ||
		!strings.Contains(out, "already complete") || !strings.Contains(out, report) || !strings.Contains(out, "new project") ||
		strings.Contains(out, "Hashing evidence/") || strings.Contains(out, "Checking forensic tools") || strings.Contains(out, "Preparing the model connection") {
		t.Fatalf("expected report location and new project instructions without running the investigation, got %q", out)
	}
	if err := os.Remove(report); err != nil {
		t.Fatal(err)
	}
	for _, contents := range []string{"", "edited"} {
		if contents != "" {
			if err := os.WriteFile(report, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
		failed, err := exec.Command(os.Args[0], "khadga").CombinedOutput()
		msg := strings.ToLower(string(failed))
		if err == nil || requests.Load() != 3 || !strings.Contains(msg, report) || !strings.Contains(msg, "restore") ||
			strings.Contains(msg, "incomplete") {
			t.Fatalf("expected report recovery instructions, got %q", failed)
		}
		data, err := os.ReadFile(report)
		if (contents == "" && !os.IsNotExist(err)) || (contents != "" && (err != nil || string(data) != contents)) {
			t.Fatal("overwrote or recreated the report")
		}
	}
	for name, before := range saved {
		if data, err := os.ReadFile(filepath.Join(".khadga", name)); err != nil || string(data) != before {
			t.Fatalf("completed project check changed %s", name)
		}
	}
}

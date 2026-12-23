package main

import (
	"encoding/json/jsontext"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/settings"
)

func cliOutput(t *testing.T, args ...string) (string, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"khadga"}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("khadga %v: %v\n%s", args, err, stderr.String())
	}
	return string(stdout), stderr.String()
}

func TestHelp(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"-h"}, "evidence/"},
		{[]string{"--help"}, "khadga -triage -gateway -chat"},
		{[]string{"help"}, "stdout"},
		{[]string{"-gateway", "-help"}, "resume"},
		{[]string{"assess", "-h"}, "khadga assess -export FILE"},
		{[]string{"synthetic", "--help"}, "sandbox"},
		{[]string{"check-settings", "-h"}, "local.json"},
	} {
		out, diagnostics := cliOutput(t, tt.args...)
		if !strings.Contains(out, tt.want) || strings.Count(out, "usage:") != 1 || diagnostics != "" {
			t.Errorf("%v: stdout %q, stderr %q", tt.args, out, diagnostics)
		}
	}
}

func TestSettingsBeforeStartup(t *testing.T) {
	home, scratch := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", scratch)
	path := filepath.Join(home, ".config/khadga/local.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if run([]string{"check-settings"}) != 1 {
		t.Fatal("missing host settings accepted")
	}
	if err := os.WriteFile(path, []byte(`{"model":{"port":0}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if run([]string{"synthetic", "-settings", "-keep"}) != 1 {
		t.Fatal("invalid settings accepted")
	}
	if err := os.WriteFile(path, []byte(`{"model":{"host":"stub.invalid","port":8080,"id":"fixture"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if run([]string{"check-settings"}) != 0 {
		t.Fatal("rejected valid settings")
	}
	if files, err := os.ReadDir(scratch); err != nil || len(files) != 0 {
		t.Fatalf("unexpected run directory: %v, %v", files, err)
	}
}

func TestAssessmentNeedsExplicitGateway(t *testing.T) {
	home, scratch := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", scratch)
	guest := t.TempDir()
	if err := assess([]string{"assess", "-guest", guest, "-chat"}, nil); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatal("implicit gateway allowed")
	}
	if err := assess([]string{"assess", "-guest", guest}, nil); err == nil || !strings.Contains(err.Error(), "serial.log") {
		t.Fatalf("expected stub to check fixture without settings, got %v", err)
	}
	path := filepath.Join(home, ".config/khadga/local.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"model":{"host":"stub.invalid","port":443,"id":"fixture"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "\r\n", "bad\r", "two\nlines", "bad token", strings.Repeat("x", settings.MaxTokenBytes+1) + "\r\n"} {
		for _, args := range [][]string{
			{"-gateway"}, {"-gateway", "-chat"},
			{"-triage", "-gateway", "-chat"},
			{"-triage", "-kit", scratch, "-gateway", "-chat"},
			{"-triage", "-brief", "questions.md", "-gateway", "-chat"},
			{"assess", "-report", "-gateway", "-chat"}, {"assess", "-report", "-resume", guest, "-gateway", "-chat"},
			{"assess", "-guest", guest, "-gateway"}, {"assess", "-export", guest, "-gateway"}, {"assess", "-resume", guest, "-gateway"},
		} {
			err := assess(args, strings.NewReader(token))
			if err == nil || !strings.Contains(err.Error(), "credential") || strings.Contains(err.Error(), "bad token") {
				t.Fatalf("%v: expected credential check, got %v", args, err)
			}
		}
	}
	if files, err := os.ReadDir(scratch); err != nil || len(files) != 0 {
		t.Fatalf("unexpected assessment scratch: %v, %v", files, err)
	}
}

func TestReadToken(t *testing.T) {
	want := strings.Repeat("x", settings.MaxTokenBytes)
	for _, suffix := range []string{"", "\n", "\r\n"} {
		if got, err := readToken(strings.NewReader(want + suffix)); err != nil || got != want {
			t.Errorf("incorrect token handling for suffix %q", suffix)
		}
	}
}

func TestGatewayStdin(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	path := filepath.Join(os.Getenv("HOME"), ".config/khadga/local.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"http", "https"} {
		for _, auth := range []string{"none", "bearer"} {
			cfg := `{"model":{"scheme":"` + scheme + `","auth":"` + auth + `","host":"stub.invalid","port":8080,"id":"fixture"}}`
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"-gateway"}, {"-gateway", "-chat"}} {
				in := strings.NewReader("fixture\r\n")
				// Stop at the missing evidence directory before any network access.
				err := assess(args, in)
				if err == nil || !strings.Contains(err.Error(), "evidence") || (in.Len() == 0) != (auth == "bearer") {
					t.Fatalf("%s %s %v: unexpected stdin handling or project error: %v", scheme, auth, args, err)
				}
			}
		}
	}
}

func TestAssessmentResume(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	for _, args := range [][]string{nil, {"-resume", root, "-guest", root}, {"-resume", root, "-keep"}, {"-resume", root, "-chat"}} {
		if err := assess(append([]string{"assess"}, args...), nil); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("%v: expected usage error, got %v", args, err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "project"), 0700); err != nil {
		t.Fatal(err)
	}
	metrics := filepath.Join(root, "metrics.json")
	if err := os.WriteFile(metrics, []byte("prior measurements"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := assess([]string{"assess", "-resume", root}, nil); err == nil || strings.Contains(err.Error(), "usage:") {
		t.Fatalf("expected missing checkpoint error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "project")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(metrics); err != nil || string(data) != "prior measurements" {
		t.Fatalf("resume replaced prior metrics: %q, %v", data, err)
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatalf("unexpected new assessment: %v, %v", files, err)
	}
}

func TestReportOptions(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, args := range [][]string{
		{"-report", "-guest", "guest"}, {"-report", "-export", "log"}, {"-report", "-keep"},
		{"-report", "-gateway"}, {"-report", "-chat"}, {"-report", "-resume", "dir", "-gateway"},
		{"-report", "-guest="}, {"-report", "-resume", ""},
	} {
		if err := assess(append([]string{"assess"}, args...), nil); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("accepted %v: %v", args, err)
		}
	}
}

func TestExportOptions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, args := range [][]string{
		{"-export", "a", "-guest", "b"}, {"-export", "a", "-resume", "b"},
		{"-export", "a", "-chat"}, {"-export", "a", "-keep"}, {"-export", "a", "extra"},
		{"-export", "", "-export", "a"}, {"-export", "a", "-export="},
	} {
		if err := assess(append([]string{"assess"}, args...), nil); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("accepted %v: %v", args, err)
		}
	}
	src := filepath.Join(t.TempDir(), "one-*,two")
	if err := os.WriteFile(src, []byte("one line\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := assess([]string{"assess", "-export", src}, nil); err == nil || !strings.Contains(err.Error(), "records") {
		t.Fatalf("expected export validation before model access: %v", err)
	}
	if err := assess([]string{"assess", "-export", src, "-export=" + src}, nil); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected both literal export paths to reach the inventory, got %v", err)
	}
	if files, err := os.ReadDir(filepath.Join(home, ".local/state/khadga/assessments")); err != nil || len(files) != 0 {
		t.Fatal("failed import left private files")
	}
}

func TestProjectOptions(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	for _, args := range [][]string{
		{"-chat"}, {"-resume", "."}, {"-report"}, {"-guest", "."}, {"-export", "log.txt"}, {"-keep"}, {"-gateway", "elsewhere"},
		{"-triage", "-review-collection", "-gateway", "-chat"}, {"-triage", "-report", "-gateway", "-chat"},
		{"-brief", "questions.md"}, {"-triage", "-brief=", "-gateway", "-chat"},
		{"assess", "-resume", ".", "-review-collection", "-gateway", "-chat"},
	} {
		if err := assess(args, nil); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("accepted project arguments %v: %v", args, err)
		}
	}
	if err := assess(nil, nil); err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("expected a missing evidence error: %v", err)
	}
}

// Exercise the real CLI streams and let the sandbox re-exec the worker.
func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == "khadga" {
		os.Exit(run(os.Args[2:]))
	}
	if len(os.Args) == 2 && os.Args[1] == "assessment-worker" {
		os.Exit(run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func TestSandboxProjectCLI(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if err := os.Mkdir("evidence", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("evidence/events.txt", []byte("port=3051\nport=3052\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, diagnostics := cliOutput(t)
	if !strings.Contains(out, "session 1 · turn 1") || !strings.HasSuffix(out, "\nPROBE_PASSED\n") || diagnostics != "" {
		t.Fatalf("expected live project output and outcome on stdout, got %q, stderr %q", out, diagnostics)
	}
	if data, err := os.ReadFile(".khadga/metrics.json"); err != nil || !jsontext.Value(data).IsValid() {
		t.Fatalf("missing JSON project metrics: %v", err)
	}
	before, err := os.ReadFile(".khadga/chat.jsonl")
	if err != nil || len(before) == 0 {
		t.Fatalf("missing project chat: %v", err)
	}
	out, diagnostics = cliOutput(t)
	if strings.Contains(out, "session 1") || !strings.HasSuffix(out, "\nPROBE_PASSED\n") || diagnostics != "" {
		t.Fatalf("expected outcome without replay on resume, got %q, stderr %q", out, diagnostics)
	}
	if after, err := os.ReadFile(".khadga/chat.jsonl"); err != nil || string(after) != string(before) {
		t.Fatal("automatic resume changed completed project chat")
	}
}

func TestSandboxReportCLI(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	out, diagnostics := cliOutput(t, "assess", "-report")
	if !jsontext.Value(out).IsValid() || !strings.Contains(diagnostics, "session 1") {
		t.Fatalf("expected assessment JSON on stdout and chat on stderr, got %q, %q", out, diagnostics)
	}
	base := filepath.Join(home, ".local/state/khadga/assessments")
	dirs, err := os.ReadDir(base)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("expected one private assessment: %v, %v", dirs, err)
	}
	root := filepath.Join(base, dirs[0].Name())
	for path, want := range map[string]string{
		"metrics.json":                 "COMPLETE_WITH_LIMITATIONS",
		"project/report/assessment.md": "# Forensic examination report",
	} {
		got, err := os.ReadFile(filepath.Join(root, path))
		if err != nil || !strings.Contains(string(got), want) {
			t.Fatalf("missing %q in %s: %v", want, path, err)
		}
	}
	chat := filepath.Join(root, "chat.jsonl")
	before, err := os.ReadFile(chat)
	if err != nil || len(before) == 0 {
		t.Fatalf("missing report chat: %v", err)
	}
	if run([]string{"assess", "-report", "-resume", root}) != 0 {
		t.Fatal("report resume failed")
	}
	if after, err := os.ReadFile(chat); err != nil || string(after) != string(before) {
		t.Fatal("completed report resume changed the chat")
	}
}

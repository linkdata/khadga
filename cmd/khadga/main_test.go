package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	if err := assess([]string{"-guest", guest, "-chat"}, nil); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatal("implicit gateway allowed")
	}
	if err := assess([]string{"-guest", guest}, nil); err == nil || !strings.Contains(err.Error(), "serial.log") {
		t.Fatalf("expected stub to check fixture without settings, got %v", err)
	}
	path := filepath.Join(home, ".config/khadga/local.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"model":{"host":"stub.invalid","port":443,"id":"fixture"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "\r\n", strings.Repeat("x", 8193)} {
		for _, mode := range []string{"-guest", "-export", "-resume"} {
			err := assess([]string{mode, guest, "-gateway"}, strings.NewReader(token))
			if err == nil || !strings.Contains(err.Error(), "credential") {
				t.Fatalf("%s: expected credential check, got %v", mode, err)
			}
		}
	}
	if files, err := os.ReadDir(scratch); err != nil || len(files) != 0 {
		t.Fatalf("unexpected assessment scratch: %v, %v", files, err)
	}
}

func TestAssessmentResume(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	for _, args := range [][]string{nil, {"-resume", root, "-guest", root}, {"-resume", root, "-keep"}, {"-resume", root, "-chat"}} {
		if err := assess(args, nil); err == nil || !strings.Contains(err.Error(), "usage:") {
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
	if err := assess([]string{"-resume", root}, nil); err == nil || strings.Contains(err.Error(), "usage:") {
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

func TestExportOptions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, args := range [][]string{
		{"-export", "a", "-guest", "b"}, {"-export", "a", "-resume", "b"},
		{"-export", "a", "-chat"}, {"-export", "a", "-keep"}, {"-export", "a", "extra"},
		{"-export", "", "-export", "a"}, {"-export", "a", "-export="},
	} {
		if err := assess(args, nil); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("accepted %v: %v", args, err)
		}
	}
	src := filepath.Join(t.TempDir(), "one-*,two")
	if err := os.WriteFile(src, []byte("one line\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := assess([]string{"-export", src}, nil); err == nil || !strings.Contains(err.Error(), "records") {
		t.Fatalf("expected export validation before model access: %v", err)
	}
	if err := assess([]string{"-export", src, "-export=" + src}, nil); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected both literal export paths to reach the inventory, got %v", err)
	}
	if files, err := os.ReadDir(filepath.Join(home, ".local/state/khadga/assessments")); err != nil || len(files) != 0 {
		t.Fatal("failed import left private files")
	}
}

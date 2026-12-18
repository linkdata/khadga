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
		err := assess([]string{"-guest", guest, "-gateway", "-keep"}, strings.NewReader(token))
		if err == nil || !strings.Contains(err.Error(), "credential") {
			t.Fatalf("expected credential check, got %v", err)
		}
	}
	if files, err := os.ReadDir(scratch); err != nil || len(files) != 0 {
		t.Fatalf("unexpected assessment scratch: %v, %v", files, err)
	}
}

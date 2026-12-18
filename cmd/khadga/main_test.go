package main

import (
	"os"
	"path/filepath"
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

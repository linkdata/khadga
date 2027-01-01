package settings

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeSettings(t *testing.T, data string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config/khadga/khadga.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVirusTotalSettings(t *testing.T) {
	const prefix = `{"model":{"host":"stub.invalid","port":1,"id":"synthetic","token":"fixture"},"virustotal":`
	for _, bad := range []string{`{"api_key":"bad key"}`, `{"cache_bytes":32767}`, `{"online":true}`} {
		writeSettings(t, prefix+bad+"}")
		if _, _, err := Load(); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	writeSettings(t, prefix+`{"api_key":"lookup-only","cache_bytes":32768}}`)
	cfg, token, err := Load()
	if err != nil || token != "fixture" || cfg.VirusTotal != (VirusTotal{APIKey: "lookup-only", CacheBytes: 32768}) {
		t.Fatalf("wrong lookup configuration: %v", err)
	}
	out, err := json.Marshal(cfg.VirusTotal)
	if err != nil || strings.Contains(string(out), "lookup-only") {
		t.Fatalf("lookup key in serialized settings: %v", err)
	}
	if Defaults().VirusTotal != (VirusTotal{CacheBytes: 1_000_000_000}) {
		t.Fatal("wrong cache defaults")
	}
}

func TestDefaultsAndOverrides(t *testing.T) {
	const minimal = `{"model":{"host":"stub.invalid","port":1,"id":"synthetic","token":"fixture"}}`
	writeSettings(t, minimal)
	cfg, _, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model.Reviewer() != cfg.Model || cfg.Model.Scheme != "https" || cfg.Model.Auth != "bearer" ||
		cfg.Model.Host != "stub.invalid" || cfg.Model.Port != 1 || cfg.Model.ID != "synthetic" ||
		cfg.Model.ReasoningEffort != "" || cfg.Model.InnerPort != 11434 || cfg.Model.ContextTokens != 65_536 ||
		cfg.Limits != (Limits{FirstOutput: time.Hour, Item: 4 * time.Hour, Turns: 32, HandoffPercent: 50}) ||
		cfg.Sandbox.Kit != "" || len(cfg.Sandbox.ReadOnlyMounts) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	t.Run("all", func(t *testing.T) {
		writeSettings(t, `{
			"model": {"scheme":"http", "auth":"none", "host":"::1", "port":65535, "id":"a/b", "context_tokens":131072,
				"reasoning_effort":"max", "reviewer_id":"critic", "reviewer_context_tokens":8192, "reviewer_reasoning_effort":"high", "inner_port":1},
			"limits": {"first_output":"250ms", "item":"1h15m", "turns":45, "handoff_percent":99},
			"sandbox": {"kit":"/srv/forensic kit", "read_only_mounts":["/srv/reference", "/srv/read only"]}
		}`)
		got, _, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got.Model.Reviewer().ID != "critic" || got.Model.Reviewer().ReasoningEffort != "high" || got.Model.Scheme != "http" || got.Model.Auth != "none" ||
			got.Model.Host != "::1" || got.Model.Port != 65535 || got.Model.ID != "a/b" ||
			got.Model.ContextTokens != 131_072 || got.Model.Reviewer().ContextTokens != 8192 ||
			got.Model.ReasoningEffort != "max" || got.Model.InnerPort != 1 ||
			got.Limits != (Limits{FirstOutput: 250 * time.Millisecond, Item: 75 * time.Minute, Turns: 45, HandoffPercent: 99}) ||
			got.Sandbox.Kit != "/srv/forensic kit" || !slices.Equal(got.Sandbox.ReadOnlyMounts, []string{"/srv/reference", "/srv/read only"}) {
			t.Fatalf("unexpected overrides: %+v", got)
		}
	})
	t.Run("independent reviewer window", func(t *testing.T) {
		writeSettings(t, `{"model":{"host":"localhost","port":80,"id":"test","auth":"none","context_tokens":8192,"reviewer_id":"review"},"limits":{"handoff_percent":1}}`)
		got, _, err := Load()
		if err != nil || got.Model.ContextTokens != 8192 || got.Model.Reviewer().ContextTokens != 65_536 || got.Limits.HandoffPercent != 1 {
			t.Fatalf("unexpected context windows: %+v, %v", got, err)
		}
	})
	t.Run("partial", func(t *testing.T) {
		writeSettings(t, `{"model":{"host":"localhost","port":80,"id":"test","auth":"none","inner_port":65535,"context_tokens":8192},"limits":{"turns":1}}`)
		got, _, err := Load()
		want := cfg.Limits
		want.Turns = 1
		if err != nil || got.Model.InnerPort != 65535 || got.Model.Reviewer().ContextTokens != 8192 || got.Limits != want {
			t.Fatalf("partial override lost defaults: %+v, %v", got, err)
		}
	})
}

func TestPrivateCredential(t *testing.T) {
	const config = `{"model":{"host":"stub.invalid","port":443,"id":"fixture","token":%q}}`
	for _, token := range []string{"", "bad token", "two\nlines", "bad\r", strings.Repeat("x", MaxTokenBytes+1)} {
		writeSettings(t, fmt.Sprintf(config, token))
		_, got, err := Load()
		if err == nil || got != "" || !strings.Contains(err.Error(), "model.token") || token != "" && strings.Contains(err.Error(), token) {
			t.Fatal("invalid credential accepted or disclosed")
		}
	}
	token := strings.Repeat("x", MaxTokenBytes)
	path := writeSettings(t, fmt.Sprintf(config, token))
	cfg, got, err := Load()
	if err != nil || got != token || strings.Contains(fmt.Sprintf("%#v", cfg), token) {
		t.Fatal("expected the credential separately from checkpoint settings")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, got, err = Load(); err == nil || got != "" || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatal("read an exposed configuration")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, got, err = Load(); err == nil || got != "" {
		t.Fatal("read a multiply linked configuration")
	}
}

func TestOnlyHostJSON(t *testing.T) {
	project := t.TempDir()
	t.Chdir(project)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(project, ".config"))
	t.Setenv("MODEL_NAME", "expanded")
	const literal = "$(touch executed) `touch executed` ${MODEL_NAME}"
	path := writeSettings(t, fmt.Sprintf(`{"model":{"host":"stub.invalid","port":1234,"id":%q,"auth":"none"},
		"sandbox":{"read_only_mounts":[%q]}}`, literal, "/srv/"+literal))
	// The legacy file would run a command if sourced. Project settings
	// are valid so a fallback would otherwise appear to work.
	for _, name := range []string{
		"khadga.json", ".config/khadga/khadga.json", ".khadga/khadga.json", "local.conf",
		filepath.Join(filepath.Dir(path), "local.conf"), filepath.Join(filepath.Dir(path), "local.json"),
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		data := `{"model":{"host":"project.invalid","port":1234,"id":"project"}}`
		if filepath.Ext(name) == ".conf" {
			data = "touch executed\n"
		}
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, _, err := Load()
	if err != nil || got.Model.ID != literal || !slices.Equal(got.Sandbox.ReadOnlyMounts, []string{"/srv/" + literal}) {
		t.Fatalf("settings were replaced or expanded: %+v, %v", got, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing khadga.json without fallback: %v", err)
	}
	for _, home := range []string{"", "."} {
		t.Setenv("HOME", home)
		if _, _, err := Load(); err == nil {
			t.Fatal("looked up settings in the project")
		}
	}
	if _, err := os.Stat("executed"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ran a command while loading settings: %v", err)
	}
}

func TestProtectHostSettings(t *testing.T) {
	path := writeSettings(t, "")
	for _, mount := range []string{path, filepath.Dir(path), os.Getenv("HOME"), "/", "/srv/../data"} {
		data := fmt.Sprintf(`{"model":{"host":"stub.invalid","port":1234,"id":"fixture"},
			"sandbox":{"read_only_mounts":[%q]}}`, mount)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(); err == nil || !strings.Contains(err.Error(), "read_only_mounts") {
			t.Fatalf("unsafe mount accepted: %v", err)
		}
	}
	other := filepath.Join(t.TempDir(), "project.json")
	if err := os.WriteFile(other, []byte(`{"model":{"host":"stub.invalid","port":8080,"id":"stub"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(); err == nil {
		t.Fatal("followed a settings symlink")
	}
}

func TestSettingsDirectoryLink(t *testing.T) {
	project, home := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".config"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, filepath.Join(home, ".config/khadga")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "khadga.json"), []byte(`{"model":{"host":"stub.invalid","port":8080,"id":"stub"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(); err == nil {
		t.Fatal("loaded settings through a link into a project")
	}
}

func TestSettingsSizeAndDiagnostics(t *testing.T) {
	path := writeSettings(t, strings.Repeat(" ", maxSize+1))
	if _, _, err := Load(); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("expected size diagnostic, got %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"limits":{"item":"private-detail"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(); err == nil || strings.Contains(err.Error(), "private-detail") || !strings.Contains(err.Error(), "limits.item") {
		t.Fatal("invalid duration must identify the field without printing the value")
	}
}

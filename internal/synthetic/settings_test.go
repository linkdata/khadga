package synthetic

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/settings"
)

func scratchSettings(t *testing.T) settings.Settings {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config/khadga/khadga.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const data = `{
		"model":{"host":"upstream.invalid","port":41678,"token":"test-only-credential","id":"fixture/model","reasoning_effort":"max","inner_port":23456},
		"limits":{"item":"2m0.5s","first_output":"15s","turns":2},
		"sandbox":{"read_only_mounts":["/srv/host-only"]}
	}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := settings.Load()
	if err != nil {
		t.Fatal(err)
	}
	// The rest of the run must use the single validated snapshot.
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSettingsWorkerTask(t *testing.T) {
	cfg := scratchSettings(t)
	opt := Options{Settings: &cfg}
	run := opt.config()
	if run.model != (modelTask{ID: "fixture/model", ReasoningEffort: "max", InnerPort: 23456, FirstOutputNS: int64(15 * time.Second), Turns: 2}) {
		t.Fatalf("unexpected worker configuration: %+v", run.model)
	}
	var wire bytes.Buffer
	if err := send(&wire, task{Activity: "synthetic", Prompt: prompt, Model: &run.model}); err != nil {
		t.Fatal(err)
	}
	for _, hostOnly := range []string{"upstream.invalid", "41678", "test-only-credential", "/srv/host-only", "khadga.json"} {
		if bytes.Contains(wire.Bytes(), []byte(hostOnly)) {
			t.Fatal("sent host-only settings to the worker")
		}
	}
}

func TestSandboxSettings(t *testing.T) {
	ctx := liveContext(t)
	cfg := scratchSettings(t)
	root := scratch(t)
	opt := Options{Settings: &cfg}
	start := time.Now()
	got, err := Run(ctx, root, opt)
	if err != nil || got.Attempts != 1 || got.Blocked || len(got.Calls) != 1 {
		t.Fatalf("configured stub: %+v, %v", got, err)
	}
	r := saved(t, root)
	if r.Status != accepted || r.Limits["turns"] != 2 || r.Limits["first_output_seconds"] != 15 ||
		r.Limits["item_ns"] != int(cfg.Limits.Item) || r.Deadline.Before(start.Add(cfg.Limits.Item)) ||
		r.Deadline.After(time.Now().Add(cfg.Limits.Item)) {
		t.Fatalf("wrong effective limits: %+v", r)
	}
	data, err := os.ReadFile(filepath.Join(root, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{cfg.Model.ID, cfg.Model.Host, cfg.Sandbox.ReadOnlyMounts[0]} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("copied local settings into the recovery record")
		}
	}

	opt.Resume = true
	if _, err := Run(ctx, root, opt); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*settings.Settings){
		func(c *settings.Settings) { c.Model.ID = "different" },
		func(c *settings.Settings) { c.Model.ReasoningEffort = "" },
		func(c *settings.Settings) { c.Model.InnerPort++ },
		func(c *settings.Settings) { c.Limits.Turns++ },
		func(c *settings.Settings) { c.Limits.FirstOutput++ },
		func(c *settings.Settings) { c.Limits.Item++ },
	} {
		changed := cfg
		change(&changed)
		if _, err := Run(ctx, root, Options{Resume: true, Settings: &changed}); err == nil {
			t.Fatal("changed settings applied on resume")
		}
	}
	if after := saved(t, root); !r.Deadline.Equal(after.Deadline) || r.Revision != after.Revision || after.Attempts != 1 {
		t.Fatal("restart changed item budget or repeated work")
	}

	// The stub requires a second turn after the write. A one-turn budget
	// must leave that write unverified, even with correct file contents.
	cfg.Limits.Turns = 1
	root = scratch(t)
	_, err = Run(ctx, root, Options{Settings: &cfg})
	r = saved(t, root)
	if !errors.Is(err, agent.ErrTurnLimit) || r.Status != paused || r.Accepted != "" || r.Attempts != 1 {
		t.Fatalf("worker ignored turn override: %+v, %v", r, err)
	}
	missing(t, filepath.Join(root, "project"), markerPath)
}

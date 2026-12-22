package assessment

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestTriageAllExports(t *testing.T) {
	x := newTriageTrial(t, "@a|"+readByte(0), "@b|"+readByte(1),
		"@c|"+strings.TrimSuffix(readByte(0), "}")+`,"match":"41"}`, "@d|"+readByte(2), "Three reads.")
	x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
		if slices.Equal(cfg.Args, []string{"triage-worker"}) {
			if cfg.Exports == nil || cfg.Reviews == nil || strings.Count(string(cfg.ExportIndex), "\n") != len(x.executed)+1 {
				t.Fatal("expected one index entry per completed export")
			}
			want := "file\tstatus\tprogram\tbytes\tsha256\nturn-001.out\tsuccess\tod\t4\t" + hash(" 41\n") + "\n"
			if len(x.executed) == 1 && string(cfg.ExportIndex) != want {
				t.Fatalf("unexpected export index: %s", cfg.ExportIndex)
			}
			names, err := os.ReadDir(filepath.Join(x.dir, "case/exports"))
			if err != nil || len(names) != len(x.executed) {
				t.Fatalf("unexpected exports during command: %v %v", names, err)
			}
			if _, err := os.Stat(filepath.Join(x.dir, "case/pending.out")); err != nil {
				t.Fatal(err)
			}
		} else if cfg.Exports != nil || cfg.Reviews != nil || cfg.ExportIndex != nil {
			t.Fatal("working files reached discovery")
		}
		return x.execute(ctx, cfg)
	}
	x.cut("call run", 1)
	x.cut("tool run", 1)
	x.draft(5, 3)
	if !x.state().Receipts[2].Reused || strings.Contains(x.requests()[0], `"inputs"`) {
		t.Fatal("unexpected reuse or obsolete tool schema")
	}
}

func TestTriageUncertainExport(t *testing.T) {
	x := newTriageTrial(t, "@a|"+readByte(0))
	x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
		if err := x.execute(ctx, cfg); err != nil {
			return err
		}
		if slices.Equal(cfg.Args, []string{"triage-worker"}) && len(x.executed) == 1 {
			return io.ErrClosedPipe
		}
		return nil
	}
	if _, err := x.run(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("missing worker failure: %v", err)
	}
	if _, err := x.run(); err == nil || !strings.Contains(err.Error(), "uncommitted") || len(x.executed) != 1 {
		t.Fatalf("unexpected restart: %v", err)
	}
	if got := readProject(t, x.dir, "case/pending.out"); got != " 41\n" {
		t.Fatal("lost partial output")
	}
	if names, err := os.ReadDir(filepath.Join(x.dir, "case/exports")); err != nil || len(names) != 0 {
		t.Fatal("uncommitted output exposed")
	}
}

func TestTriageChangedInput(t *testing.T) {
	for _, name := range []string{"turn-001.out", "extra"} {
		x := newTriageTrial(t, "@a|"+readByte(0), "@b|"+readByte(1), "@c|"+readByte(2))
		x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
			if err := x.execute(ctx, cfg); err != nil {
				return err
			}
			if len(x.executed) == 2 {
				return os.WriteFile(filepath.Join(x.dir, "case/exports", name), []byte(" 00\n"), 0600)
			}
			return nil
		}
		if _, err := x.run(); err == nil || !strings.Contains(err.Error(), "export") || len(x.executed) != 2 || len(x.state().Receipts) != 2 {
			t.Fatalf("accepted modified input: %v", err)
		}
		x.reject()
	}
}

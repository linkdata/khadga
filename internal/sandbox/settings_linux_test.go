package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostSettings(t *testing.T) {
	const local = ".config/khadga/local.json"
	const brief = "synthetic brief"
	if os.Args[len(os.Args)-1] == "settings-worker" {
		a := Activity(os.Args[len(os.Args)-2])
		if err := SelfTest(a, a == Synthetic); err != nil {
			t.Fatal(err)
		}
		matrixContents(t, "case-brief.md", brief)
		if _, ok := os.LookupEnv("XDG_CONFIG_HOME"); ok {
			t.Fatal("inherited host configuration environment")
		}
		// Give this probe the exact scratch path so isolation must hold
		// even if a worker knows where the host stores its settings.
		path, err := io.ReadAll(os.Stdin)
		if err != nil || !filepath.IsAbs(string(path)) {
			t.Fatalf("missing host path: %v", err)
		}
		for _, name := range []string{string(path), filepath.Join(os.Getenv("HOME"), local)} {
			if _, err := os.ReadFile(name); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("settings visible at %s: %v", name, err)
			}
		}
		fmt.Println("settings hidden")
		return
	}

	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 to run bubblewrap tests")
	}
	home, project := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	host := filepath.Join(home, local)
	const settings = `{"model":{"host":"stub.invalid","port":1234,"id":"synthetic"}}`
	if err := os.MkdirAll(filepath.Dir(host), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, "04_case/exports"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "case-brief.md"), []byte(brief), 0600); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []Activity{Synthetic, Validate} {
		t.Run(string(a), func(t *testing.T) {
			// Exercise the real relay mount without connecting to a model.
			var socket string
			if a == Synthetic {
				socket = filepath.Join(home, "relay.sock")
				listener, err := net.Listen("unix", socket)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
			}
			matrixContents(t, host, settings)
			var stdout, stderr bytes.Buffer
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := Run(ctx, Config{
				Project: project, Activity: a, Binary: binary, Socket: socket,
				Args:  []string{"-test.run=^TestHostSettings$", "--", string(a), "settings-worker"},
				Stdin: strings.NewReader(host), Stdout: &stdout, Stderr: &stderr,
			})
			if err != nil || !strings.Contains(stdout.String(), "settings hidden") {
				t.Fatalf("worker failed: %v\n%s%s", err, stdout.Bytes(), stderr.Bytes())
			}
			matrixContents(t, host, settings)
		})
	}
}

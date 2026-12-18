package assessment

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func testProject(t *testing.T) string {
	t.Helper()
	project, err := os.MkdirTemp(t.TempDir(), "synthetic-")
	if err != nil {
		t.Fatal(err)
	}
	return project
}

func testGuest(t *testing.T, serial, ram string) string {
	t.Helper()
	guest := t.TempDir()
	for name, content := range map[string]string{"serial.log": serial, "mem.raw": ram} {
		if err := os.WriteFile(filepath.Join(guest, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return guest
}

func TestFixture(t *testing.T) {
	const serial = "untrusted guest text\r\nISFTEST-READY\r\n"
	ram := strings.Repeat("\x00", (128<<10)-5) + strings.Join(markers[:], "\x00")
	project := testProject(t)
	guest := testGuest(t, serial, ram)
	if err := prepare(project, guest); err != nil {
		t.Fatal(err)
	}
	if err := prepare(project, guest); err == nil {
		t.Fatal("overwrote a nonempty project")
	}
	for _, path := range []string{"case/log.md", "case/findings.md", "case/review.md", "report/cited-files.sha256"} {
		if data, err := os.ReadFile(filepath.Join(project, path)); err != nil || len(data) != 0 {
			t.Fatalf("expected empty %s, got %d bytes: %v", path, len(data), err)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(project, "case/exports")); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected exports: %v, %v", entries, err)
	}
	inv, err := inspect(project)
	if err != nil {
		t.Fatal(err)
	}
	if inv.MemoryBytes != int64(len(ram)) || strings.Contains(inv.Sources, "untrusted") {
		t.Fatal("unexpected RAM size or serial text in sources")
	}
	for _, value := range []string{"BOOT.LOG", "AUDIT.LOG", "MEMORY", "ISFTEST_ENV=envmarker42", "ISFTEST-KMSG test kernel log line", "/tmp/isftest-open.txt"} {
		if !strings.Contains(inv.Sources, value) {
			t.Fatalf("missing source %q", value)
		}
	}
	want := fmt.Sprintf("%x  evidence/disk.img\n%x  evidence/mem.raw\n%x  evidence/serial.log\n",
		sha256.Sum256(diskImage()), sha256.Sum256([]byte(ram)), sha256.Sum256([]byte(serial)))
	if inv.manifest() != want {
		t.Fatal("incorrect citation manifest")
	}
	// Even a change outside the marker strings must invalidate a review.
	if err := os.WriteFile(filepath.Join(project, "evidence/mem.raw"), []byte("x"+ram[1:]), 0600); err != nil {
		t.Fatal(err)
	}
	if after, err := inspect(project); err != nil || reflect.DeepEqual(after, inv) {
		t.Fatalf("unexpected inventory after mutation: %v", err)
	}
}

func TestRejectSyntheticInput(t *testing.T) {
	for _, serial := range []string{"NOT-ISFTEST-READY", "ISFTEST-MISSING kmsg\nISFTEST-READY", "ISFTEST-READY\nKernel panic"} {
		guest := testGuest(t, serial, "")
		if err := os.Remove(filepath.Join(guest, "mem.raw")); err != nil {
			t.Fatal(err)
		}
		if err := prepare(testProject(t), guest); err == nil || !strings.Contains(err.Error(), "boot checks") {
			t.Fatalf("expected boot failure before RAM access: %v", err)
		}
	}
	for _, kind := range []string{"empty", "marker missing", "too large", "symlink", "hard link", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			guest := testGuest(t, "ISFTEST-READY", strings.Join(markers[:], "\x00"))
			path := filepath.Join(guest, "mem.raw")
			var err error
			switch kind {
			case "empty":
				err = os.Truncate(path, 0)
			case "marker missing":
				err = os.WriteFile(path, []byte(markers[0]), 0600)
			case "too large":
				err = os.Truncate(path, (3<<30)+1)
			case "hard link":
				err = os.Link(path, path+".link")
			case "symlink", "fifo":
				if err := os.Rename(path, path+".data"); err != nil {
					t.Fatal(err)
				}
				if kind == "fifo" {
					err = syscall.Mkfifo(path, 0600)
				} else {
					err = os.Symlink(path+".data", path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := prepare(testProject(t), guest); err == nil {
				t.Fatal("invalid guest accepted")
			}
		})
	}
}

func TestMarkerBoundary(t *testing.T) {
	ram := []byte(strings.Join(markers[:], "\x00"))
	for i := range len(ram) {
		r := io.MultiReader(bytes.NewReader(ram[:i]), bytes.NewReader(ram[i:]))
		if err := checkMarkers(r, int64(len(ram))); err != nil {
			t.Fatalf("marker split at %d: %v", i, err)
		}
	}
}

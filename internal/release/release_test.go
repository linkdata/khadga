package release

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMissingApproval(t *testing.T) {
	if CheckReviewed("", "") == nil {
		t.Fatal("accepted absent review and digest")
	}
}

func TestPublishReconcilesMarker(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	path := filepath.Join(dir.Name(), Marker)
	const line = "2026-04-04\tCOMPLETE\tInconclusive\n"
	publish := func() os.FileInfo {
		t.Helper()
		if err := Publish(dir, line); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	first := publish()
	if !os.SameFile(first, publish()) {
		t.Fatal("rewrote an intact marker")
	}
	if err := os.Link(path, filepath.Join(dir.Name(), "alias")); err != nil {
		t.Fatal(err)
	}
	if os.SameFile(first, publish()) {
		t.Fatal("trusted a multiply linked marker")
	}
}

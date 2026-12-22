package assessment

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportEvidence(t *testing.T) {
	dir := testProject(t)
	if err := prepareReport(dir); err != nil {
		t.Fatal(err)
	}
	if err := prepareReport(dir); err == nil {
		t.Fatal("overwrote a nonempty project")
	}
	if _, err := reportEvidence(dir); err != nil {
		t.Fatal(err)
	}
	if len(reportQuestions) != 3 || strings.Join(reportQuestions[:2], " ")+"\n" != brief || len(reportCitations) != 6 {
		t.Fatal("missing question or source")
	}
	disk := readProject(t, dir, "evidence/disk.img")
	mem := readProject(t, dir, "evidence/mem.raw")
	observations := readProject(t, dir, "case/observations.txt")
	for i, offset := range []int{3584, 4096, 4132, 0, 24, 58} {
		data, separator, label := mem, "\x00", "E2 mem.raw"
		if i < 3 {
			data, separator = disk, "\n"
			label = []string{"E1 /BOOT.LOG line 1", "E1 /AUDIT.LOG line 1", "E1 /AUDIT.LOG line 2"}[i]
		}
		quote, _, found := strings.Cut(data[offset:], separator)
		want := fmt.Sprintf("- [S%d] %s · offset %d · `%s`", i+1, label, offset, quote)
		if !found || reportCitations[i] != want || strings.Count(observations, want+"\n") != 1 {
			t.Errorf("citation S%d differs from original bytes", i+1)
		}
	}
}

func TestReportEvidenceChanged(t *testing.T) {
	for _, path := range []string{"evidence/disk.img", "evidence/mem.raw", "evidence/serial.log", "case-brief.md", "case/hashes.sha256", "case/observations.txt"} {
		t.Run(path, func(t *testing.T) {
			dir := testProject(t)
			if err := prepareReport(dir); err != nil {
				t.Fatal(err)
			}
			changed := readProject(t, dir, path) + "x"
			if err := os.WriteFile(filepath.Join(dir, path), []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			// A replacement manifest cannot legitimize additional sample bytes.
			if path == "evidence/mem.raw" || path == "evidence/serial.log" {
				inv, err := inspect(dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "case/hashes.sha256"), []byte(inv.manifest()), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := reportEvidence(dir); err == nil {
				t.Fatalf("accepted modified %s", path)
			}
		})
	}
}

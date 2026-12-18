package synthetic

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeReport(t *testing.T, project string, verdict string, gaps ...gap) {
	t.Helper()
	dir := filepath.Join(project, "05_report")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	disclosures, err := json.Marshal(gaps)
	if err != nil {
		t.Fatal(err)
	}
	summary := "Not determinable from the available evidence\nReason: One observation provides no baseline.\n"
	for _, g := range gaps {
		summary += fmt.Sprintf("- %s: %s\n", g.ID, g.Confidence)
	}
	summary += "## 1.4 Key limitations\n"
	if len(gaps) == 0 {
		summary += "None.\n"
	}
	for _, g := range gaps {
		summary += fmt.Sprintf("- %s: %s (%s)\n", g.ID, g.Work, g.Cause)
	}
	parts := map[string]string{
		"index.md":             verdict + "\n",
		"1-summary.md":         summary,
		"2-details.md":         "The export contains one observation.\n",
		"3-timeline-iocs.md":   "The observation preceded the review.\n",
		"4-evidence-method.md": string(disclosures) + "\n",
	}
	for _, part := range reportParts {
		if err := os.WriteFile(filepath.Join(dir, part.name), []byte(part.header+parts[part.name]), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadReport(t *testing.T) {
	project := t.TempDir()
	g := gap{
		ID: "plugin", Work: "lookup", Cause: "tool failed", Alternatives: "checked logs",
		Conclusions: "activity", Confidence: "reduced", Uncertainty: "earlier events", Resolution: "retry",
	}
	writeReport(t, project, "Inconclusive", g)
	dir, err := os.Open(filepath.Join(project, "05_report"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	snapshot, err := readReport(dir)
	if err != nil || snapshot.Verdict != "Inconclusive" || !slices.Equal(snapshot.Gaps, []gap{g}) || snapshot.Digest == "" {
		t.Fatalf("snapshot: %+v, %v", snapshot, err)
	}
	if err := os.WriteFile(filepath.Join(dir.Name(), "cited-files.sha256"), []byte("untrusted"), 0600); err != nil {
		t.Fatal(err)
	}
	if again, err := readReport(dir); err != nil || again.Digest != snapshot.Digest {
		t.Fatalf("manifest changed report digest: %+v, %v", again, err)
	}
	for _, tc := range []struct{ file, old, replacement string }{
		{"index.md", "Inconclusive", " "},
		{"index.md", "Inconclusive", strings.Repeat("x", 257)},
		{"index.md", "Inconclusive", "Inconclusive\n**Verdict:** Other"},
		{"1-summary.md", "Is the observation significant?", "Other question?"},
		{"1-summary.md", "Not determinable from the available evidence", ""},
		{"1-summary.md", "One observation provides no baseline.", ""},
		{"1-summary.md", "- plugin: reduced", ""},
		{"1-summary.md", "- plugin: lookup (tool failed)", ""},
		{"2-details.md", outputPath, "04_case/exports/../log.md"},
		{"2-details.md", "one observation", "04_case/other.txt"},
		{"2-details.md", "one observation.", "one observation.\nSource: ../bogus"},
		{"3-timeline-iocs.md", "## 3.1 Timeline of key events", ""},
		{"4-evidence-method.md", "## 4.5", "## 4.6"},
		{"4-evidence-method.md", `"ID":"plugin"`, `"ID":"plugin","class":"optional"`},
		{"4-evidence-method.md", `"ID":"plugin"`, `"ID":"coverage","ID":"plugin"`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			writeReport(t, project, "Inconclusive", g)
			path := filepath.Join(dir.Name(), tc.file)
			data, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(data), tc.old) {
				t.Fatalf("missing test input %q: %v", tc.old, err)
			}
			changed := strings.Replace(string(data), tc.old, tc.replacement, 1)
			if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readReport(dir); err == nil {
				t.Fatalf("accepted replacement of %q by %q", tc.old, tc.replacement)
			}
		})
	}
}

func TestReportInventory(t *testing.T) {
	project := t.TempDir()
	writeReport(t, project, "Undetermined")
	dir, err := os.Open(filepath.Join(project, "05_report"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	first, err := readReport(dir)
	if err != nil || len(first.Gaps) != 0 {
		t.Fatalf("no gaps: %+v, %v", first, err)
	}
	writeReport(t, project, "Updated verdict")
	if second, err := readReport(dir); err != nil || second.Digest == first.Digest {
		t.Fatalf("verdict change: %+v, %v", second, err)
	}
	index := filepath.Join(dir.Name(), "index.md")
	extra := filepath.Join(dir.Name(), "extra.md")
	if err := os.WriteFile(extra, []byte("unexpected"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(dir); err == nil {
		t.Fatal("accepted additional file")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(project, "saved.md")
	if err := os.Link(index, saved); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(dir); err == nil {
		t.Fatal("accepted hard-linked index")
	}
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(dir); err == nil {
		t.Fatal("accepted missing index")
	}
	if err := os.Symlink(saved, index); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(dir); err == nil {
		t.Fatal("accepted symlink in place of index")
	}
}

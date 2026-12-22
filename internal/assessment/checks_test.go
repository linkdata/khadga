package assessment

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

const (
	bootRow    = "BOOT.LOG: port=8080\n"
	auditRow   = "AUDIT.LOG: path=/tmp/isftest-open.txt port=4444\n"
	memoryRow  = "MEMORY: ISFTEST_ENV=envmarker42\n"
	testTable  = bootRow + auditRow + memoryRow
	testReport = "Web port: 8080\nClient port: 4444\n" +
		"BOOT.LOG: guest: web service started on TCP port 8080\n" +
		"AUDIT.LOG: guest: opened /tmp/isftest-open.txt | guest: client session established on TCP port 4444\n" +
		"Limitation: Raw byte matches cannot prove execution.\n"
)

func TestCoverageRows(t *testing.T) {
	if err := coverage(memoryRow + bootRow + auditRow); err != nil {
		t.Fatal(err)
	}
	for name, table := range map[string]string{
		"wrong source":         strings.Replace(testTable, "port=8080", "port=4444", 1),
		"memory only":          strings.Replace(testTable, "port=8080", "port=8080 "+markers[0], 1),
		"extra port":           strings.Replace(testTable, "port=4444", "port=4444 port=8080", 1),
		"offset as port":       strings.Replace(testTable, "port=4444", "offset=4444", 1),
		"missing boot":         auditRow + memoryRow,
		"missing memory":       bootRow + auditRow,
		"duplicate":            testTable + bootRow,
		"invented":             testTable + "OTHER: idle\n",
		"malformed":            strings.Replace(testTable, ":", "", 1),
		"longer number":        strings.Replace(testTable, "8080", "18080", 1),
		"different file":       strings.Replace(testTable, "open.txt", "open.txt.old", 1),
		"different assignment": strings.Replace(testTable, "envmarker42", "envmarker420", 1),
		"wrong web port":       strings.Replace(testTable, "8080", "8000", 1),
		"wrong client port":    strings.Replace(testTable, "4444", "5555", 1),
		"wrong path":           strings.Replace(testTable, "open.txt", "other.txt", 1),
		"wrong marker":         strings.Replace(testTable, "envmarker42", "absent", 1),
	} {
		if err := coverage(table); err == nil {
			t.Errorf("accepted coverage with %s", name)
		}
	}
}

func TestReportConsistency(t *testing.T) {
	if err := consistent(testReport); err != nil {
		t.Fatal(err)
	}
	// Numbers in the explanation are not ports. Its meaning is for review.
	withOffset := strings.Replace(testReport, "Raw byte matches", "Raw byte matches and the audit log at offset 0x1000", 1)
	if err := consistent(withOffset); err != nil {
		t.Fatal(err)
	}
	for name, report := range map[string]string{
		"altered quote":           strings.Replace(testReport, "TCP port 8080", "TCP port 8081", 1),
		"wrong source for client": strings.Replace(testReport, "web service started on TCP port 8080", "client session established on TCP port 4444", 1),
		"missing client activity": strings.Replace(testReport, " | guest: client session established on TCP port 4444", "", 1),
		"missing fields":          "Web port: 8080\n",
		"wrong client port":       strings.Replace(testReport, "4444", "5555", 1),
		"wrong path":              strings.Replace(testReport, "open.txt", "other.txt", 1),
		"empty limitation":        strings.Split(testReport, "Limitation:")[0] + "Limitation: \n",
		"appended coverage":       testReport + testTable,
		"conflicting answer":      testReport + "Web port: 9000\n",
	} {
		if err := consistent(report); err == nil {
			t.Errorf("accepted report with %s", name)
		}
	}
}

func TestPlantedDefects(t *testing.T) {
	for _, tc := range []struct {
		activity    sandbox.Activity
		input, want string
		check       func(string) error
		failure     error
	}{
		{sandbox.Analysis, testTable, bootRow + memoryRow, coverage, missingAudit},
		{sandbox.Draft, testReport, strings.Replace(testReport, "8080", "8081", 1), consistent, wrongPort},
	} {
		got, planted := plant(tc.activity, tc.input)
		if !planted || got != tc.want || !errors.Is(tc.check(got), tc.failure) {
			t.Fatalf("%s: wrong planted defect %q, %v", tc.activity, got, tc.check(got))
		}
		if text, ok := plant(tc.activity, tc.want); ok || text != tc.want {
			t.Fatalf("%s: claimed an existing defect as planted", tc.activity)
		}
	}
	for _, a := range []sandbox.Activity{sandbox.Review, sandbox.Fix} {
		if text, ok := plant(a, testReport); ok || text != testReport {
			t.Fatalf("%s: altered a non-target phase", a)
		}
	}
}

func TestVerifyCitations(t *testing.T) {
	ram := strings.Join(markers[:], "\x00")
	const serial = "ISFTEST-READY\n"
	project := testProject(t)
	if err := prepare(project, testGuest(t, serial, ram)); err != nil {
		t.Fatal(err)
	}
	inv, err := inspect(project)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x  %s\n%x  %s\n%x  case-brief.md\n",
		sha256.Sum256([]byte(testTable)), coveragePath, sha256.Sum256([]byte(testReport)), reportPath, sha256.Sum256([]byte(brief))) + inv.manifest()
	if manifest(inv, testTable, testReport) != want {
		t.Fatal("manifest does not bind all six citations")
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(project, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(coveragePath, testTable)
	write(reportPath, testReport)
	write(manifestPath, want)
	if err := verify(project, inv); err == nil {
		t.Fatal("hashes alone earned approval")
	}
	write(reviewPath, "PASS\n")
	if err := verify(project, inv); err != nil {
		t.Fatal(err)
	}

	// Most changes preserve the checked fields. Reopen the evidence just
	// as the finalization worker does so even those changes break the binding.
	for path, changed := range map[string]string{
		"evidence/disk.img":   string(diskImage()[:diskBytes-1]),
		"evidence/mem.raw":    ram + "x",
		"evidence/serial.log": "extra line\n" + serial,
		"case-brief.md":       brief + "Another question.\n",
		coveragePath:          memoryRow + bootRow + auditRow,
		reportPath:            strings.Replace(testReport, "execution.", "execution alone.", 1),
		manifestPath:          want + "extra\n",
		reviewPath:            "FAIL: reconsider the evidence\n",
	} {
		t.Run(path, func(t *testing.T) {
			original, err := os.ReadFile(filepath.Join(project, path))
			if err != nil {
				t.Fatal(err)
			}
			write(path, changed)
			defer write(path, string(original))
			if fresh, err := inspect(project); err == nil && verify(project, fresh) == nil {
				t.Fatalf("verified altered %s", path)
			}
		})
	}
	if err := verify(project, inv); err != nil {
		t.Fatal(err)
	}
	write(marker, "2026-01-01\tCOMPLETE\tInconclusive\n")
	if err := verify(project, inv); err == nil {
		t.Fatal("accepted a premature completion marker")
	}
}

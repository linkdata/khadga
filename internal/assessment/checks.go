package assessment

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxText = 16 << 10

func read(project, rel string) (string, error) {
	dir, err := fixtureDir(filepath.Join(project, filepath.Dir(rel)))
	if err != nil {
		return "", err
	}
	defer dir.Close()
	data, err := smallInput(dir, filepath.Base(rel), maxText)
	return string(data), err
}

var missingAudit = errors.New("missing AUDIT.LOG coverage")
var wrongPort = errors.New("web port conflicts with BOOT.LOG")

// These are fields from the two fixed guest logs and the memory sample.
// Keep prose out of the coverage table.
func coverage(text string) error {
	seen := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")), "\n") {
		id, fields, ok := strings.Cut(line, ": ")
		if !ok || seen[id] {
			return errors.New("malformed or duplicate coverage row")
		}
		seen[id] = true
		switch id {
		case "BOOT.LOG":
			ok = fields == "port=8080"
		case "AUDIT.LOG":
			ok = fields == "path="+guestPath+" port=4444"
		case "MEMORY":
			ok = fields == markers[0]
		default:
			return errors.New("unknown coverage source")
		}
		if !ok {
			return fmt.Errorf("incorrect observation for %s", id)
		}
	}
	if !seen["AUDIT.LOG"] {
		return missingAudit
	}
	if !seen["BOOT.LOG"] || !seen["MEMORY"] {
		return errors.New("missing BOOT.LOG or MEMORY coverage")
	}
	return nil
}

// Check the fields and verbatim excerpts. The reviewer judges the explanation.
func consistent(report string) error {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(report, "\r\n", "\n")), "\n")
	if len(lines) != 5 || lines[1] != "Client port: 4444" {
		return errors.New("invalid report fields")
	}
	if text, ok := strings.CutPrefix(lines[4], "Limitation: "); !ok || strings.TrimSpace(text) == "" {
		return errors.New("missing evidence limitation")
	}
	if lines[2] != "BOOT.LOG: "+strings.TrimSuffix(guestBoot, "\n") ||
		lines[3] != "AUDIT.LOG: "+strings.ReplaceAll(strings.TrimSuffix(guestAudit, "\n"), "\n", " | ") {
		return errors.New("report excerpts differ from source logs")
	}
	if lines[0] != "Web port: 8080" {
		return wrongPort
	}
	return nil
}

func manifest(inv Inventory, table, report string) string {
	return fmt.Sprintf("%s  %s\n%s  %s\n%s  case-brief.md\n", hash(table), coveragePath, hash(report), reportPath, hash(brief)) + inv.manifest()
}

// Run in a fresh read-only namespace. Reopen every cited input, compare
// the manifest, check the review and refuse a premature completion marker.
func verify(project string, inv Inventory) error {
	if _, err := os.Lstat(filepath.Join(project, marker)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("unexpected completion marker")
	}
	return verifyFiles(project, inv)
}

func verifyFiles(project string, inv Inventory) error {
	table, err := read(project, coveragePath)
	if err != nil || coverage(table) != nil {
		return errors.New("coverage check failed")
	}
	report, err := read(project, reportPath)
	if err != nil || consistent(report) != nil {
		return errors.New("report check failed")
	}
	for path, expected := range map[string]string{
		"case-brief.md": brief, manifestPath: manifest(inv, table, report),
	} {
		got, err := read(project, path)
		if err != nil || got != expected {
			return errors.New("citation verification failed")
		}
	}
	review, err := read(project, reviewPath)
	if err != nil || strings.TrimSpace(review) != "PASS" {
		return errors.New("missing independent approval")
	}
	return nil
}

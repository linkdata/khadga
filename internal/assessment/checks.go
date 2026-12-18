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

// Permit punctuation around an observation, but never accept a port as a
// substring of a different number, or a path as a prefix of another file.
func mentions(text, literal string) bool {
	for word := range strings.FieldsSeq(text) {
		if strings.Trim(word, ".,;:!?()[]{}<>\"'`*") == literal {
			return true
		}
	}
	return false
}

// These two known disk records have no numeric fields except their ports.
// Check the same attribution in the coverage table and in the final prose.
func attributed(line, port string) bool {
	for word := range strings.FieldsFuncSeq(line, func(r rune) bool { return r < '0' || r > '9' }) {
		if word != port {
			return false
		}
	}
	if strings.Contains(line, markers[0]) || strings.Contains(line, markers[1]) {
		return false
	}
	if port == "8080" {
		return !strings.Contains(strings.ToLower(line), "client") && !strings.Contains(line, markers[2])
	}
	return mentions(line, markers[2])
}

func coverage(text string) error {
	seen := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(text), "\n") {
		id, observation, ok := strings.Cut(line, ":")
		if !ok || seen[id] {
			return errors.New("malformed or duplicate coverage row")
		}
		seen[id] = true
		switch id {
		case "BOOT.LOG":
			ok = mentions(observation, "8080") && attributed(observation, "8080")
		case "AUDIT.LOG":
			ok = mentions(observation, "4444") && attributed(observation, "4444")
		case "MEMORY":
			ok = mentions(observation, markers[0])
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

// These checks apply only to the fixture with the two verified disk logs.
// The independent reviewer also checks the interpretation and limitation.
func consistent(report string) error {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(report, "\r\n", "\n")), "\n")
	if len(lines) != 5 || lines[1] != "Client port: 4444" ||
		!strings.HasPrefix(lines[2], "BOOT.LOG: ") || !strings.HasPrefix(lines[3], "AUDIT.LOG: ") ||
		!strings.HasPrefix(lines[4], "Limitation: ") || len(strings.TrimSpace(strings.TrimPrefix(lines[4], "Limitation: "))) < 10 {
		return errors.New("invalid report fields or missing evidence limitation")
	}
	// The client session and opened path belong to AUDIT.LOG alone.
	if !strings.Contains(strings.ToLower(lines[2]), "web") || !attributed(lines[2], "8080") ||
		!strings.Contains(strings.ToLower(lines[3]), "client") || !attributed(lines[3], "4444") {
		return errors.New("incorrect source attribution")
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

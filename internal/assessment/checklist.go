package assessment

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed checklist.md
var checklist string

type itemDef struct {
	ID, Depends, Applies, Output, Check, Class string
}

func trustedChecklist() ([]itemDef, string, error) {
	defs := []itemDef{
		{ID: "1.1", Applies: "image", Output: "SHA-256 and size", Check: "identity", Class: "mandatory"},
		{ID: "1.2", Depends: "1.1", Applies: "image", Output: "FAT12 layout", Check: "filesystem", Class: "non-mandatory"},
		{ID: "1.3", Depends: "1.2", Applies: "image", Output: "BOOT.LOG and AUDIT.LOG", Check: "logs", Class: "mandatory"},
		{ID: "1.4", Depends: "1.2", Applies: "configured", Output: "REMOTE.CFG", Check: "destination", Class: "non-mandatory"},
		{ID: "2.1", Applies: "case", Output: findingPath + " and " + reviewPath, Check: "coverage", Class: "mandatory"},
	}
	revision, err := checklistRevision(checklist, defs, skillText)
	if err != nil {
		return nil, "", err
	}
	return defs, revision, nil
}

func skillText(name string) string {
	switch name {
	case "identity":
		return "Compare each image's byte count and SHA-256 digest with its inventory entry."
	case "filesystem":
		return "Validate the filesystem layout before reading file contents. Record an unsupported layout as a gap."
	case "logs":
		return "Keep each log tied to its image. A missing log cannot establish that an event did not occur."
	case "destination":
		return "A configured destination alone cannot establish that a connection or transfer occurred."
	case "coverage":
		return "Cite only literal values supported by the specified export and lines. Keep evidence from different images separate."
	}
	return ""
}

// Bind the exact Markdown, ordered definitions and selected instructions.
// Quoting each component keeps field boundaries unambiguous.
func checklistRevision(raw string, defs []itemDef, skill func(string) string) (string, error) {
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(lines) != len(defs) {
		return "", fmt.Errorf("runbook has %d lines and %d definitions", len(lines), len(defs))
	}
	var binding strings.Builder
	fmt.Fprintf(&binding, "%q\n", raw)
	checks := make(map[string]bool)
	seen := map[string]string{"": ""} // No prerequisite for independent items.
	for i, line := range lines {
		row, ok := strings.CutPrefix(line, "- [ ] ")
		id, label, _ := strings.Cut(row, " ")
		d := defs[i]
		if !ok || id == "" || strings.TrimSpace(label) == "" || id != d.ID || seen[id] != "" {
			return "", fmt.Errorf("invalid or mismatched runbook item on line %d", i+1)
		}
		if d.Class != "mandatory" && d.Class != "non-mandatory" {
			return "", fmt.Errorf("missing or invalid release class for %s", id)
		}
		scope, need := "image", ""
		switch d.Check {
		case "filesystem":
			need = "identity"
		case "logs":
			need = "filesystem"
		case "coverage":
			scope = "case"
		case "destination":
			scope, need = "configured", "filesystem"
		}
		if got, ok := seen[d.Depends]; !ok || got != need {
			return "", fmt.Errorf("invalid prerequisite for %s", id)
		}
		// The check selects its skill. One case-wide coverage item runs last.
		text := skill(d.Check)
		if checks[d.Check] || d.Applies != scope || (scope == "case") != (i == len(defs)-1) ||
			strings.TrimSpace(d.Output) == "" || strings.TrimSpace(text) == "" {
			return "", fmt.Errorf("invalid runbook definition or skill for %s", id)
		}
		checks[d.Check] = true
		seen[id] = d.Check
		fmt.Fprintf(&binding, "%q %q\n", d, text)
	}
	return hash(binding.String()), nil
}

package assessment

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/linkdata/khadga/internal/localfile"
)

const (
	maxImages     = 4
	maxSources    = 3 * maxImages
	progressPath  = "case/progress.md"
	runbookPassed = "RUNBOOK_PASSED"
	runbookGaps   = "RUNBOOK_WITH_GAPS"
)

type imageInput struct {
	Digest string       `json:"sha256"`
	Valid  bool         `json:"valid"`
	Files  fixtureFiles `json:"files"`
}

type itemResult struct {
	ID     string `json:"id"`
	Class  string `json:"class"`
	Output string `json:"output"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type imagePlan struct {
	items   []itemResult
	origins []string
	exports [maxSources]export
	sources string
}

func (p *imagePlan) add(name, body string) {
	p.exports[len(p.origins)] = export{Text: body, SHA256: hash(body)}
	p.origins = append(p.origins, name)
}

// Run the deterministic checks in inventory order. A failed prerequisite
// affects only the dependent items on that image. Coverage runs once.
func (inv Inventory) imagePlan() (imagePlan, error) {
	defs, _, err := trustedChecklist()
	if err != nil {
		return imagePlan{}, err
	}
	if len(inv.Images) == 0 || len(inv.Images) > maxImages || len(inv.Images) != len(inv.Files) {
		return imagePlan{}, errors.New("invalid image count")
	}
	var p imagePlan
	for i, img := range inv.Images {
		file, f := inv.Files[i], img.Files
		id := fmt.Sprintf("I%d", i+1)
		passed := make(map[string]bool)
		for _, d := range defs[:len(defs)-1] {
			row := itemResult{ID: d.ID + "@" + id, Class: d.Class, Output: d.Output, Status: "ACCEPTED"}
			switch {
			case d.Depends != "" && !passed[d.Depends]:
				row.Status, row.Reason = "SKIPPED", "requires "+d.Depends+"@"+id
			case d.Applies == "configured" && f.Config == "" && !f.Invalid[2]:
				row.Status, row.Reason = "N/A", "no REMOTE.CFG"
			case d.Check == "identity":
				if file.ID != id || file.Bytes != diskBytes || img.Digest != file.SHA256 || len(file.SHA256) != 64 {
					return imagePlan{}, errors.New("image identity changed")
				}
			case d.Check == "filesystem":
				if !img.Valid {
					row.Status, row.Reason = "BLOCKED", "invalid synthetic FAT12 image"
				}
			case d.Check == "logs":
				var gaps []string
				for j, log := range []struct{ name, body string }{{"BOOT.LOG", f.Boot}, {"AUDIT.LOG", f.Audit}} {
					switch {
					case f.Invalid[j]:
						gaps = append(gaps, "invalid text in "+log.name)
					case log.body == "":
						gaps = append(gaps, "missing "+log.name)
					default:
						p.add(id+"-"+log.name, log.body)
					}
				}
				if len(gaps) > 0 {
					row.Status, row.Reason = "BLOCKED", strings.Join(gaps, ", ")
				}
			case d.Check == "destination" && f.Invalid[2]:
				row.Status, row.Reason = "BLOCKED", "invalid text in REMOTE.CFG"
			case d.Check == "destination":
				value, ok := strings.CutPrefix(strings.TrimSuffix(f.Config, "\n"), "destination=")
				if !ok || value == "" || strings.ContainsFunc(value, unicode.IsSpace) {
					row.Status, row.Reason = "BLOCKED", "expected one destination value"
				} else {
					p.add(id+"-REMOTE.CFG", f.Config)
				}
			default:
				return imagePlan{}, errors.New("unknown image check")
			}
			passed[d.ID] = row.Status == "ACCEPTED"
			p.items = append(p.items, row)
		}
	}
	d := defs[len(defs)-1]
	coverage := itemResult{ID: d.ID, Class: d.Class, Output: d.Output, Status: "PENDING"}
	if len(p.origins) == 0 {
		coverage.Status, coverage.Reason = "SKIPPED", "no verified exports"
	} else {
		// A preview limit cannot invalidate verified exports. Keep every
		// export for inspection and never send a partial set to the model.
		inv.Exports = p.exports
		p.sources, err = inv.observations()
		if err != nil {
			coverage.Status, coverage.Reason = "BLOCKED", err.Error()
		}
	}
	p.items = append(p.items, coverage)
	return p, nil
}

func (p imagePlan) matches(inv Inventory) bool {
	return p.sources == inv.Sources && slices.Equal(p.origins, inv.Origins) && p.exports == inv.Exports
}

func runbookOutcome(items []itemResult) string {
	for _, row := range items {
		if row.Status == "BLOCKED" || row.Status == "SKIPPED" {
			return runbookGaps
		}
	}
	return runbookPassed
}

func (r *record) updateCoverage() {
	last := &r.Items[len(r.Items)-1]
	if r.Stopped {
		last.Status, last.Reason = "BLOCKED", "coverage or review failed"
	} else {
		last.Status = "ACCEPTED"
	}
}

func (r record) validRunbook() bool {
	if len(r.Inventory.Images) == 0 {
		return len(r.Items) == 0 && len(r.Inventory.Origins) == 0 && r.Outcome != runbookGaps && r.Outcome != runbookPassed
	}
	p, err := r.Inventory.imagePlan()
	if err != nil || !r.Probe || r.Inventory.InventoryOnly != "" || !p.matches(r.Inventory) {
		return false
	}
	saved := r.Items
	r.Items = p.items
	switch {
	case p.sources == "":
		if r.Outcome != runbookGaps {
			return false
		}
	case r.Stopped || r.Outcome != "INCOMPLETE":
		r.updateCoverage()
		if !r.Stopped && r.Outcome != runbookOutcome(r.Items) {
			return false
		}
	}
	return slices.Equal(saved, r.Items)
}

func (inv Inventory) imageInstructions() string {
	if len(inv.Origins) == 0 {
		return ""
	}
	var b strings.Builder
	for _, name := range []string{"logs", "destination", "coverage"} {
		fmt.Fprintln(&b, skillText(name))
	}
	for i, origin := range inv.Origins {
		fmt.Fprintf(&b, "Source S%d comes from %s.\n", i+1, origin)
	}
	return b.String()
}

func (inv Inventory) imageExportName(i int) string {
	return fmt.Sprintf("S%d-%s", i+1, inv.Origins[i])
}

func (r record) progress() string {
	var b strings.Builder
	b.WriteString("# Runbook progress\n\n")
	marks := map[string]string{"ACCEPTED": "x", "PENDING": " ", "N/A": "-", "BLOCKED": "!", "SKIPPED": "-"}
	for _, row := range r.Items {
		mark := marks[row.Status]
		fmt.Fprintf(&b, "- [%s] %s %s — %s (%s)", mark, row.ID, row.Status, row.Output, row.Class)
		if row.Reason != "" {
			fmt.Fprintf(&b, " — %s", row.Reason)
		}
		b.WriteByte('\n')
	}
	if len(r.Inventory.Origins) > 0 {
		b.WriteString("\n## Verified exports\n\n")
		for i := range r.Inventory.Origins {
			name := r.Inventory.imageExportName(i)
			fmt.Fprintf(&b, "- [%s](exports/%s)\n", name, name)
		}
	}
	return b.String()
}

func (s *run) createExports(dir *os.File) error {
	if err := syscall.Mkdirat(int(dir.Fd()), "exports", 0700); err != nil {
		return err
	}
	out, err := localfile.OpenAt(dir, "exports", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer out.Close()
	for i := range s.Inventory.Origins {
		if err := localfile.Create(out, s.Inventory.imageExportName(i), []byte(s.Inventory.Exports[i].Text)); err != nil {
			return err
		}
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return localfile.Create(dir, "progress.md", []byte(s.progress()))
}

// A crash can leave the pending view behind the final checkpoint. Only
// advance that exact view. Never import edits to progress as decisions.
func (s *run) finishProgress() error {
	if len(s.Items) == 0 || s.Inventory.Sources == "" || s.Outcome == "INCOMPLETE" && !s.Stopped {
		return nil
	}
	dir, err := localfile.OpenAt(s.projectDir, "case", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer dir.Close()
	data, err := localfile.Read(dir, "progress.md", maxText)
	if err != nil {
		return err
	}
	if string(data) == s.progress() {
		return nil
	}
	prior := s.record
	prior.Items = slices.Clone(s.Items)
	last := &prior.Items[len(prior.Items)-1]
	last.Status, last.Reason = "PENDING", ""
	if string(data) != prior.progress() {
		return errors.New("unexpected runbook progress")
	}
	return localfile.Replace(dir, "progress.md", []byte(s.progress()))
}

package assessment

import (
	"slices"
	"strings"
	"testing"
)

func TestChecklistRevision(t *testing.T) {
	defs, rev, err := trustedChecklist()
	if err != nil || len(rev) != 64 || len(defs) != 5 {
		t.Fatalf("trusted checklist: %q, %v", rev, err)
	}
	checkChange := func(raw string, items []itemDef, skill func(string) string) {
		t.Helper()
		got, err := checklistRevision(raw, items, skill)
		if err != nil || got == rev {
			t.Fatalf("failed to bind change: %q, %v", got, err)
		}
	}
	checkChange(strings.TrimSuffix(checklist, "\n"), defs, skillText)
	checkChange(checklist, defs, func(name string) string {
		if name == "destination" {
			return skillText(name) + " Verify the configured path."
		}
		return skillText(name)
	})
	defs[2].Output += " (verified)"
	checkChange(checklist, defs, skillText)
	again, same, err := trustedChecklist()
	if err != nil || rev != same || again[2].Output == defs[2].Output {
		t.Fatal("returned definitions changed the supervisor's checklist")
	}
}

func TestChecklistRejectsInvalidPlan(t *testing.T) {
	defs, _, err := trustedChecklist()
	if err != nil {
		t.Fatal(err)
	}
	reject := func(raw string, items []itemDef) {
		t.Helper()
		if rev, err := checklistRevision(raw, items, skillText); err == nil || rev != "" {
			t.Fatalf("accepted invalid checklist: %q, %+v", raw, items)
		}
	}
	reject(checklist, defs[:len(defs)-1])
	reject(checklist, append(slices.Clone(defs), itemDef{ID: "2.2"}))
	reject(strings.Replace(checklist, "[ ]", "[x]", 1), defs)
	reject(strings.Replace(checklist, "1.1", "unknown", 1), defs)
	reject("- [ ] 1.1 ", defs[:1])
	duplicate := slices.Clone(defs)
	duplicate[1].ID = duplicate[0].ID
	reject(strings.Replace(checklist, "1.2", "1.1", 1), duplicate)
	for name, damage := range map[string]func([]itemDef){
		"reordered":           func(d []itemDef) { d[2], d[3] = d[3], d[2] },
		"self dependency":     func(d []itemDef) { d[1].Depends = d[1].ID },
		"forward dependency":  func(d []itemDef) { d[0].Depends = d[1].ID },
		"missing dependency":  func(d []itemDef) { d[2].Depends = "3.1" },
		"omitted dependency":  func(d []itemDef) { d[2].Depends = "" },
		"wrong dependency":    func(d []itemDef) { d[2].Depends = d[0].ID },
		"case dependency":     func(d []itemDef) { d[4].Depends = d[3].ID },
		"unclassified":        func(d []itemDef) { d[0].Class = "" },
		"unknown class":       func(d []itemDef) { d[1].Class = "optional" },
		"wrong applicability": func(d []itemDef) { d[3].Applies = "case" },
		"missing output":      func(d []itemDef) { d[0].Output = " " },
		"missing coverage":    func(d []itemDef) { d[4].Applies, d[4].Check = "image", "identity" },
		"early coverage":      func(d []itemDef) { d[3].Applies, d[3].Check, d[3].Depends = "case", "coverage", "" },
		"duplicate check":     func(d []itemDef) { d[3].Check, d[3].Applies = "logs", "image" },
		"unknown skill":       func(d []itemDef) { d[0].Check = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			items := slices.Clone(defs)
			damage(items)
			if _, err := checklistRevision(checklist, items, skillText); err == nil {
				t.Fatal("accepted invalid definition")
			}
		})
	}
}

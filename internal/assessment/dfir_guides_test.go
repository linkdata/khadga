package assessment

import (
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/linkdata/khadga/skills/dfir-investigation"
	"github.com/linkdata/khadga/skills/findings-report"
)

func TestSandboxDFIRGuides(t *testing.T) {
	if strings.Contains(findings.Skill, "### Full report exercise only") || strings.Contains(findings.Skill, reportReviewAssignment) {
		t.Fatal("exercise review instructions leaked into the live report skill")
	}
	files := []string{"SKILL.md", "checklist.md"}
	for _, pattern := range []string{"references/*.md", "steps/*.md"} {
		matches, err := fs.Glob(investigation.Files, pattern)
		if err != nil || len(matches) == 0 {
			t.Fatalf("missing guides for %s: %v", pattern, err)
		}
		files = append(files, matches...)
	}
	var all strings.Builder
	var windows string
	var queue []string
	unseen := make(map[string]string)
	for _, name := range files {
		body, err := investigation.Files.ReadFile(name)
		if err != nil || len(body) == 0 {
			t.Fatalf("embedded guide %s: %v", name, err)
		}
		all.Write(body)
		switch name {
		case "SKILL.md", "checklist.md", "steps/critic.md", "steps/target-critic.md", "steps/targets.md", "steps/questions.md", "steps/item.md":
			queue = append(queue, string(body)) // Supplied directly to the mapper, analyst or critic.
		default:
			unseen[name] = string(body)
		}
		if name == "references/windows.md" {
			windows = string(body)
		}
	}
	for i := 0; i < len(queue); i++ {
		for name, body := range unseen {
			if strings.Contains(queue[i], "/skills/dfir-investigation/"+name) {
				queue = append(queue, body)
				delete(unseen, name)
			}
		}
	}
	for name := range unseen {
		t.Errorf("unreachable sandbox guide %s", name)
	}
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	// Each command must get the trusted files after a restart.
	readGuides := func(id, dir string, files ...string) string {
		script := `set -eu
cd /skills/` + dir + `
[[ ! -e /project/SKILL.md && ! -e /project/skills ]]
if { : > forged.md; } 2>/dev/null; then exit 1; fi
for f in ` + strings.Join(files, " ") + `; do
    if { : >> "$f"; } 2>/dev/null; then exit 1; fi
    cat "$f"
done`
		return fmt.Sprintf(`@%s|{"command":%q}`, id, script)
	}
	x := newTriageTrial(t,
		`@guide|{"command":"cat /skills/dfir-investigation/references/windows.md"}`,
		readGuides("verify", "dfir-investigation", files...),
		readGuides("report", "findings-report", "SKILL.md", "report-template.md"),
		`@image|{"command":"od -An -tx1 -N 2 /project/evidence/S1"}`,
		"Offsets 0 and 1 contain 41 and 42.")
	// This fixture reads every guide in one session, including unrelated topics.
	x.cfg.Model.ContextTokens = 262_144
	const forged = "forged-guide-sentinel"
	x.dir = projectWith(t, map[string]string{
		"evidence/private-name.img": "ABC",
		"scope.md":                  "Examine the header only.",
		"SKILL.md":                  forged,
		"skills/dfir-investigation/references/windows.md": forged,
		"skills/findings-report/SKILL.md":                 forged,
	})
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	x.interrupt = "tool run"
	m, err := run()
	if err == nil || x.interrupt != "" || m.Triage.Executions != 1 || len(x.requests()) != 1 {
		t.Fatalf("expected interruption after the guide read: %v", err)
	}
	if readProject(t, x.dir, "case/exports/turn-001.out") != windows {
		t.Fatal("guide differs from the embedded copy")
	}
	m, err = run()
	requests := x.requests()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Executions != 4 || len(requests) != 5 {
		t.Fatalf("resumed investigation got %+v, %v", m.Triage, err)
	}
	s := x.state()
	for i, want := range []string{windows, all.String(), findings.Skill + findings.Template} {
		export := s.Receipts[i].Export
		if export.Failure != "" || !export.Guide || readProject(t, x.dir, "case/exports/"+export.ID+".out") != want {
			t.Fatalf("guide %s missing, writable, unmarked or changed on restart", export.ID)
		}
	}
	if s.Receipts[3].Export.Guide {
		t.Fatal("image read misidentified as a guide")
	}
	if strings.Contains(strings.Join(requests, ""), forged) {
		t.Fatal("project instructions reached the model")
	}
	lines := strings.Count(strings.TrimSuffix(windows, "\n"), "\n") + 1
	if !strings.Contains(requests[1], "skill mounted") || !strings.Contains(requests[1], fmt.Sprintf("complete lines=1-%d", lines)) ||
		len(s.Receipts[0].View.Complete) != lines {
		t.Fatal("missing guide provenance or complete lines")
	}
}

func TestDFIRMixedGuideRead(t *testing.T) {
	for _, dir := range []string{"dfir-investigation", "findings-report"} {
		q := triageRequest{triageCommand: triageCommand{"cat /skills/" + dir + "/SKILL.md /project/evidence/S1"}}
		if !q.readsGuide() {
			t.Fatalf("mixed command lost guide provenance for %s", dir)
		}
	}
}

func TestSandboxDFIRWorkingChecklist(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	const notes = "- [x] Mapped one volume\n- [ ] Next, see times.md\n"
	const topic = "- [ ] Revisit clock change\n- [ ] Check another source\n"
	script := fmt.Sprintf(`set -eu
grep -qF -- '- [ ]' /work/progress.md
printf '%%s' '%s' > /work/progress.md
printf '%%s' '%s' > /work/times.md`, notes, topic)
	// Run the analyst's actual checklist setup after the survey handoff.
	_, example, _ := strings.Cut(investigation.Questions, "```bash\n")
	setup, _, ok := strings.Cut(example, "```")
	_, template, found := strings.Cut(investigation.Questions, "\n## Source coverage\n")
	_, questions, haveQuestions := strings.Cut(template, "## Questions\n")
	if !ok || !found || !haveQuestions || questions == "" {
		t.Fatal("missing source and question checklist or setup example")
	}
	// Complete one check and reopen the same checklist without losing edits.
	first, _, _ := strings.Cut(strings.TrimSpace(template), "\n")
	if !strings.HasPrefix(first, "- [ ] ") {
		t.Fatal("expected an open source check")
	}
	checklist := notes + "\n\n## Source coverage\n" + strings.Replace(template, "- [ ]", "- [x]", 1)
	reopen := setup + `sed -i '/^## Source coverage$/,/^- \[ \]/s/^- \[ \]/- [x]/' /work/progress.md
` + setup + "cat /work/times.md"
	x := newTriageTrial(t,
		fmt.Sprintf(`@write|{"command":%q}`, script),
		"Check the remaining leads.",
		"Target list prepared.",
		fmt.Sprintf(`@read|{"command":%q}`, reopen),
		`@clock:assign|{"question":"Check the first entry in /work/times.md."}`,
		`@note|{"command":"sed -n '1p' times.md > result.md && cat result.md"}`,
		"First entry is open (turn-003:1).",
		`@verify|{"command":"cat result.md"}`,
		"Time basis remains uncertain.")
	x.opts.Brief = ""
	x.closeAfter(1)
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	x.interrupt = "compaction"
	m, err := run()
	if err == nil || x.interrupt != "" || m.Triage.Executions != 1 || len(x.requests()) != 2 {
		t.Fatalf("expected interruption after compaction: %v", err)
	}
	if got := readProject(t, x.dir, ".khadga/work/progress.md"); got != notes {
		t.Fatal("analyst edits lost during compaction")
	}
	m, err = run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Executions != 4 || m.Triage.Session != 3 || len(x.requests()) != 9 {
		t.Fatalf("resumed investigation got %+v, %v", m.Triage, err)
	}
	got := readProject(t, x.dir, "case/exports/turn-002.out")
	if got != notes+strings.Repeat("## Questions\n"+questions, 2)+topic {
		t.Fatal("expected survey notes on first open, questions on both opens and the shared topic")
	}
	if x.state().Checklist != checklist {
		t.Fatal("working files lost across restart and handoff")
	}
	if readProject(t, x.dir, "case/exports/turn-004.out") != "- [ ] Revisit clock change\n" {
		t.Fatal("assignment and lead did not share the working files")
	}
}

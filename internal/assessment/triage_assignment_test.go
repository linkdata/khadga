package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTriageSerialAssignments(t *testing.T) {
	const first = "What is at offset one?"
	const second = "What is at offset two?"
	const answer = "Byte one is B (turn-002:1)."
	x := newTriageTrial(t, "Survey done.",
		"@lead|"+readByte(0),
		`@first:assign|{"question":"`+first+`"}`,
		"@lead|"+readByte(1), "Continue the first item.", answer,
		`@check:review|{"question":"Verify B."}`, "B confirmed.",
		`@second:assign|{"question":"`+second+`"}`,
		"@lead|"+readByte(2), "Byte two is C (turn-003:1).",
		"@last|"+readByte(0), "All offsets checked.", "Header is ABC.")
	x.opts.Brief = ""
	x.closeAfter(4, 12)
	x.cut("call assign", 0)
	x.cut("tool run", 0)
	if s := x.state(); !s.onAssignment() || s.Triage.Session != 3 || s.Parent.Session != 2 {
		t.Fatal("lost suspended lead")
	}
	x.cut("compaction", 0)
	x.cut("assistant", 0)
	if s := x.state(); !s.onAssignment() || s.Parent.Answer != answer || s.Draft != "" {
		t.Fatal("item answer must be durable before returning it to the lead")
	}
	x.cut("tool assign", 0)
	x.cut("tool assign", 0)
	m := x.draft(14, 4)
	for _, header := range []string{
		"survey · session 1 · turn 1 · handoff",
		"lead · session 2 · turn 1 · request",
		"worker · session 3 · turn 1 · request",
		"worker · session 4 · turn 1 · request",
		"critic · session 5 · turn 1 · request",
		"lead · session 2 · turn 3 · tool review",
		"worker · session 6 · turn 1 · request",
		"lead · session 7 · turn 1 · outcome",
	} {
		if !strings.Contains(x.live.String(), header) {
			t.Errorf("missing monitor header %q", header)
		}
	}
	if !strings.Contains(readProject(t, x.dir, "case/progress.md"), "lead · session 7") {
		t.Fatal("progress and monitor disagree on the active role")
	}
	q := x.requests()
	for _, i := range []int{3, 5, 9} {
		prompt := dfirOpening(t, q[i], "run", "virustotal")
		if !strings.Contains(prompt, "ONE checklist item") || strings.Contains(prompt, "## Questions") ||
			strings.Contains(prompt, "Survey done.") || strings.Contains(prompt, "B confirmed.") || strings.Contains(prompt, answer) {
			t.Fatalf("assignment %d leaked other work", i)
		}
		if strings.Contains(prompt, first) != (i != 9) || strings.Contains(prompt, second) != (i == 9) {
			t.Fatalf("wrong question for assignment %d", i)
		}
	}
	if !strings.Contains(q[5], "1:  42") || !strings.Contains(q[6], answer) || strings.Contains(q[6], "1:  42") ||
		!strings.Contains(q[8], "B confirmed.") || !strings.Contains(q[11], "Byte two is C") ||
		!strings.Contains(q[13], "turn-004") || m.Triage.Compactions != 2 || m.Reviews != 1 || x.state().Parent != nil {
		t.Fatal("assignment, review or interleaved command lost across compaction")
	}
	if got := strings.Count(readProject(t, x.dir, ".khadga/chat.jsonl"), `"role":"tool","call_id":"first","name":"assign"`); got != 1 {
		t.Fatalf("delivered first assignment %d times", got)
	}
}

func TestTriageAssignmentScope(t *testing.T) {
	const task = `@child:assign|{"question":"Read one byte."}`
	x := newTriageTrial(t, task, "Survey done.", `@empty:assign|{"question":""}`, task,
		task, `@critic:review|{"question":"check"}`, `@draft:submit_report|{"file":"progress.md"}`,
		"Cannot tell.", "Final answer.")
	x.opts.Brief = ""
	x.draft(9, 0)
	q := x.requests()
	for _, i := range []int{1, 3, 5, 6, 7} {
		if !strings.Contains(q[i], "Validation error") {
			t.Fatalf("request %d lost validation error", i)
		}
	}
	if !strings.Contains(q[8], "Cannot tell.") || len(x.state().Reviews) != 0 {
		t.Fatal("child escaped its assignment")
	}
	y := newTriageTrial(t, task, "Focused answer.")
	y.draft(2, 0)
	dfirOpening(t, y.requests()[0], "run", "review", "submit_report", "virustotal")
}

func TestSandboxFindingAssignments(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	x := newTriageTrial(t, "Survey done.",
		`@first:assign|{"question":"Write one finding to start.md."}`,
		`@save|{"command":"echo 'Started' > start.md"}`, "Saved start.md",
		`@one:review|{"question":"Check the start.","file":"start.md"}`, "Start checked.",
		`@second:assign|{"question":"Write one finding to end.md."}`,
		`@save|{"command":"echo 'Completion unknown' > end.md"}`, "Saved end.md",
		`@two:review|{"question":"Check the outcome.","file":"end.md"}`, "Outcome checked.",
		`@combine|{"command":"cat start.md end.md > report.md"}`,
		`@full:review|{"question":"Check the whole report.","file":"report.md"}`, "Consistent.",
		`@submit:submit_report|{"file":"report.md"}`)
	x.opts.Brief = ""
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	x.interrupt = "tool review"
	if _, err := run(); err == nil || x.interrupt != "" {
		t.Fatalf("expected interruption after the first review: %v", err)
	}
	m, err := run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Reviews != 3 || m.Triage.Executions != 3 {
		t.Fatalf("finding reviews did not resume: %+v, %v", m.Triage, err)
	}
	q := x.requests()
	for _, i := range []int{2, 7} {
		if !strings.Contains(dfirOpening(t, q[i], "run", "virustotal"), "/skills/dfir-investigation/steps/finding.md") {
			t.Fatal("writer missing finding guide")
		}
	}
	const combined = "Started\nCompletion unknown"
	if !strings.Contains(q[5], "Started") || strings.Contains(q[7], "Start checked.") ||
		strings.Contains(q[10], "Started") || !strings.Contains(q[10], "Completion unknown") ||
		!strings.Contains(readProject(t, x.dir, "case/reviews/3.request.md"), combined) ||
		!strings.Contains(readProject(t, x.dir, "case/triage.md"), combined) {
		t.Fatal("writer or critic inherited another session, or assembly lost a finding")
	}
}

func TestTriageAssignmentInterim(t *testing.T) {
	x := newTriageTrial(t, "Survey done.", `@item:assign|{"question":"Check the header."}`, "@"+readByte(0), "Interim answer.")
	x.opts.Brief = ""
	x.cut("tool run", 0)
	if err := os.WriteFile(filepath.Join(x.dir, ".khadga", reportMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	x.draft(4, 1)
	last := x.requests()[3]
	if !strings.Contains(last, reportReminder) || !strings.Contains(last, "Assignment interrupted") || !strings.Contains(last, "submit_report") {
		t.Fatal("interim request did not return to lead")
	}
}

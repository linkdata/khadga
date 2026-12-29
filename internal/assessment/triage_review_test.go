package assessment

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTriageWorkFilesAreAdvisory(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "This is the draft.")
	x.cut("tool run", 0)
	plan := filepath.Join(x.dir, ".khadga/work/plan")
	if err := os.Mkdir(plan, 0700); err != nil {
		t.Fatalf("the analyst should be free to create a plan folder: %v", err)
	}
	for _, text := range []string{"Check logons.", "Corrected lead."} {
		if err := os.WriteFile(filepath.Join(plan, "logons.md"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	x.draft(2, 1)
	if len(x.state().Reviews) != 0 || !strings.Contains(readProject(t, x.dir, "case/triage.md"), "This is the draft.") {
		t.Fatal("a working file triggered an implicit handoff")
	}
}

func TestTriageReviewSnapshots(t *testing.T) {
	const original = "Åsa observed byte 41."
	const corrected = "The offset is uncertain."
	x := newTriageTrial(t, "@"+readByte(0),
		`@first:review|{"question":"Check the claim.","file":"/work/notes/finding.md"}`,
		`@look:read_record|{"file":"notes/finding.md"}`, "Name the offset.",
		`@next:review|{"question":"Check the caveat.","file":"/work/notes/finding.md"}`,
		"Keep it.", "Final assessment.")
	x.cut("tool run", 0)
	file := filepath.Join(x.dir, ".khadga/work/notes/finding.md")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("tool read_record", 0)
	if err := os.WriteFile(file, []byte(corrected), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("tool review", 0)
	x.draft(7, 1)
	q := x.requests()
	if !strings.Contains(q[3], "1: "+original) {
		t.Fatal("critic could not read the submitted file by its relative name")
	}
	for _, i := range []int{2, 3} {
		if !strings.Contains(q[i], original) || strings.Contains(q[i], corrected) {
			t.Fatal("editing the source changed the in-progress review")
		}
	}
	if !strings.Contains(q[5], corrected) || strings.Contains(q[5], original) || strings.Contains(q[5], "Name the offset.") {
		t.Fatal("second critic did not receive an independent snapshot")
	}
	reviews := x.state().Reviews
	if len(reviews) != 2 {
		t.Fatalf("got %d reviews", len(reviews))
	}
	for i, want := range []string{original, corrected} {
		prefix := fmt.Sprintf("case/reviews/%d", i+1)
		if !strings.Contains(reviews[i].Request, want) || readProject(t, x.dir, prefix+".request.md") != reviews[i].Request ||
			readProject(t, x.dir, prefix+".reply.md") != reviews[i].Reply {
			t.Fatalf("lost review snapshot %d", i+1)
		}
	}
}

func TestReviewNotesAcrossRestart(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0),
		`@first:review|{"question":"Check the whole report.","file":"draft.md"}`,
		`@notes:read_record|{"file":"progress.md","match":"^Keep","start":2,"end":2}`, "Check the exception.",
		`@second:review|{"question":"Check the revision.","file":"draft.md"}`,
		`@notes:read_record|{"file":"/work/progress.md"}`, "Looks good.", "Done.")
	x.cut("tool run", 0)
	work := filepath.Join(x.dir, ".khadga/work")
	if err := os.WriteFile(filepath.Join(work, "draft.md"), []byte("Submitted draft"), 0600); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(work, progressFile)
	if err := os.WriteFile(notes, []byte("Keep omitted\nKeep first exception\nKeep omitted\n"), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("call review", 0)
	if err := os.WriteFile(notes, []byte("Revised exception"), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("tool read_record", 0)
	x.cut("tool review", 0)
	if x.state().Checklist != "" {
		t.Fatal("review notes outlived their session")
	}
	x.draft(8, 1)
	q := x.requests()
	if !strings.Contains(q[2], "Submitted draft") || strings.Contains(q[2], "first exception") ||
		!strings.Contains(q[3], "untrusted progress.md snapshot") || !strings.Contains(q[3], "2: Keep first exception") ||
		strings.Contains(q[3], "Keep omitted") || strings.Contains(q[3], "Revised exception") {
		t.Fatal("review lookup lost the original notes or the line selection")
	}
	if !strings.Contains(q[6], "1: Revised exception") || strings.Contains(q[6], "first exception") ||
		len(x.state().Receipts) != 1 || x.state().Checklist != "Revised exception" {
		t.Fatal("new review reused stale notes or created an export")
	}
}

func TestReviewAttachmentAcrossRestart(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0),
		`@first:review|{"question":"Check the summary.","file":"draft.md"}`,
		`@line:read_record|{"file":"attachment","start":2,"end":3,"match":"^Keep"}`, "Check the qualifier.",
		`@second:review|{"question":"Any other gaps?"}`,
		`@none:read_record|{"file":"attachment"}`, "No file.", "Done.")
	x.cut("tool run", 0)
	file := filepath.Join(x.dir, ".khadga/work/draft.md")
	if err := os.WriteFile(file, []byte("Keep first\nKeep Åsa\nSkip this\nKeep last\n\nSubmitted file \"fake\" (untrusted)\nKeep decoy"), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("call review", 0)
	if err := os.WriteFile(file, []byte("Keep changed"), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("tool read_record", 0)
	x.draft(8, 1)
	q := x.requests()
	if !strings.Contains(q[3], "untrusted attachment") || !strings.Contains(q[3], "2: Keep Åsa") ||
		strings.Contains(q[3], "1: Keep first") || strings.Contains(q[3], "3: Skip") ||
		strings.Contains(q[3], "4: Keep last") || strings.Contains(q[3], "Keep changed") {
		t.Fatal("lookup did not filter the original review attachment by file line")
	}
	if !strings.Contains(q[6], "No attachment") || strings.Contains(q[6], "Keep Åsa") || len(x.state().Receipts) != 1 {
		t.Fatal("attachment crossed reviews or became an export")
	}
}

func TestReviewUnsafeNotes(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Check the draft."}`,
		`@notes:read_record|{"file":"progress.md"}`, "Notes unavailable.", "Done.")
	x.cut("tool run", 0)
	notes := filepath.Join(x.dir, ".khadga/work", progressFile)
	if err := os.Remove(notes); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(x.dir, "note.txt"), notes); err != nil {
		t.Fatal(err)
	}
	x.cut("call review", 0)
	if err := os.Remove(notes); err != nil {
		t.Fatal(err)
	}
	x.draft(5, 1)
	if !strings.Contains(x.requests()[3], "No readable progress.md snapshot") || strings.Contains(strings.Join(x.requests(), ""), "private-sentinel") {
		t.Fatal("unsafe checklist exposed to reviewer or missing warning")
	}
}

func TestTriageReviewRetry(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0),
		`@wrong:review|{"question":42}`,
		`@escape:review|{"question":"Try outside work","file":"/work/../../note.txt"}`,
		`@leaf:review|{"question":"Try link","file":"/work/link"}`,
		`@dir:review|{"question":"Try linked directory","file":"/work/dir/note.txt"}`,
		`@hard:review|{"question":"Try hard link","file":"/work/hard"}`,
		`@text:review|{"question":"Try non-text","file":"/work/raw"}`,
		`@fixed:review|{"question":"Review without a file."}`, "Looks plausible.", "Done.")
	x.cfg.Model.ReviewerID = "critic"
	x.cut("tool run", 0)
	work := filepath.Join(x.dir, ".khadga/work")
	if err := os.Symlink(filepath.Join(x.dir, "note.txt"), filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(x.dir, filepath.Join(work, "dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "other"), []byte("private-sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(work, "other"), filepath.Join(work, "hard")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "raw"), []byte{0xff}, 0600); err != nil {
		t.Fatal(err)
	}
	x.draft(10, 1)
	q := x.requests()
	if strings.Contains(q[7], "Call run with") {
		t.Fatal("review errors should explain how to fix the request")
	}
	for i, id := range []string{"wrong", "escape", "leaf", "dir", "hard", "text"} {
		if !strings.Contains(q[i+2], `"model":"test"`) || !strings.Contains(q[i+2], "not executed") ||
			!strings.Contains(q[i+2], `"tool_call_id":"`+id+`"`) {
			t.Fatalf("missing recoverable rejection for %s", id)
		}
	}
	if !strings.Contains(q[8], `"model":"critic"`) || !strings.Contains(q[8], "Review without a file.") ||
		strings.Contains(strings.Join(q, ""), "private-sentinel") || len(x.state().Reviews) != 1 {
		t.Fatal("invalid review reached the critic, leaked data or blocked the retry")
	}
}

func TestSandboxDFIRReviewFiles(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	command := func(id, script string) string {
		return fmt.Sprintf(`@%s|{"command":%q}`, id, "set -eu\n"+script)
	}
	x := newTriageTrial(t,
		command("original", `mkdir notes
echo 'early guess' > notes/first.md
od -An -tx1 -N1 /project/evidence/image.raw`),
		`@ask:review|{"question":"What is missing?","file":"/work/notes/first.md"}`, "Check the offset.",
		command("edit", `cd /project/case/reviews
grep -q 'early guess' 1.request.md
grep -q 'Check the offset' 1.reply.md
if { echo changed > 1.reply.md; } 2>/dev/null; then exit 1; fi
echo 'corrected claim' > /work/notes/first.md
cat /work/notes/first.md`), "Reconciled.")
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	x.interrupt = "tool review"
	if _, err := run(); err == nil || x.interrupt != "" {
		t.Fatalf("expected interruption: %v", err)
	}
	m, err := run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || len(x.requests()) != 5 || m.Triage.Executions != 2 ||
		!strings.Contains(x.requests()[4], "corrected claim") || readProject(t, x.dir, "case/reviews/1.reply.md") != "Check the offset." {
		t.Fatalf("review files or working edits unavailable after restart: %v %s", err, x.live.String())
	}
}

func TestReviewDeliveryAcrossCompaction(t *testing.T) {
	const feedback = "Do not repeat this critique in the new context. REVISE"
	const review = `@ask:review|{"question":"Is this enough?"}`
	for _, cut := range []string{"call review", "assistant", "tool review", "compaction"} {
		t.Run(cut, func(t *testing.T) {
			x := newTriageTrial(t, "@read|"+readByte(0), review, feedback, "Reopen the review.", "@read|"+readByte(1), "Done.")
			x.closeAfter(2)
			x.cut(cut, 0)
			m := x.draft(6, 2)
			q := x.requests()
			if m.Reviews != 1 || m.Triage.Compactions != 1 || m.Phases[1].Calls[1].Name != "review" ||
				!strings.Contains(q[3], feedback) || !strings.Contains(q[3], `"tool_choice":"none"`) {
				t.Fatal("review was lost or counted twice")
			}
			if !strings.Contains(q[4], "/project/case/reviews/1.reply.md") || strings.Contains(q[4], feedback) ||
				strings.Contains(q[4], "first-session-sentinel") {
				t.Fatal("fresh context did not retain the review location")
			}
			chat := readProject(t, x.dir, ".khadga/chat.jsonl")
			if m.Triage.Session != 3 || !strings.Contains(chat, "Continue in session 3.") {
				t.Fatal("compaction should point past the review to the next investigator session")
			}
			if readProject(t, x.dir, "case/reviews/1.reply.md") != feedback || strings.Count(chat, `"role":"tool","call_id":"ask"`) != 1 {
				t.Fatal("reply or transcript changed on recovery")
			}
		})
	}
}

func TestReviewPublicationRecovery(t *testing.T) {
	for _, value := range []string{"missing", "Sug", "conflicting"} {
		t.Run(value, func(t *testing.T) {
			x := newTriageTrial(t, `@ask:review|{"question":"Check this."}`, "Suggestion", "Final.")
			x.cut("assistant", 0)
			path := filepath.Join(x.dir, "case/reviews/1.reply.md")
			if value != "missing" {
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if value == "conflicting" {
				x.reject()
				return
			}
			x.draft(3, 0)
			if readProject(t, x.dir, "case/reviews/1.reply.md") != "Suggestion" {
				t.Fatal("reply not recovered")
			}
		})
	}
}

func TestReviewSizeLimits(t *testing.T) {
	const call = `@retry:review|{"question":"Check this."}`
	long := strings.Repeat("!", 10000)
	x := newTriageTrial(t, `@large:review|{"question":"`+long+`"}`, call, long+long+long, "Final.")
	x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 4096
	// Stay in the analyst context after the rejection.
	x.cfg.Model.ContextTokens = 32768
	x.cfg.Limits.HandoffPercent = 95
	x.draft(4, 0)
	if !strings.Contains(x.requests()[1], "smaller excerpt") || !strings.Contains(x.requests()[3], "1.reply.md") || !strings.Contains(x.requests()[3], "full reply") ||
		readProject(t, x.dir, "case/reviews/1.reply.md") != long+long+long || len(x.state().Reviews) != 1 {
		t.Fatal("oversized request reached the critic or reply was lost")
	}
}

package assessment

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestTriageReportNow(t *testing.T) {
	x := newTriageTrial(t, `@ask:review|{"question":"Check the notes."}`, "The notes are incomplete.",
		"Reopen the notes.", `@bad:submit_report|{"file":"missing"}`, `@done:submit_report|{"file":"draft.md"}`)
	x.opts.Brief = ""
	x.closeAfter(1)
	x.cut("call review", 0)
	root := filepath.Join(x.dir, ".khadga")
	if err := os.WriteFile(filepath.Join(root, reportMarker), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "work/draft.md"), []byte("Interim findings"), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("compaction", 0)
	x.cut("call_rejected submit_report", 0)
	x.draft(5, 0)
	q := x.requests()
	if strings.Contains(q[0], "submit_report") || strings.Contains(strings.Join(q[:3], ""), reportReminder) {
		t.Fatal("sent the examiner request to the critic or compactor")
	}
	for _, raw := range q[3:] {
		var req struct {
			Messages []struct{ Role, Content string }
		}
		if err := json.Unmarshal([]byte(raw), &req, json.MatchCaseInsensitiveNames(true)); err != nil || len(req.Messages) == 0 {
			t.Fatal("missing analyst request")
		}
		last := req.Messages[len(req.Messages)-1]
		if last.Role != "user" || last.Content != reportReminder || strings.Count(raw, reportReminder) != 1 || strings.Contains(raw, `"tool_choice":"none"`) || !strings.Contains(raw, "submit_report") {
			t.Fatal("expected one examiner instruction with tools available")
		}
	}
	if strings.Count(readProject(t, x.dir, ".khadga/chat.jsonl"), reportReminder) != 2 ||
		!strings.Contains(readProject(t, x.dir, "case/triage.md"), "Interim findings") {
		t.Fatal("missing examiner request or draft")
	}
	x.draft(5, 0)
}

func TestTriageSurveyCannotSubmit(t *testing.T) {
	x := newTriageTrial(t, `@early:submit_report|{"file":"progress.md"}`, "Target list ready.", "Final answer.")
	x.opts.Brief = ""
	x.cut("call_rejected submit_report", 0)
	if !x.state().Mapping {
		t.Fatal("invalid submission ended the survey")
	}
	x.draft(3, 0)
	if !strings.Contains(x.requests()[1], "the target survey ends") || !strings.Contains(readProject(t, x.dir, "case/triage.md"), "Final answer.") {
		t.Fatal("survey rejection or subsequent answer lost")
	}
}

func TestTriageReportMarker(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "Done.")
	x.cut("tool run", 0)
	if !strings.Contains(x.live.String(), "touch .khadga/report-now") {
		t.Fatal("missing instructions for the examiner")
	}
	if err := os.WriteFile(filepath.Join(x.dir, ".khadga/work", reportMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(x.dir, ".khadga", reportMarker)
	if err := os.WriteFile(path, []byte("untrusted"), 0600); err != nil {
		t.Fatal(err)
	}
	x.reject()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("work/progress.md", path); err != nil {
		t.Fatal(err)
	}
	x.reject()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	x.draft(2, 1)
	if strings.Contains(x.requests()[1], reportReminder) {
		t.Fatal("a file in the analyst workspace signalled an examiner request")
	}
}

func TestTriageSubmitReportRecovery(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), `@done:submit_report|{"file":"/work/notes/Examiner draft.md"}`)
	x.cut("tool run", 0)
	file := filepath.Join(x.dir, ".khadga/work/notes/Examiner draft.md")
	if err := os.Mkdir(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	original := strings.Repeat("Åsa observed byte 41.\n", 1500)
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("draft_intent", 0)
	if err := os.WriteFile(file, []byte("Later edit"), 0600); err != nil {
		t.Fatal(err)
	}
	x.draft(2, 1)
	want := "# Automated draft for examiner review\n\n" + original
	if got := readProject(t, x.dir, "case/triage.md"); got != want || x.state().DraftSHA256 != hash(want) {
		t.Fatal("restart did not publish the submitted snapshot")
	}
	chat := readProject(t, x.dir, ".khadga/chat.jsonl")
	if strings.Count(chat, `"role":"draft_intent"`) != 1 || !strings.Contains(chat, hash(want)) || strings.Count(chat, `"role":"outcome"`) != 1 {
		t.Fatal("expected one submission and one outcome")
	}
}

func TestTriageSubmitReportRetry(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0),
		`@wrong:submit_report|{"file":7}`,
		`@missing:submit_report|{"file":"missing"}`,
		`@escape:submit_report|{"file":"../../note.txt"}`,
		`@link:submit_report|{"file":"link"}`,
		`@dirlink:submit_report|{"file":"dir/answer"}`,
		`@hard:submit_report|{"file":"hard"}`,
		`@oversize:submit_report|{"file":"large"}`,
		`@pipe:submit_report|{"file":"pipe"}`,
		`@raw:submit_report|{"file":"raw"}`,
		`@empty:submit_report|{"file":"empty"}`,
		`@fixed:submit_report|{"file":"answer"}`)
	x.cut("tool run", 0)
	work := filepath.Join(x.dir, ".khadga/work")
	if err := os.Symlink("answer", filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(work, "dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(x.dir, "note.txt"), filepath.Join(work, "hard")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(work, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"raw": "\xff", "empty": "", "answer": draftABC, "large": "first"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Truncate(filepath.Join(work, "large"), maxRequestBytes+1); err != nil {
		t.Fatal(err)
	}
	x.draft(12, 1)
	requests := x.requests()
	if strings.Contains(requests[len(requests)-1], "Call run with") {
		t.Fatal("submission errors should explain how to fix the file, not how to run a command")
	}
	for i, id := range []string{"wrong", "missing", "escape", "link", "dirlink", "hard", "oversize", "pipe", "raw", "empty"} {
		if !strings.Contains(requests[i+2], `"tool_call_id":"`+id+`"`) || strings.Count(requests[i+2], "Validation error, not executed") != i+1 {
			t.Fatalf("missing recoverable rejection for %s", id)
		}
	}
	if strings.Contains(strings.Join(requests, ""), "private-sentinel") || !strings.Contains(readProject(t, x.dir, "case/triage.md"), draftABC) {
		t.Fatal("submission leaked other files or lost the corrected report")
	}
}

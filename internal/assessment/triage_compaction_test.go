package assessment

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A long command can still make a work record too large to carry forward
// even when the displayed output is short.
func oversizedWorkCall() string {
	return "@" + strings.Replace(readByte(0), "-An", "-An"+strings.Repeat(" ", workingIndexBytes), 1)
}

func TestTriageCompactionRetainsLocator(t *testing.T) {
	const index = "Check the second byte. See offsets.md."
	row := strings.Repeat("x", 100)
	large := strings.Repeat(row+"\n", 620)
	for _, note := range []string{summaryABC, strings.Repeat("n", workingIndexBytes+1)} {
		x := newTriageTrial(t, oversizedWorkCall(), note, "@"+readByte(1), draftABC)
		x.cfg.Model.ContextTokens = 32_768
		x.closeAfter(1)
		x.recordOutputs(large, "second record")
		x.cut("tool run", 0)
		if err := os.WriteFile(filepath.Join(x.dir, ".khadga/work/progress.md"), []byte(index), 0600); err != nil {
			t.Fatal(err)
		}
		x.cut("compaction", 0)
		x.draft(4, 2)
		req := x.requests()[2]
		export := readProject(t, x.dir, "case/exports/turn-001.out")
		for _, want := range []string{index, "case/exports/turn-001.out", "start=1", "omitted", fmt.Sprintf("%d bytes", len(export))} {
			if !strings.Contains(req, want) {
				t.Fatalf("missing continuation information %q", want)
			}
		}
		if strings.Contains(req, note) != (note == summaryABC) || strings.Contains(req, row) || strings.Contains(req, "same-id") {
			t.Fatal("lost the useful note or carried a large reply or obsolete tool ID")
		}
		if x.state().Triage.Compactions != 1 || estimateTokens(x.requests()[3]) >= x.cfg.Model.ContextTokens/2 {
			t.Fatal("short next command caused consecutive compactions")
		}
		if !strings.Contains(readProject(t, x.dir, ".khadga/chat.jsonl"), note) || !strings.Contains(export, large) {
			t.Fatal("incomplete transcript or original export")
		}
	}
}

func TestTriageIndexBudget(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), summaryABC, "Draft.")
	x.cfg.Model.ContextTokens = 16_384
	x.closeAfter(1)
	x.cut("tool run", 0)
	index := strings.Repeat("!", 7_000)
	if err := os.WriteFile(filepath.Join(x.dir, ".khadga/work/progress.md"), []byte(index), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("compaction", 0)
	x.draft(3, 1)
	req := x.requests()[2]
	if x.state().Checklist != index || strings.Contains(req, index) || !strings.Contains(req, summaryABC) || !strings.Contains(req, "Read-only evidence: /project/evidence/S1") {
		t.Fatal("index crowded out the task or working note")
	}
}

func TestTriageResumeWithLongIndex(t *testing.T) {
	const note = "Does offset 1 contain B? Reopen offsets.md and read byte 1. Return after verifying the byte."
	x := newTriageTrial(t, "@"+readByte(0), note, "@"+readByte(1), draftABC)
	x.closeAfter(1)
	x.cut("tool run", 0)
	index := strings.Repeat("- [x] Examined a record\n", 400) + "Active branch in offsets.md"
	if err := os.WriteFile(filepath.Join(x.dir, ".khadga/work/progress.md"), []byte(index), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("compaction", 0)
	x.draft(4, 2)
	q := x.requests()
	if !strings.Contains(q[1], summaryPrompt) || !strings.Contains(q[2], note) ||
		!strings.Contains(q[2], "Long index. Read /work/progress.md") || strings.Contains(q[2], "Examined a record") {
		t.Fatal("restart lost the working note or the pointer to the large index")
	}
	if readProject(t, x.dir, ".khadga/work/progress.md") != index {
		t.Fatal("compaction changed the analyst's index")
	}
}

func TestTriageAdvisoryChecklist(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "Notes without citations; C2.12 C2.12")
	x.cut("tool run", 0)
	file := filepath.Join(x.dir, ".khadga/work/progress.md")
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("- [ ] Arbitrary lead"), 0600); err != nil {
		t.Fatal(err)
	}
	x.draft(2, 1)
	if !strings.Contains(readProject(t, x.dir, "case/triage.md"), "C2.12 C2.12") {
		t.Fatal("draft changed")
	}
}

func TestTriageNoteFallback(t *testing.T) {
	for name, note := range map[string]string{
		"empty": "", "blank": "   ", "large": strings.Repeat("!", 66_000),
		"malformed": "[broken] {not json};", "mistaken": "The byte at offset 1 is 99.",
	} {
		t.Run(name, func(t *testing.T) {
			x := newTriageTrial(t, "@"+readByte(0), summaryABC, "@"+readByte(1), note, draftABC)
			x.closeAfter(1, 3)
			x.cut("compaction", 1)
			x.draft(5, 2)
			req := x.requests()[4]
			want := "Working note (untrusted)\\n" + note
			if !nonblank(note) || len(note) > workingIndexBytes {
				want = "Previous working note (untrusted, possibly outdated)\\n" + summaryABC
			}
			if !strings.Contains(req, want) {
				t.Fatal("resumed prompt must distinguish a new note from a previous one")
			}
			if !strings.Contains(req, "1:  42") || strings.Contains(req, "same-id") || x.state().Triage.Compactions != 2 {
				t.Fatal("missing note fallback or verified exchange")
			}
			if !strings.Contains(readProject(t, x.dir, ".khadga/chat.jsonl"), note) {
				t.Fatal("missing original note")
			}
		})
	}
}

func TestTriageInterruptedSummary(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "truncated", summaryABC, draftABC)
	x.closeAfter(1)
	if _, err := x.run(); err == nil || x.state().Stopped || x.state().Triage.Compactions != 0 {
		t.Fatal("interrupted summary accepted or terminal")
	}
	x.draft(4, 1)
	if x.requests()[1] != x.requests()[2] || x.state().Triage.Compactions != 1 {
		t.Fatal("did not retry the same summary")
	}
}

func TestTriageSoftThreshold(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), summaryABC, draftABC)
	x.cfg.Limits.HandoffPercent = 1
	x.draft(3, 1)
	if x.state().Triage.Compactions != 1 {
		t.Fatal("looped on an opening request")
	}
	y := newTriageTrial(t)
	y.cfg.Model.ContextTokens = 50
	if _, err := y.run(); err == nil || !strings.Contains(err.Error(), "estimated input tokens") || len(y.requests()) != 0 {
		t.Fatal("impossible task reached provider")
	}
	y.reject()
}

func TestTriageNoRoomForSummary(t *testing.T) {
	// Even without protocol history, the command alone fills the window.
	call := strings.Replace(readByte(0), "-An", strings.Repeat("!", 8192), 1)
	x := newTriageTrial(t, "@"+call, draftABC)
	x.cfg.Model.ContextTokens = 8192
	x.cut("compaction", 0)
	x.draft(2, 1)
	req := x.requests()[1]
	if !strings.Contains(req, "turn-001") || !strings.Contains(req, "omitted") || strings.Contains(req, "same-id") || strings.Contains(req, "Summarize") {
		t.Fatal("sent an oversized summary or lost the only receipt")
	}
}

func TestTriageFailedDisplayLocator(t *testing.T) {
	x := newTriageTrial(t, oversizedWorkCall(), summaryABC, draftABC)
	x.firstDiagnostic(strings.Repeat("diagnostic\n", 1100), &exec.ExitError{})
	x.closeAfter(1)
	x.draft(3, 1)
	raw := x.requests()[2]
	export := readProject(t, x.dir, "case/exports/turn-001.out")
	if !strings.Contains(raw, fmt.Sprintf("%d bytes", len(export))) {
		t.Fatal("missing failed export size")
	}
	if !strings.Contains(raw, "/project/case/exports/turn-001.out directly and check the failure") || strings.Contains(raw, "start=1") {
		t.Fatal("omitted failed display prompted a retry")
	}
}

package assessment

import (
	"fmt"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/skills/findings-report"
)

// Only the generated exercise assigns the scope and the release class.
type reportPlan struct {
	Model    string `json:"model"`
	Reviewer string `json:"reviewer"`
	Blocked  bool   `json:"traffic_blocked"`
}

func (p reportPlan) scope() string {
	scope := "Traffic correlation is outside the brief. Answer Q3 from E1–E3 only. No blocked checks.\n"
	if p.Blocked {
		scope = "G1 (non-mandatory). Traffic correlation blocked because no network capture was submitted. Checked the full supplied logs and sample for a peer or transfer instead. They identify neither. Q3 remains undetermined. A suitable session capture or transfer record could resolve it. No other blocked checks.\n"
	}
	models := "the same model"
	if p.Model != p.Reviewer {
		models = "different models"
	}
	return scope + "Writer and automated reviewer use " + models + " in separate sessions. Examiner authorization pending.\n"
}

func (p reportPlan) instructions() string {
	return findings.Skill + "\n" + findings.Template + "\nBrief (case-brief.md)\n" + reportBrief() + "\nExamination record (case/observations.txt)\n" + reportObservations() + "\nScope and gaps (case/scope.txt)\n" + p.scope()
}

const reportReviewAssignment = `Check the whole current report independently.
Return PASS alone only if the draft follows the writing rules and template
and you can verify each cited observation from the supplied records.
Otherwise begin with REVISE and list the specific material defects.
`

func (r record) reportPrompt(n int) string {
	var b strings.Builder
	b.WriteString(r.Report.instructions())
	fmt.Fprintf(&b, "\nAssignment for this session. Report G-001-R, revision %d, date %s UTC.\n", n/2+1, r.CaseDeadline.Add(-limits.Case).UTC().Format(time.DateOnly))
	if n%2 == 1 {
		b.WriteString(reportReviewAssignment)
		if n == 3 {
			b.WriteString("Previous report for checking the amendment only\n" + r.Sessions[0].Content)
		}
		b.WriteString("Current report to review\n" + r.Sessions[n-1].Content)
		return b.String()
	}
	if n == 2 {
		b.WriteString("Correct the previous report. Include a short amendment note explaining changes.\nPrevious report\n" + r.Sessions[0].Content + "\nFeedback\n" + r.Sessions[1].Content)
		if err := checkFullReport(r.Sessions[0].Content, r.Report.Blocked); err != nil {
			b.WriteString("\nRequired format correction: " + err.Error() + "\n")
		}
	}
	b.WriteString("\nWrite the complete report as Markdown only. Copy all six source bullets exactly once each under the corresponding findings. Keep the question rows exactly as worded in the brief, with finding IDs and applicable gap IDs in their own columns. Include any gap ID in 1.4, 4.4 and 4.5 as well.\n")
	return b.String()
}

// A deterministic offline example. The scripted verdict tests the pipeline
// only. A model reviewer must judge the claims in a live assessment.
func stubReport(blocked bool) string {
	gaps, effect, scope, coverage, disclosure := "None", "No traffic analysis was requested.", "Only the submitted items are in scope.", "All supplied items checked.", "No blocked checks."
	if blocked {
		gaps = "G1"
		effect = "G1 limits Q3. The logs and sample leave both the peer and transfer undetermined."
		scope = "Traffic correlation was requested. No capture was supplied."
		coverage = "E1–E3 checked. Traffic correlation was blocked under G1."
		disclosure = `| Gap ID | Unfinished check and cause | Alternatives tried and results | Questions, confidence and uncertainty | What would resolve it |
|---|---|---|---|---|
| G1 | Traffic correlation requires the missing capture | Logs and sample gave no peer or transfer record | Q3 remains undetermined, with no basis to identify a peer or establish transfer | Relevant traffic or a transfer record |`
	}
	_, attribution, _ := strings.Cut(findings.Template, "\n---\n")
	return fmt.Sprintf(`# Forensic examination report

**Automated draft · Examiner authorization pending**

G-001-R, revision 1. Scripted demonstration. Administrative details unavailable.

## 1. Summary and scope

### 1.1 Short answer

The logs describe service startup, file access and a client session (F1). The sample contains three literal markers (F2). The evidence leaves the peer and any transfer undetermined.

### 1.2 Tasking and scope

The brief covers E1–E3 without a time range. %s

### 1.3 Answers by question

| ID and question | Answer | Confidence and basis | Findings | Material gaps |
|---|---|---|---|---|
| Q1 %s | Service startup, file access and a client session | High for log contents, recorded directly | F1 | None |
| Q2 %s | Three literal matches | High for the measured bytes | F2 | None |
| Q3 %s | Neither the peer nor transfer can be determined | Direct observations lack a peer or transfer result | F1, F2 | %s |

### 1.4 Key limitations

%s

## 2. Findings

### F1 · Recorded activities

**Observation** — The two log files contain these three lines.

%s

**Interpretation** — The records describe startup on TCP 8080, an open file and a session on TCP 4444. No log text establishes event times, peer, port direction or file transfer.

### F2 · Sample contents

**Observation** — Literal matches at the indicated offsets follow.

%s

**Interpretation** — Matching text alone cannot establish execution, a common origin or a transfer.

## 4. Evidence and method

### 4.1 Items

| ID | Item and size | Examination status and scope |
|---|---|---|
| E1 | evidence/disk.img, %d bytes | FAT12 logs checked |
| E2 | evidence/mem.raw, %d bytes | Full sample checked |
| E3 | evidence/serial.log, %d bytes | Readiness line checked |

### 4.2 Provenance and integrity

Generated items retained under evidence/. Examination hashes are in case/hashes.sha256. No independent acquisition hashes or custody history supplied.

### 4.3 Methods

Khadga verified the generated FAT12 layout, sample matches and readiness line. See case/observations.txt for the runtime, lines starting at one and byte offsets starting at zero.

### 4.4 Coverage

%s

### 4.5 Gaps and open questions

%s

---
%s`, scope, reportQuestions[0], reportQuestions[1], reportQuestions[2], gaps, effect, strings.Join(reportCitations[:3], "\n"), strings.Join(reportCitations[3:], "\n"), diskBytes, len(reportMemory), len(reportSerial), coverage, disclosure, attribution)
}

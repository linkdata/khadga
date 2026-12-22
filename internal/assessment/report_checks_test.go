package assessment

import (
	"strings"
	"testing"
)

func TestFullReportFields(t *testing.T) {
	draft := stubReport(true)
	withChronology := strings.Replace(draft, "## 4. Evidence", "## 3. Chronology and incident findings\n\nSee F1.\n\n## 4. Evidence", 1)
	emphasis := strings.NewReplacer("| Q1 ", "| **Q1**: ", "| Q2 ", "| Q2 — ", "| F1 |", "| **F1** |").Replace(draft)
	amended := strings.Replace(draft, "## 1.", "Amendment to revision 1. Removed unsupported F3, S7 and G2.\n\n## 1.", 1)
	for _, valid := range []string{draft, withChronology, emphasis, amended} {
		if err := checkFullReport(valid, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkFullReport(stubReport(false), false); err != nil {
		t.Fatal(err)
	}
	if checkFullReport(draft, false) == nil || checkFullReport(stubReport(false), true) == nil {
		t.Fatal("gap record mismatch accepted")
	}
	for _, tc := range []struct{ old, new string }{
		{"Examiner authorization pending", "Approved"},
		{"https://creativecommons.org/licenses/by/4.0/", ""},
		{"### 1.2 Tasking and scope", "### 4.3 Methods"},
		{"### 4.4 Coverage", "### 4.4 Coverage\n\n### 4.4 Coverage"},
		{reportQuestions[0], "A different question?"},
		{"| Q2 ", "| Q1 "},
		{"| F1, F2 |", "| F1, F9 |"},
		{"| F1, F2 |", "| F1, __F9__ |"},
		{"### F2", "### F1"},
		{"**Interpretation**", ""},
		{reportCitations[1], reportCitations[0]},
		{reportCitations[3], reportCitations[3] + "\n- [S7] extra"},
		{"offset 3584", "offset 3585"},
		{"port 8080`", "port 8081`"},
		{"| E3 |", "| E1 |"},
		{"| G1 |\n", "| None |\n"},
		{"G1 limits", "Gap limits"},
		{"under G1", "under G10"},
		{"| G1 | Traffic", "| G2 | Traffic"},
		{"| Logs and sample gave no peer or transfer record |", "| |"},
	} {
		bad := strings.Replace(draft, tc.old, tc.new, 1)
		if bad == draft || checkFullReport(bad, true) == nil {
			t.Errorf("replacement %q -> %q was ineffective", tc.old, tc.new)
		}
	}
}

func TestReportSynthesis(t *testing.T) {
	for _, tc := range []struct {
		citation string
		valid    bool
	}{
		{"F1 and F2", true}, {"__F2__", true}, {"S2 and S3", true}, {"G1", true},
		{"F3", false}, {"G1 and F3", false}, {"F1 and F3", false},
		{"No references", false}, {"S7", false}, {"S1 and S99", false},
	} {
		body := "### F3 · Peer unknown\n\n**Observation** — " + tc.citation + ".\n\n**Interpretation** — No identification.\n\n"
		text := strings.Replace(stubReport(true), "## 4. Evidence", body+"## 4. Evidence", 1)
		if err := checkFullReport(text, true); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.citation, err)
		}
	}
}

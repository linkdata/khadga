package assessment

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestTriageReasoningOverflow(t *testing.T) {
	first := strings.Repeat("a", 8000)
	second := strings.Repeat("b", 80_000)
	var expected string
	for _, interrupt := range []bool{false, true} {
		x := newTriageTrial(t, "@"+readByte(0), summaryABC, "@a|"+readByte(1), "@b|"+readByte(2),
			"All three read.", strings.Replace(draftABC, "Offset 2 remains unchecked.", "Offset 2 was checked.", 1))
		x.cfg.Model.ContextTokens = 20_000
		x.closeAfter(1) // Trigger the first compaction independently of the embedded skill size.
		x.reasoning = map[int]string{2: first, 3: second}
		if interrupt {
			x.cut("tool run", 2)
		}
		m := x.draft(6, 3)
		requests := x.requests()
		if m.Triage.Session != 3 || m.Triage.Requests != 6 || !strings.Contains(requests[3], first) {
			t.Fatal("lost the normal replay or charged an extra session or turn")
		}
		raw := requests[4]
		if estimateTokens(raw) >= x.cfg.Model.ContextTokens || strings.Contains(raw, `"tools":`) || strings.Contains(raw, "reasoning_content") ||
			strings.Contains(raw, first) || strings.Contains(raw, second) || strings.Contains(raw, "first-session-sentinel") {
			t.Fatal("expected a fresh tool-free decision")
		}
		var req struct {
			Messages []map[string]string `json:"messages"`
		}
		if json.Unmarshal([]byte(raw), &req) != nil || len(req.Messages) != 1 || req.Messages[0]["role"] != "user" {
			t.Fatal("invalid decision request")
		}
		prompt := req.Messages[0]["content"]
		for _, want := range []string{blindPrompt, summaryABC, "turn-001", "turn-002", "turn-003", "1:  41", "1:  42", "1:  43", summaryPrompt} {
			if !strings.Contains(prompt, want) {
				t.Fatalf("fresh decision lost %q", want)
			}
		}
		chat := readProject(t, x.dir, ".khadga/chat.jsonl")
		encoded, _ := json.Marshal(prompt)
		if !strings.Contains(chat, string(encoded)) || strings.Count(chat, first) != 1 || strings.Count(chat, second) != 1 {
			t.Fatal("chat lost or repeated reasoning or omitted the actual decision prompt")
		}
		if x.state().Triage.Compactions != 2 || interrupt && raw != expected {
			t.Fatal("decision input changed or was not recorded")
		}
		expected = raw
	}
}

func TestTriageNoToolsDuringCompaction(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "@"+readByte(1), draftABC)
	x.reasoning = map[int]string{0: strings.Repeat("!", x.cfg.Model.ContextTokens)}
	x.draft(3, 1)
	if !strings.Contains(x.requests()[2], "1:  41") || !strings.Contains(readProject(t, x.dir, ".khadga/chat.jsonl"), "call_rejected") {
		t.Fatal("lost the work or failed to record the rejected call")
	}
}

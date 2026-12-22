package assessment

import (
	"os/exec"
	"strings"
	"testing"
)

func TestCriticReadsRecords(t *testing.T) {
	const first = "  Check the partial output.\nREVISE\n"
	x := newTriageTrial(t, "@"+readByte(0),
		`@ask:review|{"question":"Check the first byte."}`,
		`@index:read_record|{}`, `@look:read_record|{"file":"turn-001.out"}`, first,
		`@again:review|{"question":"Any other gaps?"}`, "PASS", "My draft.")
	x.cfg.Model.ReviewerID = "critic"
	x.firstDiagnostic("early data then a failure", &exec.ExitError{})
	x.cut("tool read_record", 0)
	x.cut("tool review", 0)
	x.draft(8, 1)
	x.draft(8, 1)
	q := x.requests()
	for _, i := range []int{0, 1, 5, 7} {
		if !strings.Contains(q[i], `"model":"test"`) || !strings.Contains(q[i], `"name":"run"`) ||
			!strings.Contains(q[i], `"name":"review"`) || strings.Contains(q[i], `"name":"read_record"`) {
			t.Fatalf("wrong analyst model or tools at %d", i)
		}
	}
	for _, i := range []int{2, 3, 4, 6} {
		if !strings.Contains(q[i], `"model":"critic"`) || !strings.Contains(q[i], `"name":"read_record"`) ||
			strings.Contains(q[i], `"name":"run"`) || strings.Contains(q[i], `"name":"review"`) || strings.Contains(q[i], "first-session-sentinel") {
			t.Fatalf("wrong critic model, tools or history at %d", i)
		}
	}
	if !strings.Contains(q[2], "Check the first byte.") || strings.Contains(q[2], "early data") ||
		!strings.Contains(q[3], "turn-001.out") || !strings.Contains(q[4], "early data then a failure") || !strings.Contains(q[4], "partial=true") {
		t.Fatal("critic did not look up the failed export independently")
	}
	if !strings.Contains(q[5], `"tool_call_id":"ask"`) || !strings.Contains(q[5], "Check the partial output.") ||
		!strings.Contains(q[5], "/project/case/reviews/1.reply.md") || strings.Contains(q[5], `"tool_call_id":"look"`) ||
		!strings.Contains(q[7], `"tool_call_id":"again"`) || !strings.Contains(q[7], "PASS") {
		t.Fatal("analyst should get each answer and its location without the lookup history")
	}
	if !strings.Contains(q[6], "Any other gaps?") || strings.Contains(q[6], "Check the first byte.") ||
		strings.Contains(q[6], "early data") || strings.Contains(q[6], `"tool_call_id":`) {
		t.Fatal("second critic inherited prior work")
	}
	s := x.state()
	if len(s.Receipts) != 1 || len(s.Reviews) != 2 || s.Reviews[0].Reply != first || s.Reviews[1].Reply != "PASS" ||
		readProject(t, x.dir, "case/reviews/1.reply.md") != first || !strings.Contains(readProject(t, x.dir, "case/triage.md"), "My draft.") {
		t.Fatal("reviews changed, duplicated or routed the investigation")
	}
}

func TestCriticReadRecovery(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Verify."}`,
		"@blocked:run|"+readByte(1), `@bad:read_record|{"file":"../run.json"}`,
		`@ok:read_record|{"file":"turn-001"}`, "truncated", "One byte.", "Done.")
	if _, err := x.run(); err == nil || len(x.requests()) != 6 {
		t.Fatalf("expected stream interruption, got %v", err)
	}
	x.draft(8, 1)
	q := x.requests()
	if !strings.Contains(q[3], `"tool_call_id":"blocked"`) || !strings.Contains(q[4], "Invalid record lookup") ||
		q[5] != q[6] || !strings.Contains(q[6], "1:  41") || strings.Contains(q[6], "private-sentinel") ||
		!strings.Contains(q[7], "One byte.") || len(x.state().Reviews) != 1 {
		t.Fatal("lookup replay changed or escaped its scope")
	}
}

func TestCriticReadAtWindow(t *testing.T) {
	// Even a call with more reasoning than the remaining context can finish.
	x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Verify."}`,
		`@look:read_record|{"file":"turn-001"}`, "No room.", "Done.")
	x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 4096
	x.reasoning = map[int]string{2: strings.Repeat("!", 5000)}
	x.cut("tool read_record", 0)
	x.draft(5, 1)
	finish := x.requests()[3]
	if strings.Contains(finish, `"tools":`) || estimateTokens(finish) >= inputLimit(4096) ||
		!strings.Contains(finish, "Lookup history omitted") || !strings.Contains(x.live.String(), "Lookup history omitted") ||
		!strings.Contains(x.requests()[4], "No room.") {
		t.Fatal("oversized lookup did not leave room for feedback")
	}
}

func TestCriticKeepsEarlierReadsAtWindow(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Check the data."}`,
		`@first:read_record|{"file":"turn-001"}`, `@second:read_record|{"file":"turn-001"}`, "One check.", "Done.")
	x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 4096
	// The first read fits by provider usage, even though its local estimate is high.
	x.reasoning = map[int]string{2: strings.Repeat("!", 3600), 3: strings.Repeat("!", 5000)}
	x.usage = map[int][2]int{2: {1400, 900}, 3: {2480, 1550}}
	x.cut("tool read_record", 1)
	x.draft(6, 1)
	finish := x.requests()[4]
	if !strings.Contains(finish, "1:  41") || !strings.Contains(finish, `"tool_call_id":"first"`) ||
		strings.Contains(finish, `"tool_call_id":"second"`) || !strings.Contains(finish, `"tool_choice":"none"`) ||
		!strings.Contains(finish, "first 1 of 2 lookups") || !strings.Contains(x.live.String(), "first 1 of 2 lookups") {
		t.Fatal("closing review must retain earlier records and disclose the omitted lookup")
	}
}

func TestCriticUsesReportedTokens(t *testing.T) {
	for _, nearLimit := range []bool{false, true} {
		x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Check the data."}`,
			`@first:read_record|{"file":"turn-001"}`, "Checked.", "Done.")
		x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 4096
		x.usage = map[int][2]int{2: {1400, 900}}
		// Punctuation makes the local estimate much larger than the server's count.
		x.reasoning = map[int]string{2: strings.Repeat("!", 3600)}
		if nearLimit {
			x.reasoning = nil
			x.usage[2] = [2]int{2740, 110}
		}
		x.cut("tool read_record", 0)
		x.draft(5, 1)
		next := x.requests()[3]
		if strings.Contains(next, "1:  41") == nearLimit || strings.Contains(next, "Insufficient space") != nearLimit ||
			strings.Contains(next, `"tool_choice":"none"`) != nearLimit {
			t.Fatalf("wrong reviewer budget after restart, near limit = %v", nearLimit)
		}
	}
}

func TestCriticReservesReplySpace(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Check the data."}`,
		`@first:read_record|{"file":"turn-001"}`, "Checked.", "Done.")
	x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 262144
	x.usage = map[int][2]int{2: {195700, 400}}
	x.draft(5, 1)
	if !strings.Contains(x.requests()[3], finishReview) || !strings.Contains(x.requests()[3], "1:  41") {
		t.Fatal("expected to close with the previous lookup and space for the reply")
	}
}

func TestCriticRetriesWithCompleteLookupPairs(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), `@ask:review|{"question":"Check the data."}`,
		`@first:read_record|{"file":"turn-001"}`, `@second:read_record|{}`, `@third:read_record|{}`,
		"truncated", "One check.", "Done.")
	x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 4096
	// The third request reveals that the previous two reads exceeded the estimate.
	x.usage = map[int][2]int{2: {1200, 300}, 3: {2000, 300}, 4: {3500, 100}}
	if _, err := x.run(); err == nil || len(x.requests()) != 6 {
		t.Fatalf("expected interruption during the closing request, got %v", err)
	}
	x.draft(8, 1)
	q := x.requests()
	if q[5] != q[6] || !strings.Contains(q[6], "first 1 of 3 lookups") ||
		!strings.Contains(q[6], "1:  41") || strings.Count(q[6], `"tool_call_id":`) != 1 ||
		len(x.state().Phases[2].Calls) != 3 {
		t.Fatal("retry must retain the largest fitting prefix and preserve the lookup history")
	}
}

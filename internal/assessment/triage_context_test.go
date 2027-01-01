package assessment

import (
	"strings"
	"testing"
)

func TestTriageUsageSurvivesRestart(t *testing.T) {
	// Measure the generated tool reply, including its JSON envelope.
	sample := newTriageTrial(t)
	sample.cut("tool run", 0)
	replyTokens := estimateTokens(string(sample.state().History[2]))
	for _, target := range []int{32_767, 32_768} {
		replies := []string{"@" + readByte(0)}
		if target == 32_768 {
			replies = append(replies, summaryABC)
		}
		x := newTriageTrial(t, append(replies, draftABC)...)
		x.usage = map[int][2]int{0: {target - replyTokens - 100, 100}}
		x.cut("tool run", 0)
		if got := x.state().NextTokens; got != target {
			t.Fatalf("restored estimate %d, want %d", got, target)
		}
		m := x.draft(len(replies)+1, 1)
		if strings.Contains(x.requests()[1], `"tool_choice":"none"`) != (target == 32_768) || m.Triage.Compactions != target-32_767 {
			t.Fatalf("wrong compaction decision at %d tokens", target)
		}
	}
}

func TestTriageLocalWindow(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "@next|"+readByte(1), "Second byte read.", "done")

	x.cfg.Model.ContextTokens = 262_144
	x.usage = map[int][2]int{0: {65_000, 500}, 1: {131_000, 72}}
	x.draft(4, 2)
	if strings.Contains(x.requests()[1], "tool_choice") || !strings.Contains(x.requests()[2], `"tool_choice":"none"`) {
		t.Fatal("expected compaction at half of the configured model window")
	}
	if x.state().Limits["context_tokens"] != 262_144 || x.state().Limits["handoff_percent"] != 50 {
		t.Fatal("missing effective settings")
	}
}

func TestMonitorReviewWindow(t *testing.T) {
	x := newTriageTrial(t, `@ask:review|{"question":"Check coverage."}`,
		`@index:read_record|{}`, "No records.", "No conclusion.")
	x.cfg.Model.ContextTokens = 1048576
	x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerContextTokens = "critic", 262144
	x.usage = map[int][2]int{1: {7000, 123}}
	x.draft(4, 0)
	monitor := x.live.String()
	for _, part := range []string{"analyst · session 1", "critic · session 2", " / 1048576 tokens", " / 262144 tokens", "previous usage 7000 in / 123 out"} {
		if !strings.Contains(monitor, part) {
			t.Fatalf("missing %q in request status", part)
		}
	}
}

func TestTriageLargeContextRestart(t *testing.T) {
	x := newTriageTrial(t, "@"+readByte(0), "@next|"+readByte(1), "Second byte read.")
	x.cfg.Model.ContextTokens = 8 << 20
	// Each result exceeds 1 MiB but fits its share of a large window.
	part := strings.Repeat(strings.Repeat("x", 4096)+"\n", 280)
	x.recordOutputs(part+"first end", part+"second end")
	x.cut("tool run", 0)
	m := x.draft(3, 2)
	requests := x.requests()
	if len(requests[1]) <= 1<<20 || !strings.Contains(requests[1], "first end") || strings.Contains(requests[1], "tool_choice") {
		t.Fatal("large result was lost or compacted before the token threshold")
	}
	if len(requests[2]) <= 2<<20 || !strings.Contains(requests[2], "second end") ||
		m.Triage.Compactions != 0 || m.Limits["request_bytes"] != 16<<20 {
		t.Fatal("a fixed byte limit truncated a result with room to spare")
	}
}

func TestTriageRunShare(t *testing.T) {
	const read = `{"command":"od -An -v -tx1 -w1 /project/evidence/S1"`
	x := newTriageTrial(t, "@"+read+`}`, "@more|"+read+`,"start":3}`,
		"@small|"+read+`,"start":3}`, "@tail|"+read+`,"match":"tail"}`, "Done.")
	x.cfg.Model.ContextTokens = 1_000_000
	x.cfg.Limits.HandoffPercent = 40
	x.usage = map[int][2]int{0: {19_500, 500}, 1: {119_500, 500}, 2: {359_500, 500}, 3: {399_244, 500}}
	// A line count cannot bound the display of escaped binary data.
	raw := "header\n" + strings.Repeat("^@", 150_000) + "\n" + strings.Repeat("!", 70_000) + "\ntail"
	x.recordOutputs(raw)
	x.cut("tool run", 0)
	x.cut("tool run", 0)
	m := x.draft(5, 1)
	results := x.state().Receipts
	if results[0].Budget.Tokens != 100_000 || results[1].Budget.Tokens != 100_000 {
		t.Fatal("run display should get a tenth of the full window while it fits")
	}
	// With 40,000 tokens left, the receipt and closing instructions also need space.
	if got := results[2].Budget.Tokens; got < 39_000 || got >= 40_000 || results[3].Budget.Tokens != 256 {
		t.Fatalf("unexpected budgets near handoff: %d and %d", got, results[3].Budget.Tokens)
	}
	q := x.requests()
	if m.Triage.Compactions != 0 || !strings.Contains(q[1], "start=2") || !strings.Contains(q[2], "3: !!!") ||
		!strings.Contains(q[3], "3: [line clipped") || !strings.Contains(q[4], "4: tail") || strings.Contains(q[4], "^@") {
		t.Fatal("lost pagination or replayed an oversized line")
	}
	if !strings.HasPrefix(readProject(t, x.dir, "case/exports/turn-001.out"), raw) {
		t.Fatal("truncated the saved export")
	}
}

func TestTriageRunShareScope(t *testing.T) {
	record := strings.Repeat("!", 8_000)
	answer := strings.Repeat("?", 8_000)
	review := strings.Repeat("+", 8_000)
	x := newTriageTrial(t, "Survey done.", `@ask:assign|{"question":"Read one record."}`,
		"@"+readByte(0), answer, `@check:review|{"question":"Check it."}`,
		`@lookup:read_record|{"file":"turn-001"}`, review, "Done.")
	x.opts.Brief = ""
	x.recordOutputs(record)
	x.draft(8, 1)
	q := x.requests()
	if strings.Contains(q[3], record) || !strings.Contains(q[3], "line clipped") ||
		!strings.Contains(q[4], answer) || !strings.Contains(q[6], record) || !strings.Contains(q[7], review) {
		t.Fatal("only the worker's run display should be limited")
	}
}

func TestTriageResultRoom(t *testing.T) {
	record := strings.Repeat(strings.Repeat("X", 120)+"\n", 50) + "last record"
	for _, window := range []int{8192, 65_536} {
		x := newTriageTrial(t, "@"+readByte(0), "Read the selected output.")
		x.recordOutputs(record)
		x.cfg.Model.ContextTokens = window
		x.cut("tool run", 0)
		x.draft(2, 1)
		answer := x.requests()[1]
		limited := window == 8192
		if strings.Contains(answer, "preview truncated") != limited || strings.Contains(answer, "51: last record") == limited ||
			strings.Contains(answer, "tool_choice") || estimateTokens(answer) >= window || len(answer) > maxRequestBytes {
			t.Fatalf("unexpected result size for window %d: %d tokens", window, estimateTokens(answer))
		}
		if got := readProject(t, x.dir, "case/exports/turn-001.out"); !strings.Contains(got, "last record") {
			t.Fatal("lost the undisplayed part of the export")
		}
	}
}

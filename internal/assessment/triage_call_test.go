package assessment

import (
	"encoding/json/v2"
	"os"
	"strings"
	"testing"
)

func TestTriageRunSize(t *testing.T) {
	check := func(body string, want string) {
		t.Helper()
		_, err := parseRun(entry{Role: "call", Name: "run", Content: body})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("%d bytes, want %q, got %v", len(body), want, err)
		}
	}
	const small = `{"command":"true"}`
	body := small + strings.Repeat(" ", 1<<20-len(small))
	check(body, "")
	check(body+" ", "1 MiB")
	if 32*os.Getpagesize() >= maxTriageCommand {
		return // The JSON limit already covers every possible argument.
	}
	arg := strings.Repeat("x", 32*os.Getpagesize()-1)
	check(strings.Replace(small, "true", arg, 1), "")
	check(strings.Replace(small, "true", arg+"x", 1), "command exceeds")
}

func TestSandboxLargeDraftRetry(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	if 32*os.Getpagesize() >= maxTriageCommand {
		t.Skip("the per-argument limit exceeds the single-event test fixture")
	}
	const start = `{"command":"printf %s `
	tooBig := start + strings.Repeat("x", 32*os.Getpagesize()) + ` > draft.md"}`
	draft := strings.Repeat("observation", 3200)
	valid := start + draft + ` >> draft.md"}`
	x := newTriageTrial(t, "@big|"+tooBig, "@write|"+valid,
		`@ask:review|{"question":"Check the draft.","file":"draft.md"}`, "Reviewed.",
		`@file:submit_report|{"file":"draft.md"}`)
	x.cfg.Model.ContextTokens = 1 << 20
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	x.interrupt = "call_rejected run"
	if _, err := run(); err == nil || x.interrupt != "" || x.state().Triage.Executions != 0 {
		t.Fatalf("expected a recoverable rejection without execution: %v", err)
	}
	m, err := run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Executions != 1 || m.Reviews != 1 || !strings.Contains(x.requests()[1], "split") {
		t.Fatalf("expected a successful retry after restart: %v", err)
	}
	if !strings.Contains(x.requests()[3], draft) || strings.Contains(x.requests()[3], "submit_report") ||
		readProject(t, x.dir, "case/triage.md") != "# Automated draft for examiner review\n\n"+draft+"\n" {
		t.Fatal("review or file submission lost the draft or exposed investigator tools to the critic")
	}
}

func TestTriageCallRecovery(t *testing.T) {
	for _, tc := range []struct{ name, args string }{
		{"bash", `{"args":"[\"-c\",\"pwd\"]"}`},
		{"run", `{"command":["od"]}`},
		{"run", `{"command":"od","start":0}`},
		{"run", `{"command":"od","timeout":0}`},
		{"run", `{"command":"od","timeout":null}`},
		{"run", `{"command":"od","timeout":14401}`},
		{"run", `{"command":"od","timeout":0.5}`},
		{"run", `{"command":"od","timeout":"15m"}`},
		{"od", readByte(1)},
	} {
		name, args := tc.name, tc.args
		t.Run(name, func(t *testing.T) {
			x := newTriageTrial(t, "@bad:"+name+"|"+args, "@fixed|"+readByte(0), "Read the first byte.")
			x.cut("call_rejected "+name, 0)
			if s := x.state(); s.Turn != 1 || s.Reserved || len(s.Intent) != 0 || len(s.Receipts) != 0 || len(x.executed) != 0 {
				t.Fatal("rejected call created work or left a pending reservation")
			}
			m := x.draft(3, 1)
			s := x.state()
			if m.Triage.Requests != 3 || m.Triage.Calls != 1 || m.Triage.Executions != 1 || m.Triage.Compactions != 0 ||
				len(s.Receipts) != 1 || s.Receipts[0].CallID != "fixed" || s.Receipts[0].Turn != 2 || s.Receipts[0].Export.ID != "turn-001" {
				t.Fatalf("rejected call changed the accounting: %+v", m.Triage)
			}
			req := x.requests()
			var retry struct {
				Messages []struct {
					Role    string `json:"role"`
					ID      string `json:"tool_call_id"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			quoted, _ := json.Marshal(args)
			if json.Unmarshal([]byte(req[1]), &retry) != nil || len(retry.Messages) != 3 || strings.Contains(req[1], "tool_choice") ||
				!strings.Contains(req[1], `"arguments":`+string(quoted)) || !strings.Contains(req[1], `"name":"`+name+`"`) {
				t.Fatal("expected the original call and a retry in the existing session")
			}
			result := retry.Messages[2]
			if result.Role != "tool" || result.ID != "bad" || !strings.Contains(result.Content, "not executed") ||
				!strings.Contains(result.Content, "run") || !strings.Contains(result.Content, `{"command":"pwd"}`) || !strings.Contains(result.Content, "match") || !strings.Contains(result.Content, "start") {
				t.Fatalf("missing actionable tool error: %+v", result)
			}
			chat := readProject(t, x.dir, ".khadga/chat.jsonl")
			if strings.Count(chat, `"role":"call_rejected"`) != 1 || strings.Contains(req[2], `"tool_choice":"none"`) {
				t.Fatal("replayed the rejection or extended the session")
			}
		})
	}
}

func TestSandboxTriageTimeout(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	x := newTriageTrial(t, `@slow|{"command":"sleep 30","timeout":1}`, "@retry|"+readByte(0), "Done.")
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	x.interrupt = "tool run"
	if _, err := run(); err == nil || x.interrupt != "" {
		t.Fatalf("expected interruption after timeout: %v", err)
	}
	m, err := run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Executions != 2 {
		t.Fatalf("retry after timeout: %s, %v", m.Outcome, err)
	}
	if !strings.Contains(x.requests()[1], "timed out after 1s") || !strings.Contains(x.requests()[2], "success partial=false") {
		t.Fatal("wanted a timeout followed by a successful command")
	}
}

func TestTriageRejectedCallID(t *testing.T) {
	x := newTriageTrial(t, "@bad|{}", "@bad|"+readByte(0))

	if _, err := x.run(); err == nil || !strings.Contains(err.Error(), "duplicate triage call ID") || len(x.executed) != 0 {
		t.Fatalf("accepted reused call ID after rejection: %v", err)
	}
	x.opts.Brief = "missing.md"
	x.reject("stopped", "cannot resume", "duplicate triage call ID", "new project")
}

func TestTriageRejectedCallAtBoundary(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		x := newTriageTrial(t, "@first|"+readByte(0), `@bad|{"command":["rejected-sentinel"]}`, "Correct the arguments.", "One read.")
		x.closeAfter(2)
		if overflow {
			x.usage = nil
			x.reasoning = map[int]string{1: strings.Repeat("!", x.cfg.Model.ContextTokens)}
		}
		x.draft(4, 1)
		decision := x.requests()[2]
		if !strings.Contains(decision, "1:  41") || !strings.Contains(decision, "not executed") || len(x.state().Receipts) != 1 {
			t.Fatal("rejected call changed the evidence in the closing request")
		}
		if overflow {
			if strings.Contains(decision, `"tools":`) || strings.Contains(decision, "reasoning_content") || strings.Contains(decision, "rejected-sentinel") {
				t.Fatal("fresh decision included tools, reasoning or the rejected call")
			}
		} else if !strings.Contains(decision, `"tool_choice":"none"`) {
			t.Fatal("rejection on final tool turn did not lead to a tool-free decision")
		}
	}
}

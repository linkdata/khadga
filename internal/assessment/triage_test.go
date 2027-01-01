package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/linkdata/khadga/internal/settings"
)

func TestSandboxBlindTriage(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	const draft = "Offsets 0 and 1 contain 41 and 42. Offset 2 remains unchecked."
	const ready = "Prepared the inventory for examination."
	for _, mode := range []string{"success", "interrupted", "changed", "invalid", "no calls"} {
		t.Run(mode, func(t *testing.T) {
			dir := projectWith(t, map[string]string{"evidence/examiner-only.img": "ABC", "brief.md": "do not send hints"})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Effort   string `json:"reasoning_effort"`
					Choice   string `json:"tool_choice"`
					Messages []struct {
						Role, Content string `json:",case:ignore"`
						Reasoning     string `json:"reasoning_content"`
					} `json:"messages"`
					Tools []struct {
						Function struct {
							Name       string `json:"name"`
							Parameters struct {
								Properties map[string]any `json:"properties"`
								Required   []string       `json:"required"`
							} `json:"parameters"`
							Description string `json:"description"`
						} `json:"function"`
					} `json:"tools"`
				}
				if err := json.UnmarshalRead(r.Body, &body); err != nil || len(body.Tools) < 2 || body.Tools[1].Function.Name != "review" || len(body.Messages) == 0 {
					t.Errorf("request: %v", err)
					return
				}
				if got := body.Tools[0].Function.Name; got != "run" {
					t.Errorf("unexpected model function %q in blind triage", got)
				}
				run := body.Tools[0].Function
				props := run.Parameters.Properties
				if !strings.Contains(run.Description, "bash -o pipefail -c") || !slices.Equal(run.Parameters.Required, []string{"command"}) ||
					len(props) != 4 || props["command"] == nil || props["timeout"] == nil || props["start"] == nil || props["match"] == nil {
					t.Error("expected a Bash command and optional timeout, start and match")
				}
				if body.Effort != "max" {
					t.Errorf("reasoning effort = %q, want max", body.Effort)
				}
				want := "Read-only evidence: /project/evidence/S1\nDetected tools (other installed commands may work): bash, "
				n := requests.Add(1) - 1 // The first request maps targets.
				if mode == "interrupted" && n == 3 {
					n = 2 // Resume with the same durable command and tool result.
				}
				prompt := body.Messages[0].Content
				if !strings.Contains(prompt, ", od, ") || body.Messages[0].Role != "user" || !strings.HasPrefix(prompt, want) || !strings.Contains(prompt, "/work/progress.md") {
					t.Errorf("unexpected model input %+v", body.Messages)
				}
				if n == 0 {
					if len(body.Tools) != 2 || len(body.Messages) != 1 || !strings.Contains(prompt, "Map the targets") {
						t.Error("expected an inventory assignment without report submission")
					}
				} else if len(body.Tools) != 5 || body.Tools[4].Function.Name != "virustotal" || body.Tools[2].Function.Name != "assign" || body.Tools[3].Function.Name != "submit_report" ||
					strings.Contains(prompt, ready) || !strings.Contains(prompt, "/skills/dfir-investigation/steps/coordinate.md") {
					t.Error("expected a fresh investigation after mapping")
				}
				offset, line, reasoning := 0, "1:  41", "session-one-only"
				if n > 2 {
					if strings.Contains(prompt, reasoning) || strings.Contains(prompt, "same-call-id") {
						t.Errorf("bad fresh context: %q", prompt)
					}
					for _, part := range []string{"turn-001", line, "-tx1", summaryABC} {
						if !strings.Contains(prompt, part) {
							t.Errorf("handoff lacks %q: %q", part, prompt)
						}
					}
					offset, line, reasoning = 1, "1:  42", ""
				}
				w.Header().Set("Content-Type", "text/event-stream")
				answer := "No evidence inspected."
				switch n {
				case 0:
					answer = ready
				case 1, 3:
					if len(body.Messages) != 1 || body.Choice != "" {
						t.Error("expected a fresh session with tool access")
					}
					if mode != "no calls" {
						args := readByte(offset)
						if mode == "invalid" {
							args = `{"command":""}`
						}
						fmt.Fprintf(w, `data: {"id":"a","choices":[{"index":0,"delta":{"reasoning_content":%q,"tool_calls":[{"index":0,"type":"function","id":"same-call-id","function":{"name":"run","arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\n", reasoning, args)
						if mode == "success" && n == 1 {
							fmt.Fprint(w, `data: {"id":"a","choices":[],"usage":{"prompt_tokens":32767,"completion_tokens":10}}`+"\n\n")
						}
						fmt.Fprint(w, "data: [DONE]\n\n")
						return
					}
				case 2, 4:
					m := body.Messages
					if mode == "interrupted" {
						if body.Choice != "" || len(m) != 3 || m[1].Reasoning != reasoning ||
							m[2].Role != "tool" || !strings.Contains(m[2].Content, line) {
							t.Errorf("unexpected interrupted input: %+v", m)
						}
						if requests.Load() == 3 {
							cancel()
							return
						}
						answer = "Offset 0 contains 41."
						break
					}
					if mode == "invalid" {
						line = "not executed"
					}
					if len(m) < 3 || m[1].Reasoning != reasoning || m[2].Role != "tool" || !strings.Contains(m[2].Content, line) {
						t.Error("missing tool result")
					}
					if mode == "success" && n == 2 {
						if body.Choice != "none" || len(m) != 4 || !strings.Contains(m[3].Content, "Summarize") {
							t.Error("missing summary instruction")
						}
						answer = summaryABC
					} else if n == 4 {
						answer = draftABC
					}
					if mode == "changed" {
						if err := os.WriteFile(filepath.Join(dir, "evidence/examiner-only.img"), []byte("DEF"), 0600); err != nil {
							t.Error(err)
						}
					}
				default:
					t.Errorf("unexpected request %d", n)
					return
				}
				fmt.Fprintf(w, `data: {"id":"b","choices":[{"index":0,"delta":{"content":%q},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n", answer)
			}))
			defer server.Close()
			addr := netip.MustParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
			cfg := settings.Defaults()
			cfg.Model = settings.Model{ContextTokens: cfg.Model.ContextTokens, ReviewerContextTokens: cfg.Model.ReviewerContextTokens, ID: "test", Scheme: "http", Auth: "none", Host: addr.Addr().String(), Port: int(addr.Port()), InnerPort: 12345}
			cfg.Model.ReasoningEffort = "max"
			var live bytes.Buffer
			opt := Options{Triage: true, Gateway: true, Chat: true, Monitor: &live}
			got, err := sandboxTriageFixture(ctx, dir, cfg, opt)
			if mode == "interrupted" {
				if err == nil || got.Outcome != "INCOMPLETE" || requests.Load() != 3 {
					t.Fatalf("interruption: %s %v", got.Outcome, err)
				}
				got, err = sandboxTriageFixture(t.Context(), dir, cfg, opt)
			}
			_, statErr := os.Stat(filepath.Join(dir, "case/triage.md"))
			if mode == "success" || mode == "interrupted" {
				wantRequests, wantExports := int32(5), 2
				if mode == "interrupted" {
					wantRequests, wantExports = 4, 1
				}
				if err != nil || got.Outcome != "TRIAGE_DRAFT" || statErr != nil || requests.Load() != wantRequests {
					t.Fatalf("triage %s: %v, %v, %s", got.Outcome, err, statErr, live.String())
				}
				chat := readProject(t, dir, ".khadga/chat.jsonl")
				exports, err := os.ReadDir(filepath.Join(dir, "case/exports"))
				if err != nil || len(exports) != wantExports || strings.Count(chat, `"role":"tool"`) != wantExports {
					t.Fatalf("want %d exports and tool receipts, got %v, %v", wantExports, exports, err)
				}
				if strings.Contains(chat, "examiner-only") || strings.Contains(chat, "do not send hints") ||
					strings.Count(chat, "session-one-only") != 1 || !strings.Contains(live.String(), "1:  41") ||
					strings.TrimSpace(readProject(t, dir, "case/exports/turn-001.out")) != "41" ||
					readProject(t, dir, "evidence/examiner-only.img") != "ABC" {
					t.Fatal("unexpected monitor, transcript or export")
				}
				if mode == "success" && (!strings.Contains(live.String(), "session 3") ||
					!strings.Contains(readProject(t, dir, "case/triage.md"), draft) ||
					strings.TrimSpace(readProject(t, dir, "case/exports/turn-002.out")) != "42") {
					t.Fatal("missing resumed investigation, draft or export")
				}
				if again, err := sandboxTriageFixture(t.Context(), dir, cfg, opt); err != nil || again.Outcome != "TRIAGE_DRAFT" || requests.Load() != wantRequests || chat != readProject(t, dir, ".khadga/chat.jsonl") {
					t.Fatal("overwrote completed triage")
				}
			} else if mode == "no calls" || mode == "invalid" {
				if err != nil || got.Outcome != "TRIAGE_DRAFT" || got.Triage.Executions != 0 {
					t.Fatalf("unreviewed draft: %v", err)
				}
			} else if err == nil || got.Outcome != "INCOMPLETE" || !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("unexpected result %+v %v", got, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, marker)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("triage issued a report")
			}
		})
	}
}

func TestSandboxAnalystRequestsReview(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	x := newTriageTrial(t, "@first|"+readByte(0),
		`@a:review|{"question":"Are all bytes 41?"}`,
		"Check offset 1.\nREVISE", "@next|"+readByte(1),
		`@b:review|{"question":"Do the first two bytes differ?"}`,
		`@read:read_record|{"file":"turn-002.out"}`, "The bytes differ.",
		"The first two bytes differ.")
	for range 2 {
		m, err := sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts)
		if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Executions != 2 || len(x.requests()) != 8 {
			t.Fatalf("outcome %s: %v, metrics %+v", m.Outcome, err, m.Triage)
		}
	}
	if strings.TrimSpace(readProject(t, x.dir, "case/exports/turn-002.out")) != "42" || !strings.Contains(x.requests()[6], "1:  42") {
		t.Fatal("isolated read missing from verification")
	}
}

package assessment

import (
	"bytes"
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
	for _, mode := range []string{"success", "changed", "unavailable", "no calls"} {
		t.Run(mode, func(t *testing.T) {
			dir := projectWith(t, map[string]string{"evidence/examiner-only.img": "ABC", "brief.md": "do not send hints"})
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Choice   string `json:"tool_choice"`
					Messages []struct {
						Role, Content string `json:",case:ignore"`
					} `json:"messages"`
					Tools []struct {
						Function struct {
							Parameters struct {
								Properties struct {
									Program struct {
										Enum []string `json:"enum"`
									} `json:"program"`
								} `json:"properties"`
							} `json:"parameters"`
						} `json:"function"`
					} `json:"tools"`
				}
				if err := json.UnmarshalRead(r.Body, &body); err != nil || len(body.Tools) != 1 || len(body.Messages) == 0 {
					t.Errorf("request: %v", err)
					return
				}
				programs := body.Tools[0].Function.Parameters.Properties.Program.Enum
				want := "Disk image: /project/evidence/image.raw\nAvailable tools: " + strings.Join(programs, ", ")
				if !slices.Contains(programs, "od") || body.Messages[0].Content != want || body.Messages[0].Role != "user" {
					t.Errorf("unexpected model input %+v", body)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if requests.Add(1) == 1 {
					if len(body.Messages) != 1 {
						t.Error("extra messages")
					}
					if mode != "no calls" {
						program := "od"
						if mode == "unavailable" {
							program = "unknown"
						}
						args := fmt.Sprintf(`{"program":%q,"args":["-An","-tx1","/project/evidence/image.raw"],"match":"41"}`, program)
						fmt.Fprintf(w, `data: {"id":"a","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"type":"function","id":"r","function":{"name":"run","arguments":%q}}]},"finish_reason":"tool_calls"}]}`+"\n\ndata: [DONE]\n\n", args)
						return
					}
				} else {
					if body.Choice != "none" || len(body.Messages) != 3 || body.Messages[2].Role != "tool" || !strings.Contains(body.Messages[2].Content, "41 42 43") {
						t.Errorf("missing result: %+v", body.Messages)
					}
					if mode == "changed" {
						if err := os.WriteFile(filepath.Join(dir, "evidence/examiner-only.img"), []byte("DEF"), 0600); err != nil {
							t.Error(err)
						}
					}
				}
				fmt.Fprint(w, `data: {"id":"b","choices":[{"index":0,"delta":{"content":"ABC"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
			}))
			defer server.Close()
			addr := netip.MustParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
			cfg := settings.Defaults()
			cfg.Limits.Turns = 2
			cfg.Model = settings.Model{ID: "test", Scheme: "http", Auth: "none", Host: addr.Addr().String(), Port: int(addr.Port()), InnerPort: 12345}
			var live bytes.Buffer
			opt := Options{Triage: true, Gateway: true, Chat: true, Monitor: &live}
			got, err := RunProject(t.Context(), dir, cfg, opt)
			_, statErr := os.Stat(filepath.Join(dir, "case/triage.md"))
			if mode == "success" {
				if err != nil || got.Outcome != "TRIAGE_DRAFT" || statErr != nil || requests.Load() != 2 {
					t.Fatalf("triage %s: %v, %v, %s", got.Outcome, err, statErr, live.String())
				}
				chat := readProject(t, dir, ".khadga/chat.jsonl")
				if strings.Contains(chat, "examiner-only") || strings.Contains(chat, "do not send hints") || !strings.Contains(chat, "41 42 43") || !strings.Contains(live.String(), "41 42 43") || strings.TrimSpace(readProject(t, dir, "case/exports/turn-001.out")) != "41 42 43" {
					t.Fatal("unexpected monitor, transcript or export")
				}
				if _, err := RunProject(t.Context(), dir, cfg, opt); err == nil || requests.Load() != 2 || chat != readProject(t, dir, ".khadga/chat.jsonl") {
					t.Fatal("overwrote completed triage")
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

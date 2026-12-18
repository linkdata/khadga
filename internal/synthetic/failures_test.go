package synthetic

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestFailedTurns(t *testing.T) {
	for _, failure := range []string{
		"truncated event", "duplicate call ID", "malformed arguments",
		"oversized event", "oversized stream", "stalled stream",
	} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				root := scratch(t)
				project := filepath.Join(root, "project")
				var requests atomic.Int32
				model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					n := requests.Add(1)
					var req struct {
						Input []struct {
							Role    string `json:"role"`
							Content string `json:"content"`
						} `json:"input"`
					}
					if err := json.UnmarshalRead(r.Body, &req); err != nil || len(req.Input) != 1 ||
						req.Input[0].Role != "user" || !strings.Contains(req.Input[0].Content, outputPath) ||
						(n == 2 && req.Input[0].Content == prompt) {
						t.Errorf("request %d must be a fresh attempt with its own instructions: %+v, %v", n, req, err)
					}
					missing(t, project, outputPath)
					w.Header().Set("Content-Type", "text/event-stream")
					sendFailedTurn(t, w, r, failure)
				}))
				start := time.Now()
				got, err := runItem(t.Context(), root, model)
				if err != nil || !got.Blocked || got.Attempts != 2 || requests.Load() != 2 || len(got.Calls) != 0 ||
					!strings.HasPrefix(got.Progress, "- [!] S.1 BLOCKED: ") {
					t.Fatalf("got %+v, %v (%d requests)", got, err, requests.Load())
				}
				if elapsed := time.Since(start); failure == "stalled stream" && elapsed != 20*time.Minute {
					t.Fatalf("attempts took %v, want two 10-minute timeouts", elapsed)
				}
				missing(t, project, outputPath)
				missing(t, project, "04_case/REPORT_DONE")
				contents(t, project, progressPath, got.Progress+"\n")
			})
		})
	}
}

func sendFailedTurn(t *testing.T, w http.ResponseWriter, r *http.Request, failure string) {
	// Even a fully streamed first call must stay provisional if
	// the rest of the response fails validation.
	call := streamWrite(w)
	items := reasoning + "," + call
	switch failure {
	case "truncated event":
		io.WriteString(w, `data: {"type":"response.completed",`)
	case "duplicate call ID":
		complete(w, items+","+strings.Replace(call, "fc_1", "fc_2", 1))
	case "malformed arguments":
		complete(w, items+`,{"id":"fc_2","type":"function_call","status":"completed","name":"write","call_id":"call_2","arguments":"{"}`)
	case "oversized event":
		complete(w, items+strings.Repeat(" ", 1<<20))
	case "oversized stream":
		comment := ":" + strings.Repeat("x", (1<<20)-3) + "\n\n"
		for range 16 {
			if _, err := io.WriteString(w, comment); err != nil {
				return
			}
		}
		complete(w, items)
	case "stalled stream":
		select {
		case <-r.Context().Done():
		case <-time.After(11 * time.Minute):
			t.Error("client did not cancel the stalled request")
		}
	default:
		t.Errorf("unknown failure %q", failure)
	}
}

func TestLongPrefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := scratch(t)
		const prefill = 55 * time.Minute
		var requests atomic.Int32
		model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, ": prefill\n\n")
				http.NewResponseController(w).Flush()
				<-time.After(prefill)
				complete(w, reasoning+","+streamWrite(w))
				return
			}
			stub{}.ServeHTTP(w, r)
		}))
		start := time.Now()
		got, err := runItem(t.Context(), root, model)
		if err != nil || got.Blocked || got.Attempts != 1 || requests.Load() != 2 ||
			len(got.Calls) != 1 || time.Since(start) != prefill {
			t.Fatalf("got %+v, %v (%d requests in %v)", got, err, requests.Load(), time.Since(start))
		}
		contents(t, filepath.Join(root, "project"), outputPath, expected)
	})
}

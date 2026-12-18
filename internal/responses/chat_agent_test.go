package responses_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/responses"
)

func TestChatFailureAfterRead(t *testing.T) {
	const (
		done  = "data: [DONE]\n\n"
		read  = `data: {"id":"a","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"type":"function","id":"r","function":{"name":"read","arguments":"{\"path\":\"src\",\"offset\":0}"}}]},"finish_reason":"tool_calls"}]}` + "\n\n" + done
		write = `data: {"id":"b","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"type":"function","id":"w","function":{"name":"write","arguments":"{\"path\":\"out\",\"content\":\"x\"}"}}]},"finish_reason":"tool_calls"}]}` + "\n\n"
	)
	for _, tc := range []struct {
		name, second, want string
	}{
		{"duplicate ID", strings.Replace(write, `"id":"w"`, `"id":"r"`, 1) + done, "duplicate call ID"},
		{"disconnect", write, "EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				if requests.Add(1) == 1 {
					io.WriteString(w, read)
				} else {
					io.WriteString(w, tc.second)
				}
			}))
			model := responses.Chat{Client: responses.New(server.URL, "stub", server.Client().Transport)}
			calls := 0
			tools := agent.Tools{Output: "out", Source: "src", Calls: 3}
			err := agent.AttemptWithLimits(t.Context(), model, "Read and write.", tools, 4, func(call agent.Call) (string, error) {
				calls++
				if call.Name != "read" || call.ID != "r" {
					t.Fatalf("unexpected call: %+v", call)
				}
				return "x", nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || requests.Load() != 2 || calls != 1 {
				t.Fatalf("got %d requests, %d calls and %v", requests.Load(), calls, err)
			}
		})
	}
}

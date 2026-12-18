package synthetic

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

func TestWorkerLimitEvents(t *testing.T) {
	var s session
	for _, cause := range []error{
		responses.ErrFirstOutput, responses.ErrInactivity, responses.ErrUnavailable, responses.ErrConnectionTimeout,
		responses.ErrEventLimit, responses.ErrStreamLimit, responses.ErrContextLimit,
		agent.ErrTurnLimit, agent.ErrCallLimit, agent.ErrNoProgress,
	} {
		var wire strings.Builder
		status := classifyAttempt(fmt.Errorf("untrusted detail: %w", cause)).code
		if err := send(&wire, event{Type: status}); err != nil {
			t.Fatal(err)
		}
		got, err := s.events(sandbox.Synthetic, strings.NewReader(wire.String()), io.Discard)
		if err != nil || failureCause(got.Type) != cause {
			t.Errorf("lost %v over the worker pipe: %+v, %v", cause, got, err)
		}
	}
	if classifyAttempt(errors.New(agent.ErrCallLimit.Error())).code != "invalid" {
		t.Fatal("classified an untrusted message by its text")
	}
	for _, line := range []string{`{"type":"unknown_limit"}`, `{"type":"call_limit","id":"extra"}`} {
		if _, err := s.events(sandbox.Synthetic, strings.NewReader(line+"\n"), io.Discard); err == nil {
			t.Errorf("accepted forged limit event %s", line)
		}
	}
}

func TestCallBudgetReason(t *testing.T)        { checkCallBudget(t, false) }
func TestSandboxCallBudgetReason(t *testing.T) { checkCallBudget(t, true) }

func syntheticWriteCall(i int) string {
	args := fmt.Sprintf(`{"path":%q,"content":%q}`, outputPath, expected)
	return fmt.Sprintf(`{"type":"function_call","id":"fc_%d","call_id":"c_%d","name":"write","arguments":%q}`, i, i, args)
}

func checkCallBudget(t *testing.T, isolatedWorker bool) {
	t.Helper()
	root := scratch(t)
	project := filepath.Join(root, "project")
	reason := agent.ErrCallLimit.Error()
	// All calls are valid individually. The 65th must prevent even the
	// first write intent, leaving the item eligible for one fresh retry.
	calls := make([]string, 65)
	for i := range calls {
		calls[i] = syntheticWriteCall(i)
	}
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		var req struct {
			Input []struct {
				Content string `json:"content"`
			} `json:"input"`
		}
		if err := json.UnmarshalRead(r.Body, &req); err != nil || len(req.Input) != 1 ||
			strings.Contains(req.Input[0].Content, reason) != (n == 2) {
			t.Errorf("unexpected prompt on request %d: %+v, %v", n, req, err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		complete(w, strings.Join(calls, ","))
	})
	var got Result
	var err error
	if isolatedWorker {
		ctx := liveContext(t)
		s, openErr := openSession(root, Options{})
		if openErr != nil {
			t.Fatal(openErr)
		}
		defer s.close()
		got, err = s.execute(ctx, scriptedWorker{&isolated{s, project}, handler})
	} else {
		got, err = runItem(t.Context(), root, testModel(t, handler))
	}
	r := saved(t, root)
	if err != nil || !got.Blocked || requests.Load() != 2 || r.Attempts != 2 || r.Status != blocked ||
		len(r.Calls) != 0 || r.Reason != reason || got.Progress != "- [!] S.1 BLOCKED: "+reason {
		t.Fatalf("%d requests, result %+v, record %+v, error %v", requests.Load(), got, r, err)
	}
	contents(t, project, progressPath, got.Progress+"\n")
	missing(t, project, outputPath)
}

func TestContextLimitAfterWrite(t *testing.T) {
	root := scratch(t)
	var requests atomic.Int32
	model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		// The turn is valid, but replaying it would exceed the next
		// request's context budget after the export has been written.
		large := strings.Replace(reasoning, "opaque", strings.Repeat("x", limits.ContextCapacity), 1)
		complete(w, large+","+syntheticWriteCall(1))
	}))
	got, err := runItem(t.Context(), root, model)
	r := saved(t, root)
	if !errors.Is(err, responses.ErrContextLimit) || requests.Load() != 1 || got.Attempts != 1 ||
		r.Status != paused || r.Accepted != "" || !strings.Contains(r.Reason, responses.ErrContextLimit.Error()) ||
		len(r.Calls) != 1 || r.Calls[0].Outcome != "written" {
		t.Fatalf("%d requests, record %+v, error %v", requests.Load(), r, err)
	}
	contents(t, filepath.Join(root, "project"), outputPath, expected)
}

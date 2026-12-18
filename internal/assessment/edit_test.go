package assessment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

func TestEditReport(t *testing.T) {
	const draft = "Web port: 8081\r\nClient port: 4444\r\n"
	for _, c := range []agent.Call{
		{Old: "port", New: "service"},
		{Old: "Web port: 8081", New: "Web port: 8082"},
		{Old: draft, New: "Web port: 8080\nClient port: 4444\n"},
	} {
		if got, err := editReport(draft, c); got != "" || err == nil || !strings.Contains(err.Error(), "read the file again") {
			t.Errorf("expected a fresh read for %+v, got %q, %v", c, got, err)
		}
	}
	got, err := editReport(draft, agent.Call{Old: "8081", New: "8080"})
	if err != nil || got != "Web port: 8080\r\nClient port: 4444\r\n" {
		t.Fatalf("changed surrounding bytes: %q, %v", got, err)
	}
}

func TestSandboxEditRetry(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	cfg := settings.Defaults()
	cfg.Limits.Turns = 5
	root := privateRoot(t)
	guest := testGuest(t, "ISFTEST-READY\n", strings.Join(markers[:], "\x00"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := Run(ctx, root, guest, cfg, Options{Monitor: cancelAt{`| session 5 | fix | turn 1] "tool"`, cancel}})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	first := checkpointFile(t, root, nil)
	draft := first.Sessions[2].Content
	replies := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var request struct {
			Input []struct {
				Output string `json:"output"`
			} `json:"input"`
		}
		if err := json.UnmarshalRead(req.Body, &request); err != nil {
			t.Error(err)
			return
		}
		n := len(request.Input)
		var item string
		name, args := "edit", map[string]any{"path": reportPath}
		switch {
		case n == 3 && request.Input[2].Output == draft:
			args["old"], args["new"] = "Web port: 9999", "Web port: 8080"
		case n == 5 && strings.Contains(request.Input[4].Output, "no exact match") && strings.Contains(request.Input[4].Output, "read the file again"):
			name, args["offset"] = "read", 0
		case n == 7 && request.Input[6].Output == draft:
			args["old"], args["new"] = "Web port: 8081", "Web port: 8080"
		case n == 9 && request.Input[8].Output == "edited":
			item = `{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}`
		default:
			t.Errorf("unexpected edit history: %+v", request.Input)
			return
		}
		if item == "" {
			raw, _ := json.Marshal(args)
			item = fmt.Sprintf(`{"type":"function_call","status":"completed","id":"fc_%d","name":%q,"call_id":"call_%d","arguments":%q}`, n, name, n, raw)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, `data: {"type":"response.output_item.done","output_index":0,"item":%s}`+"\n\n", item)
		fmt.Fprintf(w, `data: {"type":"response.completed","response":{"status":"completed","output":[%s]}}`+"\n\n", item)
	})
	fix := func(ctx context.Context, monitor io.Writer) error {
		r := checkpointFile(t, root, nil)
		s := probeWithModel(t, root, r, replies, monitor)
		if err := s.reconcile(); err != nil {
			return err
		}
		s.next = 4
		_, err := s.submit(ctx, cfg.Limits.Item, sandbox.Fix, "fix", r.Sessions[3].Content)
		return err
	}
	ctx, pause := context.WithCancel(t.Context())
	defer pause()
	if err := fix(ctx, cancelAt{`"tool_error"`, pause}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	failed := checkpointFile(t, root, nil)
	if calls := failed.Phases[5].Calls; len(calls) != 2 || !calls[1].Failed || readProject(t, project, reportPath) != draft {
		t.Fatal("expected a rejected edit and unchanged report")
	}
	// A second edit without rereading must fail even with a fresh call ID.
	x := failed.Replay[1]
	if _, _, err := x.proposal(5, sandbox.Fix, map[string]bool{"a": true, "b": true}); !errors.Is(err, errToolOrder) {
		t.Fatalf("expected a mandatory reread, got %v", err)
	}
	if err := fix(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	got, err := Run(t.Context(), root, "", cfg, Options{Resume: true})
	if err != nil || got.Outcome != "COMPLETE" || got.Reviews != 2 {
		t.Fatalf("resume: %v, %s", err, got.Outcome)
	}
	completed := checkpointFile(t, root, nil)
	done := completed.Sessions[4]
	if done.Requests != 5 || !done.Deadline.Equal(first.Sessions[4].Deadline) || readProject(t, project, reportPath) != strings.Replace(draft, "8081", "8080", 1) {
		t.Fatal("retry reset the budget or changed unexpected bytes")
	}
	last := &completed.Phases[5].Calls[3]
	last.ID, last.Failed, last.Bytes = "rejected", true, 0
	if completed.valid() {
		t.Fatal("accepted a completed fix without a matching edit receipt")
	}
}

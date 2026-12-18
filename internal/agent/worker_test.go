package agent

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linkdata/khadga/internal/responses"
)

type scripted func() []jsontext.Value

func (next scripted) Turn(context.Context, []jsontext.Value, []jsontext.Value) ([]jsontext.Value, error) {
	return next(), nil
}

const (
	path   = "case/exports/check.txt"
	args   = `{"path":"case/exports/check.txt","content":"ok"}`
	answer = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}`
)

func call(id, arguments string) jsontext.Value {
	return toolCall("write", id, arguments)
}

func toolCall(name, id, arguments string) jsontext.Value {
	return jsontext.Value(fmt.Sprintf(`{"type":"function_call","name":%q,"call_id":%q,"arguments":%q}`, name, id, arguments))
}

func TestRejectWholeBatch(t *testing.T) {
	for name, bad := range map[string]jsontext.Value{
		"unknown tool":      toolCall("other", "two", "{}"),
		"forged completion": jsontext.Value(`{"type":"completed"}`),
		"empty message":     jsontext.Value(`{"type":"message","role":"assistant"}`),
		"duplicate ID":      call("one", args),
		"blank ID":          call(" ", args),
		"missing key":       call("two", `{"path":"case/exports/check.txt"}`),
		"null content":      call("two", strings.Replace(args, `"ok"`, "null", 1)),
		"bad type":          call("two", strings.Replace(args, `"ok"`, "42", 1)),
		"extra key":         call("two", `{"mode":"append",`+args[1:]),
		"wrong case":        call("two", strings.Replace(args, "path", "Path", 1)),
		"duplicate key":     call("two", `{"p\u0061th":"other",`+args[1:]),
		"truncated":         call("two", args[:len(args)-1]),
		"trailing value":    call("two", args+" {}"),
		"progress":          call("two", strings.Replace(args, path, "case/progress.md", 1)),
		"traversal":         call("two", strings.Replace(args, path, "case/../"+path, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			model := scripted(func() []jsontext.Value { return []jsontext.Value{call("one", args), bad} })
			err := Attempt(t.Context(), model, "test", path, func(Call) (string, error) {
				t.Fatal("executed part of invalid batch")
				return "", nil
			})
			if err == nil {
				t.Fatal("invalid batch accepted")
			}
		})
	}
}

func TestCallIDsAcrossTurns(t *testing.T) {
	turn := 0
	model := scripted(func() []jsontext.Value {
		turn++
		if turn == 1 {
			return []jsontext.Value{call("one", args), call("two", args)}
		}
		return []jsontext.Value{call("three", args), call("one", args)}
	})
	var ids []string
	err := Attempt(t.Context(), model, "test", path, func(c Call) (string, error) {
		ids = append(ids, c.ID)
		return "ok", nil
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate") || !slices.Equal(ids, []string{"one", "two"}) {
		t.Fatalf("executed %v, got %v", ids, err)
	}
}

func TestCallIDBytes(t *testing.T) {
	for _, size := range []int{255, 256, 257} {
		id := strings.Repeat("ø", 127) + strings.Repeat("x", size-254)
		calls, err := ValidateBatch([]jsontext.Value{call(id, args)}, Tools{Output: path, Calls: 1}, make(map[string]bool))
		if size > 256 {
			if err == nil || len(calls) != 0 {
				t.Fatal("oversized call ID accepted")
			}
		} else if err != nil || len(calls) != 1 || calls[0].ID != id {
			t.Fatalf("%d-byte call ID: %v, %v", size, calls, err)
		}
	}
}

func TestAttemptLimits(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		batches              []int // one per turn, then a final answer
		wantTurns, wantCalls int
		wantErr              error
	}{
		{"answer on turn 31", slices.Repeat([]int{1}, 30), 31, 30, nil},
		{"answer on turn 32", slices.Repeat([]int{1}, 31), 32, 31, nil},
		{"no turn 33", slices.Repeat([]int{1}, 32), 32, 32, ErrTurnLimit},
		{"63 calls", []int{63}, 2, 63, nil},
		{"64 calls", []int{63, 1}, 3, 64, nil},
		{"call 65", []int{64, 1}, 2, 64, ErrCallLimit},
		{"oversized initial batch", []int{65}, 1, 0, ErrCallLimit},
		{"two calls with one left", []int{63, 2}, 2, 63, ErrCallLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var turns, generated, executed int
			model := scripted(func() []jsontext.Value {
				turns++
				if turns > len(tc.batches) {
					return []jsontext.Value{jsontext.Value(answer)}
				}
				var calls []jsontext.Value
				for range tc.batches[turns-1] {
					generated++
					calls = append(calls, call(fmt.Sprint(generated), args))
				}
				return calls
			})
			err := Attempt(t.Context(), model, "test", path, func(c Call) (string, error) {
				executed++
				if c.Turn != turns || c.ID != fmt.Sprint(executed) {
					t.Fatalf("turn %d call %d: %+v", turns, executed, c)
				}
				return c.ID, nil
			})
			if !errors.Is(err, tc.wantErr) || turns != tc.wantTurns || executed != tc.wantCalls {
				t.Fatalf("got %d turns, %d calls, %v; want %d turns, %d calls, %v", turns, executed, err, tc.wantTurns, tc.wantCalls, tc.wantErr)
			}
		})
	}
}

func TestAttemptWithLimits(t *testing.T) {
	var turns int
	model := scripted(func() []jsontext.Value {
		turns++
		if turns == 1 {
			return []jsontext.Value{call("one", args)}
		}
		return []jsontext.Value{jsontext.Value(answer)}
	})
	write := func(Call) (string, error) { return "ok", nil }
	if err := AttemptWithLimits(t.Context(), model, "test", Tools{Output: path, Calls: 1}, 1, write); !errors.Is(err, ErrTurnLimit) || turns != 1 {
		t.Fatalf("one-turn budget: got %d turns, %v", turns, err)
	}
	turns = 0
	if err := Attempt(t.Context(), model, "test", path, write); err != nil || turns != 2 {
		t.Fatalf("default budget: got %d turns, %v", turns, err)
	}
}

func TestRetryResetsAttemptLimits(t *testing.T) {
	// Exhaust both budgets, then reuse the same IDs in a fresh attempt.
	var turn, executed int
	model := scripted(func() []jsontext.Value {
		turn++
		return []jsontext.Value{call(fmt.Sprint(turn*2-1), args), call(fmt.Sprint(turn*2), args)}
	})
	for range 2 {
		turn, executed = 0, 0
		err := Attempt(t.Context(), model, "test", path, func(c Call) (string, error) {
			executed++
			return c.ID, nil
		})
		if !errors.Is(err, ErrTurnLimit) || turn != 32 || executed != 64 {
			t.Fatalf("got %d turns, %d calls, %v", turn, executed, err)
		}
	}
}

func TestDeadlineDuringThirdIdenticalCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		model := scripted(func() []jsontext.Value {
			return []jsontext.Value{call("one", args), call("two", args), call("three", args), call("four", args)}
		})
		var executed int
		err := Attempt(ctx, model, "test", path, func(Call) (string, error) {
			executed++
			if executed == 3 {
				<-ctx.Done()
			}
			return "same", nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || executed != 3 {
			t.Fatalf("got %d calls, %v; want deadline during call 3", executed, err)
		}
	})
}

func TestNoProgress(t *testing.T) {
	// Ignore differences in IDs, key order and JSON escapes.
	const reordered = `{"content":"o\u006b","path":"case/exports/check.txt"}`
	changed := strings.Replace(args, "ok", "changed", 1)
	for _, tc := range []struct {
		name                   string
		thirdArgs, thirdResult string
		requested, wantCalls   int
		wantErr                error
	}{
		{"two identical", args, "same", 2, 2, nil},
		{"three identical", args, "same", 3, 3, ErrNoProgress},
		{"skip remaining call", args, "same", 4, 3, ErrNoProgress},
		{"changed arguments", changed, "same", 5, 5, nil},
		{"changed result", args, "changed", 5, 5, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []jsontext.Value{
				call("one", args), call("two", reordered), call("three", tc.thirdArgs),
				call("four", args), call("five", args),
			}[:tc.requested]
			model := scripted(func() []jsontext.Value {
				if len(calls) == 0 {
					return []jsontext.Value{jsontext.Value(answer)}
				}
				n := min(2, len(calls)) // third call starts a fresh turn
				batch := calls[:n]
				calls = calls[n:]
				return batch
			})
			var executed int
			err := Attempt(t.Context(), model, "test", path, func(Call) (string, error) {
				executed++
				if executed == 3 {
					return tc.thirdResult, nil
				}
				return "same", nil
			})
			if !errors.Is(err, tc.wantErr) || executed != tc.wantCalls {
				t.Fatalf("got %d calls, %v; want %d calls, %v", executed, err, tc.wantCalls, tc.wantErr)
			}
		})
	}
}

func TestSingleSubmissionLimit(t *testing.T) {
	model := scripted(func() []jsontext.Value { return []jsontext.Value{call("one", args), call("two", args)} })
	err := AttemptWithLimits(t.Context(), model, "test", Tools{Output: path, Calls: 1}, 2, func(Call) (string, error) {
		t.Fatal("executed part of a two-write submission")
		return "", nil
	})
	if !errors.Is(err, ErrCallLimit) {
		t.Fatalf("expected call limit, got %v", err)
	}
}

func TestReadScope(t *testing.T) {
	const read = `{"path":"source","offset":0}`
	tools := Tools{Output: path, Source: "source", Calls: 3}
	for _, bad := range []string{
		`{}`, `{"path":"source"}`, `{"path":"../source","offset":0}`,
		`{"path":"source","offset":-1}`, `{"path":"source","offset":null}`,
		`{"path":"source","offset":"0"}`, `{"path":"source","offset":0.5}`,
		`{"path":"source","offset":9223372036854775808}`, `{"offset":4,` + read[1:],
		`{"content":null,` + read[1:], read + " {}", args,
	} {
		if _, err := ValidateBatch([]jsontext.Value{toolCall("read", "a", bad)}, tools, make(map[string]bool)); err == nil {
			t.Errorf("accepted read %s", bad)
		}
	}
	first := toolCall("read", "a", read)
	if _, err := ValidateBatch([]jsontext.Value{first}, Tools{Output: path, Calls: 1}, make(map[string]bool)); err == nil {
		t.Fatal("enabled read on a write-only task")
	}
	if _, err := ValidateBatch([]jsontext.Value{call("b", `{"offset":null,`+args[1:])}, tools, make(map[string]bool)); err == nil {
		t.Fatal("accepted read argument on write")
	}
	batch := scripted(func() []jsontext.Value { return []jsontext.Value{first, call("b", args)} })
	if err := AttemptWithLimits(t.Context(), batch, "test", tools, 4, func(Call) (string, error) {
		t.Fatal("dispatched part of a parallel read and write")
		return "", nil
	}); !errors.Is(err, ErrParallel) {
		t.Fatalf("parallel calls: %v", err)
	}
}

func TestBashScope(t *testing.T) {
	const command = "sha256sum evidence/disk.img"
	const job = `{"command":"sha256sum evidence/disk.img"}`
	tools := Tools{Output: path, Bash: command, Calls: 2}
	check := func(items ...jsontext.Value) ([]Call, error) {
		return ValidateBatch(items, tools, make(map[string]bool))
	}
	first := toolCall("bash", "a", job)
	want := Call{ID: "a", Name: "bash", Command: command}
	if calls, err := check(first); err != nil || len(calls) != 1 || calls[0] != want {
		t.Fatalf("assigned command: %+v, %v", calls, err)
	}
	for _, bad := range []string{
		`{}`, `{"command":""}`, `{"command":null}`, `{"command":[]}`, job[:len(job)-1], job + " {}",
		`{"cmd":"sha256sum evidence/disk.img"}`, `{"c\u006fmmand":"other",` + job[1:],
		`{"path":null,` + job[1:], `{"timeout":0,` + job[1:], `{"long":true,` + job[1:],
		strings.Replace(job, command, command+" ", 1), strings.Replace(job, command, command+" && pwd", 1),
	} {
		if _, err := check(toolCall("bash", "a", bad)); err == nil {
			t.Errorf("accepted bash %s", bad)
		}
	}
	if _, err := check(first, call("b", args)); !errors.Is(err, ErrParallel) {
		t.Fatalf("parallel command and write: %v", err)
	}
	if _, err := check(call("b", args)); err != nil {
		t.Fatalf("assigned write: %v", err)
	}
	tools.Bash = ""
	if _, err := check(first); err == nil {
		t.Fatal("enabled bash on a write-only task")
	}
}

func TestBashSchema(t *testing.T) {
	const command = `printf "%s\n" test`
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tools []struct {
				Name       string `json:"name"`
				Strict     bool   `json:"strict"`
				Parameters struct {
					Required   []string `json:"required"`
					Properties map[string]struct {
						Enum []string `json:"enum"`
					} `json:"properties"`
				} `json:"parameters"`
			} `json:"tools"`
		}
		if err := json.UnmarshalRead(r.Body, &req); err != nil || len(req.Tools) != 2 ||
			req.Tools[0].Name != "write" || req.Tools[1].Name != "bash" || !req.Tools[1].Strict ||
			!slices.Equal(req.Tools[1].Parameters.Required, []string{"command"}) ||
			!slices.Equal(req.Tools[1].Parameters.Properties["command"].Enum, []string{command}) {
			t.Errorf("unexpected tools: %+v, %v", req.Tools, err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, `data: {"type":"response.completed","response":{"status":"completed","output":[%s]}}`+"\n\n", answer)
	}))
	model := responses.New(server.URL, "stub", server.Client().Transport)
	tools := Tools{Output: path, Bash: command, Calls: 2}
	if err := AttemptWithLimits(t.Context(), model, "test", tools, 1, nil); err != nil {
		t.Fatal(err)
	}
}

func TestEditScope(t *testing.T) {
	const edit = `{"path":"case/exports/check.txt","old":" ø\n","new":""}`
	tools := Tools{Output: path, Edit: true, Calls: 2}
	check := func(items ...jsontext.Value) ([]Call, error) {
		return ValidateBatch(items, tools, make(map[string]bool))
	}
	first := toolCall("edit", "a", edit)
	want := Call{ID: "a", Name: "edit", Path: path, Old: " ø\n"}
	if calls, err := check(first); err != nil || len(calls) != 1 || calls[0] != want {
		t.Fatalf("exact deletion: %+v, %v", calls, err)
	}
	for _, bad := range []string{
		`{}`, `{"path":"case/exports/check.txt","old":"x"}`, `{"path":"case/exports/check.txt","new":"x"}`,
		strings.Replace(edit, `" ø\n"`, `""`, 1), strings.Replace(edit, `" ø\n"`, "null", 1),
		strings.Replace(edit, `""`, "null", 1), strings.Replace(edit, `""`, "42", 1),
		strings.Replace(edit, path, "case/../"+path, 1), strings.Replace(edit, "old", "Old", 1),
		`{"content":null,` + edit[1:], `{"o\u006cd":"x",` + edit[1:], edit + " {}",
	} {
		if _, err := check(toolCall("edit", "a", bad)); err == nil {
			t.Errorf("accepted edit %s", bad)
		}
	}
	if _, err := check(first, toolCall("edit", "b", edit)); !errors.Is(err, ErrParallel) {
		t.Fatalf("parallel edits: %v", err)
	}
	if _, err := check(call("a", args)); err == nil {
		t.Fatal("enabled write on an edit task")
	}
	tools.Edit = false
	if _, err := check(first); err == nil {
		t.Fatal("enabled edit on a write task")
	}
}

func TestEditSchema(t *testing.T) {
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tools []struct {
				Name       string `json:"name"`
				Strict     bool   `json:"strict"`
				Parameters struct {
					Required []string `json:"required"`
				} `json:"parameters"`
			} `json:"tools"`
		}
		if err := json.UnmarshalRead(r.Body, &req); err != nil || len(req.Tools) != 2 ||
			req.Tools[0].Name != "edit" || !req.Tools[0].Strict || req.Tools[1].Name != "read" ||
			!slices.Equal(req.Tools[0].Parameters.Required, []string{"path", "old", "new"}) {
			t.Errorf("unexpected tools: %+v, %v", req.Tools, err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, `data: {"type":"response.completed","response":{"status":"completed","output":[%s]}}`+"\n\n", answer)
	}))
	model := responses.New(server.URL, "stub", server.Client().Transport)
	tools := Tools{Output: path, Source: path, Edit: true, Calls: 2}
	if err := AttemptWithLimits(t.Context(), model, "test", tools, 1, nil); err != nil {
		t.Fatal(err)
	}
}

func TestReadProgress(t *testing.T) {
	// Consecutive ranges may legitimately return identical content.
	turn := 0
	model := scripted(func() []jsontext.Value {
		turn++
		if turn == 4 {
			return []jsontext.Value{jsontext.Value(answer)}
		}
		arguments := fmt.Sprintf(`{"path":"source","offset":%d}`, turn-1)
		return []jsontext.Value{toolCall("read", fmt.Sprint(turn), arguments)}
	})
	tools := Tools{Output: path, Source: "source", Calls: 3}
	err := AttemptWithLimits(t.Context(), model, "test", tools, 4, func(Call) (string, error) { return "same", nil })
	if err != nil || turn != 4 {
		t.Fatalf("read offset did not count as progress: turn %d, %v", turn, err)
	}
}

func TestResponsesReadThenWrite(t *testing.T) {
	steps := []struct {
		call         Call
		args, result string
	}{
		{Call{Turn: 1, ID: "a", Name: "read", Path: "source"}, `{"path":"source","offset":0}`, "first, next offset 5"},
		{Call{Turn: 2, ID: "b", Name: "read", Path: "source", Offset: 5}, `{"path":"source","offset":5}`, "second"},
		{Call{Turn: 3, ID: "c", Name: "write", Path: path, Content: "ok"}, args, "written"},
	}
	for _, tc := range []struct {
		name                  string
		requests, dispatched  int
		duplicate, disconnect bool
	}{
		{"complete", 4, 3, false, false},
		{"duplicate ID", 3, 2, true, false},
		{"disconnect before write", 3, 2, false, true},
		{"disconnect after write", 4, 3, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				turn := int(requests.Add(1)) - 1
				var req struct {
					Parallel *bool            `json:"parallel_tool_calls"`
					Input    []jsontext.Value `json:"input"`
					Tools    []struct {
						Name string `json:"name"`
					} `json:"tools"`
				}
				if err := json.UnmarshalRead(r.Body, &req); err != nil || r.URL.Path != "/v1/responses" ||
					turn >= tc.requests || req.Parallel == nil || *req.Parallel || len(req.Tools) != 2 || req.Tools[0].Name != "write" || req.Tools[1].Name != "read" ||
					len(req.Input) != 1+3*turn {
					t.Errorf("unexpected request %d: %+v, %v", turn, req, err)
					return
				}
				const reasoning = `{"type":"reasoning","encrypted_content":"opaque-%d"}`
				for i, step := range steps[:turn] {
					history := req.Input[1+3*i:]
					var got map[string]string
					if string(history[0]) != fmt.Sprintf(reasoning, i) ||
						string(history[1]) != string(toolCall(step.call.Name, step.call.ID, step.args)) ||
						json.Unmarshal(history[2], &got) != nil || got["type"] != "function_call_output" ||
						got["call_id"] != step.call.ID || got["output"] != step.result {
						t.Errorf("wrong replay for step %d: %s", i, history)
					}
				}
				w.Header().Set("Content-Type", "text/event-stream")
				output := answer
				if turn < len(steps) {
					step := steps[turn]
					if tc.duplicate && turn == 2 {
						step.call.ID = steps[0].call.ID
					}
					for _, part := range []string{step.args[:4], step.args[4:]} {
						fmt.Fprintf(w, `data: {"type":"response.function_call_arguments.delta","output_index":1,"delta":%q}`+"\n\n", part)
					}
					output = fmt.Sprintf(reasoning, turn) + "," + string(toolCall(step.call.Name, step.call.ID, step.args))
				}
				if tc.disconnect && turn+1 == tc.requests {
					return
				}
				fmt.Fprintf(w, `data: {"type":"response.completed","response":{"status":"completed","output":[%s]}}`+"\n\n", output)
			}))
			model := responses.New(server.URL, "stub", server.Client().Transport)
			tools := Tools{Output: path, Source: "source", Calls: 3}
			dispatched := 0
			err := AttemptWithLimits(t.Context(), model, "test", tools, 4, func(c Call) (string, error) {
				if dispatched >= tc.dispatched || c != steps[dispatched].call {
					t.Fatalf("unexpected call %+v", c)
				}
				dispatched++
				return steps[dispatched-1].result, nil
			})
			if int(requests.Load()) != tc.requests || dispatched != tc.dispatched {
				t.Fatalf("got %d requests, %d calls, %v", requests.Load(), dispatched, err)
			}
			switch {
			case tc.duplicate:
				if err == nil || !strings.Contains(err.Error(), "duplicate") {
					t.Fatalf("expected duplicate ID, got %v", err)
				}
			case tc.disconnect:
				if !errors.Is(err, io.EOF) {
					t.Fatalf("expected disconnect, got %v", err)
				}
			case err != nil:
				t.Fatal(err)
			}
		})
	}
}

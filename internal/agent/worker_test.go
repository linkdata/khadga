package agent

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type scripted func() []jsontext.Value

func (next scripted) Turn(context.Context, []jsontext.Value, []jsontext.Value) ([]jsontext.Value, error) {
	return next(), nil
}

const (
	path   = "04_case/exports/check.txt"
	args   = `{"path":"04_case/exports/check.txt","content":"ok"}`
	answer = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}`
)

func call(id, arguments string) jsontext.Value {
	return jsontext.Value(fmt.Sprintf(`{"type":"function_call","name":"write","call_id":%q,"arguments":%q}`, id, arguments))
}

func TestRejectWholeBatch(t *testing.T) {
	for name, bad := range map[string]jsontext.Value{
		"unknown tool":      jsontext.Value(`{"type":"function_call","call_id":"two","name":"bash","arguments":"{}"}`),
		"forged completion": jsontext.Value(`{"type":"completed"}`),
		"empty message":     jsontext.Value(`{"type":"message","role":"assistant"}`),
		"duplicate ID":      call("one", args),
		"blank ID":          call(" ", args),
		"missing key":       call("two", `{"path":"04_case/exports/check.txt"}`),
		"null content":      call("two", strings.Replace(args, `"ok"`, "null", 1)),
		"bad type":          call("two", strings.Replace(args, `"ok"`, "42", 1)),
		"extra key":         call("two", `{"mode":"append",`+args[1:]),
		"wrong case":        call("two", strings.Replace(args, "path", "Path", 1)),
		"duplicate key":     call("two", `{"p\u0061th":"other",`+args[1:]),
		"truncated":         call("two", args[:len(args)-1]),
		"trailing value":    call("two", args+" {}"),
		"progress":          call("two", strings.Replace(args, path, "04_case/progress.md", 1)),
		"traversal":         call("two", strings.Replace(args, path, "04_case/../"+path, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			model := scripted(func() []jsontext.Value { return []jsontext.Value{call("one", args), bad} })
			err := Attempt(t.Context(), model, "test", path, func(Write) (string, error) {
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
	err := Attempt(t.Context(), model, "test", path, func(c Write) (string, error) {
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
		calls, err := validateBatch([]jsontext.Value{call(id, args)}, path, make(map[string]bool), 1)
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
			err := Attempt(t.Context(), model, "test", path, func(c Write) (string, error) {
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
	write := func(Write) (string, error) { return "ok", nil }
	if err := AttemptWithLimits(t.Context(), model, "test", path, 1, 1, write); !errors.Is(err, ErrTurnLimit) || turns != 1 {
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
		err := Attempt(t.Context(), model, "test", path, func(c Write) (string, error) {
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
		err := Attempt(ctx, model, "test", path, func(Write) (string, error) {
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
	const reordered = `{"content":"o\u006b","path":"04_case/exports/check.txt"}`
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
			err := Attempt(t.Context(), model, "test", path, func(Write) (string, error) {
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
	err := AttemptWithLimits(t.Context(), model, "test", path, 2, 1, func(Write) (string, error) {
		t.Fatal("executed part of a two-write submission")
		return "", nil
	})
	if !errors.Is(err, ErrCallLimit) {
		t.Fatalf("expected call limit, got %v", err)
	}
}

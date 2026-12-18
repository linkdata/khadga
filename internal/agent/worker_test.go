package agent

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"
	"testing"
)

type scripted func() []jsontext.Value

func (next scripted) Turn(context.Context, []jsontext.Value, []jsontext.Value) ([]jsontext.Value, error) {
	return next(), nil
}

const (
	path = "04_case/exports/check.txt"
	args = `{"path":"04_case/exports/check.txt","content":"ok"}`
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

func TestAttemptLimits(t *testing.T) {
	for _, tc := range []struct {
		name             string
		batch, wantCalls int
		limit            string
	}{
		{"turns", 1, 32, "turn limit"},
		{"calls", 3, 63, "call limit"}, // reject all three with only one left
		{"repetition", 1, 3, "without progress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var generated, executed int
			model := scripted(func() []jsontext.Value {
				var calls []jsontext.Value
				for range tc.batch {
					generated++
					calls = append(calls, call(fmt.Sprint(generated), args))
				}
				return calls
			})
			err := Attempt(t.Context(), model, "test", path, func(c Write) (string, error) {
				executed++
				if tc.name == "repetition" {
					return "unchanged", nil
				}
				return c.ID, nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.limit) || executed != tc.wantCalls {
				t.Fatalf("executed %d calls, got %v", executed, err)
			}
		})
	}
}

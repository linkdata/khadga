// Package agent runs the model turns and tools of a single attempt.
package agent

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	"github.com/linkdata/khadga/internal/limits"
)

var (
	ErrTurnLimit  = errors.New("model turn limit reached")
	ErrCallLimit  = errors.New("tool call limit exceeded")
	ErrNoProgress = fmt.Errorf("%d identical calls without progress", limits.Repeats)
)

const writeTool = `{
	"type":"function", "name":"write", "strict":true,
	"description":"Write the requested text to the assigned project path.",
	"parameters":{
		"type":"object",
		"properties":{"path":{"type":"string"},"content":{"type":"string"}},
		"required":["path","content"],"additionalProperties":false
	}
}`

type Model interface {
	Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error)
}

type Write struct {
	Turn              int
	ID, Path, Content string
}

// Attempt returns on a completed answer, leaving acceptance to the caller.
// The caller binds the write tool to the item's live output. A tool can
// return an ordinary failure as text, or abort on an uncertain side effect.
func Attempt(ctx context.Context, model Model, prompt, outputPath string, write func(Write) (string, error)) error {
	return AttemptWithLimits(ctx, model, prompt, outputPath, limits.Turns, limits.Calls, write)
}

// AttemptWithLimits can narrow the call budget for a single submission.
func AttemptWithLimits(ctx context.Context, model Model, prompt, outputPath string, turns, maxCalls int, write func(Write) (string, error)) error {
	task, err := json.Marshal(map[string]string{"role": "user", "content": prompt})
	if err != nil {
		return err
	}
	history := []jsontext.Value{task}
	tools := []jsontext.Value{jsontext.Value(writeTool)}
	seen := make(map[string]bool)
	var last Write
	var lastResult string
	var repeats int
	for turn := range turns {
		if err := ctx.Err(); err != nil {
			return err
		}
		output, err := model.Turn(ctx, history, tools)
		if err != nil {
			return err
		}
		calls, err := ValidateBatch(output, outputPath, seen, maxCalls)
		if err != nil {
			return err
		}
		if len(calls) == 0 {
			return ctx.Err()
		}
		// Replay the original items, including reasoning, in output order.
		history = append(history, output...)
		for _, call := range calls {
			if err := ctx.Err(); err != nil {
				return err
			}
			call.Turn = turn + 1
			result, err := write(call)
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// Compare decoded arguments and the result of the requested call.
			// Never issue a probe or count the call ID as progress.
			if call.Path == last.Path && call.Content == last.Content && result == lastResult {
				repeats++
			} else {
				last, lastResult, repeats = call, result, 1
			}
			if repeats == limits.Repeats {
				return ErrNoProgress
			}
			item, err := json.Marshal(map[string]string{
				"type": "function_call_output", "call_id": call.ID, "output": result,
			})
			if err != nil {
				return err
			}
			history = append(history, item)
		}
	}
	return ErrTurnLimit
}

// ValidateBatch checks the entire turn before dispatching any calls. Any error
// ends the attempt, including its set of used call IDs.
func ValidateBatch(output []jsontext.Value, path string, seen map[string]bool, maxCalls int) ([]Write, error) {
	var calls []Write
	var answer bool
	for _, raw := range output {
		var item struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, err
		}
		switch item.Type {
		case "message":
			if item.Role != "assistant" || len(item.Content) == 0 {
				return nil, errors.New("incomplete assistant message")
			}
			for _, part := range item.Content {
				if part.Type != "output_text" || part.Text == "" {
					return nil, errors.New("invalid assistant content")
				}
			}
			answer = true
			continue
		case "reasoning":
			continue
		case "function_call":
		default:
			return nil, errors.New("unexpected model output type")
		}
		if item.Name != "write" {
			return nil, errors.New("unknown tool")
		}
		if strings.TrimSpace(item.CallID) == "" || len(item.CallID) > 256 || seen[item.CallID] {
			return nil, errors.New("invalid or duplicate call ID")
		}
		if len(seen) >= min(maxCalls, limits.Calls) {
			return nil, ErrCallLimit
		}
		seen[item.CallID] = true
		// v2 rejects duplicate keys, invalid UTF-8 and trailing data. A
		// pointer distinguishes empty text from absent or null content.
		var args struct {
			Path    string  `json:"path"`
			Content *string `json:"content"`
		}
		if err := json.Unmarshal([]byte(item.Arguments), &args, json.RejectUnknownMembers(true)); err != nil {
			return nil, errors.New("invalid write arguments")
		}
		if args.Path != path || args.Content == nil {
			return nil, fmt.Errorf("write requires path %q and string content", path)
		}
		calls = append(calls, Write{ID: item.CallID, Path: path, Content: *args.Content})
	}
	if len(calls) == 0 && !answer {
		return nil, errors.New("no answer or tool calls")
	}
	return calls, nil
}

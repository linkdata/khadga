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
	ErrParallel   = errors.New("expected one tool call per turn")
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

const readTool = `{
	"type":"function", "name":"read", "strict":true,
	"description":"Read a bounded range of the assigned source. Start at byte offset 0 and use the next offset if truncated.",
	"parameters":{
		"type":"object",
		"properties":{"path":{"type":"string"},"offset":{"type":"integer","minimum":0}},
		"required":["path","offset"],"additionalProperties":false
	}
}`

type Model interface {
	Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error)
}

// A nonempty Source enables serial reads alongside the assigned write.
type Tools struct {
	Output, Source string
	Calls          int
}

type Call struct {
	Turn                    int
	ID, Name, Path, Content string
	Offset                  int
}

// Attempt returns on a completed answer, leaving acceptance to the caller.
// The caller binds the write tool to the item's live output. A tool can
// return an ordinary failure as text, or abort on an uncertain side effect.
func Attempt(ctx context.Context, model Model, prompt, outputPath string, write func(Call) (string, error)) error {
	return AttemptWithLimits(ctx, model, prompt, Tools{Output: outputPath, Calls: limits.Calls}, limits.Turns, write)
}

// AttemptWithLimits binds both the allowed paths and the budget for this attempt.
func AttemptWithLimits(ctx context.Context, model Model, prompt string, tools Tools, turns int, dispatch func(Call) (string, error)) error {
	task, err := json.Marshal(map[string]string{"role": "user", "content": prompt})
	if err != nil {
		return err
	}
	history := []jsontext.Value{task}
	schemas := []jsontext.Value{jsontext.Value(writeTool)}
	if tools.Source != "" {
		schemas = append(schemas, jsontext.Value(readTool))
	}
	seen := make(map[string]bool)
	var last Call
	var lastResult string
	var repeats int
	for turn := range turns {
		if err := ctx.Err(); err != nil {
			return err
		}
		output, err := model.Turn(ctx, history, schemas)
		if err != nil {
			return err
		}
		calls, err := ValidateBatch(output, tools, seen)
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
			result, err := dispatch(call)
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// Compare the tool, decoded arguments and result across turns.
			args := call
			args.ID, args.Turn = "", 0
			if args == last && result == lastResult {
				repeats++
			} else {
				last, lastResult, repeats = args, result, 1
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
func ValidateBatch(output []jsontext.Value, tools Tools, seen map[string]bool) ([]Call, error) {
	var calls []Call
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
		if strings.TrimSpace(item.CallID) == "" || len(item.CallID) > 256 || seen[item.CallID] {
			return nil, errors.New("invalid or duplicate call ID")
		}
		if tools.Source != "" && len(calls) != 0 {
			return nil, ErrParallel
		}
		if len(seen) >= min(tools.Calls, limits.Calls) {
			return nil, ErrCallLimit
		}
		seen[item.CallID] = true
		// Decode per tool so even null fields belonging to the other tool fail.
		call := Call{ID: item.CallID, Name: item.Name}
		switch item.Name {
		case "write":
			var args struct {
				Path    string  `json:"path"`
				Content *string `json:"content"`
			}
			if json.Unmarshal([]byte(item.Arguments), &args, json.RejectUnknownMembers(true)) != nil ||
				tools.Output == "" || args.Path != tools.Output || args.Content == nil {
				return nil, errors.New("invalid write arguments")
			}
			call.Path, call.Content = args.Path, *args.Content
		case "read":
			var args struct {
				Path   string `json:"path"`
				Offset *int   `json:"offset"`
			}
			if tools.Source == "" || json.Unmarshal([]byte(item.Arguments), &args, json.RejectUnknownMembers(true)) != nil ||
				args.Path != tools.Source || args.Offset == nil || *args.Offset < 0 {
				return nil, errors.New("invalid read arguments")
			}
			call.Path, call.Offset = args.Path, *args.Offset
		default:
			return nil, errors.New("unknown tool")
		}
		calls = append(calls, call)
	}
	if len(calls) == 0 && !answer {
		return nil, errors.New("no answer or tool calls")
	}
	return calls, nil
}

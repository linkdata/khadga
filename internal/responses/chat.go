package responses

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"strings"
)

// Chat is a deliberately narrow adapter for the assessment's single write
// and its acknowledgement. No automatic fallback or retry across protocols.
type Chat struct{ *Client }

// ChatError describes a rejected exchange without retaining model content.
type ChatError string

func (e ChatError) Error() string { return string(e) }

type chatCall struct {
	Type      string `json:"type"`
	ID        string `json:"call_id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
	Text      string `json:"chat_text,omitempty"`
	Reasoning string `json:"reasoning_content,omitempty"`
}

func (c Chat) Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	if len(tools) != 1 || (len(input) != 1 && len(input) != 3) {
		return nil, ChatError("expected one chat tool and a single exchange")
	}
	messages := []any{input[0]}
	if len(input) == 3 {
		var call chatCall
		var result struct {
			Type   string `json:"type"`
			ID     string `json:"call_id"`
			Output string `json:"output"`
		}
		if json.Unmarshal(input[1], &call) != nil || json.Unmarshal(input[2], &result) != nil || call.Type != "function_call" || result.Type != "function_call_output" || call.ID == "" || call.ID != result.ID {
			return nil, ChatError("invalid chat tool replay")
		}
		assistant := map[string]any{"role": "assistant", "content": call.Text, "tool_calls": []any{map[string]any{
			"id": call.ID, "type": "function", "function": map[string]string{"name": call.Name, "arguments": call.Arguments},
		}}}
		if call.Reasoning != "" {
			assistant["reasoning_content"] = call.Reasoning
		}
		messages = append(messages, assistant, map[string]string{"role": "tool", "tool_call_id": call.ID, "content": result.Output})
	}
	var tool map[string]jsontext.Value
	if json.Unmarshal(tools[0], &tool) != nil || string(tool["type"]) != `"function"` {
		return nil, ChatError("invalid chat tool")
	}
	delete(tool, "type")
	return c.post(ctx, "/v1/chat/completions", map[string]any{
		"model": c.model, "messages": messages, "tools": []any{map[string]any{"type": "function", "function": tool}},
		"stream": true, "stream_options": map[string]bool{"include_usage": true}, "store": false,
	}, readChat)
}

type chatDeltaFields struct {
	Role      string          `json:"role"`
	Text      string          `json:"content"`
	Reasoning string          `json:"reasoning_content"`
	Refusal   string          `json:"refusal"`
	Legacy    *jsontext.Value `json:"function_call"`
	Calls     []struct {
		Index    *int   `json:"index"`
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

func (d chatDeltaFields) empty() bool {
	return d.Role == "" && d.Text == "" && d.Reasoning == "" && d.Refusal == "" && d.Legacy == nil && len(d.Calls) == 0
}

type chatUsageFields struct {
	Input   int `json:"prompt_tokens"`
	Output  int `json:"completion_tokens"`
	Details struct {
		Reasoning int `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

type chunk struct {
	ID      string          `json:"id"`
	Error   *jsontext.Value `json:"error"`
	Choices []struct {
		Index  *int            `json:"index"`
		Finish string          `json:"finish_reason"`
		Delta  chatDeltaFields `json:"delta"`
	} `json:"choices"`
	Usage *chatUsageFields `json:"usage"`
}

// Require a single coherent choice, its matching finish reason and the
// stream terminator. A bare [DONE] never authorizes a write.
func readChat(r io.Reader, progress func(), stats *Stats) ([]jsontext.Value, error) {
	stream := newFrames(r, stats)
	var id, finish, kind string
	var text, reasoning, args strings.Builder
	var call chatCall
	var usage *chatUsageFields
	for {
		event, data, err := stream.next()
		if err != nil {
			return nil, err
		}
		if event != "" && event != "message" {
			return nil, ChatError("unexpected chat event")
		}
		if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
			progress()
			break
		}
		var frame chunk
		if json.Unmarshal(data, &frame) != nil || frame.Error != nil || frame.ID == "" || !bind(&id, frame.ID) {
			return nil, ChatError("invalid chat chunk")
		}
		if frame.Usage != nil {
			if usage != nil {
				return nil, ChatError("duplicate chat usage")
			}
			usage = frame.Usage
		}
		if frame.Usage != nil && finish != "" {
			// Some gateways include a single empty delta with the final
			// usage counters. Never accept late output or another finish.
			if len(frame.Choices) == 0 {
				continue
			}
			if len(frame.Choices) == 1 {
				c := frame.Choices[0]
				if c.Index != nil && *c.Index == 0 && c.Finish == "" && c.Delta.empty() {
					continue
				}
			}
			return nil, ChatError("late chat output")
		}
		if len(frame.Choices) != 1 || finish != "" {
			return nil, ChatError("unexpected chat choice")
		}
		choice := frame.Choices[0]
		d := choice.Delta
		if choice.Index == nil || *choice.Index != 0 || (d.Role != "" && d.Role != "assistant") || d.Refusal != "" || d.Legacy != nil || len(d.Calls) > 1 {
			return nil, ChatError("invalid chat delta")
		}
		text.WriteString(d.Text)
		reasoning.WriteString(d.Reasoning)
		meaningful := d.Text != "" || d.Reasoning != ""
		if len(d.Calls) == 1 {
			part := d.Calls[0]
			if part.Index == nil || *part.Index != 0 || !bind(&call.ID, part.ID) || !bind(&kind, part.Type) || !bind(&call.Name, part.Function.Name) {
				return nil, ChatError("conflicting chat tool")
			}
			call.Type = "function_call"
			args.WriteString(part.Function.Arguments)
			meaningful = meaningful || part.ID != "" || part.Function.Name != "" || part.Function.Arguments != ""
		}
		finish = choice.Finish
		if meaningful || finish != "" {
			progress()
		}
	}
	call.Text, call.Reasoning, call.Arguments = text.String(), reasoning.String(), args.String()
	if stats != nil {
		if call.Reasoning != "" {
			stats.ReasoningItems++
		}
		stats.ThinkTags = strings.Count(call.Text, "<think>") + strings.Count(call.Text, "</think>")
	}
	var item any
	switch {
	case finish == "tool_calls" && kind == "function" && call.ID != "" && call.Name != "" && call.Arguments != "":
		item = call
	case finish == "stop" && call.Type == "" && call.Text != "":
		message := map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]string{"type": "output_text", "text": call.Text}}}
		if call.Reasoning != "" {
			message["reasoning_content"] = call.Reasoning
		}
		item = message
	default:
		return nil, ChatError("incomplete chat response")
	}
	if stats != nil && usage != nil {
		stats.tokens(usage.Input, usage.Output, usage.Details.Reasoning)
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	return []jsontext.Value{raw}, nil
}

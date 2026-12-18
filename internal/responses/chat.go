package responses

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"strings"
)

// Chat replays one call and its result per tool turn.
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
	return c.turn(ctx, input, tools, false)
}

// FinalTurn replays the same tool history but requests a text answer only.
func (c Chat) FinalTurn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	return c.turn(ctx, input, tools, true)
}

func (c Chat) turn(ctx context.Context, input, tools []jsontext.Value, final bool) ([]jsontext.Value, error) {
	var user map[string]string
	if len(tools) == 0 || len(input)%2 == 0 || json.Unmarshal(input[0], &user) != nil ||
		len(user) != 2 || user["role"] != "user" || user["content"] == "" {
		return nil, ChatError("invalid chat history or missing tools")
	}
	var functions []any
	names := make(map[string]bool)
	for _, raw := range tools {
		var tool map[string]jsontext.Value
		var name string
		if json.Unmarshal(raw, &tool) != nil || string(tool["type"]) != `"function"` ||
			json.Unmarshal(tool["name"], &name) != nil || strings.TrimSpace(name) == "" || names[name] {
			return nil, ChatError("invalid chat tool")
		}
		names[name] = true
		delete(tool, "type")
		functions = append(functions, map[string]any{"type": "function", "function": tool})
	}
	messages := []any{input[0]}
	seen := make(map[string]bool)
	for i := 1; i < len(input); i += 2 {
		var call chatCall
		var result struct {
			Type   string  `json:"type"`
			ID     string  `json:"call_id"`
			Output *string `json:"output"`
		}
		if json.Unmarshal(input[i], &call, json.RejectUnknownMembers(true)) != nil ||
			json.Unmarshal(input[i+1], &result, json.RejectUnknownMembers(true)) != nil ||
			call.Type != "function_call" || !names[call.Name] || call.Arguments == "" ||
			strings.TrimSpace(call.ID) == "" || seen[call.ID] || call.ID != result.ID ||
			result.Type != "function_call_output" || result.Output == nil {
			return nil, ChatError("invalid chat tool replay")
		}
		seen[call.ID] = true
		assistant := map[string]any{"role": "assistant", "content": call.Text, "tool_calls": []any{map[string]any{
			"id": call.ID, "type": "function", "function": map[string]string{"name": call.Name, "arguments": call.Arguments},
		}}}
		if call.Reasoning != "" {
			assistant["reasoning_content"] = call.Reasoning
		}
		messages = append(messages, assistant, map[string]string{"role": "tool", "tool_call_id": call.ID, "content": *result.Output})
	}
	request := map[string]any{
		"model": c.model, "messages": messages, "tools": functions, "parallel_tool_calls": false,
		"stream": true, "stream_options": map[string]bool{"include_usage": true}, "store": false,
	}
	if final {
		request["tool_choice"] = "none"
	}
	return c.post(ctx, "/v1/chat/completions", request, readChat)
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

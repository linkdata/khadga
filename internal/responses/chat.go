package responses

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"

	"github.com/linkdata/khadga/internal/limits"
)

// Chat replays one call and its result per tool turn.
type Chat struct{ *Client }

// ChatError describes a rejected exchange without retaining model content.
type ChatError string

const ErrEmptyChat ChatError = "empty chat response"

var ErrChatLimit = ChatError(fmt.Sprintf("model reply exceeded %d MiB of decoded chat content", limits.ChatBytes>>20))

func (e ChatError) Error() string { return string(e) }

type chatCall struct {
	Type      string `json:"type"`
	ID        string `json:"call_id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
	Text      string `json:"chat_text,omitempty"`
	Reasoning string `json:"reasoning_content,omitempty"`
}

// ChatResult keeps rejected calls in the exchange without advertising
// their names as available tools. Rejected is local to the checkpoint.
type ChatResult struct {
	Type     string  `json:"type"`
	ID       string  `json:"call_id"`
	Output   *string `json:"output"`
	Rejected bool    `json:"rejected,omitempty"`
}

func (c Chat) Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	body, err := c.Request(input, tools, "")
	if err != nil {
		return nil, err
	}
	return c.Send(ctx, body)
}

// Request prepares the exact bytes for sizing and checkpointing. A decision
// instruction closes the session with tool use disabled.
func (c Chat) Request(input, tools []jsontext.Value, decision string) ([]byte, error) {
	return c.request(input, tools, decision, "")
}

// RequestWithReminder adds a user instruction for this turn without disabling tools.
func (c Chat) RequestWithReminder(input, tools []jsontext.Value, reminder string) ([]byte, error) {
	return c.request(input, tools, "", reminder)
}

func (c Chat) request(input, tools []jsontext.Value, decision, reminder string) ([]byte, error) {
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
	messages := []any{user}
	seen := make(map[string]bool)
	for i := 1; i < len(input); i += 2 {
		var call chatCall
		var result ChatResult
		if json.Unmarshal(input[i], &call, json.RejectUnknownMembers(true)) != nil ||
			json.Unmarshal(input[i+1], &result, json.RejectUnknownMembers(true)) != nil ||
			call.Type != "function_call" || strings.TrimSpace(call.Name) == "" || !names[call.Name] && !result.Rejected || call.Arguments == "" ||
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
	if reminder != "" {
		messages = append(messages, map[string]string{"role": "user", "content": reminder})
	}
	return c.marshalRequest(messages, functions, decision)
}

// WithModel shares the transport, limits and measurements. It does not
// change the selection for subsequent requests on the original client.
func (c Chat) WithModel(id, effort string) Chat {
	client := *c.Client
	client.model, client.ReasoningEffort = id, effort
	return Chat{Client: &client}
}

// TextRequest starts a fresh, read-only exchange without tools or prior chat.
func (c Chat) TextRequest(prompt string) ([]byte, error) {
	if strings.TrimSpace(prompt) == "" {
		return nil, ChatError("empty chat prompt")
	}
	return c.marshalRequest([]any{map[string]string{"role": "user", "content": prompt}}, nil, "")
}

func (c Chat) marshalRequest(messages, functions []any, decision string) ([]byte, error) {
	request := map[string]any{
		"model": c.model, "messages": messages,
		"stream": true, "stream_options": map[string]bool{"include_usage": true}, "store": false,
	}
	if len(functions) > 0 {
		request["tools"], request["parallel_tool_calls"] = functions, false
	}
	if decision != "" {
		request["messages"] = append(messages, map[string]string{"role": "user", "content": decision})
		request["tool_choice"] = "none"
	}
	if c.ReasoningEffort != "" {
		request["reasoning_effort"] = c.ReasoningEffort
	}
	return json.Marshal(request, json.Deterministic(true))
}

// Send applies the request byte limit and streams one prepared chat request.
func (c Chat) Send(ctx context.Context, body []byte) ([]jsontext.Value, error) {
	return c.post(ctx, "/v1/chat/completions", body, readChat)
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
	Input        int            `json:"prompt_tokens"`
	InputDetails jsontext.Value `json:"prompt_tokens_details"`
	Output       int            `json:"completion_tokens"`
	Details      struct {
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
	stream := newFrames(r, stats, 0)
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
		var arguments string
		before := len(call.ID) + len(call.Name)
		if len(d.Calls) == 1 {
			part := d.Calls[0]
			if part.Index == nil || *part.Index != 0 || !bind(&call.ID, part.ID) || !bind(&kind, part.Type) || !bind(&call.Name, part.Function.Name) {
				return nil, ChatError("conflicting chat tool")
			}
			call.Type = "function_call"
			arguments = part.Function.Arguments
		}
		// Count only retained bytes. Gateways may repeat the tool identity
		// and send a separate JSON envelope for every token.
		identity := len(call.ID) + len(call.Name)
		added := len(d.Text) + len(d.Reasoning) + len(arguments)
		if text.Len()+reasoning.Len()+args.Len()+identity+added > limits.ChatBytes {
			return nil, ErrChatLimit
		}
		text.WriteString(d.Text)
		reasoning.WriteString(d.Reasoning)
		args.WriteString(arguments)
		finish = choice.Finish
		if added > 0 || identity > before || finish != "" {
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
	case finish == "length":
		return nil, ChatError("chat response reached the model's token limit")
	case finish == "tool_calls" && kind == "function" && call.ID != "" && call.Name != "" && call.Arguments != "":
		item = call
	case finish == "stop" && call.Type == "" && call.Text == "":
		return nil, ErrEmptyChat
	case finish == "stop" && call.Type == "":
		message := map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]string{"type": "output_text", "text": call.Text}}}
		if call.Reasoning != "" {
			message["reasoning_content"] = call.Reasoning
		}
		item = message
	default:
		return nil, ChatError("incomplete chat response")
	}
	if stats != nil && usage != nil {
		stats.tokens(usage.Input, usage.Output, usage.Details.Reasoning, usage.InputDetails)
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	return []jsontext.Value{raw}, nil
}

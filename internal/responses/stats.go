package responses

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/limits"
)

// Stats contains only counts and timings from one Turn. Prefill ends at
// the first meaningful output. Pauses run between meaningful events and
// include a final stall if the stream fails. Cache usage is optional.
type Stats struct {
	RequestBytes      int   `json:"request_bytes"`
	StreamBytes       int   `json:"stream_bytes"`
	MaxEventBytes     int   `json:"max_event_bytes"`
	InputTokens       int   `json:"input_tokens"`
	CachedInputTokens *int  `json:"cached_input_tokens,omitempty"`
	OutputTokens      int   `json:"output_tokens"`
	ReasoningTokens   int   `json:"reasoning_tokens"`
	ReasoningItems    int   `json:"reasoning_items"`
	ThinkTags         int   `json:"think_tags"`
	PrefillNS         int64 `json:"prefill_ns"`
	MaxPauseNS        int64 `json:"max_pause_ns"`
	DurationNS        int64 `json:"duration_ns"`
	Disconnect        bool  `json:"disconnect"`
}

// Measure configures the serialized-byte budget and a synchronous observer
// before the first Turn. The server may separately report actual token use.
func (c *Client) Measure(capacity int, observe func(Stats)) error {
	if capacity <= 0 || capacity > limits.RequestBytes {
		return errors.New("invalid model request byte limit")
	}
	c.maxRequestBytes, c.observe = capacity, observe
	return nil
}

// Inspect only transport errors. A malformed JSON frame can wrap an
// unexpected EOF even when the stream itself was delivered intact.
func disconnected(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE)
}

func (s *Stats) tokens(input, output, reasoning int, inputDetails jsontext.Value) {
	s.InputTokens = max(0, input)
	s.OutputTokens = max(0, output)
	s.ReasoningTokens = max(0, reasoning)
	// A gateway omitting cache details does not imply a cache miss.
	var details struct {
		Cached *int `json:"cached_tokens"`
	}
	if len(inputDetails) != 0 && json.Unmarshal(inputDetails, &details) == nil &&
		details.Cached != nil && *details.Cached >= 0 && *details.Cached <= input {
		s.CachedInputTokens = details.Cached
	}
}

// Optional usage metadata must not change acceptance of a streamed turn.
// Count tags once in assistant text, never in reasoning or tool arguments.
func (s *Stats) completed(usage jsontext.Value, output []jsontext.Value) {
	var tokens struct {
		Input        int            `json:"input_tokens"`
		InputDetails jsontext.Value `json:"input_tokens_details"`
		Output       int            `json:"output_tokens"`
		Details      struct {
			Reasoning int `json:"reasoning_tokens"`
		} `json:"output_tokens_details"`
	}
	if len(usage) != 0 && json.Unmarshal(usage, &tokens) == nil {
		s.tokens(tokens.Input, tokens.Output, tokens.Details.Reasoning, tokens.InputDetails)
	}
	for _, raw := range output {
		var item struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if json.Unmarshal(raw, &item) != nil {
			continue
		}
		switch item.Type {
		case "reasoning":
			s.ReasoningItems++
		case "message":
			for _, part := range item.Content {
				if item.Role == "assistant" && part.Type == "output_text" {
					s.ThinkTags += strings.Count(part.Text, "<think>") + strings.Count(part.Text, "</think>")
				}
			}
		}
	}
}

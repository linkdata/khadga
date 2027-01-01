package assessment

import (
	"encoding/json/v2"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/responses"
)

const maxRequestBytes = limits.RequestBytes

// Different gateways use different tokenizers. Estimate only new text when
// the last response included usage, or the whole request when it did not.
func estimateTokens(text string) int {
	var tokens, width, left int
	for _, c := range text {
		size := 1
		switch {
		case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
			size = 4
		case c >= '0' && c <= '9':
			size = 3
		case c == ' ':
			size = 8
		}
		if left == 0 || size != width {
			tokens++
			width, left = size, size
		}
		left--
	}
	return tokens
}

// Size the closing request with the call and receipt but no output yet.
func (r *triageRun) outputRoom(id, workPrefix string) (outputBudget, error) {
	window := r.Limits["context_tokens"]
	reply, err := json.Marshal(responses.ChatResult{Type: "function_call_output", ID: id, Output: &workPrefix})
	if err != nil {
		return outputBudget{}, err
	}
	history := append(r.History, r.Intent, reply)
	closing, err := r.model.Request(history, r.analystTools(), summaryPrompt)
	if err != nil {
		return outputBudget{}, err
	}
	tokens := estimateTokens(string(closing))
	turns := r.Phases[r.Triage.Session].Turns
	if len(turns) != 0 {
		if next := r.nextInput(turns[len(turns)-1], string(reply)); next > 0 {
			ordinary, err := r.model.Request(history, r.analystTools(), "")
			if err != nil {
				return outputBudget{}, err
			}
			tokens += next - estimateTokens(string(ordinary))
		}
	}
	room := inputLimit(window) - tokens - 1
	// Only run results carry a work prefix. Leave room for follow-up calls.
	if workPrefix != "" {
		room = min(room, (r.handoffTokens()-tokens)/10)
	}
	// Even at the threshold, keep enough space for a receipt.
	return outputBudget{Bytes: max(512, maxRequestBytes-len(closing)), Tokens: max(256, room)}, nil
}

func (r *triageRun) handoffTokens() int {
	return r.Limits["context_tokens"] * r.Limits["handoff_percent"] / 100
}

func (r *triageRun) contextWindow() int {
	if r.Parent != nil && !r.onAssignment() {
		return r.Limits["reviewer_context_tokens"]
	}
	return r.Limits["context_tokens"]
}

// Only completed tool turns extend the same model history. The provider
// already counted the assistant output, including any reasoning it reports.
func (r *triageRun) nextInput(stats responses.Stats, reply string) int {
	window := r.contextWindow()
	if stats.InputTokens <= 0 || stats.OutputTokens <= 0 {
		return 0
	}
	return min(window, stats.InputTokens) + min(window, stats.OutputTokens) + estimateTokens(reply)
}

package responses

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestMeasureTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			request   = `{"model":"stub","input":[],"tools":[],"stream":true,"store":false}`
			first     = `data: {"type":"response.output_text.delta","output_index":1,"delta":"<think>"}` + "\n\n"
			ping      = "data: {\"type\":\"ping\"}\n\n"
			usage     = `"usage":{"input_tokens":123,"output_tokens":45,"output_tokens_details":{"reasoning_tokens":17}},`
			reasoning = `{"type":"reasoning","summary":[{"text":"<think>"}]}`
		)
		// Reasoning, deltas and tool arguments must not inflate the tag count.
		answer := strings.Replace(finalMessage, "ok", "<think>test</think>ok", 1)
		call := strings.Replace(streamCall, "write", "<think>", 1)
		response := completedEvent(reasoning + "," + answer + "," + call)
		response = strings.Replace(response, `"status":`, usage+`"status":`, 1)
		comment := ":" + strings.Repeat("x", len(response)) + "\n\n"
		stream := timedStream{
			{time.Second, comment}, {2 * time.Second, first},
			{time.Second, ping}, {3 * time.Second, response + "data: [DONE]\n\n"},
		}
		client := New("http://stub.invalid", "stub", stream)
		var got []Stats
		if err := client.Measure(1000, func(s Stats) { got = append(got, s) }); err != nil {
			t.Fatal(err)
		}
		want := Stats{
			RequestBytes: len(request), StreamBytes: len(comment + first + ping + response), MaxEventBytes: len(comment),
			PrefillNS: int64(3 * time.Second), MaxPauseNS: int64(4 * time.Second), DurationNS: int64(7 * time.Second),
			InputTokens: 123, OutputTokens: 45, ReasoningTokens: 17, ReasoningItems: 1, ThinkTags: 2,
		}
		for i := range 2 {
			if _, err := client.Turn(t.Context(), nil, nil); err != nil {
				t.Fatal(err)
			}
			if len(got) != i+1 || got[i] != want {
				t.Fatalf("turn %d: got %+v, want %+v", i+1, got, want)
			}
		}
	})
}

type transportFailure struct{ err error }

func (tr transportFailure) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, tr.err
}

func TestMeasureFailures(t *testing.T) {
	for _, tc := range []struct {
		name       string
		transport  http.RoundTripper
		disconnect bool
	}{
		{"premature EOF", timedStream{{0, streamAdded}}, true},
		{"partial line", timedStream{{0, "data: {"}}, true},
		{"reset before headers", transportFailure{syscall.ECONNRESET}, true},
		{"connection refused", transportFailure{syscall.ECONNREFUSED}, false},
		{"malformed JSON", timedStream{{0, "data: {\n\n"}}, false},
		{"unexpected terminal", timedStream{{0, "data: [DONE]\n\n"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New("http://stub.invalid", "stub", tc.transport)
			var got []Stats
			if err := client.Measure(1000, func(s Stats) { got = append(got, s) }); err != nil {
				t.Fatal(err)
			}
			out, err := client.Turn(t.Context(), nil, nil)
			if out != nil || err == nil || len(got) != 1 || got[0].Disconnect != tc.disconnect {
				t.Fatalf("stats %+v, error %v", got, err)
			}
		})
	}
}

func TestMeasureCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := timedStream{{time.Second, streamAdded}, {time.Hour, completedEvent(streamCall)}}
		client := New("http://stub.invalid", "stub", stream)
		var got []Stats
		if err := client.Measure(1000, func(s Stats) { got = append(got, s) }); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Turn(t.Context(), nil, nil); !errors.Is(err, ErrInactivity) ||
			len(got) != 1 || got[0].Disconnect || got[0].MaxPauseNS != int64(10*time.Minute) {
			t.Fatalf("timeout: %+v, %v", got, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(2*time.Second, cancel)
		if _, err := client.Turn(ctx, nil, nil); !errors.Is(err, context.Canceled) ||
			len(got) != 2 || got[1].Disconnect || got[1].MaxPauseNS != int64(time.Second) {
			t.Fatalf("cancel: %+v, %v", got, err)
		}
	})
}

func TestMeasureContextLimit(t *testing.T) {
	client := New("http://stub.invalid", "stub", transportFailure{io.EOF})
	for _, invalid := range []int{0, -1, math.MaxInt} {
		if err := client.Measure(invalid, nil); err == nil {
			t.Fatal("accepted invalid context capacity")
		}
	}
	var got []Stats
	if err := client.Measure(32, func(s Stats) { got = append(got, s) }); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Turn(t.Context(), nil, nil); !errors.Is(err, ErrContextLimit) ||
		len(got) != 1 || got[0].RequestBytes <= 32 || got[0].StreamBytes != 0 || got[0].Disconnect {
		t.Fatalf("blocked turn: %+v, %v", got, err)
	}
}

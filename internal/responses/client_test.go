package responses

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const finalMessage = `{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}`

func TestContextBudget(t *testing.T) {
	const (
		tool   = `{"type":"function","name":"write"}`
		result = `{"type":"function_call_output","call_id":"c1","output":""}`
		base   = `{"model":"stub","input":[` + streamCall + "," + result + `],"tools":[` + tool + `],"stream":true,"store":false}`
	)
	var requests atomic.Int32
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, completedEvent(finalMessage))
	}))
	client := New(server.URL, "stub", server.Client().Transport)
	client.contextCapacity = 1001 // floor(80%) = 800 serialized bytes
	for _, size := range []int{799, 800, 801} {
		replay := strings.Replace(result, `""`, `"`+strings.Repeat("x", size-len(base))+`"`, 1)
		input := []jsontext.Value{jsontext.Value(streamCall), jsontext.Value(replay)}
		out, err := client.Turn(t.Context(), input, []jsontext.Value{jsontext.Value(tool)})
		if size <= 800 {
			if err != nil || len(out) != 1 {
				t.Fatalf("%d-byte request: got %s, %v", size, out, err)
			}
		} else if !errors.Is(err, ErrContextLimit) || out != nil {
			t.Fatalf("oversized request: got %s, %v", out, err)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("sent %d requests, want only the two within budget", requests.Load())
	}
}

func TestConnectionDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := relayTransport(func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		start := time.Now()
		out, err := New("http://stub.invalid", "stub", transport).Turn(t.Context(), nil, nil)
		if out != nil || !errors.Is(err, ErrConnectionTimeout) || !errors.Is(err, ErrUnavailable) || time.Since(start) != 30*time.Second {
			t.Fatalf("after %v got %s, %v", time.Since(start), out, err)
		}
	})
}

func TestNoRedirectOrRetry(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Location", "/moved")
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(status)
				io.WriteString(w, completedEvent(finalMessage))
			}))
			transport := server.Client().Transport
			out, err := New(server.URL, "stub", transport).Turn(t.Context(), nil, nil)
			if err == nil || len(out) != 0 || requests.Load() != 1 {
				t.Fatalf("got %d requests, output %s, error %v", requests.Load(), out, err)
			}
		})
	}
}

// Keep the entire transport on the synctest clock. Like net/http, a canceled
// request must interrupt a pending read even when no data is arriving.
type timedStream []struct {
	delay time.Duration
	frame string
}

func (events timedStream) RoundTrip(req *http.Request) (*http.Response, error) {
	reader, writer := io.Pipe()
	go func() {
		defer writer.Close()
		for _, event := range events {
			select {
			case <-req.Context().Done():
				writer.CloseWithError(req.Context().Err())
				return
			case <-time.After(event.delay):
				if _, err := io.WriteString(writer, event.frame); err != nil {
					return
				}
			}
		}
	}()
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       reader,
	}, nil
}

func TestStreamDeadlines(t *testing.T) {
	const (
		keepalive = ": ping\n\ndata: {\"type\":\"response.in_progress\"}\n\n"
		first     = `data: {"type":"response.output_text.delta","output_index":0,"delta":"o"}` + "\n\n"
		second    = `data: {"type":"response.output_text.delta","output_index":0,"delta":"k"}` + "\n\n"
		empty     = `data: {"type":"response.output_text.delta","output_index":0,"delta":""}` + "\n\n"
		metadata  = `data: {"type":"response.output_item.done","output_index":0,"item":{"id":"m","type":"message","content":[]}}` + "\n\n"
		text      = `data: {"type":"response.output_text.done","output_index":0,"text":"ok"}` + "\n\n"
		reasoning = `data: {"type":"response.reasoning_text.delta","output_index":0,"delta":"r"}` + "\n\n"
		m         = time.Minute
		ns        = time.Nanosecond
	)
	final := completedEvent(finalMessage)
	for _, tc := range []struct {
		name    string
		events  timedStream
		elapsed time.Duration
		want    error
	}{
		{"keepalives during prefill", timedStream{{55 * m, keepalive}, {10 * m, final}}, 60 * m, ErrFirstOutput},
		{"stalled after output", timedStream{{45 * m, first}, {7 * m, keepalive}, {5 * m, final}}, 55 * m, ErrInactivity},
		{"long prefill then progress", timedStream{{55 * m, first}, {9 * m, second}, {9 * m, final}}, 73 * m, nil},
		{"just before both deadlines", timedStream{{60*m - ns, first}, {10*m - ns, final}}, 70*m - 2*ns, nil},
		{"at prefill deadline", timedStream{{60 * m, final}}, 60 * m, ErrFirstOutput},
		{"at idle deadline", timedStream{{m, first}, {10 * m, final}}, 11 * m, ErrInactivity},
		{"empty delta during prefill", timedStream{{55 * m, empty}, {5*m + ns, final}}, 60 * m, ErrFirstOutput},
		{"empty delta during generation", timedStream{{m, first}, {9 * m, empty}, {m + ns, final}}, 11 * m, ErrInactivity},
		{"metadata during prefill", timedStream{{55 * m, metadata}, {6 * m, keepalive}}, 60 * m, ErrFirstOutput},
		{"text without deltas", timedStream{{m, text}, {11 * m, final}}, 11 * m, ErrInactivity},
		{"reasoning starts idle clock", timedStream{{m, reasoning}, {11 * m, keepalive}}, 11 * m, ErrInactivity},
		{"tool call starts idle clock", timedStream{{m, streamAdded}, {10*m + ns, completedEvent(streamCall)}}, 11 * m, ErrInactivity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := New("http://stub.invalid", "stub", tc.events)
				start := time.Now()
				out, err := client.Turn(t.Context(), nil, nil)
				elapsed := time.Since(start)
				if elapsed != tc.elapsed || !errors.Is(err, tc.want) || (len(out) > 0) != (tc.want == nil) {
					t.Fatalf("after %v got %s, %v; want %v, %v", elapsed, out, err, tc.elapsed, tc.want)
				}
			})
		})
	}
}

func TestFirstOutputOverride(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 250 * time.Millisecond
		stream := timedStream{{time.Second, completedEvent(finalMessage)}}
		client := NewWithFirstOutput("http://stub.invalid", "stub", stream, timeout)
		standard := New("http://stub.invalid", "stub", stream)
		start := time.Now()
		if out, err := client.Turn(t.Context(), nil, nil); !errors.Is(err, ErrFirstOutput) || out != nil || time.Since(start) != timeout {
			t.Fatalf("custom timeout: after %v got %s, %v", time.Since(start), out, err)
		}
		if out, err := standard.Turn(t.Context(), nil, nil); err != nil || len(out) != 1 {
			t.Fatalf("default timeout: got %s, %v", out, err)
		}
	})
}

func TestFreshRequestTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := New("http://stub.invalid", "stub", timedStream{{55 * time.Minute, completedEvent(finalMessage)}})
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Hour)
		defer cancel()
		for turn := 1; turn <= 3; turn++ {
			start := time.Now()
			out, err := client.Turn(ctx, nil, nil)
			if turn == 3 {
				if !errors.Is(err, context.DeadlineExceeded) || out != nil || time.Since(start) != 10*time.Minute {
					t.Fatalf("caller deadline: after %v got %s, %v", time.Since(start), out, err)
				}
			} else if err != nil || len(out) != 1 || time.Since(start) != 55*time.Minute {
				t.Fatalf("turn %d after %v got %s, %v", turn, time.Since(start), out, err)
			}
		}
	})
}

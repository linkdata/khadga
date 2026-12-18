package responses

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const finalMessage = `{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}`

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
		m         = time.Minute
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

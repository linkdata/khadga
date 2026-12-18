// Package responses implements one keyless, streamed Responses turn.
package responses

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/linkdata/khadga/internal/limits"
)

var (
	// ErrUnavailable signals a connection failure, not a correctable model turn.
	ErrUnavailable       = errors.New("model unavailable")
	ErrConnectionTimeout = fmt.Errorf("%w: connection timeout", ErrUnavailable)
	ErrFirstOutput       = errors.New("model first output timeout")
	ErrInactivity        = errors.New("model stream inactivity timeout")
	ErrContextLimit      = errors.New("model context budget exceeded")
)

type Client struct {
	httpClient      *http.Client
	baseURL         string
	model           string
	firstOutput     time.Duration
	contextCapacity int
	observe         func(Stats)
}

// New uses a direct connection to the relay. Tests can pass the transport
// of an in-memory httptest server instead.
func New(baseURL, model string, transport http.RoundTripper) *Client {
	return NewWithFirstOutput(baseURL, model, transport, limits.FirstOutput)
}

// NewWithFirstOutput sets the first-output timeout for each request.
func NewWithFirstOutput(baseURL, model string, transport http.RoundTripper, firstOutput time.Duration) *Client {
	if transport == nil {
		transport = relayTransport(new(net.Dialer).DialContext)
	}
	return &Client{
		httpClient: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		baseURL:         baseURL,
		model:           model,
		firstOutput:     firstOutput,
		contextCapacity: limits.ContextCapacity,
	}
}

// Bound connection establishment separately from waiting for the first
// headers and output. No proxy lookup or automatic retries on reused sockets.
func relayTransport(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, limits.Connection)
			defer cancel()
			return dial(ctx, network, addr)
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
}

func (c *Client) Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	request := map[string]any{
		"model": c.model, "input": input, "tools": tools,
		"stream": true, "store": false,
	}
	if len(tools) > 1 {
		request["parallel_tool_calls"] = false
	}
	return c.post(ctx, "/v1/responses", request, readMeasuredStream)
}

type streamReader func(io.Reader, func(), *Stats) ([]jsontext.Value, error)

func (c *Client) post(ctx context.Context, path string, request any, read streamReader) ([]jsontext.Value, error) {
	var stats *Stats
	var start, last time.Time
	if observe := c.observe; observe != nil {
		stats, start = &Stats{}, time.Now()
		defer func() {
			stats.DurationNS = time.Since(start).Nanoseconds()
			observe(*stats)
		}()
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if stats != nil {
		stats.RequestBytes = len(body)
	}
	// The synthetic model counts one context unit per serialized byte,
	// including tool definitions and all replayed items. Reserve output
	// space before sending any part of the next request.
	if len(body) > c.contextCapacity*limits.ContextPercent/100 {
		return nil, ErrContextLimit
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	// Headers and keepalives cannot extend prefill. Both timers live only
	// for this request, inside the caller's overall item deadline.
	timer := time.AfterFunc(c.firstOutput, func() { cancel(ErrFirstOutput) })
	defer func() { timer.Stop() }()
	progress := func() {
		if !timer.Stop() {
			// The timer fired. Wait for its callback to publish the cause.
			<-ctx.Done()
			return
		}
		if stats != nil {
			now := time.Now()
			if last.IsZero() {
				stats.PrefillNS = now.Sub(start).Nanoseconds()
			} else {
				stats.MaxPauseNS = max(stats.MaxPauseNS, now.Sub(last).Nanoseconds())
			}
			last = now
		}
		timer = time.AfterFunc(limits.Inactivity, func() { cancel(ErrInactivity) })
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrConnectionTimeout
		}
		if stats != nil {
			stats.Disconnect = disconnected(err)
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP status %d", ErrUnavailable, res.StatusCode)
	}
	if mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err != nil || mediaType != "text/event-stream" {
		return nil, errors.New("expected a model event stream")
	}
	output, err := read(res.Body, progress, stats)
	if stats != nil && err != nil && !last.IsZero() {
		stats.MaxPauseNS = max(stats.MaxPauseNS, time.Since(last).Nanoseconds())
	}
	if cause := context.Cause(ctx); cause != nil {
		if stats != nil {
			stats.Disconnect = false
		}
		return nil, cause
	}
	return output, err
}

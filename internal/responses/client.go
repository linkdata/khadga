// Package responses implements one keyless, streamed Responses turn.
package responses

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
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
	endpoint        string
	model           string
	firstOutput     time.Duration
	contextCapacity int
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
		endpoint:        baseURL + "/v1/responses",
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
	body, err := json.Marshal(map[string]any{
		"model": c.model, "input": input, "tools": tools,
		"stream": true, "store": false,
	})
	if err != nil {
		return nil, err
	}
	// The synthetic model counts one context unit per serialized byte,
	// including tool definitions and all replayed items. Reserve output
	// space before sending any part of the next request.
	if len(body) > c.contextCapacity*limits.ContextPercent/100 {
		return nil, ErrContextLimit
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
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
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP status %d", ErrUnavailable, res.StatusCode)
	}
	if mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err != nil || mediaType != "text/event-stream" {
		return nil, errors.New("expected a model event stream")
	}
	output, err := readStream(res.Body, progress)
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	return output, err
}

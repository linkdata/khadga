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
)

var (
	// ErrUnavailable signals a connection failure, not a correctable model turn.
	ErrUnavailable = errors.New("model unavailable")
	ErrFirstOutput = errors.New("model first output timeout")
	ErrInactivity  = errors.New("model stream inactivity timeout")
)

type Client struct {
	httpClient *http.Client
	endpoint   string
	model      string
}

// New uses a direct connection to the relay. Tests can pass the transport
// of an in-memory httptest server instead.
func New(baseURL, model string, transport http.RoundTripper) *Client {
	// No proxy lookup, redirects, or reused connections that could be retried.
	if transport == nil {
		transport = &http.Transport{
			DialContext:        (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
			DisableKeepAlives:  true,
			DisableCompression: true,
		}
	}
	return &Client{
		httpClient: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		endpoint: baseURL + "/v1/responses",
		model:    model,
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
	timer := time.AfterFunc(time.Hour, func() { cancel(ErrFirstOutput) })
	defer func() { timer.Stop() }()
	progress := func() {
		if !timer.Stop() {
			// The timer fired. Wait for its callback to publish the cause.
			<-ctx.Done()
			return
		}
		timer = time.AfterFunc(10*time.Minute, func() { cancel(ErrInactivity) })
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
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

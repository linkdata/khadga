package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/linkdata/khadga/internal/limits"
)

const (
	SocketPath = "/run/model.sock"
	modelPath  = "/v1/responses"
	chatPath   = "/v1/chat/completions"
)

type Relay struct {
	Socket string
	stop   func()
}

func (r *Relay) Close() { r.stop() }

// Transport keeps model requests in the supervisor when tools run in
// separate namespaces without a relay mount.
func (r *Relay) Transport() http.RoundTripper { return pinnedTransport("unix", r.Socket) }

// StartRelay runs on the host. Bind only the socket into this attempt's
// sandbox. The synthetic upstream must be a numeric loopback address.
func StartRelay(ctx context.Context, upstream string) (*Relay, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, ok := strings.CutPrefix(upstream, "http://")
	target, err := netip.ParseAddrPort(host)
	if !ok || err != nil || !target.Addr().IsLoopback() || target.Addr().Zone() != "" || target.Port() == 0 {
		return nil, errors.New("expected a loopback model URL with a port")
	}
	return startSocket(ctx, relayHandler(pinnedTransport("tcp", target.String()), modelPath))
}

func startSocket(ctx context.Context, handler http.Handler) (*Relay, error) {
	dir, err := os.MkdirTemp("/tmp", "khadga-relay-")
	if err != nil {
		return nil, err
	}
	socket := filepath.Join(dir, "model.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		os.Remove(dir)
		return nil, err
	}
	// A Unix listener unlinks its socket on close.
	stop := serveHandler(ctx, listener, handler, func() { os.Remove(dir) })
	return &Relay{Socket: socket, stop: stop}, nil
}

// ServeRelay exposes the Responses endpoint on the worker's private loopback.
func ServeRelay(ctx context.Context, port int) (string, func(), error) {
	return serveRelay(ctx, port, modelPath)
}

// ServeChatRelay exposes only Chat Completions on the worker's private loopback.
func ServeChatRelay(ctx context.Context, port int) (string, func(), error) {
	return serveRelay(ctx, port, chatPath)
}

func serveRelay(ctx context.Context, port int, path string) (string, func(), error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if port < 1 || port > 65535 {
		return "", nil, errors.New("invalid relay port")
	}
	info, err := os.Lstat(SocketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return "", nil, errors.New("missing model relay socket")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return "", nil, err
	}
	handler := relayHandler(pinnedTransport("unix", SocketPath), path)
	return "http://" + listener.Addr().String(), serveHandler(ctx, listener, handler, nil), nil
}

// Dial only the host-selected destination. A fresh transport uses neither
// proxy discovery nor any worker-supplied network address.
func pinnedTransport(network, address string) *http.Transport {
	dialer := net.Dialer{Timeout: limits.Connection}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout: limits.Connection,
		DisableKeepAlives:   true,
		DisableCompression:  true,
	}
}

func serveHandler(ctx context.Context, listener net.Listener, handler http.Handler, cleanup func()) func() {
	server := &http.Server{
		Handler:        handler,
		ReadTimeout:    30 * time.Second,
		MaxHeaderBytes: 16 << 10,
		BaseContext:    func(net.Listener) context.Context { return ctx },
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve(listener)
	}()
	closeAll := sync.OnceFunc(func() {
		server.Close()
		<-done
		if cleanup != nil {
			cleanup()
		}
	})
	stop := context.AfterFunc(ctx, closeAll)
	return func() {
		stop()
		closeAll()
	}
}

// Build a new request at both boundaries. Caller-supplied URLs, credentials
// and headers never reach the model. RoundTrip cannot follow redirects.
func relayHandler(target http.RoundTripper, path string) http.HandlerFunc {
	return relayTo(target, "http://model", path, "")
}

func relayTo(target http.RoundTripper, origin, path, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.RequestURI != path {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limits.RequestBytes))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, origin+path, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := target.RoundTrip(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		kind, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if res.StatusCode != http.StatusOK || err != nil || kind != "text/event-stream" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.Copy(streamWriter{w}, res.Body)
	}
}

type streamWriter struct{ http.ResponseWriter }

func (w streamWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}

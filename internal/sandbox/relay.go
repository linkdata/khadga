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
)

type Relay struct {
	Socket string
	stop   func()
}

func (r *Relay) Close() { r.stop() }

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
	stop := serveRelay(ctx, listener, "tcp", target.String(), func() { os.Remove(dir) })
	return &Relay{Socket: socket, stop: stop}, nil
}

// ServeRelay exposes the mounted socket on the worker's private loopback.
func ServeRelay(ctx context.Context, port int) (string, func(), error) {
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
	return "http://" + listener.Addr().String(), serveRelay(ctx, listener, "unix", SocketPath, nil), nil
}

func serveRelay(ctx context.Context, listener net.Listener, network, address string, cleanup func()) func() {
	dialer := net.Dialer{Timeout: limits.Connection}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	server := &http.Server{
		Handler:        relayHandler(transport),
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
func relayHandler(target http.RoundTripper) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.RequestURI != modelPath {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://model"+modelPath, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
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

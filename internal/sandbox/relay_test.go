package sandbox

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelayTargets(t *testing.T) {
	for _, target := range []string{
		"http://localhost:1234", "https://127.0.0.1:1234", "http://192.0.2.1:1234",
		"http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:1234/other",
	} {
		if r, err := StartRelay(t.Context(), target); err == nil {
			r.Close()
			t.Errorf("accepted %q", target)
		}
	}
}

func TestRelayRequestBoundary(t *testing.T) {
	const prefix = `{"input":"`
	atLimit := prefix + strings.Repeat("x", 16<<20-len(prefix)-2) + `"}`
	var calls atomic.Int32
	upstream := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.RequestURI != modelPath || r.Host != "model" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "text/event-stream" {
			t.Errorf("unexpected model request: %v %v %v", r.Method, r.RequestURI, r.Header)
		}
		w.Header().Set("Location", "http://stub.invalid/")
		w.Header().Set("Content-Type", "text/event-stream")
		body, _ := io.ReadAll(r.Body)
		if string(body) == "redirect" {
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		if string(body) != atLimit {
			t.Errorf("unexpected upstream body of %d bytes", len(body))
		}
		io.WriteString(w, "data: {}\n\n")
	}))
	handler := relayHandler(upstream.Client().Transport, modelPath)
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", modelPath, "", 403},
		{"POST", chatPath, "{}", 403},
		{"POST", modelPath + "?query", "", 403},
		{"POST", "http://stub.invalid" + modelPath, "", 403},
		{"POST", modelPath, atLimit, 200},
		{"POST", modelPath, atLimit + " ", 413},
		{"POST", modelPath, "redirect", 502},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "untrusted")
		req.Header.Set("Cookie", "test=1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want || w.Header().Get("Location") != "" {
			t.Fatalf("%s %s: got status %d, headers %v", tc.method, tc.path, w.Code, w.Header())
		}
		if tc.want == 200 && (!w.Flushed || w.Body.String() != "data: {}\n\n") {
			t.Fatal("response was not streamed")
		}
	}
	if calls.Load() != 2 {
		t.Errorf("received %d upstream requests, want 2", calls.Load())
	}
}

func TestRelayStreamingAndCleanup(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires local sockets")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	disconnected := make(chan struct{})
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, ": keepalive\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-r.Context().Done():
			close(disconnected)
		case <-ctx.Done():
		}
	}))
	defer stub.Close()
	relay, err := StartRelay(ctx, stub.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	// Use a temporary worker port outside the namespace in this test.
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serveHandler(ctx, inner, relayHandler(pinnedTransport("unix", relay.Socket), modelPath), nil)()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+inner.Addr().String()+modelPath, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if line, err := bufio.NewReader(res.Body).ReadString('\n'); err != nil || line != ": keepalive\n" {
		t.Fatalf("streamed data %q, err %v", line, err)
	}
	relay.Close()
	select {
	case <-disconnected:
	case <-ctx.Done():
		t.Fatal("model request outlived relay")
	}
	if _, err := os.Stat(filepath.Dir(relay.Socket)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("relay directory not removed: %v", err)
	}
}

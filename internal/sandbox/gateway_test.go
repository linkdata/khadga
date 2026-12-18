package sandbox

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGatewayTargets(t *testing.T) {
	const host = "gateway.invalid"
	checkRejected := func(name string, port int, token, want string) {
		t.Helper()
		if relay, err := StartGateway(t.Context(), name, port, token); err == nil {
			relay.Close()
			t.Fatal("invalid gateway accepted")
		} else if err.Error() != want {
			t.Fatal("unexpected gateway diagnostic")
		}
	}
	for _, token := range []string{"", " ", "test value", "test\r\nvalue", "test\t", "test\u00a0value", "test\x00"} {
		checkRejected("::1", 443, token, "invalid gateway credential")
	}
	for _, bad := range []string{"", host + ":443", "https://" + host, "user@" + host, host + "/path", host + "?query", host + "#fragment", "::1%zone"} {
		checkRejected(bad, 443, "fixture", "invalid gateway host or port")
	}
	for _, port := range []int{0, -1, 65536} {
		checkRejected("::1", port, "fixture", "invalid gateway host or port")
	}
	checkRejected("192.0.2.1", 443, "fixture", "gateway must resolve only to private or loopback addresses")
	private := netip.MustParseAddr("fd00::1")
	loopback := netip.IPv6Loopback()
	public := netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		addrs []netip.Addr
		want  string
	}{
		{[]netip.Addr{private, loopback}, "[fd00::1]:443"},
		{[]netip.Addr{loopback}, "[::1]:443"},
		{[]netip.Addr{loopback, public}, ""},
		{[]netip.Addr{public}, ""},
		{[]netip.Addr{netip.IPv6Unspecified()}, ""},
		{[]netip.Addr{loopback.WithZone("zone")}, ""},
		{nil, ""},
	} {
		n := 0
		got, err := gatewayAddress(t.Context(), host, 443, func(_ context.Context, network, name string) ([]netip.Addr, error) {
			n++
			if network != "ip" || name != host {
				t.Fatal("unexpected lookup")
			}
			if tc.addrs == nil {
				return nil, errors.New("private lookup details for " + name)
			}
			return tc.addrs, nil
		})
		if n != 1 || got != tc.want || (err == nil) != (tc.want != "") || (err != nil && strings.Contains(err.Error(), host)) {
			t.Fatal("unexpected gateway resolution or diagnostic")
		}
	}
}

func TestChatRelayBoundaries(t *testing.T) {
	const chat = "/v1/chat/completions"
	var calls atomic.Int32
	upstream := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.RequestURI != chat || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("unexpected gateway request")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	host := relayTo(upstream.Client().Transport, "http://gateway.invalid", chatPath, "fixture")
	var forwarded atomic.Int32
	socket := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.RequestURI != chat || r.Header.Get("Authorization") != "" {
			t.Error("unexpected worker request")
		}
		host(w, r)
	}))
	worker := relayHandler(socket.Client().Transport, chatPath)
	for _, relay := range []http.HandlerFunc{worker, host} {
		for _, path := range []string{modelPath, chat + "?query", chat + "/", chat} {
			req := httptest.NewRequest("POST", path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer untrusted")
			res := httptest.NewRecorder()
			relay(res, req)
			if path == chat {
				if res.Code != 200 || res.Body.String() != "data: [DONE]\n\n" {
					t.Fatal("chat stream did not reach caller")
				}
			} else if res.Code != 403 {
				t.Fatalf("unexpected status %d for %s", res.Code, path)
			}
		}
	}
	if forwarded.Load() != 1 || calls.Load() != 2 {
		t.Fatal("unexpected chat relay request count")
	}
}

func TestGatewayTLS(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires local sockets")
	}
	const token = "fixture"
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || r.TLS.ServerName != "example.com" || r.Host != "example.com:443" ||
			r.Method != "POST" || r.RequestURI != modelPath || r.Header.Get("Authorization") != "Bearer "+token ||
			r.Header.Get("Cookie") != "" || r.Header.Get("X-Worker") != "" {
			t.Error("unexpected gateway request")
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Location", "https://example.com/elsewhere")
		w.Header().Set("X-Private", token)
		if string(body) == "redirect" {
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		io.WriteString(w, "data: {}\n\n")
	}))
	defer server.Close()
	// Pin the TCP dial to the local test server while authenticating its
	// certificate by DNS name. Trust only the test certificate.
	transport := pinnedTransport("tcp", server.Listener.Addr().String())
	transport.TLSClientConfig = &tls.Config{RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	for _, tc := range []struct {
		origin, path, body string
		want               int
	}{
		{"https://example.com:443", modelPath, "{}", 200},
		{"https://example.com:443", modelPath, "redirect", 502},
		{"https://example.com:443", "/other", "{}", 403},
		{"https://wrong.invalid:443", modelPath, "{}", 502},
	} {
		req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		req.Host = "worker.invalid"
		req.Header.Set("Authorization", "Bearer untrusted")
		req.Header.Set("Cookie", "untrusted")
		req.Header.Set("X-Worker", "untrusted")
		res := httptest.NewRecorder()
		relayTo(transport, tc.origin, modelPath, token)(res, req)
		if res.Code != tc.want || res.Header().Get("Location") != "" || res.Header().Get("X-Private") != "" ||
			(res.Code != 200 && res.Body.Len() != 0) || (res.Code == 200 && res.Body.String() != "data: {}\n\n") {
			t.Fatalf("unexpected gateway response with status %d", res.Code)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected request reached the gateway")
	}
}

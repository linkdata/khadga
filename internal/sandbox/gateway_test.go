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
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/linkdata/khadga/internal/settings"
)

func TestGatewayTargets(t *testing.T) {
	const host = "gateway.invalid"
	model := settings.Defaults().Model
	checkRejected := func(name string, port int, token, want string) {
		t.Helper()
		model.Host, model.Port = name, port
		if relay, err := StartGateway(t.Context(), model, token, false); err == nil {
			relay.Close()
			t.Fatal("invalid gateway accepted")
		} else if err.Error() != want {
			t.Fatal("unexpected gateway diagnostic")
		}
	}
	for _, token := range []string{"", " ", "test value", "test\r\nvalue", "test\t", "test\u00a0value", "test\x00", strings.Repeat("x", settings.MaxTokenBytes+1)} {
		checkRejected("::1", 443, token, "invalid gateway credential")
	}
	for _, bad := range []string{"", host + ":443", "https://" + host, "user@" + host, host + "/path", host + "?query", host + "#fragment", "::1%zone", "1.2.3"} {
		checkRejected(bad, 443, "fixture", "model.host: required hostname or IP address")
	}
	for _, port := range []int{0, -1, 65536} {
		checkRejected("::1", port, "fixture", "model.port: required integer from 1 to 65535")
	}
	checkRejected("192.0.2.1", 443, "fixture", "gateway must resolve only to private or loopback addresses")
	model.Scheme, model.Auth = "http", "none"
	checkRejected("::1", 80, "fixture", "invalid gateway credential")
	checkRejected("192.0.2.1", 80, "", "gateway must resolve only to private or loopback addresses")
	model.Scheme = "ftp"
	checkRejected("::1", 80, "", "model.scheme: expected http or https")
	model.Scheme, model.Auth = "https", "basic"
	checkRejected("::1", 443, "fixture", "model.auth: expected bearer or none")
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

func TestGatewayTransports(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires local sockets")
	}
	for _, scheme := range []string{"http", "https"} {
		for _, auth := range []string{"none", "bearer"} {
			for _, path := range []string{modelPath, chatPath} {
				t.Run(scheme+"/"+auth+path, func(t *testing.T) {
					testGatewayTransport(t, scheme, auth, path)
				})
			}
		}
	}
}

func testGatewayTransport(t *testing.T, scheme, auth, path string) {
	var token string
	var wantAuth []string
	if auth == "bearer" {
		token = "fixture"
		wantAuth = []string{"Bearer fixture"}
	}
	var calls atomic.Int32
	start := httptest.NewServer
	if scheme == "https" {
		start = httptest.NewTLSServer
	}
	server := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if (r.TLS != nil) != (scheme == "https") || r.TLS != nil && r.TLS.ServerName != "example.com" ||
			r.Host != "example.com:8443" || r.Method != "POST" || r.RequestURI != path ||
			!slices.Equal(r.Header.Values("Authorization"), wantAuth) ||
			r.Header.Get("Cookie") != "" || r.Header.Get("X-Worker") != "" {
			t.Error("unexpected gateway request")
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Location", scheme+"://example.com/elsewhere")
		w.Header().Set("X-Private", "fixture")
		if string(body) == "redirect" {
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		io.WriteString(w, "data: {}\n\n")
	}))
	defer server.Close()
	// Dial loopback but authenticate the configured name with the test certificate.
	transport := pinnedTransport("tcp", server.Listener.Addr().String())
	if scheme == "https" {
		transport.TLSClientConfig = &tls.Config{RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	}
	check := func(host, requestPath, body string, want int) {
		t.Helper()
		model := settings.Model{Scheme: scheme, Auth: auth, Host: host, Port: 8443}
		req := httptest.NewRequest("POST", requestPath, strings.NewReader(body))
		req.Host = "worker.invalid"
		req.Header.Set("Authorization", "Bearer untrusted")
		req.Header.Set("Cookie", "untrusted")
		req.Header.Set("X-Worker", "untrusted")
		res := httptest.NewRecorder()
		gatewayHandler(model, token, path == chatPath, transport)(res, req)
		if res.Code != want || res.Header().Get("Location") != "" || res.Header().Get("X-Private") != "" ||
			(res.Code != 200 && res.Body.Len() != 0) || (res.Code == 200 && res.Body.String() != "data: {}\n\n") {
			t.Fatalf("unexpected gateway response with status %d", res.Code)
		}
	}
	check("example.com", path, "{}", 200)
	check("example.com", path, "redirect", 502)
	other := chatPath
	if path == chatPath {
		other = modelPath
	}
	check("example.com", other, "{}", 403)
	if scheme == "https" {
		check("wrong.invalid", path, "{}", 502)
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected request reached the gateway")
	}
}

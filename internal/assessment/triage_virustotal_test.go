package assessment

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type lookupTransport struct{ calls int }

func (s *lookupTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls++
	return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"NotFoundError"}}`))}, nil
}

func TestVirusTotalConsentAndRecovery(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const secret = "lookup-key-test"
	call := `@digest:virustotal|{"sha256":"` + hash("ABC") + `"}`
	transport := new(lookupTransport)
	x := newTriageTrial(t, call, draftABC)
	x.ops.vt.Transport = transport
	x.draft(2, 0)
	if transport.calls != 0 || !strings.Contains(x.requests()[1], "No cached report") || !strings.Contains(x.live.String(), "VirusTotal cache only.") {
		t.Fatal("expected keyless cache-only startup")
	}

	for _, role := range []string{"call virustotal", "tool virustotal", "compaction"} {
		t.Run(role, func(t *testing.T) {
			x := newTriageTrial(t, call, "No reputation data available.", "@"+readByte(0), draftABC)
			x.ops.vt.Transport = transport
			x.cfg.VirusTotal.APIKey = secret
			x.closeAfter(1)
			// The opt-out on resume also covers a pending online lookup.
			x.opts.NoVirusTotal = role != "call virustotal"
			x.cut(role, 0)
			x.opts.NoVirusTotal = true
			x.draft(4, 1)
			requests := x.requests()
			if transport.calls != 0 || strings.Contains(requests[0], "sends the digest") != (role == "call virustotal") || !strings.Contains(requests[1], "VirusTotal cache only") || !strings.Contains(requests[2], "Cache only.") {
				t.Fatal("wrong lookup mode after restart")
			}
			chat := readProject(t, x.dir, ".khadga/chat.jsonl")
			if strings.Count(chat, `"role":"tool"`) != 2 || len(x.state().Receipts) != 1 || strings.Contains(chat+x.live.String()+strings.Join(requests, ""), secret) {
				t.Fatal("lost or duplicated lookup, or exposed key")
			}
		})
	}

	// The opt-out lasts one invocation. A pending query uses the new mode.
	y := newTriageTrial(t, strings.Replace(call, hash("ABC"), hash("DEF"), 1), draftABC)
	y.ops.vt.Transport = new(lookupTransport)
	y.cfg.VirusTotal.APIKey = secret
	y.opts.NoVirusTotal = true
	y.cut("call virustotal", 0)
	y.opts.NoVirusTotal = false
	y.draft(2, 0)
	if !strings.Contains(y.requests()[0], "Cache only.") || !strings.Contains(y.requests()[1], "VirusTotal online:") {
		t.Fatal("resume did not restore the configured default")
	}

	// When a completed online lookup is interrupted before the next request,
	// replay the saved result and serve another query from the keyless cache.
	x = newTriageTrial(t, call, strings.Replace(call, "@digest:", "@again:", 1), draftABC)
	x.ops.vt.Transport = transport
	x.cfg.VirusTotal.APIKey = secret
	x.cut("tool virustotal", 0)
	if !strings.Contains(x.live.String(), "VirusTotal online lookups enabled") {
		t.Fatal("expected online startup with a configured key")
	}
	x.cfg.VirusTotal.APIKey = ""
	x.draft(3, 0)
	if transport.calls != 1 || !strings.Contains(x.requests()[1], "VirusTotal online:") || !strings.Contains(x.requests()[2], "VirusTotal cache (may be stale)") || strings.Contains(readProject(t, x.dir, ".khadga/run.json"), secret) {
		t.Fatal("did not preserve the saved result and keyless cache")
	}
}

func TestRejectedVirusTotalCall(t *testing.T) {
	x := newTriageTrial(t, `@bad:virustotal|{"sha256":"filename"}`, "@"+readByte(0), draftABC)
	x.draft(3, 1)
	if !strings.Contains(x.requests()[1], "Validation error") {
		t.Fatal("did not return a validation error")
	}
}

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
	x := newTriageTrial(t)
	x.opts.VirusTotal = true
	x.ops.vt.Transport = transport
	x.reject("virustotal.api_key")

	for _, role := range []string{"call virustotal", "tool virustotal", "compaction"} {
		t.Run(role, func(t *testing.T) {
			x := newTriageTrial(t, call, "No reputation data available.", "@"+readByte(0), draftABC)
			x.ops.vt.Transport = transport
			x.cfg.VirusTotal.APIKey = secret
			x.closeAfter(1)
			// An interrupted online intent requires a fresh opt-in before execution.
			x.opts.VirusTotal = role == "call virustotal"
			x.cut(role, 0)
			x.opts.VirusTotal = false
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

	// When a completed online lookup is interrupted before the next request,
	// replay the saved result and serve another query from the keyless cache.
	x = newTriageTrial(t, call, strings.Replace(call, "@digest:", "@again:", 1), draftABC)
	x.ops.vt.Transport = transport
	x.cfg.VirusTotal.APIKey = secret
	x.opts.VirusTotal = true
	x.cut("tool virustotal", 0)
	x.opts.VirusTotal = false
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

package virustotal

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func bucketBytes(t *testing.T, hash string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".cache", "khadga", "virustotal", hash[:2]))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParse(t *testing.T) {
	h := strings.Repeat("AB", 32)
	for _, raw := range []string{`{}`, `{"sha256":"file.exe"}`, fmt.Sprintf(`{"sha256":"%s"}`, strings.Repeat("g", 64)), fmt.Sprintf(`{"sha256":"%s","refresh":"true"}`, h), fmt.Sprintf(`{"sha256":"%s","url":"other"}`, h)} {
		if _, err := Parse(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	q, err := Parse(fmt.Sprintf(`{"sha256":"%s","refresh":true}`, h))
	if err != nil || !q.Refresh || q.SHA256 != strings.ToLower(h) {
		t.Fatalf("bad query %+v %v", q, err)
	}
}

func TestLookup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	hash := strings.Repeat("ab", 32)
	const key = "fake-test-key"
	n := 0
	code := 200
	ok := fmt.Sprintf(`{"data":{"type":"file","id":"%[1]s","attributes":{"sha256":"%[1]s","last_analysis_date":123,"last_analysis_stats":{"malicious":2,"undetected":30},"popular_threat_classification":{"suggested_threat_label":"sample.a"},"names":["redact-me"]}}}`, hash)
	body := ok
	c := Client{CacheBytes: 32768, Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		n++
		if req.Method != "GET" || req.URL.String() != "https://www.virustotal.com/api/v3/files/"+hash || req.Header.Get("x-apikey") != key || req.Body != nil {
			t.Fatal("wrong request")
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://elsewhere.invalid/"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	check := func(refresh, fail bool, count int, want ...string) {
		t.Helper()
		text, err := c.Lookup(t.Context(), Query{SHA256: hash, Refresh: refresh})
		if (err != nil) != fail || n != count || strings.Contains(text+fmt.Sprint(err), key) || strings.Contains(text, "redact-me") {
			t.Fatalf("%d calls, result %s error %v", n, text, err)
		}
		for _, s := range want {
			if !strings.Contains(text+fmt.Sprint(err), s) {
				t.Fatalf("missing %s in %s, %v", s, text, err)
			}
		}
	}
	check(false, false, 0, "No cached report")
	check(true, true, 0, "requires online")
	if _, err := os.Stat(filepath.Join(home, ".cache")); !os.IsNotExist(err) {
		t.Fatal("empty offline cache created files")
	}
	c.Key = key
	if _, err := c.Lookup(t.Context(), Query{SHA256: "../", Refresh: true}); err == nil || n != 0 {
		t.Fatal("unsafe digest")
	}
	check(false, false, 1, "online", `"found":true`, `"malicious":2`, "sample.a", "retrieved_utc", "last_analysis_unix")
	check(false, false, 1, "cache", "may be stale")
	c.Key = ""
	check(false, false, 1, "cache", "sample.a")
	c.Key = key
	for _, bad := range []struct {
		status int
		data   string
	}{
		{301, key}, {401, key}, {429, key}, {503, key}, {404, "{}"}, {200, "{"}, {200, strings.Replace(ok, hash, strings.Repeat("a", 64), 1)}, {200, ok + strings.Repeat(" ", 4<<20)},
	} {
		code, body = bad.status, bad.data
		before := bucketBytes(t, hash)
		check(true, true, n+1)
		if !bytes.Equal(before, bucketBytes(t, hash)) {
			t.Fatal("failed refresh promoted the cached report")
		}
		check(false, false, n, "cache", "sample.a")
	}
	code, body = 404, `{"error":{"code":"NotFoundError"}}`
	check(true, false, n+1, "online", `"found":false`)
	check(false, false, n, "cache", `"found":false`)
	code, body = 200, ok
	check(true, false, n+1, "online", "sample.a")
	c.Key = ""
	check(false, false, n, "sample.a")
	c.Key = key
	if err := os.Chmod(filepath.Join(home, ".cache", "khadga"), 0755); err != nil {
		t.Fatal(err)
	}
	check(false, true, n, "cache unavailable")
	check(true, true, n, "cache unavailable")
}

func TestNegativeExpiry(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	h := strings.Repeat("3", 64)
	r := report{SHA256: h, Retrieved: time.Now().UTC().Add(-25 * time.Hour)}
	at := r.Retrieved.Add(24 * time.Hour)
	if r.expired(at.Add(-time.Nanosecond)) || !r.expired(at) || !r.expired(r.Retrieved.Add(-time.Second)) {
		t.Fatal("negative entry must expire exactly 24 hours after retrieval")
	}
	calls := 0
	c := Client{CacheBytes: 32768, Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"NotFoundError"}}`))}, nil
	})}
	store := func() {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.cache(t.Context(), h, data, nil); err != nil {
			t.Fatal(err)
		}
	}
	store()
	q := Query{SHA256: h}
	before := bucketBytes(t, h)
	if got, err := c.Lookup(t.Context(), q); err != nil || calls != 0 || !strings.Contains(got, "expired") || strings.Contains(got, "found") {
		t.Fatalf("expired offline: %s %v", got, err)
	}
	if !bytes.Equal(before, bucketBytes(t, h)) {
		t.Fatal("promoted an expired negative")
	}
	c.Key = "fixture"
	for _, prefix := range []string{"VirusTotal online", "VirusTotal cache"} {
		got, err := c.Lookup(t.Context(), q)
		if err != nil || calls != 1 || !strings.HasPrefix(got, prefix) || !strings.Contains(got, `"found":false`) {
			t.Fatalf("negative renewal: %s %v", got, err)
		}
	}
	r.Found = true
	r.Stats = &stats{}
	store()
	if got, err := c.Lookup(t.Context(), q); err != nil || calls != 1 || !strings.Contains(got, `"found":true`) {
		t.Fatalf("zero detections: %s %v", got, err)
	}
}

func TestPrivateLRU(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: 32768}
	path := filepath.Join(home, ".cache", "khadga", "virustotal", "00")
	lookup := func(i int, write bool) bool {
		t.Helper()
		var data []byte
		if write {
			data = bytes.Repeat([]byte("x"), 3400)
		}
		got, err := c.cache(t.Context(), fmt.Sprintf("%064x", i), data, nil)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 || st.Size() > c.CacheBytes {
			t.Fatalf("unsafe or excessive cache: %v %v", st, err)
		}
		return len(got) > 0
	}
	lookup(1, true)
	for i := 2; i <= 10; i++ {
		if !lookup(1, false) {
			t.Fatal("hot entry evicted")
		}
		lookup(i, true)
	}
	if lookup(2, false) || !lookup(1, false) || !lookup(10, false) {
		t.Fatal("wrong eviction order")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.cache(t.Context(), strings.Repeat("a", 64), nil, nil); err == nil {
		t.Fatal("public cache accepted")
	}
}

func TestRejectCacheSymlink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Symlink(t.TempDir(), filepath.Join(home, ".cache")); err != nil {
		t.Fatal(err)
	}
	c := Client{CacheBytes: 32768}
	if _, err := c.cache(t.Context(), strings.Repeat("a", 64), []byte("record"), nil); err == nil {
		t.Fatal("followed symlink")
	}
}

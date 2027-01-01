// Package virustotal looks up SHA-256 reports in the supervisor, never in a worker.
package virustotal

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

//go:embed cache.py
var cacheScript string

type Client struct {
	CacheBytes int64
	Key        string // Empty means cache only, even when a key exists in local settings.
	Transport  http.RoundTripper
}

type Query struct {
	SHA256  string `json:"sha256"`
	Refresh bool   `json:"refresh"`
}

func Parse(raw string) (Query, error) {
	var q Query
	if len(raw) > 1024 || json.Unmarshal([]byte(raw), &q, json.RejectUnknownMembers(true)) != nil || len(q.SHA256) != 64 {
		return Query{}, errors.New("virustotal expects a 64-digit hexadecimal sha256 and optional boolean refresh")
	}
	if _, err := hex.DecodeString(q.SHA256); err != nil {
		return Query{}, errors.New("invalid SHA-256 digest")
	}
	q.SHA256 = strings.ToLower(q.SHA256)
	return q, nil
}

type stats struct {
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Harmless   int `json:"harmless"`
	Undetected int `json:"undetected"`
}

// Only these fields can enter the cache or the model conversation.
type report struct {
	SHA256    string    `json:"sha256"`
	Retrieved time.Time `json:"retrieved_utc"`
	Found     bool      `json:"found"`
	Scanned   int64     `json:"last_analysis_unix,omitzero"`
	Stats     *stats    `json:"last_analysis_stats,omitempty"`
	Label     string    `json:"suggested_threat_label,omitempty"`
}

// Only a confirmed unknown hash expires. A known file with zero detections
// is still a file report. Don't extend negative results after a clock rollback.
func (r report) expired(now time.Time) bool {
	age := now.Sub(r.Retrieved)
	return !r.Found && (age < 0 || age >= 24*time.Hour)
}

func (c Client) Lookup(ctx context.Context, q Query) (string, error) {
	// Recheck at the network boundary, including calls recovered from disk.
	if b, err := hex.DecodeString(q.SHA256); err != nil || len(b) != 32 {
		return "", errors.New("invalid SHA-256 digest")
	}
	q.SHA256 = strings.ToLower(q.SHA256)
	if q.Refresh && c.Key == "" {
		return "", errors.New("VirusTotal cache only. Refresh requires online access. No verdict")
	}
	// A broken cache isn't a miss. Check it before disclosure, even on refresh.
	data, err := c.cache(ctx, q.SHA256, nil)
	if err != nil {
		return "", err
	}
	if len(data) > 0 {
		var r report
		if len(data) > 4096 || json.Unmarshal(data, &r, json.RejectUnknownMembers(true)) != nil || r.SHA256 != q.SHA256 || r.Retrieved.IsZero() {
			return "", errors.New("invalid cached VirusTotal report")
		}
		if r.expired(time.Now()) {
			if c.Key == "" {
				return "VirusTotal cache only. Negative result expired. No verdict.", nil
			}
		} else if !q.Refresh {
			return "VirusTotal cache (may be stale): " + string(data), nil
		}
	}
	if c.Key == "" {
		return "VirusTotal cache only. No cached report. No verdict.", nil
	}
	r, err := c.fetch(ctx, q.SHA256)
	if err != nil {
		return "", err
	}
	data, err = json.Marshal(r)
	if err != nil {
		return "", errors.New("invalid VirusTotal report")
	}
	if _, err = c.cache(ctx, q.SHA256, data); err != nil {
		return "VirusTotal online (cache write failed): " + string(data), nil
	}
	return "VirusTotal online: " + string(data), nil
}

func (c Client) cache(ctx context.Context, hash string, report []byte) ([]byte, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return nil, errors.New("VirusTotal cache requires an absolute HOME")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-S", "-B", "-c", cacheScript, home, strconv.FormatInt(c.CacheBytes, 10))
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.Stdin = io.MultiReader(strings.NewReader(hash+"\n"), bytes.NewReader(report))
	data, err := cmd.Output()
	if err != nil {
		return nil, errors.New("VirusTotal cache unavailable. Check private cache permissions and /usr/bin/python3 with sqlite3")
	}
	return data, nil
}

func (c Client) fetch(ctx context.Context, hash string) (report, error) {
	const base = "https://www.virustotal.com/api/v3/files/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+hash, nil)
	if err != nil {
		return report{}, errors.New("invalid VirusTotal request")
	}
	req.Header.Set("x-apikey", c.Key)
	client := http.Client{Timeout: 30 * time.Second, Transport: c.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return report{}, errors.New("VirusTotal request failed. No verdict")
	}
	defer res.Body.Close()
	var reply struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
		Data struct {
			Type       string `json:"type"`
			ID         string `json:"id"`
			Attributes struct {
				SHA256         string `json:"sha256"`
				Scanned        int64  `json:"last_analysis_date"`
				Stats          *stats `json:"last_analysis_stats"`
				Classification struct {
					Label string `json:"suggested_threat_label"`
				} `json:"popular_threat_classification"`
			} `json:"attributes"`
		} `json:"data"`
	}
	switch res.StatusCode {
	case http.StatusOK, http.StatusNotFound:
	case http.StatusTooManyRequests:
		return report{}, errors.New("VirusTotal rate limit reached. Continue without a verdict. Do not retry now")
	default:
		return report{}, fmt.Errorf("VirusTotal HTTP %d. No verdict", res.StatusCode)
	}
	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	invalid := errors.New("invalid or mismatched VirusTotal response. No verdict")
	if err != nil || len(body) > limit || json.Unmarshal(body, &reply) != nil {
		return report{}, invalid
	}
	r := report{SHA256: hash, Retrieved: time.Now().UTC()}
	if res.StatusCode == http.StatusNotFound {
		if reply.Error.Code != "NotFoundError" {
			return report{}, invalid
		}
		return r, nil
	}
	a := reply.Data.Attributes
	if reply.Data.Type != "file" || reply.Data.ID != hash || a.SHA256 != hash {
		return report{}, invalid
	}
	r.Found, r.Scanned, r.Stats = true, a.Scanned, a.Stats
	if s := a.Classification.Label; len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool { return r < '!' || r > '~' }) < 0 {
		r.Label = s
	}
	return r, nil
}

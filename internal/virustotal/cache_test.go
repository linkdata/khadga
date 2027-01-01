package virustotal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Deliberately mix entries from the same bucket and different ones.
func TestGlobalLRU(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: 100000}
	entry := func(i int, put bool) []byte {
		t.Helper()
		var val []byte
		if put {
			val = bytes.Repeat([]byte{byte(i)}, 3900)
		}
		got, err := c.cache(t.Context(), fmt.Sprintf("%02x%062x", i%4, i), val)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for i := range 20 {
		entry(i, true)
	}
	// Touch an old entry, then shrink on a miss. Exactly eight fit.
	entry(1, false)
	c.CacheBytes = 32768
	entry(40, false)
	for i := range 20 {
		v := entry(i, false)
		if (len(v) > 0) != (i == 1 || i >= 13) {
			t.Fatalf("incorrect eviction for %d", i)
		}
	}
	entry(1, true)
	entry(20, true)
	if len(entry(13, false)) != 0 || len(entry(1, false)) == 0 {
		t.Fatal("replacement did not promote the key")
	}
	var total int64
	for i := range 4 {
		f, err := os.Stat(filepath.Join(home, ".cache", "khadga", "virustotal", fmt.Sprintf("%02x", i)))
		if err != nil {
			t.Fatal(err)
		}
		total += f.Size()
	}
	if total > c.CacheBytes {
		t.Fatal("over budget")
	}
}

func TestCacheConcurrent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := Client{CacheBytes: 32768}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if _, err := c.cache(t.Context(), fmt.Sprintf("%064x", i), []byte{byte(i)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := (Client{}).cache(t.Context(), fmt.Sprintf("%064x", 0), nil); !errors.Is(err, errCache) {
		t.Fatal("uninitialized client must not evict records")
	}
	for i := range 12 {
		got, err := c.cache(t.Context(), fmt.Sprintf("%064x", i), nil)
		if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("missing %d: %v", i, err)
		}
	}
}

func TestCacheInterruption(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: 32768}
	k := strings.Repeat("a", 64)
	if _, err := c.cache(t.Context(), k, []byte("original")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".cache", "khadga", "virustotal")
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if _, err = c.cache(ctx, k, []byte("blocked")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock ignored: %v", err)
	}
	tmp := filepath.Join(dir, ".tmp-interrupted")
	if err = os.WriteFile(tmp, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	got, err := c.cache(t.Context(), k, nil)
	if err != nil || string(got) != "original" {
		t.Fatal("lost prior value")
	}
	if _, err = os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("stale temporary file")
	}
	p := filepath.Join(dir, "aa")
	if err = os.Truncate(p, 8+frame+3); err != nil {
		t.Fatal(err)
	}
	c.Key = "fake"
	c.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		t.Fatal("corrupt cache caused online disclosure")
		return nil, nil
	})
	if _, err = c.Lookup(t.Context(), Query{SHA256: k}); !errors.Is(err, errCache) {
		t.Fatalf("accepted torn data: %v", err)
	}
}

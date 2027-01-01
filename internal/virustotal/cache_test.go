package virustotal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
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
		got, err := c.cache(t.Context(), fmt.Sprintf("%02x%062x", i%4, i), val, nil)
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
			if _, err := c.cache(t.Context(), fmt.Sprintf("%064x", i), []byte{byte(i)}, nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := (Client{}).cache(t.Context(), fmt.Sprintf("%064x", 0), nil, nil); !errors.Is(err, errCache) {
		t.Fatal("uninitialized client must not evict records")
	}
	for i := range 12 {
		got, err := c.cache(t.Context(), fmt.Sprintf("%064x", i), nil, nil)
		if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("missing %d: %v", i, err)
		}
	}
}

func TestFullBucketEvictsLocally(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: maxBucket + overhead + frame + maxValue}
	older := strings.Repeat("f", 64)
	value := make([]byte, maxValue)
	if _, err := c.cache(t.Context(), older, value, nil); err != nil {
		t.Fatal(err)
	}
	// Fill the next bucket in one write instead of rewriting it thousands of times.
	const count = (maxBucket - overhead) / (frame + maxValue)
	buf := make([]byte, overhead+count*(frame+maxValue))
	binary.BigEndian.PutUint64(buf, count+1)
	for i := range count {
		rec := buf[8+i*(frame+maxValue):]
		binary.BigEndian.PutUint64(rec, uint64(i+2))
		binary.BigEndian.PutUint16(rec[8:], maxValue)
		binary.BigEndian.PutUint64(rec[frame-8:], uint64(i))
	}
	trailer := len(buf) - crc32.Size
	binary.BigEndian.PutUint32(buf[trailer:], crc32.ChecksumIEEE(buf[:trailer]))
	path := filepath.Join(home, ".cache", "khadga", "virustotal", "00")
	if err := os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.cache(t.Context(), fmt.Sprintf("%064x", count), value, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := c.cache(t.Context(), older, nil, nil); err != nil || len(got) == 0 {
		t.Fatalf("evicted an unrelated prefix: %v", err)
	}
	if got, err := c.cache(t.Context(), strings.Repeat("0", 64), nil, nil); err != nil || len(got) != 0 {
		t.Fatalf("oldest entry survived: %v", err)
	}
	if got, err := c.cache(t.Context(), fmt.Sprintf("%064x", count), nil, nil); err != nil || !bytes.Equal(got, value) {
		t.Fatalf("new entry missing: %v", err)
	}
}

func TestCacheInterruption(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: 32768, Key: "fake", Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent a request with an unavailable cache")
		return nil, nil
	})}
	k := strings.Repeat("a", 64)
	if _, err := c.cache(t.Context(), k, []byte("original"), nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".cache", "khadga", "virustotal")
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer cancel()
		if _, err := c.cache(ctx, k, []byte("blocked"), nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller timeout lost: %v", err)
		}
		if _, err := c.Lookup(t.Context(), Query{SHA256: k}); err == nil ||
			!errors.Is(err, errBusy) || !strings.Contains(err.Error(), "without a verdict") {
			t.Fatalf("unclear lock timeout: %v", err)
		}
	})
	tmp := filepath.Join(dir, ".tmp-interrupted")
	if err = os.WriteFile(tmp, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	got, err := c.cache(t.Context(), k, nil, nil)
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
	if _, err = c.Lookup(t.Context(), Query{SHA256: k}); !errors.Is(err, errCache) {
		t.Fatalf("accepted torn data: %v", err)
	}
}

func TestCacheFailedReplacement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write through directory permissions")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: 32768}
	k := strings.Repeat("a", 64)
	if _, err := c.cache(t.Context(), k, []byte("original"), nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".cache", "khadga", "virustotal")
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if _, err := c.cache(t.Context(), k, []byte("replacement"), nil); !errors.Is(err, errCache) {
		t.Fatalf("unexpected replacement result: %v", err)
	}
	if got, err := c.cache(t.Context(), k, nil, nil); err != nil || string(got) != "original" {
		t.Fatalf("failed promotion lost the original: %v", err)
	}
}

func TestDamagedDigestStopsLookup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Client{CacheBytes: 32768, Key: "fake", Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("a damaged key became an online miss")
		return nil, nil
	})}
	k := strings.Repeat("a", 64)
	if _, err := c.cache(t.Context(), k, make([]byte, maxValue), nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".cache", "khadga", "virustotal", "aa")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[8+frame-1] ^= 1 // Keep the prefix and framing intact.
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, refresh := range []bool{false, true} {
		if _, err := c.Lookup(t.Context(), Query{SHA256: k, Refresh: refresh}); !errors.Is(err, errCache) {
			t.Fatalf("accepted damaged key: %v", err)
		}
	}
	// Evicting a different prefix must not discard or re-checksum damaged data.
	c.CacheBytes = 2 * maxValue
	if _, err := c.cache(t.Context(), strings.Repeat("b", 64), make([]byte, maxValue), nil); !errors.Is(err, errCache) {
		t.Fatalf("evicted a damaged bucket: %v", err)
	}
	if !bytes.Equal(data, bucketBytes(t, k)) {
		t.Fatal("damaged bucket was rewritten")
	}
}

func TestCacheRejectsUnsafeFiles(t *testing.T) {
	for _, name := range []string{"stray", "oversize", "linked", "lock-link", "lock-mode"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			c := Client{CacheBytes: 32768}
			k := strings.Repeat("a", 64)
			if _, err := c.cache(t.Context(), k, []byte("original"), nil); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(home, ".cache", "khadga", "virustotal")
			path := filepath.Join(dir, "aa")
			lock := filepath.Join(dir, ".lock")
			var err error
			switch name {
			case "stray":
				err = os.WriteFile(filepath.Join(dir, name), nil, 0600)
			case "oversize":
				err = os.Truncate(path, maxBucket+1)
			case "linked":
				err = os.Link(path, filepath.Join(home, name))
			case "lock-link":
				err = os.Link(lock, filepath.Join(home, name))
			case "lock-mode":
				err = os.Chmod(lock, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.cache(t.Context(), k, nil, nil); !errors.Is(err, errCache) {
				t.Fatalf("accepted unsafe file: %v", err)
			}
		})
	}
}

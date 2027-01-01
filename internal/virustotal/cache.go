package virustotal

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
)

var errCache = errors.New("VirusTotal cache unavailable. Check ownership, permissions and contents of ~/.cache/khadga/virustotal")

// Lock the directory, since replacing a bucket changes its inode. Do not
// create a directory for a miss or hold the lock during an HTTP request.
func (c Client) cache(ctx context.Context, hash string, value []byte) ([]byte, error) {
	key, err := hex.DecodeString(hash)
	if err != nil || len(key) != 32 || len(value) > maxValue || c.CacheBytes < 8+frame+maxValue {
		return nil, errCache
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return nil, errCache
	}
	dir, err := os.OpenFile(home, syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, errCache
	}
	for _, part := range []string{".cache", "khadga", "virustotal"} {
		if len(value) > 0 {
			if err = syscall.Mkdirat(int(dir.Fd()), part, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				dir.Close()
				return nil, errCache
			}
		}
		sub, err := localfile.OpenAt(dir, part, syscall.O_DIRECTORY)
		dir.Close()
		if errors.Is(err, os.ErrNotExist) && len(value) == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, errCache
		}
		dir = sub
		mask := os.FileMode(0077)
		if part == ".cache" {
			mask = 0022
		}
		if _, err := private(dir, mask); err != nil {
			dir.Close()
			return nil, err
		}
	}
	defer dir.Close()
	lockCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		if err := lockCtx.Err(); err != nil {
			return nil, err
		}
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK {
			return nil, errCache
		}
		time.Sleep(10 * time.Millisecond)
	}
	return updateCache(ctx, dir, c.CacheBytes, strings.ToLower(hash[:2]), key, value)
}

func private(f *os.File, mask os.FileMode) (os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil || st.Mode().Perm()&mask != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errCache
	}
	return st, nil
}

// Each bucket covers one SHA-256 prefix. An 8-byte newest sequence is
// followed by records in LRU order: sequence (8), size (2), digest (32),
// payload (size). Sequence numbers, unlike wall time, also order rapid hits.
const (
	frame    = 8 + 2 + 32
	maxValue = 4096
	// Bound a single allocation independently of the configured byte limit.
	// An average bucket in a full 1 GB cache holds about 4 MB.
	maxBucket = 64 << 20
)

type bucket struct {
	name     string
	src      io.ReaderAt
	end, off int64
	oldest   uint64
}

func (b *bucket) advance() error {
	var head [10]byte
	if _, err := b.src.ReadAt(head[:], b.off); err != nil {
		return errCache
	}
	n := binary.BigEndian.Uint16(head[8:])
	if n == 0 || n > maxValue {
		return errCache
	}
	b.off += frame + int64(n)
	if b.off > b.end {
		return errCache
	}
	if b.off == b.end {
		b.oldest = 0
	} else {
		if _, err := b.src.ReadAt(head[:8], b.off); err != nil || binary.BigEndian.Uint64(head[:]) <= b.oldest {
			return errCache
		}
		b.oldest = binary.BigEndian.Uint64(head[:])
	}
	return nil
}

// Rebuild just the requested bucket. A hit moves the original bytes to the
// end, preserving the retrieval time for negative entries.
func touch(data, key, value []byte, next uint64) ([]byte, []byte, error) {
	var prev uint64
	for off := 8; off < len(data); {
		rec := data[off:]
		if len(rec) < frame {
			return nil, nil, errCache
		}
		seq := binary.BigEndian.Uint64(rec)
		n := int(binary.BigEndian.Uint16(rec[8:]))
		if seq <= prev || seq >= next || n == 0 || n > maxValue || len(rec) < frame+n || rec[10] != key[0] {
			return nil, nil, errCache
		}
		prev = seq
		if bytes.Equal(rec[10:frame], key) {
			if len(value) == 0 {
				value = bytes.Clone(rec[frame : frame+n])
			}
			data = append(data[:off], rec[frame+n:]...)
		} else {
			off += frame + n
		}
	}
	if prev != binary.BigEndian.Uint64(data) {
		return nil, nil, errCache
	}
	if len(value) == 0 {
		return data, nil, nil
	}
	binary.BigEndian.PutUint64(data, next)
	data = binary.BigEndian.AppendUint64(data, next)
	data = binary.BigEndian.AppendUint16(data, uint16(len(value)))
	data = append(data, key...)
	return append(data, value...), value, nil
}

func updateCache(ctx context.Context, dir *os.File, limit int64, name string, key, value []byte) ([]byte, error) {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, errCache
	}
	var buckets []*bucket
	var total int64
	var newest uint64
	data := make([]byte, 8)
	for _, file := range names {
		if strings.HasPrefix(file, ".tmp-") {
			if syscall.Unlinkat(int(dir.Fd()), file) != nil {
				return nil, errCache
			}
			continue
		}
		if len(file) != 2 || strings.Trim(file, "0123456789abcdef") != "" {
			return nil, errCache
		}
		f, err := localfile.OpenAt(dir, file, os.O_RDONLY)
		if err != nil {
			return nil, errCache
		}
		defer f.Close()
		st, err := private(f, 0077)
		if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() <= 8+frame || st.Size() > maxBucket {
			return nil, errCache
		}
		var head [16]byte
		if _, err := f.ReadAt(head[:], 0); err != nil {
			return nil, errCache
		}
		last, first := binary.BigEndian.Uint64(head[:8]), binary.BigEndian.Uint64(head[8:])
		if first == 0 || last < first || last == ^uint64(0) {
			return nil, errCache
		}
		newest = max(newest, last)
		if file == name {
			data = make([]byte, st.Size(), st.Size()+frame+maxValue)
			if _, err = io.ReadFull(f, data); err != nil {
				return nil, errCache
			}
			continue
		}
		total += st.Size()
		buckets = append(buckets, &bucket{file, f, st.Size(), 8, first})
	}
	data, got, err := touch(data, key, value, newest+1)
	if err != nil {
		return nil, err
	}
	if len(data) > maxBucket {
		return nil, errCache
	}
	if len(data) > 8 {
		total += int64(len(data))
		buckets = append(buckets, &bucket{name, bytes.NewReader(data), int64(len(data)), 8, binary.BigEndian.Uint64(data[8:])})
	}
	// Evict globally, even when the operator reduced the budget. Advance
	// cursors first so each affected bucket needs only one atomic rewrite.
	for total > limit {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var victim *bucket
		for _, b := range buckets {
			if b.oldest != 0 && (victim == nil || b.oldest < victim.oldest) {
				victim = b
			}
		}
		if victim == nil {
			return nil, errCache
		}
		start := victim.off
		if err := victim.advance(); err != nil {
			return nil, err
		}
		total -= victim.off - start
		if victim.off == victim.end {
			total -= 8
		}
	}
	// Write the requested bucket last. An interruption can evict a cold
	// entry early, but never leaves a half-written value or a stale index.
	for _, b := range buckets {
		if b.off == 8 && (b.name != name || len(got) == 0) {
			continue
		}
		if b.off == b.end {
			if syscall.Unlinkat(int(dir.Fd()), b.name) != nil {
				return nil, errCache
			}
			continue
		}
		buf := data
		if b.name == name {
			buf = append(data[:8], data[b.off:]...)
		} else {
			buf = make([]byte, 8+b.end-b.off)
			if _, err := b.src.ReadAt(buf[:8], 0); err != nil {
				return nil, errCache
			}
			if _, err := b.src.ReadAt(buf[8:], b.off); err != nil {
				return nil, errCache
			}
		}
		if localfile.Replace(dir, b.name, buf) != nil {
			// A failed promotion doesn't invalidate a successful cache read.
			if len(value) == 0 && len(got) > 0 {
				return got, nil
			}
			return nil, errCache
		}
	}
	return got, nil
}

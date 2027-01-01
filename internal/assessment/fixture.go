package assessment

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
)

const brief = "Which guest activities do the two disk logs describe? What do the memory byte matches establish?\n"

var markers = [...]string{"ISFTEST_ENV=envmarker42", "ISFTEST-KMSG test kernel log line", guestPath}

// Sources contains only the observations offered to the model.
type Inventory struct {
	Images        []imageInput       `json:"images,omitempty"`
	Origins       []string           `json:"origins,omitempty"`
	InventoryOnly string             `json:"inventory_only,omitempty"`
	Files         []evidenceFile     `json:"files,omitempty"`
	Inputs        []sandbox.Input    `json:"inputs,omitempty"` // Live triage only. Never part of inventory.json.
	Sources       string             `json:"sources"`
	Exports       [maxSources]export `json:"exports,omitzero"`
	DiskSHA256    string             `json:"disk_sha256"`
	MemorySHA256  string             `json:"memory_sha256"`
	SerialSHA256  string             `json:"serial_sha256"`
	MemoryBytes   int64              `json:"memory_bytes"`
}

func (inv Inventory) manifest() string {
	return fmt.Sprintf("%s  evidence/disk.img\n%s  evidence/mem.raw\n%s  evidence/serial.log\n",
		inv.DiskSHA256, inv.MemorySHA256, inv.SerialSHA256)
}

func fixtureDir(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(abs[1:], "/") {
		next, err := localfile.OpenAt(dir, part, syscall.O_DIRECTORY)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func input(dir *os.File, name string, limit int64) (*os.File, int64, error) {
	f, err := localfile.OpenAt(dir, name, os.O_RDONLY)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() < 1 || info.Size() > limit {
		f.Close()
		return nil, 0, errors.Join(err, fmt.Errorf("invalid synthetic %s", name))
	}
	return f, info.Size(), nil
}

func smallInput(dir *os.File, name string, limit int64) ([]byte, error) {
	f, size, err := input(dir, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil || int64(len(data)) != size {
		return nil, errors.Join(err, fmt.Errorf("size changed for %s", name))
	}
	return data, nil
}

func initFixture(root *os.File) error {
	info, err := root.Stat()
	if err != nil || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.Join(err, errors.New("expected a private project"))
	}
	if _, err := root.Readdirnames(1); err != io.EOF {
		return errors.New("expected an empty project")
	}
	for _, name := range []string{"evidence", "case", "report"} {
		if err := syscall.Mkdirat(int(root.Fd()), name, 0700); err != nil {
			return err
		}
	}
	return nil
}

func prepare(project, guest string) error {
	root, err := fixtureDir(project)
	if err != nil {
		return err
	}
	defer root.Close()
	src, err := fixtureDir(guest)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := initFixture(root); err != nil {
		return err
	}
	ev, err := localfile.OpenAt(root, "evidence", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer ev.Close()
	if _, err := guestArtifacts(src, ev); err != nil {
		return err
	}
	if err := localfile.Create(ev, "disk.img", diskImage()); err != nil {
		return err
	}
	work, err := localfile.OpenAt(root, "case", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer work.Close()
	if err := syscall.Mkdirat(int(work.Fd()), "exports", 0700); err != nil {
		return err
	}
	for _, name := range []string{"log.md", "findings.md", "review.md"} {
		if err := localfile.Create(work, name, nil); err != nil {
			return err
		}
	}
	report, err := localfile.OpenAt(root, "report", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer report.Close()
	if err := localfile.Create(report, "cited-files.sha256", nil); err != nil {
		return err
	}
	return localfile.Create(root, "case-brief.md", []byte(brief))
}

func inspect(project string) (Inventory, error) {
	ev, err := fixtureDir(filepath.Join(project, "evidence"))
	if err != nil {
		return Inventory{}, err
	}
	defer ev.Close()
	if names, err := ev.Readdirnames(4); err != nil || len(names) != 3 {
		return Inventory{}, errors.New("unexpected synthetic input inventory")
	}
	disk, err := smallInput(ev, "disk.img", diskBytes)
	if err != nil {
		return Inventory{}, err
	}
	logs, err := diskLogs(disk)
	if err != nil {
		return Inventory{}, err
	}
	inv, err := guestArtifacts(ev, nil)
	if err != nil {
		return Inventory{}, err
	}
	inv.DiskSHA256 = fmt.Sprintf("%x", sha256.Sum256(disk))
	inv.Sources = "BOOT.LOG\n" + logs["BOOT.LOG"] + "AUDIT.LOG\n" + logs["AUDIT.LOG"] +
		"MEMORY\nRaw byte matches only. These strings do not prove runtime activity.\n" + strings.Join(markers[:], "\n") + "\n"
	return inv, nil
}

// Gate every RAM open on the synthetic guest's boot checks. A nil destination
// rechecks the prepared files without writing anything.
func guestArtifacts(src, dst *os.File) (Inventory, error) {
	serial, err := smallInput(src, "serial.log", 1<<20)
	if err != nil {
		return Inventory{}, err
	}
	text := strings.ReplaceAll(string(serial), "\r\n", "\n")
	if !strings.Contains("\n"+text+"\n", "\nISFTEST-READY\n") || strings.Contains(text, "ISFTEST-MISSING") ||
		strings.Contains(text, "Kernel panic") || strings.Contains(text, "Unknown symbol") || strings.Contains(text, "insmod:") {
		return Inventory{}, errors.New("synthetic guest boot checks failed")
	}
	mem, size, err := input(src, "mem.raw", 3<<30)
	if err != nil {
		return Inventory{}, err
	}
	defer mem.Close()
	digest := sha256.New()
	var sink io.Writer = digest
	var output *os.File
	if dst != nil {
		if err := localfile.Create(dst, "serial.log", serial); err != nil {
			return Inventory{}, err
		}
		output, err = localfile.OpenAt(dst, "mem.raw", os.O_CREATE|os.O_EXCL|os.O_WRONLY)
		if err != nil {
			return Inventory{}, err
		}
		sink = io.MultiWriter(digest, output)
	}
	err = checkMarkers(io.TeeReader(io.LimitReader(mem, size+1), sink), size)
	if output != nil {
		err = errors.Join(err, output.Close())
	}
	if err != nil {
		return Inventory{}, err
	}
	return Inventory{MemorySHA256: fmt.Sprintf("%x", digest.Sum(nil)), MemoryBytes: size,
		SerialSHA256: fmt.Sprintf("%x", sha256.Sum256(serial))}, nil
}

func checkMarkers(r io.Reader, size int64) error {
	var seen [len(markers)]bool
	var overlap int
	for _, marker := range markers {
		overlap = max(overlap, len(marker)-1)
	}
	buf := make([]byte, 128<<10)
	tail := 0
	for {
		n, err := r.Read(buf[tail:])
		size -= int64(n)
		window := buf[:tail+n]
		for i, marker := range markers {
			if !seen[i] && bytes.Contains(window, []byte(marker)) {
				seen[i] = true
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		// Retain the longest possible split prefix without hashing it twice.
		tail = min(len(window), overlap)
		copy(buf, window[len(window)-tail:])
	}
	if size != 0 {
		return errors.New("synthetic RAM size changed")
	}
	for _, hit := range seen {
		if !hit {
			return errors.New("missing synthetic RAM marker")
		}
	}
	return nil
}

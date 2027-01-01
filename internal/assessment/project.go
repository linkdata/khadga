package assessment

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

const (
	inventoried       = "INVENTORIED"
	inventoryPath     = "case/inventory.json"
	maxInventoryBytes = 8 << 20
)

type evidenceFile struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func (inv Inventory) inventoryJSON() ([]byte, error) {
	data, err := json.Marshal(inv.Files)
	if err != nil || len(data) >= maxInventoryBytes {
		return nil, errors.New("evidence inventory too large or invalid")
	}
	return append(data, '\n'), nil
}

// The worker reports counts on the same pipe as the final inventory.
// Neither evidence names nor contents are needed for live progress.
type hashProgress struct {
	File  int   `json:"file"`
	Done  int64 `json:"done"`
	Total int64 `json:"total"`
}

type hashMeter struct {
	hashProgress
	out  io.Writer
	last time.Time
}

func (m *hashMeter) Write(b []byte) (int, error) {
	m.Done += int64(len(b))
	if m.Done < m.Total && time.Since(m.last) >= 5*time.Second {
		if err := send(m.out, result{Hashing: &m.hashProgress}); err != nil {
			return 0, err
		}
		m.last = time.Now()
	}
	return len(b), nil
}

func inspectProject(project string) (Inventory, error) {
	return projectInventory(project, nil, false)
}

// Walk only the pinned read-only evidence tree. Larger files are hashed
// as streams. Never present a partial text selection as full coverage.
func projectInventory(project string, progress io.Writer, triage bool) (Inventory, error) {
	root := filepath.Join(project, "evidence")
	var inv Inventory
	remaining := int64(maxExportBytes)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() || !utf8.ValidString(path) || len(inv.Files) >= 10000 {
			return errors.New("invalid or oversized evidence inventory")
		}
		dir, err := fixtureDir(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer dir.Close()
		f, err := localfile.OpenAt(dir, d.Name(), os.O_RDONLY)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return errors.New("expected a regular evidence file with one link")
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		i := len(inv.Files)
		entry := evidenceFile{ID: fmt.Sprintf("S%d", i+1), Name: name, Bytes: info.Size()}
		if triage && entry.Bytes == 0 {
			return fmt.Errorf("empty evidence file %s. Check the files in evidence/", entry.ID)
		}
		// Only the generated fixture family opts in to image analysis.
		// ReadAt leaves the stream at zero for the independent inventory hash.
		if !triage && i < maxImages && entry.Bytes == diskBytes {
			data := make([]byte, diskBytes)
			if _, err := f.ReadAt(data, 0); err != nil {
				return err
			}
			if string(data[3:11]) == "KHADGA  " {
				files, valid := inspectFixture(data)
				inv.Images = append(inv.Images, imageInput{Digest: hash(string(data)), Valid: valid, Files: files})
			}
		}
		if !triage && i < maxExports && entry.Bytes > 0 && entry.Bytes <= remaining {
			data, err := io.ReadAll(io.LimitReader(f, entry.Bytes+1))
			if err != nil || int64(len(data)) != entry.Bytes {
				return errors.Join(err, errors.New("evidence changed during inventory"))
			}
			entry.SHA256 = hash(string(data))
			inv.Exports[i] = export{Text: string(data), SHA256: entry.SHA256}
			remaining -= entry.Bytes
		} else {
			if !triage && inv.InventoryOnly == "" {
				switch {
				case i >= maxExports:
					inv.InventoryOnly = fmt.Sprintf("more than %d files", maxExports)
				case entry.Bytes == 0:
					inv.InventoryOnly = "empty evidence file"
				default:
					inv.InventoryOnly = fmt.Sprintf("evidence exceeds %d bytes", maxExportBytes)
				}
			}
			remaining = -1
			dig := sha256.New()
			var dst io.Writer = dig
			if progress != nil {
				meter := &hashMeter{hashProgress: hashProgress{File: i + 1, Total: entry.Bytes}, out: progress, last: time.Now()}
				dst = io.MultiWriter(dig, meter)
			}
			n, err := io.Copy(dst, f)
			if err != nil || n != entry.Bytes {
				return errors.Join(err, errors.New("evidence changed during inventory"))
			}
			entry.SHA256 = fmt.Sprintf("%x", dig.Sum(nil))
		}
		after, err := f.Stat()
		input := sandbox.Identify(name, info)
		if err != nil || input != sandbox.Identify(name, after) {
			return errors.Join(err, errors.New("evidence changed during inventory"))
		}
		if triage {
			inv.Inputs = append(inv.Inputs, input)
		}
		inv.Files = append(inv.Files, entry)
		return nil
	})
	if err != nil {
		return Inventory{}, err
	}
	if len(inv.Files) == 0 {
		return Inventory{}, errors.New("evidence directory contains no files")
	}
	if triage {
		return inv, nil
	}
	if _, err := inv.inventoryJSON(); err != nil {
		return Inventory{}, err
	}
	if len(inv.Images) > 0 && len(inv.Images) != len(inv.Files) {
		inv.InventoryOnly = fmt.Sprintf("image checks require a complete set of 1 to %d generated images", maxImages)
	}
	if len(inv.Images) == len(inv.Files) {
		for i := range inv.Files {
			inv.Files[i].ID = fmt.Sprintf("I%d", i+1)
		}
		plan, err := inv.imagePlan()
		if err != nil {
			return Inventory{}, err
		}
		inv.Exports, inv.Origins, inv.Sources = plan.exports, plan.origins, plan.sources
		inv.InventoryOnly = ""
		return inv, nil
	}
	if inv.InventoryOnly == "" {
		text, err := inv.observations()
		if err == nil {
			inv.Sources = text
			return inv, nil
		}
		inv.InventoryOnly = err.Error()
	}
	// No binary data or partial text goes to the model or the checkpoint.
	inv.Images, inv.Origins = nil, nil
	inv.Exports = [maxSources]export{}
	return inv, nil
}

// Lock the actual project before deciding whether this is a first start.
// A missing checkpoint in an existing state directory is a conflict.
func RunProject(ctx context.Context, project string, cfg settings.Settings, opt Options) (Metrics, error) {
	return runProject(ctx, project, cfg, opt, triageOps{now: time.Now, execute: sandbox.Run})
}

func runProject(ctx context.Context, project string, cfg settings.Settings, opt Options, ops triageOps) (Metrics, error) {
	s := run{monitor: opt.Monitor}
	s.Outcome = "INCOMPLETE"
	if opt.Resume || len(opt.Exports) != 0 || opt.FullReport || opt.Brief != "" && !opt.Triage {
		return s.Metrics, errors.New("invalid project options")
	}
	abs, err := filepath.Abs(project)
	if err != nil {
		return s.Metrics, err
	}
	dir, err := fixtureDir(abs)
	if err != nil {
		return s.Metrics, err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return s.Metrics, fmt.Errorf("project is busy: %w. Wait for the other process to finish before retrying", err)
		}
		return s.Metrics, fmt.Errorf("lock project: %w", err)
	}
	s.project, s.projectDir = abs, dir
	root := filepath.Join(abs, ".khadga")
	if _, err := os.Lstat(root); err == nil {
		opt.Resume = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return s.Metrics, err
	}
	if !opt.Resume {
		for _, name := range []string{"case", "report"} {
			if _, err := os.Lstat(filepath.Join(abs, name)); !errors.Is(err, os.ErrNotExist) {
				return s.Metrics, fmt.Errorf("project conflict: %s already exists or is inaccessible. Preserve this folder and start in a new project with its own evidence/", name)
			}
		}
	}
	if opt.Triage {
		return s.triage(ctx, cfg, opt, ops)
	}
	if err := opt.checkGateway(cfg.Model); err != nil {
		return s.Metrics, err
	}
	if err := checkEvidenceDir(dir); err != nil {
		return s.Metrics, err
	}
	s.Guidance, err = readGuidance(dir)
	if err != nil {
		return s.Metrics, err
	}
	if opt.Monitor != nil && len(s.Guidance) > 0 {
		fmt.Fprintln(opt.Monitor, "Examiner guidance can be sent to the model and retained in the private chat.")
		for _, file := range s.Guidance {
			fmt.Fprintf(opt.Monitor, "  %q\n", file.Name)
		}
	}
	m, err := s.execute(ctx, root, "", cfg, opt)
	if err != nil {
		m.Outcome, m.ReviewedSHA256 = "INCOMPLETE", ""
	}
	return m, err
}

func checkEvidenceDir(dir *os.File) error {
	ev, err := localfile.OpenAt(dir, "evidence", syscall.O_DIRECTORY)
	if err != nil {
		return fmt.Errorf("expected evidence/ in the project directory: %w", err)
	}
	_, err = ev.Readdirnames(1)
	ev.Close()
	if err == io.EOF {
		return errors.New("evidence/ is empty")
	}
	return err
}

func (s *run) initProject(ctx context.Context, turns int) error {
	result, err := s.launch(ctx, task{Activity: sandbox.Validate, Probe: true})
	if err != nil {
		return fmt.Errorf("inventory evidence: %w", err)
	}
	s.Inventory = *result.Inventory
	if len(s.Inventory.Images) > 0 {
		plan, err := s.Inventory.imagePlan()
		if err != nil || !plan.matches(s.Inventory) {
			return errors.Join(err, errors.New("invalid image exports"))
		}
		s.Items = plan.items
		if plan.sources == "" {
			s.Outcome = runbookGaps
		}
	}
	if s.Inventory.Sources != "" && turns < probeCalls+1 {
		return errors.New("project text coverage requires at least four model turns")
	}
	data, err := s.Inventory.inventoryJSON()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, name := range []string{"case", "report", ".khadga"} {
		if err := syscall.Mkdirat(int(s.projectDir.Fd()), name, 0700); err != nil {
			return err
		}
	}
	dir, err := localfile.OpenAt(s.projectDir, "case", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := localfile.Create(dir, "inventory.json", data); err != nil {
		return err
	}
	if len(s.Items) > 0 {
		if err := s.createExports(dir); err != nil {
			return err
		}
	}
	if s.Inventory.Sources != "" {
		for _, name := range []string{findingPath, reviewPath} {
			if err := localfile.Create(dir, filepath.Base(name), nil); err != nil {
				return err
			}
		}
	}
	return errors.Join(dir.Sync(), s.projectDir.Sync())
}

func checkStateFiles(dir *os.File, triage bool) error {
	names, err := dir.Readdirnames(6)
	if err != nil && err != io.EOF {
		return err
	}
	for _, name := range names {
		if triage && name == "work" {
			continue // Opened and pinned separately by triage.
		}
		if triage && name == reportMarker {
			if _, err := reportRequested(dir); err != nil {
				return err
			}
			continue
		}
		if name != "run.json" && name != "chat.jsonl" && name != "metrics.json" {
			return fmt.Errorf("unexpected private project file %q", name)
		}
		f, err := localfile.OpenAt(dir, name, os.O_RDONLY)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		f.Close()
		if err != nil {
			return err
		}
		stat := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
			return fmt.Errorf("invalid private project file %q", name)
		}
	}
	if !slices.Contains(names, "run.json") || !slices.Contains(names, "chat.jsonl") {
		return errors.New("incomplete project state: expected .khadga/run.json and chat.jsonl")
	}
	return nil
}

// Recheck the originals in a fresh read-only namespace after model work.
func (s *run) checkSubmission(ctx context.Context) error {
	if s.projectDir != nil {
		result, err := s.launch(ctx, task{Activity: sandbox.Validate, Probe: true})
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(*result.Inventory, s.Inventory) {
			return errors.New("project evidence changed")
		}
	}
	return s.reconcile()
}

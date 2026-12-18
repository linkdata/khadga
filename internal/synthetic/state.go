package synthetic

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/responses"
)

const (
	maxRecordSize = 16 << 10

	running  = "RUNNING"
	accepted = "ACCEPTED"
	blocked  = "BLOCKED"
	paused   = "PAUSED"
	stopped  = "STOPPED"
)

type Call struct {
	Attempt   int       `json:"attempt"`
	Turn      int       `json:"turn"`
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Digest    string    `json:"intended_sha256"`
	Started   time.Time `json:"started"`
	ElapsedNS int64     `json:"elapsed_ns"`
	Outcome   string    `json:"outcome"`
}

// One item, one allowed addition to an initially empty exports directory.
// A call is durable before opening the export. Even a recorded "written"
// result needs a clean final turn and an independent acceptance decision.
type record struct {
	Version  int       `json:"version"`
	Case     string    `json:"case"`
	Item     string    `json:"item"`
	Output   string    `json:"output"`
	Omit     bool      `json:"omit"`
	Revision string    `json:"revision"`
	Deadline time.Time `json:"deadline"`
	Attempts int       `json:"attempts"`
	Calls    []Call    `json:"calls"`
	Status   string    `json:"status"`
	Reason   string    `json:"reason"`
	Failure  string    `json:"failure,omitempty"`
	Accepted string    `json:"accepted_sha256"`

	CaseDeadline time.Time      `json:"case_deadline,omitzero"`
	Limits       map[string]int `json:"limits,omitempty"`
	Release      *releaseRecord `json:"release,omitempty"`
	Run          caseState      `json:"run,omitzero"`
}

func (cfg runConfig) revision(omit, heavy bool) string {
	input := fmt.Sprintf("%s\x00%s\x00%s\x00%t", prompt, outputPath, expected, omit)
	if heavy {
		input += "\x00heavy"
	}
	// Preserve existing revisions for the original synthetic defaults.
	if cfg != (Options{}).config() {
		input += fmt.Sprintf("\x00%s\x00%d\x00%d\x00%d\x00%d", cfg.model.ID, cfg.model.InnerPort, cfg.model.FirstOutputNS, cfg.model.Turns, cfg.item)
	}
	return digest([]byte(input))
}

func (r record) valid(identity string, cfg runConfig) bool {
	if r.Version != 3 || !r.validLimits(cfg) || !r.validRun() || r.Case != identity || r.Item != itemID || r.Output != outputPath ||
		r.Deadline.IsZero() || r.Attempts < 0 || r.Attempts > limits.Attempts ||
		r.Calls == nil || len(r.Calls) > 1 || len(r.Reason) > 256 || strings.ContainsAny(r.Reason, "\r\n") {
		return false
	}
	// Preparation can stop, pause or exhaust a run before its first attempt.
	if r.Attempts == 0 && ((r.Status != stopped && r.Status != paused && r.Status != blocked) || len(r.Calls) != 0) {
		return false
	}
	if len(r.Calls) == 1 {
		c := r.Calls[0]
		_, err := hex.DecodeString(c.Digest)
		if c.Attempt != r.Attempts || c.Turn < 1 || c.Turn > cfg.model.Turns || strings.TrimSpace(c.ID) == "" || len(c.ID) > 256 ||
			c.Path != outputPath || len(c.Digest) != 64 || err != nil || c.Started.IsZero() || c.ElapsedNS < 0 {
			return false
		}
		switch c.Outcome {
		case "pending", "written", "file already exists", "failed":
		default:
			return false
		}
	}
	if rel := r.Release; rel != nil {
		switch rel.Stage {
		case release.FirstReview, release.FinalReview:
		case release.Draft, release.Fix:
			if rel.Reviewed != "" || rel.Outcome != incomplete {
				return false
			}
		default:
			return false
		}
	}
	if r.Status == accepted || (r.Status == paused && r.Release != nil && r.Accepted != "") {
		return len(r.Calls) == 1 && r.Calls[0].Outcome == "written" &&
			r.Accepted == r.Calls[0].Digest && r.Accepted == digest([]byte(expected))
	}
	if r.Accepted != "" {
		return false
	}
	switch r.Status {
	case running:
		return true
	case blocked:
		return len(r.Calls) == 0 && r.Reason != ""
	case paused:
		if len(r.Calls) == 0 {
			return r.Reason == "interrupted" || r.Reason == "disk full" || r.Reason == responses.ErrUnavailable.Error() ||
				r.Reason == responses.ErrConnectionTimeout.Error() || r.Reason == errCaseDeadline.Error()
		}
		return r.Reason != ""
	case stopped:
		return r.Reason != ""
	default:
		return false
	}
}

type session struct {
	cfg        runConfig
	root, base *os.File
	saveRecord func(*os.File, string, []byte) error
	record
}

func (s *session) close() {
	if s.base != nil {
		s.base.Close()
	}
	s.root.Close() // releases the lock, including on process exit
}

// The scratch directory is private. run.json is a sibling of project/.
// Lock the directory itself since run.json is replaced on every commit.
func openSession(path string, opt Options) (*session, error) {
	root, err := os.OpenFile(filepath.Clean(path), syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	s := &session{root: root, saveRecord: localfile.Replace, cfg: opt.config()}
	if err := s.prepare(opt); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *session) prepare(opt Options) error {
	info, err := s.root.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("expected a private, owner-only synthetic scratch directory")
	}
	if err := syscall.Flock(int(s.root.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("lock synthetic run: %w", err)
	}
	if opt.Resume {
		data, err := localfile.Read(s.root, "run.json", maxRecordSize)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &s.record, json.RejectUnknownMembers(true)); err != nil {
			return fmt.Errorf("invalid private run record: %w", err)
		}
		// Version 1 had a fixed four-hour item and no case clock.
		if s.Version == 1 && s.Limits == nil && s.CaseDeadline.IsZero() {
			s.Version = 2
			s.Limits = (Options{}).config().snapshot(limits.Item, 0)
			if s.Release != nil {
				// Old records cannot prove there is a correction left.
				s.Release.Stage = release.FinalReview
			}
		}
		// Earlier records had only the S.1 decision.
		if s.Version == 2 && s.Run.Status == "" && len(s.Run.Checks) == 0 && s.Failure == "" {
			s.Version = 3
			s.Run = caseState{Status: running}
			switch s.Status {
			case paused, stopped:
				s.Run.Status, s.Run.Reason = s.Status, s.Reason
			case blocked:
				if s.Attempts > 0 {
					s.Failure = legacyFailure(s.Reason)
					s.Run.note(itemID, s.Failure)
				}
			}
		}
	} else {
		entries, err := s.root.Readdirnames(1)
		if len(entries) != 0 || err != io.EOF {
			return errors.New("a new synthetic run requires an empty directory")
		}
	}
	project, err := openDir(s.root, "project", !opt.Resume)
	if err != nil {
		return err
	}
	defer project.Close()
	s.base, err = openDir(project, "04_case", !opt.Resume)
	if err != nil {
		return err
	}
	info, err = s.base.Stat()
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	identity := fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
	if opt.Resume {
		if !s.valid(identity, s.cfg) {
			return errors.New("inconsistent run record, case identity or input revision (resume requires matching settings)")
		}
		if opt.NoCaseDeadline && !s.CaseDeadline.IsZero() {
			s.CaseDeadline = time.Time{}
			s.Limits["case_seconds"] = 0
			return s.save()
		}
		return nil
	}
	dir, err := openDir(s.base, "exports", true)
	if err != nil {
		return err
	}
	s.record = record{
		Version: 3, Case: identity, Item: itemID, Output: outputPath, Omit: opt.Omit,
		Run:      caseState{Status: running},
		Revision: s.cfg.revision(opt.Omit, opt.heavy),
	}
	s.startClocks(time.Now(), opt.heavy, opt.NoCaseDeadline)
	return dir.Close()
}

func (s *session) save() error {
	data, err := json.Marshal(s.record)
	if err != nil {
		return err
	}
	if len(data)+1 > maxRecordSize {
		return errors.New("private run record exceeds recovery limit")
	}
	return s.saveRecord(s.root, "run.json", append(data, '\n'))
}

// Only old records need to recover a cause from a fixed supervisor message.
func legacyFailure(reason string) string {
	switch reason {
	case "missing " + outputPath:
		return "missing_export"
	case "last attempt interrupted":
		return "worker_crash"
	case errItemDeadline.Error():
		return "item_deadline"
	}
	for _, failure := range attemptFailures {
		if failure.cause.Error() == reason {
			return operationalCause(failure.cause)
		}
	}
	return "invalid"
}

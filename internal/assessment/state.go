package assessment

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/sandbox"
)

// The two coverage attempts and both reviews overwrite earlier outputs.
// Keep each accepted submission so later prompts can be rebuilt exactly.
type session struct {
	Requests int       `json:"requests"`
	Deadline time.Time `json:"deadline"`
	ID       string    `json:"call_id,omitempty"`
	Path     string    `json:"path,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Content  string    `json:"content,omitempty"`
	Digest   string    `json:"intended_sha256,omitempty"`
	Outcome  string    `json:"result,omitempty"`
	Done     bool      `json:"done"`
}

type record struct {
	Version       int              `json:"version"`
	Revision      string           `json:"revision"`
	Inventory     Inventory        `json:"inventory"`
	CaseDeadline  time.Time        `json:"case_deadline"`
	FinalDeadline time.Time        `json:"final_deadline,omitzero"`
	Sessions      []session        `json:"sessions"`
	Stage         string           `json:"stage,omitempty"`
	Date          string           `json:"release_date,omitempty"`
	Stopped       bool             `json:"stopped,omitzero"`
	Replay        []jsontext.Value `json:"replay,omitempty"`
	Sequence      int              `json:"sequence"`
	Events        []entry          `json:"events,omitempty"`
	Metrics       `json:"metrics"`
}

func (s *run) lock(resume bool) error {
	info, err := s.root.Stat()
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if info.Mode().Perm() != 0700 || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("expected a private, user-owned assessment directory")
	}
	if err := syscall.Flock(int(s.root.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("lock assessment: %w", err)
	}
	s.Revision = hash(fmt.Sprintf("%s:%d:%d", s.Revision, stat.Dev, stat.Ino))
	if !resume {
		if _, err := s.root.Readdirnames(1); err != io.EOF {
			return errors.New("expected an empty assessment directory")
		}
		return nil
	}
	data, err := localfile.Read(s.root, "run.json", 4*maxEventBytes)
	if err != nil {
		return err
	}
	var saved record
	if json.Unmarshal(data, &saved, json.RejectUnknownMembers(true)) != nil || saved.Version != 1 || saved.Revision != s.Revision ||
		!maps.Equal(saved.Metrics.Limits, s.Limits) || saved.Metrics.Chat != s.Chat || saved.Metrics.Gateway != s.Gateway || !saved.valid() {
		return errors.New("invalid assessment record or changed settings")
	}
	s.record = saved
	return nil
}

func (r record) valid() bool {
	n := len(r.Sessions)
	order := [...]sandbox.Activity{sandbox.Analysis, sandbox.Analysis, sandbox.Draft, sandbox.Review, sandbox.Fix, sandbox.Review}
	m := r.Metrics
	phases := n + 1
	if r.Date != "" {
		phases++
	}
	if r.CaseDeadline.IsZero() || n > len(order) || len(m.Phases) != phases || m.Phases[0].Activity != sandbox.Validate ||
		r.Sequence < 0 || (m.Outcome != "INCOMPLETE" && m.Outcome != "COMPLETE") || (m.Outcome == "COMPLETE" && r.Date == "") {
		return false
	}
	if r.FinalDeadline.After(r.CaseDeadline) || (r.ReviewedSHA256 != "") != (!r.FinalDeadline.IsZero()) ||
		(r.ReviewedSHA256 != "" && (n != 6 || !r.Sessions[5].Done || !r.GapCaught || !r.ConflictCaught || !r.ReviewerCaught)) {
		return false
	}
	if r.Date != "" {
		if _, err := time.Parse(time.DateOnly, r.Date); err != nil || m.ReviewedSHA256 == "" || m.Phases[7].Activity != sandbox.Finalize {
			return false
		}
	}
	stage := ""
	reviews := 0
	for i, c := range r.Sessions {
		p := m.Phases[i+1]
		if p.Activity != order[i] || c.Deadline.IsZero() || c.Deadline.After(r.CaseDeadline) || (i == 1 && !c.Deadline.Equal(r.Sessions[0].Deadline)) ||
			c.Requests > m.Limits["turns"] || len(p.Turns) > c.Requests || len(p.Calls) > callsPerSession || (!c.Done && i != n-1) {
			return false
		}
		switch p.Activity {
		case sandbox.Draft:
			stage = release.Draft
		case sandbox.Fix:
			stage = release.Fix
		case sandbox.Review:
			stage, _ = release.ReserveReview(stage)
			reviews++
		}
		if !r.Stopped && !c.Done && (p.Failure != "" || len(p.Turns) > 1 || c.Outcome == "failed") {
			return false
		}
		if c.Done && (c.Outcome != "written" || len(p.Turns) != 2 || p.Failure != "" || p.Planted != (i == 0 || i == 2)) {
			return false
		}
		switch c.Outcome {
		case "":
			if c.ID != "" || c.Digest != "" || c.Content != "" || len(p.Calls) != 0 {
				return false
			}
			continue
		case "pending":
			if len(p.Calls) != 0 {
				return false
			}
		case "written", "failed":
			if len(p.Calls) != 1 || p.Calls[0].Failed != (c.Outcome == "failed") || p.Calls[0].Bytes != len(c.Content) {
				return false
			}
		default:
			return false
		}
		if c.ID == "" || c.Started.IsZero() || c.Path != destination(p.Activity) || len(c.Content) == 0 || len(c.Content) > maxText || c.Digest != hash(c.Content) || len(p.Turns) == 0 {
			return false
		}
	}
	if r.Stage != stage || m.Reviews != reviews {
		return false
	}
	if n == 0 {
		return len(r.Replay) == 0
	}
	if !r.Stopped {
		c := r.Sessions[n-1]
		if c.Done || c.ID == "" {
			return len(r.Replay) == 0
		}
		call, planted, err := (result{ID: c.ID, Output: r.Replay}).intent(n, r.Phases[n].Activity)
		return err == nil && planted == r.Phases[n].Planted && c.Content == call.Content
	}
	return true
}

var errCheckpoint = errors.New("assessment checkpoint failed")

// Save events with the transition they describe. A crash during append
// leaves an exact suffix to finish, including a possible fault injection.
func (s *run) save(events ...entry) (err error) {
	// On a failed append leave the saved suffix intact for the next supervisor.
	defer func() {
		if err != nil {
			err = errors.Join(errCheckpoint, err)
		}
	}()
	if !s.measured.IsZero() {
		s.Phases[s.next].DurationNS += time.Since(s.measured).Nanoseconds()
		s.measured = time.Now()
	}
	s.Sequence, s.Events = s.log.sequence, events
	data, err := json.Marshal(s.record)
	if err != nil {
		return err
	}
	if len(data) > 4*maxEventBytes {
		return errors.New("assessment record too large")
	}
	if err := localfile.Replace(s.root, "run.json", data); err != nil {
		return err
	}
	if err := s.flush(); err != nil {
		return err
	}
	data, err = json.Marshal(s.Metrics)
	if err != nil {
		return err
	}
	return localfile.Replace(s.root, "metrics.json", append(data, '\n'))
}

func (s *run) flush() error {
	n := len(s.Sessions)
	offset := s.log.sequence - s.Sequence
	if offset < 0 || offset > len(s.Events) || s.log.session > n || (offset > 0 && s.log.last != s.Events[offset-1]) {
		return errors.New("assessment transcript disagrees with checkpoint")
	}
	s.log.session = n
	if n > 0 {
		s.log.activity = s.Phases[n].Activity
	}
	for _, e := range s.Events[offset:] {
		if err := s.log.record(e); err != nil {
			return err
		}
	}
	return nil
}

// Mutable directories have a closed inventory. Check every slot, including
// the empty placeholders that may be writable in the analysis sandbox.
func (s *run) reconcile() error {
	expected := map[string]string{"case-brief.md": brief, "04_case/log.md": "", "04_case/findings.md": "", reviewPath: "", manifestPath: ""}
	var pending *session
	for i := range s.Sessions {
		c := &s.Sessions[i]
		switch c.Outcome {
		case "written":
			expected[c.Path] = c.Content
		case "pending":
			pending = c
		case "failed":
			return errors.New("failed direct write")
		}
	}
	if s.ReviewedSHA256 != "" {
		approved := manifest(s.Inventory, expected[coveragePath], expected[reportPath])
		if err := release.CheckReviewed(s.ReviewedSHA256, hash(approved)); err != nil {
			return err
		}
		if s.Date != "" {
			expected[manifestPath] = approved
		}
	}
	counts := map[string]int{".": 4, "04_case": 4, "04_case/exports": 0, "05_report": 1}
	if s.Date != "" {
		if _, err := os.Lstat(filepath.Join(s.project, marker)); err == nil {
			counts["04_case"]++
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	written := false
	for _, path := range []string{"case-brief.md", "04_case/log.md", "04_case/findings.md", coveragePath, reportPath, reviewPath, manifestPath} {
		dir, err := fixtureDir(filepath.Join(s.project, filepath.Dir(path)))
		if err != nil {
			return err
		}
		data, err := localfile.Read(dir, filepath.Base(path), maxText)
		dir.Close()
		want, exists := expected[path]
		if !exists && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if path == coveragePath || path == reportPath {
			counts[filepath.Dir(path)]++
		}
		switch {
		case pending != nil && pending.Path == path && hash(string(data)) == pending.Digest:
			written = true
		case exists && string(data) == want:
		case path == manifestPath && s.ReviewedSHA256 != "" && hash(string(data)) == s.ReviewedSHA256:
		default:
			return fmt.Errorf("unexpected assessment file or digest: %s", path)
		}
	}
	for path, count := range counts {
		dir, err := fixtureDir(filepath.Join(s.project, path))
		if err != nil {
			return err
		}
		names, err := dir.Readdirnames(count + 1)
		dir.Close()
		if (err != nil && err != io.EOF) || len(names) != count {
			return fmt.Errorf("unexpected assessment inventory in %s", path)
		}
	}
	if written {
		// The writer died after changing the file but before its receipt arrived.
		return s.receipt(Tool{Turn: 1, Bytes: len(pending.Content)})
	}
	return nil
}

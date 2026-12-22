package assessment

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"

	"strings"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/sandbox"
)

// The two coverage attempts and both reviews overwrite earlier outputs.
// Keep each accepted submission so later prompts can be rebuilt exactly.
type session struct {
	PromptSHA256 string    `json:"prompt_sha256"`
	Requests     int       `json:"requests"`
	Deadline     time.Time `json:"deadline"`
	ID           string    `json:"call_id,omitempty"`
	Path         string    `json:"path,omitempty"`
	Started      time.Time `json:"started,omitzero"`
	Content      string    `json:"content,omitempty"`
	Digest       string    `json:"intended_sha256,omitempty"`
	Outcome      string    `json:"result,omitempty"`
	Done         bool      `json:"done"`
}

type record struct {
	Report        *reportPlan    `json:"report,omitempty"`
	Guidance      []guidanceFile `json:"guidance,omitempty"`
	Version       int            `json:"version"`
	Revision      string         `json:"revision"`
	Inventory     Inventory      `json:"inventory"`
	CaseDeadline  time.Time      `json:"case_deadline"`
	FinalDeadline time.Time      `json:"final_deadline,omitzero"`
	Sessions      []session      `json:"sessions"`
	Stage         string         `json:"stage,omitempty"`
	Date          string         `json:"release_date,omitempty"`
	Stopped       bool           `json:"stopped,omitzero"`
	Replay        []exchange     `json:"replay,omitempty"`
	Sequence      int            `json:"sequence"`
	Events        []entry        `json:"events,omitempty"`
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
	if s.projectDir != nil {
		info, err := s.projectDir.Stat()
		if err != nil {
			return err
		}
		project := info.Sys().(*syscall.Stat_t)
		_, book, err := trustedChecklist()
		if err != nil {
			return err
		}
		s.Revision = hash(fmt.Sprintf("%s:project:%d:%d:%s:%s", s.Revision, project.Dev, project.Ino, book, guidancePrompt(s.Guidance)))
		if resume {
			if err := checkStateFiles(s.root, false); err != nil {
				return err
			}
		}
	}
	if !resume {
		if s.Probe {
			s.probeBudget()
		}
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
	if json.Unmarshal(data, &saved, json.RejectUnknownMembers(true)) != nil {
		return errors.New("invalid assessment record")
	}
	if err := checkGuidance(saved.Guidance, s.Guidance); err != nil {
		return err
	}
	if (s.projectDir != nil) != (len(saved.Inventory.Files) > 0) {
		return errors.New("wrong project or assessment mode")
	}
	if saved.Metrics.Probe {
		s.probeBudget()
	}
	if saved.Version != 1 || saved.Revision != s.Revision || (saved.Report == nil) != (s.Report == nil) ||
		s.Report != nil && *saved.Report != *s.Report ||
		!maps.Equal(saved.Metrics.Limits, s.Limits) || saved.Metrics.Chat != s.Chat || saved.Metrics.Gateway != s.Gateway || !saved.valid() {
		return errors.New("invalid assessment record or changed settings")
	}
	s.record = saved
	return nil
}

func (s *run) probeBudget() {
	s.model.Turns = min(s.model.Turns, probeTurns)
	s.Limits["turns"], s.Limits["calls"] = s.model.Turns, probeCalls
	s.Limits["attempts"], s.Limits["reviews"] = 2, 1
}

func (r record) valid() bool {
	if r.Report != nil {
		return r.validReport()
	}
	n := len(r.Sessions)
	order := []sandbox.Activity{sandbox.Analysis, sandbox.Analysis, sandbox.Draft, sandbox.Review, sandbox.Fix, sandbox.Review}
	m := r.Metrics
	if !r.validRunbook() {
		return false
	}
	if m.Outcome == inventoried && (r.Inventory.InventoryOnly == "" || r.Inventory.Exports != [maxSources]export{}) {
		return false
	}
	if m.Outcome == inventoried || m.Outcome == runbookGaps && r.Inventory.Sources == "" {
		return m.Probe && len(r.Inventory.Files) > 0 && r.Inventory.Sources == "" &&
			!r.Stopped && r.Date == "" && !r.CaseDeadline.IsZero() &&
			r.FinalDeadline.IsZero() && n == 0 && len(m.Phases) == 1 && m.Phases[0].Activity == sandbox.Validate &&
			r.Reviews == 0 && r.ReviewedSHA256 == "" && len(r.Replay) == 0 && len(r.Events) == 0 && r.Sequence == 0
	}
	if m.Probe {
		order = []sandbox.Activity{sandbox.Probe, sandbox.Review}
		if n > 0 && r.Sessions[0].Outcome == "rejected" {
			order = []sandbox.Activity{sandbox.Probe, sandbox.Probe, sandbox.Review}
		}
		sources, err := r.Inventory.observations()
		if err != nil || sources != r.Inventory.Sources || r.Date != "" || !r.FinalDeadline.IsZero() {
			return false
		}
		if m.Outcome == probePassed || m.Outcome == runbookPassed || m.Outcome == runbookGaps {
			if r.Stopped || n != len(order) || !r.Sessions[n-1].Done || strings.TrimSpace(r.Sessions[n-1].Content) != "PASS" ||
				r.ReviewedSHA256 != hash(r.Sessions[n-2].Content) {
				return false
			}
		} else if m.Outcome != "INCOMPLETE" || r.ReviewedSHA256 != "" || n == len(order) && r.Sessions[n-1].Done && !r.Stopped {
			return false
		}
	} else if m.Outcome != "INCOMPLETE" && (m.Outcome != "COMPLETE" || r.Date == "") {
		return false
	}
	phases := n + 1
	if r.Date != "" {
		phases++
	}
	if r.CaseDeadline.IsZero() || n > len(order) || len(m.Phases) != phases || m.Phases[0].Activity != sandbox.Validate ||
		r.Sequence < 0 {
		return false
	}
	if !m.Probe && (r.FinalDeadline.After(r.CaseDeadline) || (r.ReviewedSHA256 != "") != (!r.FinalDeadline.IsZero()) ||
		(r.ReviewedSHA256 != "" && (n != 6 || !r.Sessions[5].Done || !r.GapCaught || !r.ConflictCaught || !r.ReviewerCaught))) {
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
		if p.Activity != order[i] || c.Deadline.IsZero() || c.Deadline.After(r.CaseDeadline) || (i == 1 && (!m.Probe || p.Activity == sandbox.Probe) && !c.Deadline.Equal(r.Sessions[0].Deadline)) ||
			c.Requests > m.Limits["turns"] || len(p.Turns)+len(p.Disconnects) > c.Requests || (!c.Done && i != n-1) {
			return false
		}
		switch p.Activity {
		case sandbox.Draft, sandbox.Probe:
			stage = release.Draft
		case sandbox.Fix:
			stage = release.Fix
		case sandbox.Review:
			stage, _ = release.ReserveReview(stage)
			reviews++
		}
		if !r.validCalls(i, c, p) {
			return false
		}
	}
	return r.Stage == stage && m.Reviews == reviews &&
		(len(r.Replay) == 0 || n > 0 && !r.Sessions[n-1].Done && !r.Stopped)
}

func (r record) validCalls(i int, c session, p Phase) bool {
	tools := toolsFor(p.Activity, i+1)
	budget := tools.Calls
	if len(p.Calls) > budget || c.Done && c.Outcome != "rejected" && (c.Outcome != "written" || len(p.Turns) != len(p.Calls)+1 ||
		p.Failure != "" || p.Planted != (!r.Metrics.Probe && (i == 0 || i == 2))) {
		return false
	}
	seen := make(map[string]bool)
	for j, t := range p.Calls {
		if t.ID == "" || seen[t.ID] || t.Turn != j+1 || t.DurationNS < 0 {
			return false
		}
		seen[t.ID] = true
		if tools.Bash != "" && j == 0 {
			if !t.validBash() || t.Failed != (c.Outcome == "bash_failed") {
				return false
			}
		} else if t.Bash != nil {
			return false
		} else if readTurn(tools, t.Turn) {
			want, err := r.readResult(p.Activity, j+1, t.Offset)
			if err != nil || t.Failed || t.Name != "read" || t.Bytes != len(want) ||
				!c.Done && !r.Stopped && (len(r.Replay) <= j || r.Replay[j].Result != want) {
				return false
			}
		} else if tools.Edit && (j+1 < len(p.Calls) || c.Outcome == "") {
			// Rejected edits have no write intent or side effect.
			if t.Name != "edit" || !t.Failed || t.Offset != 0 || t.Bytes != 0 {
				return false
			}
		} else if j != len(p.Calls)-1 || t.Name != mutation(p.Activity) || t.ID != c.ID || t.Offset != 0 || t.Bytes != len(c.Content) || t.Failed != (c.Outcome == "failed") {
			return false
		}
	}
	count := len(p.Calls)
	switch c.Outcome {
	case "bash_pending", "bash_failed":
		if tools.Bash == "" || c.ID == "" || c.Path != bashPath || c.Started.IsZero() || c.Digest != "" || c.Content != "" || p.Planted {
			return false
		}
		if c.Outcome == "bash_failed" {
			return count == 1 && p.Calls[0].ID == c.ID
		}
		if count != 0 {
			return false
		}
		count++
	case "rejected":
		_, err := r.Inventory.checkFinding(c.Content)
		return p.Activity == sandbox.Probe && c.Done && c.ID != "" && !seen[c.ID] && c.Digest == "" && c.Path == "" && count == budget-1 && len(p.Turns) == budget &&
			err != nil && p.Failure == err.Error() && (i == 0 || i == 1 && len(r.Sessions) == 2)
	case "":
		if c.ID != "" || c.Digest != "" || c.Path != "" || c.Content != "" || count == budget && !tools.Edit || p.Planted {
			return false
		}
	case "pending", "written", "failed":
		if c.Outcome == "pending" {
			count++
		}
		if tools.Edit {
			if count != 2 && count != editCalls || c.Content != correctedReport(r.Sessions[2].Content) {
				return false
			}
		} else if count != budget {
			return false
		}
		if c.ID == "" || c.Started.IsZero() || c.Path != destination(p.Activity) ||
			len(c.Content) == 0 || len(c.Content) > maxText || c.Digest != hash(c.Content) {
			return false
		}
	default:
		return false
	}
	if r.Stopped {
		return true
	}
	if p.Activity == sandbox.Probe && c.ID != "" {
		if _, err := r.Inventory.checkFinding(c.Content); err != nil {
			return false
		}
	}
	if c.Done {
		return true
	}
	if p.Failure != "" || c.Outcome == "failed" || count != len(p.Turns) || count != len(r.Replay) {
		return false
	}
	clear(seen)
	for j, x := range r.Replay {
		call, planted, err := x.proposal(i+1, p.Activity, seen)
		if err != nil {
			return false
		}
		if call.Name == "bash" {
			if c.Outcome == "bash_pending" {
				return call.ID == c.ID && x.Result == ""
			}
			if len(p.Calls) == 0 || p.Calls[0].ID != call.ID || x.Result != p.Calls[0].Bash.output() {
				return false
			}
			continue
		}
		if call.Name == "read" {
			if j >= len(p.Calls) || call.ID != p.Calls[j].ID || call.Offset != p.Calls[j].Offset {
				return false
			}
			continue
		}
		if call.Name == "edit" {
			call.Content, err = editReport(r.Sessions[2].Content, call)
			if err != nil {
				if j >= len(p.Calls) || !p.Calls[j].Failed || p.Calls[j].ID != call.ID || x.Result != err.Error() {
					return false
				}
				continue
			}
		}
		if planted != p.Planted || call.Content != c.Content || call.ID != c.ID ||
			(x.Result != "" && x.Result != success(call.Name)) || (x.Result != "") != (c.Outcome == "written") {
			return false
		}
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
	if err := s.finishProgress(); err != nil {
		return err
	}
	return s.writeMetrics()
}

func (s *run) writeMetrics() error {
	data, err := json.Marshal(s.Metrics, json.Deterministic(true))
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
	expected := map[string]string{"case-brief.md": brief, "case/log.md": "", "case/findings.md": "", reviewPath: "", manifestPath: ""}
	counts := map[string]int{".": 4, "case": 4, "case/exports": 0, "report": 1}
	paths := []string{"case-brief.md", "case/log.md", "case/findings.md", coveragePath, reportPath, reviewPath, manifestPath}
	if s.projectDir != nil {
		current, err := readGuidance(s.projectDir)
		if err != nil {
			return err
		}
		if err := checkGuidance(s.Guidance, current); err != nil {
			return err
		}
		data, err := s.Inventory.inventoryJSON()
		if err != nil {
			return err
		}
		expected = map[string]string{inventoryPath: string(data)}
		paths = []string{inventoryPath}
		if s.Inventory.Sources != "" {
			expected[findingPath], expected[reviewPath] = "", ""
			paths = append(paths, findingPath, reviewPath)
		}
		counts = map[string]int{"case": len(paths), "report": 0}
		if len(s.Items) > 0 {
			if err := s.finishProgress(); err != nil {
				return err
			}
			expected[progressPath] = s.progress()
			paths = append(paths, progressPath)
			counts["case"] += 2
			counts["case/exports"] = len(s.Inventory.Origins)
			for i := range s.Inventory.Origins {
				path := filepath.Join("case/exports", s.Inventory.imageExportName(i))
				expected[path] = s.Inventory.Exports[i].Text
				paths = append(paths, path)
			}
		}
	} else if s.Probe {
		expected = map[string]string{findingPath: "", reviewPath: ""}
		counts = map[string]int{".": 2, "evidence": 0, "case": 2}
		paths = []string{findingPath, reviewPath}
		for i, src := range s.Inventory.Exports {
			if src.SHA256 == "" {
				break
			}
			path := filepath.Join("evidence", exportName(i))
			paths = append(paths, path)
			expected[path] = src.Text
			counts["evidence"]++
		}
	}
	var pending *session
	for i := range s.Sessions {
		c := &s.Sessions[i]
		if !s.Probe && i == 1 && len(s.Phases[i+1].Calls) > 0 {
			if s.Phases[i+1].Calls[0].Failed {
				return errors.New("incomplete bash export")
			}
			if err := verifyDump(s.project); err != nil {
				return err
			}
			counts["case/exports"]++
		}
		switch c.Outcome {
		case "written":
			expected[c.Path] = c.Content
		case "pending":
			pending = c
		case "failed":
			return errors.New("failed direct write")
		}
	}
	if s.Probe && s.ReviewedSHA256 != "" {
		if err := release.CheckReviewed(s.ReviewedSHA256, hash(expected[findingPath])); err != nil {
			return err
		}
	} else if s.ReviewedSHA256 != "" {
		approved := manifest(s.Inventory, expected[coveragePath], expected[reportPath])
		if err := release.CheckReviewed(s.ReviewedSHA256, hash(approved)); err != nil {
			return err
		}
		if s.Date != "" {
			expected[manifestPath] = approved
		}
	}
	if s.Date != "" {
		if _, err := os.Lstat(filepath.Join(s.project, marker)); err == nil {
			counts["case"]++
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	written := false
	for _, path := range paths {
		dir, err := fixtureDir(filepath.Join(s.project, filepath.Dir(path)))
		if err != nil {
			return err
		}
		limit := maxText
		if path == inventoryPath {
			limit = maxInventoryBytes
		}
		data, err := localfile.Read(dir, filepath.Base(path), int64(limit))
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
			if path == "case/exports" && len(s.Sessions) == 2 && s.Sessions[1].Outcome == "bash_pending" {
				return errors.New("exports changed without a bash receipt, refusing to repeat the command")
			}
			return fmt.Errorf("unexpected assessment inventory in %s", path)
		}
	}
	if written {
		// The writer died after changing the file but before its receipt arrived.
		return s.receipt(Tool{ID: pending.ID, Name: mutation(s.Phases[len(s.Sessions)].Activity), Turn: len(s.Replay), Bytes: len(pending.Content)})
	}
	return nil
}

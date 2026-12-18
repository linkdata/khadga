package synthetic

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

const (
	marker   = "REPORT_DONE"
	manifest = "cited-files.sha256"
)

// The synthetic report fixture is separate from the S.1 item. An accepted
// export is a prerequisite, never approval of a report citing that export.
type releaseRecord struct {
	Checks   assessment `json:"checks"`
	Reviewed string     `json:"reviewed_sha256,omitempty"`
	Outcome  string     `json:"outcome"`
	Date     string     `json:"date,omitempty"`
	Verdict  string     `json:"verdict,omitempty"`
}

func (r *releaseRecord) reset() {
	*r = releaseRecord{Checks: r.Checks, Outcome: incomplete}
}

func (s *session) removeMarker() error {
	err := syscall.Unlinkat(int(s.base.Fd()), marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.base.Sync()
}

// Invalidate approval durably before any writer is given access. Restoring
// old bytes after a detected change must not resurrect the previous review.
func (s *session) invalidateReport(cause error) error {
	s.Release.reset()
	return errors.Join(cause, s.removeMarker(), s.save())
}

func (s *session) reportDir(create bool) (*os.File, error) {
	project, err := openDir(s.root, "project", false)
	if err != nil {
		return nil, err
	}
	defer project.Close()
	dir, err := openDir(project, "05_report", false)
	if create && errors.Is(err, os.ErrNotExist) {
		return openDir(project, "05_report", true)
	}
	return dir, err
}

func (s *session) beginReport(checks assessment) error {
	s.Release = &releaseRecord{Checks: checks}
	if err := s.invalidateReport(nil); err != nil {
		return err
	}
	if s.Status != accepted {
		return errors.New("report requires accepted synthetic work")
	}
	dir, err := s.reportDir(true)
	if err != nil {
		return err
	}
	defer dir.Close()
	// Draft and fix mount the supervisor's manifest read-only.
	return replaceFile(dir, manifest, nil)
}

type releaseCheck struct {
	binding, outcome, verdict, hashes string
}

func (s *session) checkReport() (releaseCheck, error) {
	if s.Status != accepted || s.Release == nil {
		return releaseCheck{}, errors.New("report is not eligible for release")
	}
	dir, err := s.reportDir(false)
	if err != nil {
		return releaseCheck{}, err
	}
	defer dir.Close()
	report, err := readReport(dir)
	if err != nil {
		return releaseCheck{}, err
	}
	outcome, err := classify(s.Release.Checks, report.Gaps)
	if err != nil {
		return releaseCheck{}, err
	}
	// The reduced report has exactly one allowed citation. Derive the
	// manifest from the reopened file and the private acceptance record.
	hash, err := inventory(s.base)
	if err != nil || hash != s.Accepted || hash != digest([]byte(expected)) {
		return releaseCheck{}, errors.Join(errors.New("mandatory citation hash failed"), err)
	}
	checks, err := json.Marshal(s.Release.Checks, json.Deterministic(true))
	if err != nil {
		return releaseCheck{}, err
	}
	return releaseCheck{
		binding: digest([]byte(report.Digest + hash + digest(checks))),
		outcome: outcome, verdict: report.Verdict, hashes: hash + "  " + outputPath + "\n",
	}, nil
}

// The supervisor starts a fresh reviewer for the synthetic report. No
// pre-existing review file or worker-supplied digest can grant approval.
func (s *session) reviewReport(review func() error) error {
	if s.Release == nil {
		return errors.Join(errors.New("no report"), s.removeMarker())
	}
	if err := s.invalidateReport(nil); err != nil {
		return err
	}
	if review == nil {
		return errors.New("missing independent reviewer")
	}
	before, err := s.checkReport()
	if err != nil {
		return err
	}
	if err := replaceFile(s.base, "review.md", nil); err != nil {
		return err
	}
	if err := review(); err != nil {
		return err
	}
	after, err := s.checkReport()
	if err != nil || before != after {
		return errors.Join(errors.New("report inputs changed during review"), err)
	}
	if err := s.reviewPassed(); err != nil {
		return err
	}
	s.Release.Reviewed = before.binding
	if err := s.save(); err != nil {
		s.Release.reset()
		return err
	}
	return nil
}

func (s *session) reviewPassed() error {
	result, err := readFile(s.base, "review.md", 64)
	if err != nil || string(result) != "PASS\n" {
		return errors.Join(errors.New("independent review did not pass"), err)
	}
	return nil
}

func (s *session) reviewedReport() (releaseCheck, error) {
	check, err := s.checkReport()
	if err != nil {
		return releaseCheck{}, err
	}
	if check.binding != s.Release.Reviewed {
		return releaseCheck{}, errors.New("fresh independent review required")
	}
	return check, s.reviewPassed()
}

// Only after the last writer has exited may the supervisor build a new
// manifest. The independent final check runs without write or model access.
func (s *session) finalizeReport(now time.Time, verify func() error) error {
	if err := s.removeMarker(); err != nil {
		return err
	}
	if s.Release == nil {
		return errors.New("no report")
	}
	check, err := s.reviewedReport()
	if err != nil {
		return s.invalidateReport(err)
	}
	if now.IsZero() || verify == nil || s.Release.Outcome != incomplete {
		return s.invalidateReport(errors.New("invalid finalization request"))
	}
	dir, err := s.reportDir(false)
	if err != nil {
		return s.invalidateReport(err)
	}
	defer dir.Close()
	if err := replaceFile(dir, manifest, []byte(check.hashes)); err != nil {
		return s.invalidateReport(err)
	}
	if err := verify(); err != nil {
		return s.invalidateReport(err)
	}
	s.Release.Date = now.UTC().Format(time.DateOnly)
	s.Release.Outcome, s.Release.Verdict = check.outcome, check.verdict
	return s.publishReport(true)
}

func (s *session) reconcileReport() error {
	if s.Release == nil {
		return nil
	}
	if s.Release.Outcome == incomplete {
		if s.Release.Reviewed != "" {
			if _, err := s.reviewedReport(); err != nil {
				return s.invalidateReport(err)
			}
		}
		return nil
	}
	return s.publishReport(false)
}

// Repeat the mandatory checks after verification and on restart. The marker
// is a derived view, repairable only from a still-valid private decision.
func (s *session) publishReport(persist bool) error {
	check, err := s.reviewedReport()
	if err != nil {
		return s.invalidateReport(err)
	}
	r := s.Release
	if _, err := time.Parse(time.DateOnly, r.Date); err != nil || r.Outcome != check.outcome || r.Verdict != check.verdict {
		return s.invalidateReport(errors.New("inconsistent release record"))
	}
	dir, err := s.reportDir(false)
	if err != nil {
		return s.invalidateReport(err)
	}
	defer dir.Close()
	hashes, err := readFile(dir, manifest, 1024)
	if err != nil || string(hashes) != check.hashes {
		return s.invalidateReport(errors.Join(errors.New("mandatory manifest verification failed"), err))
	}
	if persist {
		if err := s.save(); err != nil {
			return s.invalidateReport(err)
		}
	}
	line := fmt.Sprintf("%s\t%s\t%s\n", r.Date, r.Outcome, r.Verdict)
	if data, err := readFile(s.base, marker, 16<<10); err == nil && string(data) == line {
		return nil
	}
	return replaceFile(s.base, marker, []byte(line))
}

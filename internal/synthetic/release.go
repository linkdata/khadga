package synthetic

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
)

const (
	marker   = "REPORT_DONE"
	manifest = "cited-files.sha256"

	draftStage  = "draft"
	firstReview = "first_review"
	fixStage    = "fix"
	finalReview = "final_review"
)

// The synthetic report fixture is separate from the S.1 item. An accepted
// export is a prerequisite, never approval of a report citing that export.
type releaseRecord struct {
	Checks   assessment `json:"checks"`
	Stage    string     `json:"stage"`
	Reviewed string     `json:"reviewed_sha256,omitempty"`
	Outcome  string     `json:"outcome"`
	Date     string     `json:"date,omitempty"`
	Verdict  string     `json:"verdict,omitempty"`
}

func (r *releaseRecord) reset() {
	// Input changes revoke approval without rewinding the review cycle.
	r.Reviewed, r.Outcome, r.Date, r.Verdict = "", incomplete, "", ""
}

var (
	errReviewLimit  = errors.New("independent review limit reached")
	errReviewFailed = errors.New("independent review did not pass")
)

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
	return errors.Join(cause, s.revokeRelease(), s.save())
}

func (s *session) revokeRelease() error {
	if s.Release != nil {
		s.Release.reset()
	}
	return s.removeMarker()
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

func (r record) reportEligible() bool {
	if r.Status != accepted || r.Run.Status != running {
		return false
	}
	for _, c := range r.Run.Checks {
		if c.Result != accepted && c.Result != notApplicable {
			return false
		}
	}
	return true
}

func (r record) releaseOutcome() string {
	if r.Release == nil || !r.reportEligible() {
		return incomplete
	}
	return r.Release.Outcome
}

func (s *session) beginReport(checks assessment) error {
	if !s.reportEligible() {
		return errors.New("report requires accepted synthetic work")
	}
	if s.Release != nil {
		return errReviewLimit
	}
	s.Release = &releaseRecord{Stage: draftStage, Checks: checks}
	return s.prepareWriter()
}

func (s *session) beginFix() error {
	if !s.reportEligible() || s.Release == nil || s.Release.Stage != firstReview {
		return errReviewLimit
	}
	s.Release.Stage = fixStage
	return s.prepareWriter()
}

func (s *session) prepareWriter() error {
	if err := s.invalidateReport(nil); err != nil {
		return err
	}
	dir, err := s.reportDir(true)
	if err != nil {
		return err
	}
	defer dir.Close()
	// Draft and fix mount the supervisor's manifest read-only.
	return localfile.Replace(dir, manifest, nil)
}

type releaseCheck struct {
	binding, outcome, verdict, hashes string
}

func (s *session) checkReport() (releaseCheck, error) {
	if !s.reportEligible() || s.Release == nil {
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
func (s *session) reviewReport(ctx context.Context, review func(context.Context) error) error {
	if s.Release == nil {
		return errors.Join(errors.New("no report"), s.removeMarker())
	}
	var stage string
	switch s.Release.Stage {
	case draftStage:
		stage = firstReview
	case fixStage:
		stage = finalReview
	default:
		return errReviewLimit
	}
	if review == nil {
		return errors.New("missing independent reviewer")
	}
	before, err := s.checkReport()
	if err != nil {
		return err
	}
	if err := localfile.Replace(s.base, "review.md", nil); err != nil {
		return err
	}
	// Reserve the session before launching it. An interruption or restart
	// cannot grant a third review.
	s.Release.Stage = stage
	if err := s.invalidateReport(nil); err != nil {
		return err
	}
	if err := s.reportPhase(ctx, review); err != nil {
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
		return errors.Join(errReviewFailed, err)
	}
	return nil
}

// Each phase receives a fresh child context with the original case deadline.
// The S.1 item clock ended when the export was accepted.
func (s *session) reportPhase(ctx context.Context, run func(context.Context) error) error {
	ctx, cancel := s.caseContext(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return s.interrupt(ctx)
	}
	err := run(ctx)
	if ctx.Err() != nil {
		return s.interrupt(ctx)
	}
	return err
}

func (s *session) reviewCycle(ctx context.Context, review, fix func(context.Context) error) error {
	if s.Release == nil {
		return errors.New("no report")
	}
	// A crash can land between a passing review and final verification.
	// Recheck its binding instead of launching another reviewer.
	if s.Release.Reviewed != "" {
		if _, err := s.reviewedReport(); err != nil {
			return s.invalidateReport(err)
		}
		return nil
	}
	// On restart an interrupted first review has already spent its slot.
	if s.Release.Stage != firstReview {
		err := s.reviewReport(ctx, review)
		if !errors.Is(err, errReviewFailed) || s.Release.Stage == finalReview {
			return err
		}
	}
	if fix == nil {
		return errReviewFailed
	}
	if err := s.beginFix(); err != nil {
		return errors.Join(errReviewFailed, err)
	}
	if err := s.reportPhase(ctx, fix); err != nil {
		return err
	}
	return s.reviewReport(ctx, review)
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
func (s *session) finalizeReport(ctx context.Context, now time.Time, verify func(context.Context) error) error {
	if s.Release != nil && s.Release.Outcome != incomplete {
		return s.publishReport(false)
	}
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
	if now.IsZero() || verify == nil {
		return s.invalidateReport(errors.New("invalid finalization request"))
	}
	dir, err := s.reportDir(false)
	if err != nil {
		return s.invalidateReport(err)
	}
	defer dir.Close()
	if err := localfile.Replace(dir, manifest, []byte(check.hashes)); err != nil {
		return s.invalidateReport(err)
	}
	if err := s.reportPhase(ctx, verify); err != nil {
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
	return localfile.Replace(s.base, marker, []byte(line))
}

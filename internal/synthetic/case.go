package synthetic

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/responses"
)

var (
	errIntegrity   = errors.New("integrity check failed")
	errGap         = errors.New("evidence gap")
	errWorkerCrash = errors.New("worker crashed")
)

const (
	skipped      = "SKIPPED"
	failureLimit = 3
)

// A case can still be running when individual items are blocked.
type caseState struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	failureStreak
	Checks []checkRecord `json:"checks,omitempty"`
}

type failureStreak struct {
	Cause       string `json:"cause,omitempty"`
	LastCounted string `json:"last_counted,omitempty"`
	Count       int    `json:"count"`
}

// Only the final result of an independent item changes the streak.
func (f *failureStreak) note(id, result string) {
	switch result {
	case notApplicable, skipped, "interrupted":
		return
	case accepted, "gap":
		*f = failureStreak{}
	default:
		if f.Cause != result {
			f.Count = 0
		}
		f.LastCounted, f.Cause = id, result
		f.Count++
	}
}

func operationalCause(err error) string {
	switch {
	case errors.Is(err, responses.ErrFirstOutput), errors.Is(err, responses.ErrInactivity):
		return "inference_timeout"
	case errors.Is(err, errWorkerCrash):
		return "worker_crash"
	case errors.Is(err, errItemDeadline):
		return "item_deadline"
	case err == nil:
		return "missing_export"
	default:
		return classifyAttempt(err).code
	}
}

// Stops take priority over pauses. Never store an arbitrary error message.
func immediateFailure(err error) (status, reason string) {
	switch {
	case errors.Is(err, errIsolation):
		return stopped, "sandbox failure"
	case errors.Is(err, errIntegrity):
		return stopped, errIntegrity.Error()
	case errors.Is(err, syscall.ENOSPC):
		return paused, "disk full"
	case errors.Is(err, responses.ErrUnavailable):
		return paused, classifyAttempt(err).cause.Error()
	}
	return "", ""
}

// Follow-up checks are trusted, read-only synthetic items. A plan may grow
// on restart, but its recorded prefix cannot be reordered or reinterpreted.
type caseCheck struct {
	ID, DependsOn, NA string
	Attempt           func(context.Context) error
}

type checkRecord struct {
	ID        string    `json:"id"`
	DependsOn string    `json:"depends_on,omitempty"`
	NA        string    `json:"na,omitempty"`
	Attempts  int       `json:"attempts,omitzero"`
	Deadline  time.Time `json:"deadline,omitzero"`
	Result    string    `json:"result,omitempty"`  // empty while an attempt is outstanding
	Resolved  bool      `json:"resolved,omitzero"` // supervisor cleared a three-failure pause
}

// Retain the original prerequisite result if a later report pause or
// integrity stop changes the current item status. Only an accepted S.1
// can have a write and reach the follow-up checks.
func (r record) exportPassed() bool {
	return r.Status == accepted || (len(r.Run.Checks) > 0 && len(r.Calls) == 1)
}

func (c checkRecord) skip(results map[string]bool) string {
	switch {
	case c.NA != "":
		return notApplicable
	case c.DependsOn != "" && !results[c.DependsOn]:
		return skipped
	}
	return ""
}

func validFailure(code string, attempts int) bool {
	if code == "item_deadline" {
		return attempts > 0
	}
	if attempts != limits.Attempts {
		return false
	}
	switch code {
	case "interrupted", "inference_timeout", "invalid", "worker_crash":
		return true
	default:
		err := failureCause(code)
		return err != nil && !errors.Is(err, responses.ErrUnavailable) && operationalCause(err) == code
	}
}

func (r record) validRun() bool {
	run := r.Run
	switch run.Status {
	case paused, stopped:
		if run.Reason == "" || len(run.Reason) > 256 || strings.ContainsAny(run.Reason, "\r\n") {
			return false
		}
	case running:
		if run.Reason != "" {
			return false
		}
	default:
		return false
	}
	if (r.Status == paused || r.Status == stopped) && (run.Status != r.Status || run.Reason != r.Reason) {
		return false
	}
	if r.Status == running && (run.Status != running || len(run.Checks) != 0) {
		return false
	}
	// Replay completed results to verify the saved count, never to add to it.
	var want failureStreak
	if r.Failure != "" {
		omitted := r.Failure == "missing_export" && r.Attempts == limits.Attempts
		if (r.Status != blocked && r.Status != stopped) || len(r.Calls) != 0 ||
			(!omitted && !validFailure(r.Failure, r.Attempts)) {
			return false
		}
		want.note(itemID, r.Failure)
	} else if r.Status == blocked && r.Attempts > 0 {
		return false
	}
	results := map[string]bool{itemID: r.exportPassed()}
	for i, c := range run.Checks {
		if _, exists := results[c.ID]; exists || c.ID == "" || c.Attempts < 0 || c.Attempts > limits.Attempts {
			return false
		}
		if _, ok := results[c.DependsOn]; c.DependsOn != "" && !ok {
			return false
		}
		if skip := c.skip(results); skip != "" {
			if c.Result != skip || c.Attempts != 0 || !c.Deadline.IsZero() {
				return false
			}
		} else {
			if c.Attempts == 0 || c.Deadline.IsZero() {
				return false
			}
			if c.Result == "" {
				return !c.Resolved && i == len(run.Checks)-1 && want == run.failureStreak
			}
			if c.Result != accepted && c.Result != "gap" && !validFailure(c.Result, c.Attempts) {
				return false
			}
		}
		results[c.ID] = c.Result == accepted
		want.note(c.ID, c.Result)
		if c.Resolved {
			if want.Count != failureLimit {
				return false
			}
			want = failureStreak{}
		} else if want.Count == failureLimit && (i != len(run.Checks)-1 || run.Status == running) {
			return false
		}
	}
	return want == run.failureStreak
}

func (s *session) haltCase(status, reason string, cause error) error {
	s.Run.Status, s.Run.Reason = status, reason
	err := s.revokeRelease()
	saveErr := s.save()
	if saveErr != nil && status == paused {
		saveErr = fmt.Errorf("save pause: %w", saveErr)
	}
	return errors.Join(cause, err, saveErr)
}

// Verify the entire prefix before launching any additional checks.
func (s *session) validatePlan(plan []caseCheck) (map[string]bool, int, string) {
	if len(plan) < len(s.Run.Checks) {
		return nil, 0, "shortened case plan"
	}
	seen := map[string]bool{itemID: s.Status == accepted}
	for i, c := range plan {
		_, duplicate := seen[c.ID]
		_, known := seen[c.DependsOn]
		if duplicate || c.ID == "" || (c.DependsOn != "" && !known) ||
			(c.NA == "") != (c.Attempt != nil) || (c.NA != "" && strings.TrimSpace(c.NA) == "") {
			return nil, 0, "invalid case plan"
		}
		if i < len(s.Run.Checks) {
			old := s.Run.Checks[i]
			if old.ID != c.ID || old.DependsOn != c.DependsOn || old.NA != c.NA {
				return nil, 0, "changed case plan"
			}
			seen[c.ID] = old.Result == accepted
		} else {
			seen[c.ID] = false
		}
	}
	next := len(s.Run.Checks)
	if next > 0 && s.Run.Checks[next-1].Result == "" {
		next--
	}
	return seen, next, ""
}

// Only the trusted caller can confirm a pause has been resolved. Recheck
// the plan and export before spending any remaining attempt.
func (s *session) runChecks(ctx context.Context, plan []caseCheck, resolved bool) error {
	if s.Run.Status == stopped || (s.Run.Status == paused && !resolved) {
		return errors.Join(errors.New(s.Run.Reason), release.RemoveMarker(s.base))
	}
	if s.Status != accepted && s.Status != blocked {
		return errors.New("unfinished export item")
	}
	if err := s.checkExport(); err != nil {
		return err
	}
	seen, next, reason := s.validatePlan(plan)
	if reason != "" {
		return s.haltCase(stopped, reason, errIntegrity)
	}
	if next == len(plan) && s.Run.Status == running {
		if s.releaseOutcome() == incomplete {
			return release.RemoveMarker(s.base)
		}
		return s.reconcileReport()
	}
	ctx, cancel := s.caseContext(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return s.pauseChecks(ctx)
	}
	if s.Run.Count == failureLimit {
		s.Run.Checks[next-1].Resolved = true
		s.Run.failureStreak = failureStreak{}
	}
	s.Run.Status, s.Run.Reason = running, ""
	if err := s.invalidateReport(nil); err != nil {
		return s.pauseOnFullDisk(err)
	}
	for i := next; i < len(plan); i++ {
		c := plan[i]
		if ctx.Err() != nil {
			return s.pauseChecks(ctx)
		}
		if i == len(s.Run.Checks) {
			s.Run.Checks = append(s.Run.Checks, checkRecord{ID: c.ID, DependsOn: c.DependsOn, NA: c.NA})
		}
		rec := &s.Run.Checks[i]
		rec.Result = rec.skip(seen)
		if rec.Result == "" {
			if err := s.attemptCheck(ctx, rec, c.Attempt); err != nil {
				return err
			}
		}
		seen[c.ID] = rec.Result == accepted
		s.Run.note(c.ID, rec.Result)
		if s.Run.Count == failureLimit {
			reason := fmt.Sprintf("three consecutive failures: %s", s.Run.Cause)
			return s.haltCase(paused, reason, errors.New(reason))
		}
		if err := s.save(); err != nil {
			return s.pauseOnFullDisk(err)
		}
	}
	return nil
}

func (s *session) checkExport() error {
	actual, err := inventory(s.base)
	if err != nil || actual != s.Accepted {
		return s.finish(stopped, "invalid export inventory", errors.Join(errIntegrity, err))
	}
	return nil
}

func (s *session) pauseOnFullDisk(err error) error {
	if s.Run.Status != running || !errors.Is(err, syscall.ENOSPC) {
		return err
	}
	if s.Status == blocked || s.Status == accepted {
		return s.haltCase(paused, "disk full", err)
	}
	return s.finish(paused, "disk full", err)
}

func (s *session) pauseChecks(ctx context.Context) error {
	reason := "interrupted"
	if context.Cause(ctx) == errCaseDeadline {
		reason = errCaseDeadline.Error()
	}
	return s.haltCase(paused, reason, ctx.Err())
}

func (s *session) attemptCheck(parent context.Context, rec *checkRecord, attempt func(context.Context) error) error {
	if rec.Deadline.IsZero() {
		rec.Deadline = time.Now().Add(s.cfg.item)
	}
	ctx, cancel := context.WithDeadlineCause(parent, rec.Deadline, errItemDeadline)
	defer cancel()
	// A crash after the last reservation cannot grant a third attempt.
	err := errWorkerCrash
	for rec.Attempts < limits.Attempts && ctx.Err() == nil {
		rec.Attempts++
		if err := s.save(); err != nil {
			// A failed reservation never launched a check.
			rec.Attempts--
			if rec.Attempts == 0 {
				s.Run.Checks = s.Run.Checks[:len(s.Run.Checks)-1]
			}
			return s.pauseOnFullDisk(err)
		}
		err = attempt(ctx)
		if check := s.checkExport(); check != nil {
			return check
		}
		if status, reason := immediateFailure(err); status != "" {
			if rec.Attempts == limits.Attempts {
				rec.Result = "interrupted"
			}
			return s.haltCase(status, reason, err)
		}
		// Even a successful check must finish within its time budget.
		if ctx.Err() != nil {
			break
		}
		switch {
		case err == nil:
			rec.Result = accepted
			return nil
		case errors.Is(err, errGap):
			rec.Result = "gap"
			return nil
		}
	}
	if parent.Err() != nil {
		if rec.Attempts == 0 {
			s.Run.Checks = s.Run.Checks[:len(s.Run.Checks)-1]
		} else if rec.Attempts == limits.Attempts {
			rec.Result = "interrupted"
		}
		return s.pauseChecks(parent)
	}
	if ctx.Err() != nil {
		err = errItemDeadline
	}
	rec.Result = operationalCause(err)
	return nil
}

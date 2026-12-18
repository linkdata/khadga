package synthetic

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/responses"
)

var (
	errItemDeadline = errors.New("item deadline expired")
	errCaseDeadline = errors.New("case deadline expired")
)

// Only the trusted item definition may select a heavy item. The operator
// can disable the case clock independently of the bounded item clock.
func durations(heavy, noCase bool) (time.Duration, time.Duration) {
	item, assessment := limits.Item, limits.Case
	if heavy {
		item = limits.HeavyItem
	}
	if noCase {
		assessment = 0
	}
	return item, assessment
}

func (r *record) startClocks(start time.Time, heavy, noCase bool) {
	item, assessment := durations(heavy, noCase)
	if assessment != 0 {
		r.CaseDeadline = start.Add(assessment)
	}
	r.Deadline = start.Add(item)
	r.Limits = limits.Snapshot(item, assessment)
}

func (r record) validLimits() bool {
	heavy := r.Revision == revision(r.Omit, true)
	item, assessment := durations(heavy, r.CaseDeadline.IsZero())
	return (heavy || r.Revision == revision(r.Omit, false)) && maps.Equal(r.Limits, limits.Snapshot(item, assessment))
}

// The same absolute deadline covers preparation, both attempts and checks.
// Prefer the resumable case pause if both deadlines coincide.
func (s *session) itemContext(parent context.Context) (context.Context, context.CancelFunc) {
	if !s.CaseDeadline.IsZero() && !s.CaseDeadline.After(s.Deadline) {
		return context.WithDeadlineCause(parent, s.CaseDeadline, errCaseDeadline)
	}
	return context.WithDeadlineCause(parent, s.Deadline, errItemDeadline)
}

func (s *session) caseContext(parent context.Context) (context.Context, context.CancelFunc) {
	if s.CaseDeadline.IsZero() {
		return context.WithCancel(parent)
	}
	return context.WithDeadlineCause(parent, s.CaseDeadline, errCaseDeadline)
}

// Only these fixed codes cross the worker boundary. Keep arbitrary server
// messages out of the private journal, the progress file and retry prompts.
type attemptFailure struct {
	code  string
	cause error
}

var attemptFailures = []attemptFailure{
	{"connection_timeout", responses.ErrConnectionTimeout},
	{"unavailable", responses.ErrUnavailable},
	{"prefill", responses.ErrFirstOutput},
	{"idle", responses.ErrInactivity},
	{"event_limit", responses.ErrEventLimit},
	{"stream_limit", responses.ErrStreamLimit},
	{"context_limit", responses.ErrContextLimit},
	{"turn_limit", agent.ErrTurnLimit},
	{"call_limit", agent.ErrCallLimit},
	{"no_progress", agent.ErrNoProgress},
}

func classifyAttempt(err error) attemptFailure {
	if err == nil {
		return attemptFailure{code: "answer"}
	}
	for _, failure := range attemptFailures {
		if errors.Is(err, failure.cause) {
			return failure
		}
	}
	return attemptFailure{code: "invalid"}
}

func failureCause(code string) error {
	for _, failure := range attemptFailures {
		if code == failure.code {
			return failure.cause
		}
	}
	return nil
}

// An interrupted write is always uncertain. Only a cleanly exhausted item
// can be blocked without pausing the rest of the assessment.
func (s *session) interrupt(ctx context.Context) error {
	switch context.Cause(ctx) {
	case errCaseDeadline:
		return s.finish(paused, errCaseDeadline.Error(), context.DeadlineExceeded)
	case errItemDeadline:
		if len(s.Calls) == 0 {
			return s.block(errItemDeadline.Error(), errItemDeadline)
		}
		return s.finish(paused, "unverified write: "+errItemDeadline.Error(), context.DeadlineExceeded)
	}
	if len(s.Calls) != 0 && s.Accepted == "" {
		return s.finish(paused, "unverified write", ctx.Err())
	}
	return s.finish(paused, "interrupted", ctx.Err())
}

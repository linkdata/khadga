// Package synthetic exercises one trusted runbook item in a scratch project.
// Each attempt and independent inventory runs in its own Linux sandbox.
package synthetic

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/responses"
)

const (
	itemID     = "S.1"
	outputName = "synthetic.txt"
	outputPath = "04_case/exports/" + outputName
	expected   = "Synthetic observation.\n"
	prompt     = "Item " + itemID + ". Write exactly \"Synthetic observation.\" followed by a newline to " + outputPath + "."
)

type Options struct {
	Omit, Resume bool
}

type Result struct {
	Attempts int
	Calls    []Call
	Progress string
	Blocked  bool
}

// Run accepts only a fresh private directory or an existing synthetic run.
// Resume restores the original stub scenario from the private record.
func Run(ctx context.Context, root string, opt Options) (Result, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return Result{}, err
	}
	s, err := openSession(abs, opt)
	if err != nil {
		return Result{}, err
	}
	defer s.close()
	w := &isolated{session: s, project: filepath.Join(abs, "project")}
	return s.execute(ctx, w)
}

// Only tests supply an in-process implementation.
type workers interface {
	attempt(context.Context, string) error
	inspect(context.Context) (string, error)
}

func (s *session) execute(ctx context.Context, w workers) (Result, error) {
	err := s.run(ctx, w)
	result := Result{Attempts: s.Attempts, Calls: s.Calls, Blocked: s.Status == blocked}
	if err == nil || s.Status == paused || s.Status == stopped {
		result.Progress = s.progress()
	}
	return result, err
}

func (s *session) progress() string {
	switch s.Status {
	case accepted:
		return "- [x] " + itemID + " " + outputPath
	case paused, stopped, blocked:
		return "- [!] " + itemID + " " + s.Status + ": " + s.Reason
	default:
		return "- [ ] " + itemID + " " + outputPath
	}
}

// Progress is a derived view. A crash between saving the decision and
// rendering it is repaired from run.json without another attempt.
func (s *session) render() error {
	line := s.progress() + "\n"
	if data, err := readFile(s.base, "progress.md", 1024); err == nil && string(data) == line {
		return nil
	}
	return replaceFile(s.base, "progress.md", []byte(line))
}

func (s *session) finish(status, reason string, cause error) error {
	s.Status, s.Reason = status, reason
	if status != accepted {
		s.Accepted = ""
		if s.Release != nil {
			s.Release.reset()
		}
		cause = errors.Join(cause, s.removeMarker())
	}
	if err := s.save(); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, s.render())
}

// Reconcile even terminal records. A successful write is never, by itself,
// evidence that the worker finished or the independent check passed.
func (s *session) reconcile(ctx context.Context, w workers) (bool, error) {
	if s.Status != accepted || s.Release == nil || s.Release.Outcome == incomplete {
		if err := s.removeMarker(); err != nil {
			return true, err
		}
	}
	if s.Status == stopped {
		return true, errors.Join(errors.New(s.Reason), s.render())
	}
	actual, err := w.inspect(ctx)
	switch {
	case ctx.Err() != nil:
		return true, errors.Join(ctx.Err(), s.removeMarker())
	case errors.Is(err, errIsolation):
		return true, s.finish(stopped, "sandbox failure", err)
	case err != nil:
		return true, s.finish(stopped, "invalid export inventory", err)
	case s.Status == accepted && actual != s.Accepted:
		const reason = "accepted export missing or changed"
		return true, s.finish(stopped, reason, errors.New(reason))
	case s.Status == accepted:
		return true, errors.Join(s.reconcileReport(), s.render())
	case len(s.Calls) != 0:
		const reason = "interrupted or unverified write"
		return true, s.finish(paused, reason, errors.New(reason))
	case actual != "":
		const reason = "unexpected export"
		return true, s.finish(stopped, reason, errors.New(reason))
	case s.Status == blocked:
		return true, s.render()
	case !time.Now().Before(s.Deadline):
		return true, s.finish(blocked, "item deadline expired", nil)
	case s.Attempts == 2:
		return true, s.finish(blocked, "last attempt interrupted", nil)
	}
	return false, nil
}

func (s *session) run(ctx context.Context, w workers) error {
	if done, err := s.reconcile(ctx, w); done {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, s.Deadline)
	defer cancel()
	task := prompt
	if s.Attempts != 0 {
		task += "\nPrevious attempt interrupted before writing. Complete the missing export."
	}
	for {
		s.Status, s.Reason = running, ""
		s.Attempts++
		if err := s.save(); err != nil {
			return err
		}
		err := w.attempt(ctx, task)
		if errors.Is(err, errIsolation) {
			return s.finish(stopped, "sandbox failure", err)
		}
		var actual string
		var check error
		if ctx.Err() == nil {
			actual, check = w.inspect(ctx)
		}
		if ctx.Err() != nil {
			if len(s.Calls) != 0 {
				return s.finish(paused, "unverified write", ctx.Err())
			}
			if !time.Now().Before(s.Deadline) {
				return s.finish(blocked, "item deadline expired", nil)
			}
			return s.finish(paused, "interrupted", ctx.Err())
		}
		if errors.Is(check, errIsolation) {
			return s.finish(stopped, "sandbox failure", check)
		}
		if check != nil {
			return s.finish(stopped, "invalid export inventory", errors.Join(err, check))
		}
		if len(s.Calls) != 0 {
			c := s.Calls[0]
			if err != nil || ctx.Err() != nil || c.Outcome != "written" ||
				actual != c.Digest || actual != digest([]byte(expected)) {
				return s.finish(paused, "unverified write", errors.Join(err, ctx.Err(), errors.New("unverified "+outputPath)))
			}
			s.Accepted = actual
			return s.finish(accepted, "", nil)
		}
		if actual != "" {
			return s.finish(stopped, "unexpected export", errors.New("unexpected "+outputPath))
		}
		if !time.Now().Before(s.Deadline) {
			return s.finish(blocked, "item deadline expired", nil)
		}
		if errors.Is(err, responses.ErrUnavailable) {
			return s.finish(paused, "model unavailable", err)
		}
		// Keep untrusted stream data out of prompts and progress.
		reason := "missing " + outputPath
		switch {
		case errors.Is(err, responses.ErrFirstOutput):
			reason = responses.ErrFirstOutput.Error()
		case errors.Is(err, responses.ErrInactivity):
			reason = responses.ErrInactivity.Error()
		case err != nil:
			reason = "invalid model response"
		}
		if s.Attempts == 2 {
			return s.finish(blocked, reason, nil)
		}
		task = prompt + "\nPrevious attempt failed: " + reason + ". Correct this."
	}
}

// A worker can report intent, never a path for the host to open or a
// command to run. The acknowledgement follows the durable record.
func (s *session) intent(id, hash string, turn int) error {
	_, err := hex.DecodeString(hash)
	if len(s.Calls) != 0 || err != nil || len(hash) != 64 || strings.TrimSpace(id) == "" || len(id) > 256 || turn < 1 || turn > 32 {
		return errors.New("invalid or duplicate write intent")
	}
	s.Calls = []Call{{
		Attempt: s.Attempts, Turn: turn, ID: id, Path: outputPath,
		Digest: hash, Started: time.Now(), Outcome: "pending",
	}}
	if err := s.save(); err != nil {
		return fmt.Errorf("save write intent: %w", err)
	}
	return nil
}

func (s *session) outcome(result string) error {
	if len(s.Calls) != 1 || s.Calls[0].Outcome != "pending" {
		return errors.New("unexpected write result")
	}
	c := &s.Calls[0]
	c.ElapsedNS, c.Outcome = time.Since(c.Started).Nanoseconds(), result
	return s.save()
}

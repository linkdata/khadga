// Package synthetic exercises one trusted runbook item in a scratch project.
// The worker runs in process and has no shell or general file tools.
package synthetic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/linkdata/khadga/internal/agent"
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
	return execute(ctx, root, opt, nil)
}

func execute(ctx context.Context, root string, opt Options, model agent.Model) (Result, error) {
	s, err := openSession(root, opt)
	if err != nil {
		return Result{}, err
	}
	defer s.close()
	err = s.run(ctx, model)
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
	}
	if err := s.save(); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, s.render())
}

// Reconcile even terminal records. A successful write is never, by itself,
// evidence that the worker finished or the independent check passed.
func (s *session) reconcile() (bool, error) {
	actual, err := inventory(s.base)
	switch {
	case s.Status == stopped:
		return true, errors.Join(errors.New(s.Reason), s.render())
	case err != nil:
		return true, s.finish(stopped, "invalid export inventory", err)
	case s.Status == accepted && actual != s.Accepted:
		const reason = "accepted export missing or changed"
		return true, s.finish(stopped, reason, errors.New(reason))
	case s.Status == accepted:
		return true, s.render()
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

func (s *session) run(ctx context.Context, model agent.Model) error {
	if done, err := s.reconcile(); done {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, s.Deadline)
	defer cancel()
	task := prompt
	if s.Attempts != 0 {
		task += "\nPrevious attempt interrupted before writing. Complete the missing export."
	}
	// The CLI starts the loopback stub only if work remains. Tests inject
	// an in-memory httptest server and can exercise the same recovery path.
	if model == nil {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		server := &http.Server{Handler: stub{omit: s.Omit}}
		go server.Serve(listener)
		defer server.Close()
		model = responses.New("http://"+listener.Addr().String(), modelID, nil)
	}
	for {
		s.Status, s.Reason = running, ""
		s.Attempts++
		if err := s.save(); err != nil {
			return err
		}
		err := agent.Attempt(ctx, model, task, outputPath, func(call agent.Write) (string, error) {
			return s.perform(ctx, call)
		})
		actual, check := inventory(s.base)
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
		if ctx.Err() != nil {
			return s.finish(paused, "interrupted", ctx.Err())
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

func (s *session) perform(ctx context.Context, call agent.Write) (string, error) {
	if len(s.Calls) != 0 {
		return "", errors.New("synthetic export already attempted")
	}
	s.Calls = append(s.Calls, Call{
		Attempt: s.Attempts, Turn: call.Turn, ID: call.ID, Path: call.Path,
		Digest: digest([]byte(call.Content)), Started: time.Now(), Outcome: "pending",
	})
	if err := s.save(); err != nil {
		return "", fmt.Errorf("save write intent: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c := &s.Calls[0]
	outcome, err := s.write(s.base, call.Content)
	c.ElapsedNS, c.Outcome = time.Since(c.Started).Nanoseconds(), outcome
	if err != nil {
		c.Outcome = "failed"
	}
	return outcome, errors.Join(err, s.save())
}

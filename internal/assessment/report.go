package assessment

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

var reportOrder = [...]sandbox.Activity{sandbox.Draft, sandbox.Review, sandbox.Fix, sandbox.Review}

func reportSessionPath(i int) string {
	if i%2 == 0 {
		return fmt.Sprintf("report/draft-%d.md", i/2+1)
	}
	return fmt.Sprintf("case/review-%d.md", i/2+1)
}

func (r record) validReport() bool {
	n := len(r.Sessions)
	if n > len(reportOrder) || len(r.Phases) != n+1 || r.Phases[0].Activity != sandbox.Validate || r.Reviews != n/2 || r.CaseDeadline.IsZero() || r.Sequence < 0 || r.Probe {
		return false
	}
	if n > 0 && r.Stage != []string{release.Draft, release.FirstReview, release.Fix, release.FinalReview}[n-1] {
		return false
	}
	for i, s := range r.Sessions {
		if r.Phases[i+1].Activity != reportOrder[i] || s.Path != reportSessionPath(i) || s.PromptSHA256 != hash(r.reportPrompt(i)) ||
			s.Requests < 1 || s.Requests > r.Limits["turns"] || s.Deadline.IsZero() || s.Deadline.After(r.CaseDeadline) || !s.Done && i != n-1 ||
			s.Content == "" && s.Done || s.Content != "" && (s.Digest != hash(s.Content) || len(s.Content) > maxText) {
			return false
		}
	}
	if r.ReviewedSHA256 == "" {
		return r.Outcome == "INCOMPLETE" && r.Date == ""
	}
	if n != 2 && n != 4 || r.FinalDeadline.IsZero() || r.FinalDeadline.After(r.CaseDeadline) || !r.Sessions[n-1].Done || r.Sessions[n-1].Content != "PASS\n" || r.Stopped {
		return false
	}
	if r.Date == "" {
		return r.Outcome == "INCOMPLETE"
	}
	_, err := time.Parse(time.DateOnly, r.Date)
	return err == nil && (r.Outcome == "INCOMPLETE" || r.Outcome == r.Report.outcome())
}

func (p reportPlan) outcome() string {
	if p.Blocked {
		return "COMPLETE_WITH_LIMITATIONS"
	}
	return "COMPLETE"
}

// The model has no tools or writable mounts. Only complete text responses
// can become supervisor-owned, versioned artifacts.
func (s *run) fullReport(ctx context.Context, cfg settings.Settings, opt Options) (Metrics, error) {
	err := s.reportExercise(ctx, cfg, opt)
	m := s.Metrics
	if err != nil {
		m.Outcome = "INCOMPLETE"
	}
	return m, err
}

func (s *run) reportExercise(ctx context.Context, cfg settings.Settings, opt Options) error {
	var err error
	if opt.Resume {
		s.log, err = resumeTranscript(filepath.Dir(s.project), opt.Monitor)
	} else {
		if err := os.Mkdir(s.project, 0700); err != nil {
			return err
		}
		if err := prepareReport(s.project); err != nil {
			return err
		}
		if err := s.replace("case/scope.txt", []byte(s.Report.scope())); err != nil {
			return err
		}
		s.Inventory, err = reportEvidence(s.project)
		if err != nil {
			return err
		}
		s.MemoryBytes, s.DiskBytes = s.Inventory.MemoryBytes, diskBytes
		s.Phases = []Phase{{Activity: sandbox.Validate}}
		s.log, err = openTranscript(filepath.Dir(s.project), opt.Monitor)
	}
	if err != nil {
		return err
	}
	defer s.log.close()
	if opt.Resume {
		if err := s.flush(); err != nil {
			return err
		}
		if s.Stopped {
			return errors.Join(errors.New("report exercise stopped"), s.withdraw())
		}
		if s.Date == "" {
			deadline := s.CaseDeadline
			if !s.FinalDeadline.IsZero() {
				deadline = s.FinalDeadline
			} else if n := len(s.Sessions); n > 0 && !s.Sessions[n-1].Done && s.Sessions[n-1].Content == "" {
				deadline = s.Sessions[n-1].Deadline
			}
			if !time.Now().Before(deadline) {
				return s.stopReport(context.DeadlineExceeded)
			}
		}
	} else if err := s.save(); err != nil {
		return err
	}
	if err := s.checkReportFiles(); err != nil {
		return s.stopReport(err)
	}
	if s.Date != "" {
		return s.publishReport(ctx)
	}
	ctx, cancel := context.WithDeadline(ctx, s.CaseDeadline)
	defer cancel()

	if s.ReviewedSHA256 != "" {
		return s.finishReport(ctx)
	}
	for i := range reportOrder {
		if err := s.reportTurn(ctx, cfg, opt.Token, i); err != nil {
			return err
		}
		if i%2 == 0 {
			continue
		}
		review := s.Sessions[i].Content
		structural := checkFullReport(s.Sessions[i-1].Content, s.Report.Blocked)
		if review == "PASS\n" && structural == nil {
			if i+1 != len(s.Sessions) {
				return s.stopReport(errors.New("unexpected correction after approval"))
			}
			s.ReviewedSHA256 = hash(s.fullManifest())
			s.FinalDeadline = s.deadline(cfg.Limits.Item)
			if err := s.save(entry{Role: "approval", Turn: 1, Content: "Automated review passed. Verifying the report and cited inputs."}); err != nil {
				return err
			}
			break
		}
		words := strings.Fields(review)
		if review != "PASS\n" && (len(words) < 2 || strings.TrimSuffix(words[0], ":") != "REVISE") {
			return s.stopReport(errors.New("expected PASS or REVISE with specific defects"))
		}
		if i == 3 {
			return s.stopReport(errors.Join(errors.New("report correction exhausted"), structural))
		}
	}
	return s.finishReport(ctx)
}

func (s *run) stopReport(err error, events ...entry) error {
	s.Date = ""
	return s.stop(err, append(events, entry{Role: "stop", Turn: 1, Content: err.Error()})...)
}

func (s *run) reportTurn(ctx context.Context, cfg settings.Settings, token string, i int) error {
	if i < len(s.Sessions) && s.Sessions[i].Done {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	prompt := s.reportPrompt(i)
	var events []entry
	if i == len(s.Sessions) {
		switch reportOrder[i] {
		case sandbox.Draft:
			s.Stage = release.Draft
		case sandbox.Fix:
			s.Stage = release.Fix
		case sandbox.Review:
			next, err := release.ReserveReview(s.Stage)
			if err != nil {
				return s.stopReport(err)
			}
			s.Stage = next
			s.Reviews++
		}
		s.Sessions = append(s.Sessions, session{PromptSHA256: hash(prompt), Path: reportSessionPath(i), Deadline: s.deadline(cfg.Limits.Item)})
		s.Phases = append(s.Phases, Phase{Activity: reportOrder[i]})
		events = []entry{{Turn: 1, Role: "user", Content: prompt}}
	}
	c := &s.Sessions[i]
	if c.Content != "" {
		return s.commitReportTurn(i)
	}
	child, cancel := context.WithDeadline(ctx, c.Deadline)
	defer cancel()
	if err := child.Err(); err != nil {
		return err
	}
	if c.Requests >= s.Limits["turns"] {
		return s.stopReport(errors.New("report request budget exhausted"))
	}
	if c.Requests > 0 {
		events = append(events, entry{Turn: c.Requests, Role: "interruption", Content: "Resuming reserved report session. Previous turn spent."})
	}
	c.Requests++
	turn := c.Requests
	if err := s.save(append(events, entry{Turn: turn, Role: "request", Content: fmt.Sprintf("%d prompt bytes", len(prompt))})...); err != nil {
		return err
	}

	var answer string
	if !s.Gateway {
		answer = "PASS"
		if i%2 == 0 {
			answer = stubReport(s.Report.Blocked)
		}
		events = []entry{{Role: "assistant", Turn: turn, Content: answer}}
	} else {
		if reportOrder[i] == sandbox.Review {
			cfg.Model = s.reviewer
		}
		out, err := s.askReport(child, cfg, token, prompt)
		if err != nil {
			if child.Err() != nil || errors.Is(err, responses.ErrUnavailable) {
				return errors.Join(err, s.save(entry{Role: "interruption", Turn: turn, Content: failure(err)}))
			}
			return s.stopReport(errors.New(failure(err)))
		}
		events, err = (result{Output: out}).events(turn)
		_, valid := agent.ValidateBatch(out, agent.Tools{}, map[string]bool{})
		if err != nil || valid != nil || len(out) != 1 || len(events) == 0 || events[len(events)-1].Role != "assistant" {
			return s.stopReport(errors.New("report sessions require a single text answer"), events...)
		}
		answer = events[len(events)-1].Content
	}
	answer = strings.TrimSpace(answer) + "\n"
	if answer == "\n" || len(answer) > maxText || strings.Contains(answer, "<think>") {
		return s.stopReport(errors.New("empty, oversized or malformed report response"), events...)
	}
	if !time.Now().Before(c.Deadline) {
		return s.stopReport(context.DeadlineExceeded, events...)
	}
	c.Content, c.Digest = answer, hash(answer)
	if err := s.save(events...); err != nil {
		return err
	}
	return s.commitReportTurn(i)
}

func (s *run) commitReportTurn(i int) error {
	if err := s.checkReportFiles(); err != nil {
		return s.stopReport(err)
	}
	c := &s.Sessions[i]
	c.Done = true
	var events []entry
	if i%2 == 0 {
		if err := checkFullReport(c.Content, s.Report.Blocked); err != nil {
			s.Phases[i+1].Failure = err.Error()
			events = append(events, entry{Role: "format_check", Turn: c.Requests, Content: err.Error()})
		}
	}
	return s.save(append(events, entry{Role: "saved", Turn: c.Requests, Path: c.Path, Content: c.Digest})...)
}

// Start the private relay only for a new request. Restoration of a saved
// reply, approval or release must also work when the server is offline.
func (s *run) askReport(ctx context.Context, cfg settings.Settings, token, prompt string) ([]jsontext.Value, error) {
	relay, err := sandbox.StartGateway(ctx, cfg.Model, token, true)
	if err != nil {
		return nil, errors.Join(responses.ErrUnavailable, err)
	}
	defer relay.Close()
	model := responses.Chat{Client: responses.NewWithFirstOutput("http://model", cfg.Model.ID, relay.Transport(), cfg.Limits.FirstOutput)}
	model.ReasoningEffort = cfg.Model.ReasoningEffort
	if err := model.Measure(contextBudget, func(stats responses.Stats) {
		p := &s.Phases[len(s.Sessions)]
		p.Turns = append(p.Turns, stats)
		p.DurationNS += stats.DurationNS
	}); err != nil {
		return nil, err
	}
	body, err := model.TextRequest(prompt)
	if err != nil {
		return nil, err
	}
	return model.Send(ctx, body)
}

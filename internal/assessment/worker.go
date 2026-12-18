// Package assessment runs a disposable calibration exercise on the known
// synthetic QEMU guest. It is not a general case or image reader.
package assessment

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

const (
	callsPerSession = 1
	coveragePath    = "04_case/exports/coverage.txt"
	reportPath      = "05_report/assessment.md"
	reviewPath      = "04_case/review.md"
	manifestPath    = "05_report/cited-files.sha256"
	marker          = "04_case/" + release.Marker
)

type task struct {
	Activity sandbox.Activity `json:"activity"`
	Model    *modelTask       `json:"model,omitempty"`
}

// Only the selected observations and the inner relay are visible here.
type modelTask struct {
	Chat        bool             `json:"chat"`
	ID          string           `json:"id"`
	Port        int              `json:"port"`
	FirstOutput int64            `json:"first_output_ns"`
	Turns       int              `json:"turns"`
	Prompt      string           `json:"prompt"`
	Replay      []jsontext.Value `json:"replay,omitempty"`
	Content     string           `json:"content,omitempty"`
	Written     bool             `json:"written,omitzero"`
}

type Tool struct {
	Turn       int   `json:"turn"`
	DurationNS int64 `json:"duration_ns"`
	Bytes      int   `json:"bytes"`
	Failed     bool  `json:"failed"`
}

type Phase struct {
	Planted    bool              `json:"planted,omitzero"`
	Activity   sandbox.Activity  `json:"activity"`
	DurationNS int64             `json:"duration_ns"`
	Turns      []responses.Stats `json:"turns,omitempty"`
	Calls      []Tool            `json:"calls,omitempty"`
	Failure    string            `json:"failure,omitempty"`
}

type result struct {
	Request   bool             `json:"request,omitzero"`
	Inventory *Inventory       `json:"inventory,omitempty"`
	ID        string           `json:"call_id,omitempty"`
	Tool      *Tool            `json:"tool,omitempty"`
	Output    []jsontext.Value `json:"output,omitempty"`
	Stats     *responses.Stats `json:"stats,omitempty"`
	Failure   string           `json:"failure,omitempty"`
}

func destination(a sandbox.Activity) string {
	switch a {
	case sandbox.Analysis:
		return coveragePath
	case sandbox.Draft, sandbox.Fix:
		return reportPath
	case sandbox.Review:
		return reviewPath
	}
	return ""
}

// Worker receives a bounded task over stdin after re-exec under bubblewrap.
// A validation or finalization worker never starts a model client.
func Worker(ctx context.Context) error {
	var t task
	in := bufio.NewReader(os.Stdin)
	if err := receive(in, &t); err != nil {
		return errors.New("invalid assessment task")
	}
	if err := sandbox.SelfTest(t.Activity, t.Model != nil); err != nil {
		return err
	}
	var out result
	switch t.Activity {
	case sandbox.Validate, sandbox.Finalize:
		inv, err := inspect(sandbox.Project)
		if err != nil {
			return err
		}
		if t.Activity == sandbox.Finalize {
			if err := verify(sandbox.Project, inv); err != nil {
				return err
			}
		}
		out.Inventory = &inv
	default:
		if destination(t.Activity) == "" || t.Model == nil || t.Model.ID == "" || t.Model.FirstOutput <= 0 || t.Model.Turns < 1 {
			return errors.New("invalid model task")
		}
		if err := out.attempt(ctx, t.Activity, t.Model, in); err != nil {
			out.Failure = failure(err)
		}
	}
	return send(os.Stdout, out)
}

func failure(err error) string {
	if protocol, ok := errors.AsType[responses.ChatError](err); ok {
		return protocol.Error()
	}
	switch {
	case errors.Is(err, responses.ErrUnavailable):
		return "model unavailable"
	case errors.Is(err, responses.ErrFirstOutput), errors.Is(err, responses.ErrInactivity):
		return "inference timeout"
	case errors.Is(err, responses.ErrEventLimit), errors.Is(err, responses.ErrStreamLimit):
		return "stream size limit"
	case errors.Is(err, responses.ErrContextLimit):
		return "context limit"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated stream"
	case errors.Is(err, agent.ErrCallLimit):
		return "call limit"
	case errors.Is(err, agent.ErrTurnLimit):
		return "turn limit"
	default:
		return "invalid response or write"
	}
}

// Replay the saved first response through the same batch validator and
// history builder, without a second request or a second call allowance.
type sessionModel struct {
	agent.Model
	in     *bufio.Reader
	replay []jsontext.Value
	out    *result
}

func (m *sessionModel) Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	if m.replay != nil {
		items := m.replay
		m.replay = nil
		return items, nil
	}
	// A lost request still spends its slot. Replaying a saved response does not.
	if err := send(os.Stdout, result{Request: true}); err != nil {
		return nil, err
	}
	var approved bool
	if err := receive(m.in, &approved); err != nil || !approved {
		return nil, agent.ErrTurnLimit
	}
	items, err := m.Model.Turn(ctx, input, tools)
	m.out.Output = items
	return items, err
}

func (out *result) attempt(ctx context.Context, a sandbox.Activity, m *modelTask, in *bufio.Reader) error {
	serve := sandbox.ServeRelay
	if m.Chat {
		serve = sandbox.ServeChatRelay
	}
	url, stop, err := serve(ctx, m.Port)
	if err != nil {
		return err
	}
	defer stop()
	client := responses.NewWithFirstOutput(url, m.ID, nil, time.Duration(m.FirstOutput))
	if err := client.Measure(contextBudget, func(s responses.Stats) { out.Stats = &s }); err != nil {
		return err
	}
	model := sessionModel{Model: client, in: in, replay: m.Replay, out: out}
	if m.Chat {
		model.Model = responses.Chat{Client: client}
	}
	return agent.AttemptWithLimits(ctx, &model, m.Prompt, destination(a), m.Turns, callsPerSession, func(c agent.Write) (string, error) {
		if m.Written {
			return "written", nil
		}
		if len(c.Content) > maxText || strings.TrimSpace(c.Content) == "" {
			return "", errors.New("expected one bounded submission")
		}
		if m.Replay == nil {
			out.ID = c.ID
			if err := send(os.Stdout, out); err != nil {
				return "", err
			}
			*out = result{}
			// The supervisor returns the exact (possibly faulted) bytes only
			// after durably recording the validated call and its intent.
			if err := receive(in, &m.Content); err != nil {
				return "", err
			}
		}
		if len(m.Content) == 0 || len(m.Content) > maxText {
			return "", errors.New("invalid write authorization")
		}
		start := time.Now()
		err := sandbox.Write(a, c.Path, m.Content)
		call := Tool{Turn: c.Turn, Bytes: len(m.Content), Failed: err != nil, DurationNS: time.Since(start).Nanoseconds()}
		if sendErr := send(os.Stdout, result{ID: c.ID, Tool: &call}); sendErr != nil {
			return "", sendErr
		}
		var ack string
		if receive(in, &ack) != nil || ack != c.ID {
			return "", errors.New("missing write receipt")
		}
		return "written", err
	})
}

func hash(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

// Change the actual file written in the disposable fixture, leaving the
// input images untouched. A naturally bad answer cannot count as a plant.
func plant(a sandbox.Activity, text string) (string, bool) {
	switch a {
	case sandbox.Analysis:
		if coverage(text) == nil {
			lines := strings.Split(strings.TrimSpace(text), "\n")
			for i, line := range lines {
				if strings.HasPrefix(line, "AUDIT.LOG:") {
					return strings.Join(append(lines[:i], lines[i+1:]...), "\n") + "\n", true
				}
			}
		}
	case sandbox.Draft:
		if consistent(text) == nil {
			return strings.Replace(text, "Web port: 8080", "Web port: 8081", 1), true
		}
	}
	return text, false
}

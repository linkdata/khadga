// Package assessment runs forensic projects and generated exercises.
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
	coveragePath = "case/exports/coverage.txt"
	reportPath   = "report/assessment.md"
	reviewPath   = "case/review.md"
	manifestPath = "report/cited-files.sha256"
	marker       = "case/" + release.Marker
)

type task struct {
	ApprovedReport string           `json:"approved_report,omitempty"`
	TrafficBlocked bool             `json:"traffic_blocked,omitempty"`
	ProjectMode    bool             `json:"project_mode,omitzero"`
	Triage         bool             `json:"triage,omitzero"`
	Activity       sandbox.Activity `json:"activity"`
	Probe          bool             `json:"probe,omitzero"`
	Model          *modelTask       `json:"model,omitempty"`
}

// Only the selected observations and the inner relay are visible here.
type modelTask struct {
	Session         int        `json:"session"`
	Chat            bool       `json:"chat"`
	ID              string     `json:"id"`
	ReasoningEffort string     `json:"reasoning_effort,omitempty"`
	Port            int        `json:"port"`
	FirstOutput     int64      `json:"first_output_ns"`
	Turns           int        `json:"turns"`
	Prompt          string     `json:"prompt"`
	Replay          []exchange `json:"replay,omitempty"`
	Content         string     `json:"content,omitempty"`
}

type exchange struct {
	Output []jsontext.Value `json:"output"`
	Result string           `json:"result,omitempty"`
}

type Tool struct {
	Bash       *bashResult `json:"bash,omitempty"`
	ID         string      `json:"call_id"`
	Name       string      `json:"name"`
	Offset     int         `json:"offset,omitzero"`
	Turn       int         `json:"turn"`
	DurationNS int64       `json:"duration_ns"`
	Bytes      int         `json:"bytes"`
	Failed     bool        `json:"failed"`
}

type Phase struct {
	Planted     bool              `json:"planted,omitzero"`
	Activity    sandbox.Activity  `json:"activity"`
	DurationNS  int64             `json:"duration_ns"`
	Turns       []responses.Stats `json:"turns,omitempty"`
	Calls       []Tool            `json:"calls,omitempty"`
	Disconnects []responses.Stats `json:"disconnects,omitempty"`
	Failure     string            `json:"failure,omitempty"`
}

type result struct {
	Request   bool             `json:"request,omitzero"`
	Hashing   *hashProgress    `json:"hashing,omitempty"`
	Inventory *Inventory       `json:"inventory,omitempty"`
	ID        string           `json:"call_id,omitempty"`
	Data      string           `json:"data,omitempty"`
	Tool      *Tool            `json:"tool,omitempty"`
	Output    []jsontext.Value `json:"output,omitempty"`
	Stats     *responses.Stats `json:"stats,omitempty"`
	Failure   string           `json:"failure,omitempty"`
}

func destination(a sandbox.Activity) string {
	switch a {
	case sandbox.Probe:
		return findingPath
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
		inspectInputs := inspect
		if t.ProjectMode {
			inspectInputs = func(project string) (Inventory, error) {
				return projectInventory(project, os.Stdout, t.Triage)
			}
		} else if t.Probe {
			inspectInputs = inspectProbe
		}
		inv, err := inspectInputs(sandbox.Project)
		if err != nil {
			return err
		}
		if t.Activity == sandbox.Finalize {
			if t.ApprovedReport != "" {
				err = verifyReport(sandbox.Project, inv, t.ApprovedReport, t.TrafficBlocked)
			} else {
				err = verify(sandbox.Project, inv)
			}
			if err != nil {
				return err
			}
		}
		out.Inventory = &inv
	default:
		if destination(t.Activity) == "" || t.Model == nil || t.Model.ID == "" || t.Model.FirstOutput <= 0 || t.Model.Turns < 1 {
			return errors.New("invalid model task")
		}
		if err := out.attempt(ctx, t.Activity, t.Model, in, t.ProjectMode); err != nil {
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
	case errors.Is(err, agent.ErrParallel):
		return "parallel calls"
	case errors.Is(err, agent.ErrCallLimit):
		return "call limit"
	case errors.Is(err, agent.ErrTurnLimit):
		return "turn limit"
	case errors.Is(err, errToolOrder):
		return errToolOrder.Error()
	case errors.Is(err, errBash):
		return errBash.Error()
	case errors.Is(err, agent.ErrNoProgress):
		return agent.ErrNoProgress.Error()
	default:
		return "invalid response or write"
	}
}

// Rebuild history through the same validator without repeating any request or tool.
type sessionModel struct {
	agent.Model
	in     *bufio.Reader
	replay []exchange
	out    *result
}

func (m *sessionModel) Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	if len(m.replay) > 0 {
		items := m.replay[0].Output
		m.replay = m.replay[1:]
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

func (out *result) attempt(ctx context.Context, a sandbox.Activity, m *modelTask, in *bufio.Reader, projectMode bool) error {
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
	client.ReasoningEffort = m.ReasoningEffort
	if err := client.Measure(contextBudget, func(s responses.Stats) { out.Stats = &s }); err != nil {
		return err
	}
	model := sessionModel{Model: client, in: in, replay: m.Replay, out: out}
	if m.Chat {
		model.Model = responses.Chat{Client: client}
	}
	tools := toolsFor(a, m.Session)
	var draft string
	return agent.AttemptWithLimits(ctx, &model, m.Prompt, tools, m.Turns, func(c agent.Call) (string, error) {
		replayed := c.Turn <= len(m.Replay)
		// Once authorized, only the final answer may follow the receipt.
		if !validTurn(tools, c) || !replayed && m.Content != "" {
			return "", errToolOrder
		}
		if replayed && m.Replay[c.Turn-1].Result != "" {
			data := m.Replay[c.Turn-1].Result
			if tools.Edit && c.Name == "read" {
				draft = data
			}
			return data, nil
		}
		call := Tool{ID: c.ID, Name: c.Name, Turn: c.Turn, Offset: c.Offset}
		if c.Name == "bash" {
			return out.bash(ctx, in, call, replayed)
		}
		start := time.Now()
		if c.Name == "read" {
			var data string
			var err error
			if tools.Edit {
				draft, err = read(sandbox.Project, c.Path)
				data = draft
			} else {
				data, err = readSources(projectMode, c)
			}
			if err != nil {
				return "", err
			}
			call.Bytes = len(data)
			out.Data = data
		} else if c.Name == "edit" {
			var err error
			c.Content, err = editReport(draft, c)
			if err != nil {
				call.Failed, out.Data = true, err.Error()
			}
		}
		if c.Name == "read" || call.Failed {
			call.DurationNS = time.Since(start).Nanoseconds()
			out.ID, out.Tool = c.ID, &call
			if err := send(os.Stdout, out); err != nil {
				return "", err
			}
			data := out.Data
			*out = result{}
			return data, acknowledge(in, c.ID)
		}
		if len(c.Content) > maxText || strings.TrimSpace(c.Content) == "" {
			return "", errors.New("expected one bounded submission after all reads")
		}
		if !replayed {
			out.ID = c.ID
			if err := send(os.Stdout, out); err != nil {
				return "", err
			}
			*out = result{}
			// The supervisor authorizes exact bytes only after saving the intent.
			if err := receive(in, &m.Content); err != nil {
				return "", err
			}
		}
		if len(m.Content) == 0 || len(m.Content) > maxText {
			return "", errors.New("invalid write authorization")
		}
		start = time.Now()
		if tools.Edit {
			if c.Content != m.Content {
				return "", errors.New("invalid edit authorization")
			}
			err = sandbox.Edit(a, c.Path, draft, c.Old, c.New)
		} else {
			err = sandbox.Write(a, c.Path, m.Content)
		}
		call.Bytes, call.Failed, call.DurationNS = len(m.Content), err != nil, time.Since(start).Nanoseconds()
		if sendErr := send(os.Stdout, result{ID: c.ID, Tool: &call}); sendErr != nil {
			return "", sendErr
		}
		return success(c.Name), errors.Join(err, acknowledge(in, c.ID))
	})
}

func readSources(projectMode bool, c agent.Call) (string, error) {
	inspectSources := inspectProbe
	if projectMode {
		inspectSources = inspectProject
	}
	inv, err := inspectSources(sandbox.Project)
	if err != nil {
		return "", err
	}
	return readPage(inv.Sources, c.Turn, c.Offset)
}

func acknowledge(in *bufio.Reader, id string) error {
	var ack string
	if receive(in, &ack) != nil || ack != id {
		return errors.New("missing tool receipt")
	}
	return nil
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

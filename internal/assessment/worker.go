// Package assessment runs a disposable calibration exercise on the known
// synthetic QEMU guest. It is not a general case or image reader.
package assessment

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

const (
	coveragePath = "04_case/exports/coverage.txt"
	reportPath   = "05_report/assessment.md"
	reviewPath   = "04_case/review.md"
	manifestPath = "05_report/cited-files.sha256"
	marker       = "04_case/REPORT_DONE"
)

type task struct {
	Activity sandbox.Activity `json:"activity"`
	Model    *modelTask       `json:"model,omitempty"`
}

// Only the selected observations and the inner relay are visible here.
type modelTask struct {
	Chat        bool   `json:"chat"`
	ID          string `json:"id"`
	Port        int    `json:"port"`
	FirstOutput int64  `json:"first_output_ns"`
	Turns       int    `json:"turns"`
	Prompt      string `json:"prompt"`
	Plant       bool   `json:"plant"`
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
	Inventory *Inventory `json:"inventory,omitempty"`
	Phase     Phase      `json:"phase"`
	Written   string     `json:"written,omitempty"`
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
	if err := json.UnmarshalRead(io.LimitReader(os.Stdin, 128<<10), &t, json.RejectUnknownMembers(true)); err != nil {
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
		if err := out.attempt(ctx, t.Activity, t.Model); err != nil {
			out.Phase.Failure = failure(err)
		}
	}
	return json.MarshalWrite(os.Stdout, out)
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

func (out *result) attempt(ctx context.Context, a sandbox.Activity, m *modelTask) error {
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
	if err := client.Measure(contextBudget, func(s responses.Stats) {
		out.Phase.Turns = append(out.Phase.Turns, s)
	}); err != nil {
		return err
	}
	var model agent.Model = client
	if m.Chat {
		model = responses.Chat{Client: client}
	}
	rec := &recordingModel{Model: model, send: sendEntry}
	return agent.AttemptWithLimits(ctx, rec, m.Prompt, destination(a), m.Turns, 1, func(c agent.Write) (string, error) {
		start := time.Now()
		call := Tool{Turn: c.Turn, Failed: true}
		defer func() {
			call.DurationNS = time.Since(start).Nanoseconds()
			out.Phase.Calls = append(out.Phase.Calls, call)
		}()
		if len(c.Content) > maxText || strings.TrimSpace(c.Content) == "" {
			return "", errors.New("expected one bounded submission")
		}
		content := c.Content
		if m.Plant {
			content, out.Phase.Planted = plant(a, content)
		}
		call.Bytes = len(content)
		if out.Phase.Planted {
			if err := sendEntry(entry{Turn: c.Turn, Role: "injection", ID: c.ID, Path: c.Path, Content: content}); err != nil {
				return "", err
			}
		}
		if err := sandbox.Write(a, c.Path, content); err != nil {
			return "", errors.Join(err, sendEntry(entry{Turn: c.Turn, Role: "tool_error", ID: c.ID, Content: "write failed"}))
		}
		call.Failed = false
		out.Written = hash(content)
		return "written", sendEntry(entry{Turn: c.Turn, Role: "tool", ID: c.ID, Content: "written"})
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

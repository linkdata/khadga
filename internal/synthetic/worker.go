package synthetic

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

// The private pipes carry small newline-delimited objects. No file contents,
// upstream addresses or tool output cross the worker boundary.
type task struct {
	Activity sandbox.Activity `json:"activity"`
	Prompt   string           `json:"prompt,omitempty"`
	Model    *modelTask       `json:"model,omitempty"`
}

// Only the model worker receives these values. The relay always listens
// on loopback inside the namespace, independent of the upstream host.
type modelTask struct {
	ID              string `json:"id"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	InnerPort       int    `json:"inner_port"`
	FirstOutputNS   int64  `json:"first_output_ns"`
	Turns           int    `json:"turns"`
}

type event struct {
	Type   string `json:"type"`
	ID     string `json:"id,omitempty"`
	Turn   int    `json:"turn,omitzero"`
	Digest string `json:"sha256,omitempty"`
}

// Decode acknowledgements and write results with only their allowed fields.
type writeStatus struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func send(out io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) >= 4096 {
		return errors.New("worker message too long")
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

func receive(in *bufio.Reader, v any) error {
	line, err := in.ReadSlice('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v, json.RejectUnknownMembers(true))
}

// Worker is the internal entry point for the same binary under bubblewrap.
// Refuse to do any work before the in-namespace isolation checks pass.
func Worker(ctx context.Context) error {
	in := bufio.NewReaderSize(os.Stdin, 4096)
	var t task
	if err := receive(in, &t); err != nil {
		return err
	}
	switch t.Activity {
	case sandbox.Synthetic:
		if t.Model == nil || t.Model.ID == "" || t.Model.FirstOutputNS <= 0 || t.Model.Turns < 1 {
			return errors.New("missing or invalid model task")
		}
	case sandbox.Validate:
		if t.Model != nil || t.Prompt != "" {
			return errors.New("independent checks cannot receive model settings")
		}
	default:
		return errors.New("unsupported task")
	}
	if err := sandbox.SelfTest(t.Activity, t.Activity == sandbox.Synthetic); err != nil {
		return err
	}
	if t.Activity == sandbox.Validate {
		base, err := os.Open("case")
		if err != nil {
			return err
		}
		defer base.Close()
		hash, err := inventory(base)
		if err != nil {
			return err
		}
		return send(os.Stdout, event{Type: "inventory", Digest: hash})
	}

	url, closeRelay, err := sandbox.ServeRelay(ctx, t.Model.InnerPort)
	if err != nil {
		return err
	}
	defer closeRelay()
	client := responses.NewWithFirstOutput(url, t.Model.ID, nil, time.Duration(t.Model.FirstOutputNS))
	client.ReasoningEffort = t.Model.ReasoningEffort
	var writeErr error
	err = agent.AttemptWithLimits(ctx, client, t.Prompt, agent.Tools{Output: outputPath, Calls: limits.Calls}, t.Model.Turns, func(call agent.Call) (string, error) {
		intent := event{Type: "intent", ID: call.ID, Turn: call.Turn, Digest: digest([]byte(call.Content))}
		if err := send(os.Stdout, intent); err != nil {
			return "", err
		}
		// The host acknowledges only after syncing the intent to disk.
		var ack writeStatus
		if err := receive(in, &ack); err != nil || ack != (writeStatus{Type: "recorded", ID: call.ID}) {
			return "", errors.New("write intent not acknowledged")
		}
		writeErr = sandbox.Write(sandbox.Synthetic, call.Path, call.Content)
		if writeErr != nil {
			return "", errors.Join(writeErr, send(os.Stdout, writeStatus{Type: "failed", ID: call.ID}))
		}
		return "written", send(os.Stdout, writeStatus{Type: "written", ID: call.ID})
	})
	return sendTerminal(os.Stdout, err, writeErr)
}

func sendTerminal(out io.Writer, attemptErr, writeErr error) error {
	if errors.Is(writeErr, syscall.ENOSPC) {
		return send(out, event{Type: "disk_full"})
	}
	return send(out, event{Type: classifyAttempt(attemptErr).code})
}

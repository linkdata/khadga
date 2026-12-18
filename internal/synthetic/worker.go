package synthetic

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

// The private pipes carry small newline-delimited objects. No file contents,
// upstream addresses or tool output cross the worker boundary.
type task struct {
	Activity sandbox.Activity `json:"activity"`
	Prompt   string           `json:"prompt,omitempty"`
}

type event struct {
	Type   string `json:"type"`
	ID     string `json:"id,omitempty"`
	Turn   int    `json:"turn,omitzero"`
	Digest string `json:"sha256,omitempty"`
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
	if t.Activity != sandbox.Synthetic && t.Activity != sandbox.Validate {
		return errors.New("unsupported task")
	}
	if err := sandbox.SelfTest(t.Activity, t.Activity == sandbox.Synthetic); err != nil {
		return err
	}
	if t.Activity == sandbox.Validate {
		base, err := os.Open("04_case")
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

	closeRelay, err := sandbox.ServeRelay(ctx)
	if err != nil {
		return err
	}
	defer closeRelay()
	client := responses.New(sandbox.ModelURL, modelID, nil)
	err = agent.Attempt(ctx, client, t.Prompt, outputPath, func(call agent.Write) (string, error) {
		intent := event{Type: "intent", ID: call.ID, Turn: call.Turn, Digest: digest([]byte(call.Content))}
		if err := send(os.Stdout, intent); err != nil {
			return "", err
		}
		// The host acknowledges only after syncing the intent to disk.
		var ack event
		if err := receive(in, &ack); err != nil || ack != (event{Type: "recorded", ID: call.ID}) {
			return "", errors.New("write intent not acknowledged")
		}
		if err := sandbox.Write(sandbox.Synthetic, call.Path, call.Content); err != nil {
			return "", errors.Join(err, send(os.Stdout, event{Type: "failed", ID: call.ID}))
		}
		return "written", send(os.Stdout, event{Type: "written", ID: call.ID})
	})
	kind := "answer"
	switch {
	case errors.Is(err, responses.ErrUnavailable):
		kind = "unavailable"
	case errors.Is(err, responses.ErrInactivity):
		kind = "idle"
	case errors.Is(err, responses.ErrFirstOutput):
		kind = "prefill"
	case err != nil:
		kind = "invalid"
	}
	return send(os.Stdout, event{Type: kind})
}

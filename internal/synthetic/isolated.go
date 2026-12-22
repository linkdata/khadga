package synthetic

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

var errIsolation = errors.New("sandbox isolation or worker protocol failure")

type isolated struct {
	*session
	project string
}

// Each attempt gets its own loopback stub and two-hop relay. Neither is
// started for validation or a restart with no model work remaining.
func (w *isolated) attempt(ctx context.Context, prompt string) error {
	return w.withStub(ctx, prompt, stub{omit: w.Omit, id: w.cfg.model.ID, effort: w.cfg.model.ReasoningEffort})
}

func (w *isolated) withStub(ctx context.Context, prompt string, handler http.Handler) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.Join(responses.ErrUnavailable, err)
	}
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	defer server.Close()
	relay, err := sandbox.StartRelay(ctx, "http://"+listener.Addr().String())
	if err != nil {
		return errors.Join(errIsolation, err)
	}
	defer relay.Close()
	result, err := w.launch(ctx, task{Activity: sandbox.Synthetic, Prompt: prompt, Model: &w.cfg.model}, relay.Socket)
	if err != nil {
		return err
	}
	return result.attemptError()
}

func (result event) attemptError() error {
	switch result.Type {
	case "answer":
		return nil
	case "disk_full":
		return syscall.ENOSPC
	case "invalid":
		return errors.New("invalid model response")
	default:
		if cause := failureCause(result.Type); cause != nil {
			return cause
		}
		return errIsolation
	}
}

// A fresh read-only worker has no relay. Check its observation against the
// supervisor's pinned case directory, including on restart.
func (w *isolated) inspect(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	result, err := w.launch(ctx, task{Activity: sandbox.Validate}, "")
	if err != nil {
		return "", err
	}
	hash, err := inventory(w.base)
	if err != nil {
		return "", err
	}
	if result != (event{Type: "inventory", Digest: hash}) {
		return "", errors.New("independent export inventory mismatch")
	}
	return hash, nil
}

func (w *isolated) launch(ctx context.Context, t task, socket string) (event, error) {
	binary, err := os.Executable()
	if err != nil {
		return event{}, errors.Join(errIsolation, err)
	}
	input, control, err := os.Pipe()
	if err != nil {
		return event{}, errors.Join(errIsolation, err)
	}
	defer input.Close()
	defer control.Close()
	if err := send(control, t); err != nil {
		return event{}, errors.Join(errIsolation, err)
	}
	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, output := io.Pipe()
	var diagnostic diagnosticBuffer
	exited := make(chan error, 1)
	go func() {
		err := sandbox.Run(workerCtx, sandbox.Config{
			Project: w.project, Activity: t.Activity, Socket: socket,
			Binary: binary, Args: []string{"worker"},
			Stdin: input, Stdout: output, Stderr: &diagnostic,
		})
		output.Close()
		exited <- err
	}()
	final, protocolErr := w.events(t.Activity, reader, control)
	reader.Close()
	if protocolErr != nil {
		cancel()
	}
	// Never inspect the live paths until the entire sandbox has exited.
	exitErr := <-exited
	// Saving the intent or outcome may itself exhaust host storage.
	// Cancellation of the waiting worker is then a consequence.
	if errors.Is(protocolErr, syscall.ENOSPC) {
		return event{}, protocolErr
	}
	if ctx.Err() != nil {
		return event{}, ctx.Err()
	}
	if err := errors.Join(protocolErr, exitErr); err != nil {
		if diagnostic.buf.Len() != 0 {
			return event{}, fmt.Errorf("%w: %w (%q)", errIsolation, err, diagnostic.buf.String())
		}
		return event{}, fmt.Errorf("%w: %w", errIsolation, err)
	}
	return final, nil
}

// Never pass a host terminal or log descriptor into a worker.
type diagnosticBuffer struct{ buf bytes.Buffer }

func (d *diagnosticBuffer) Write(p []byte) (int, error) {
	d.buf.Write(p[:min(len(p), 4096-d.buf.Len())])
	return len(p), nil
}

// The only accepted attempt sequence is [intent, result], then a terminal
// response status and EOF. There is deliberately no "completed item" event.
func (s *session) events(a sandbox.Activity, r io.Reader, control io.Writer) (event, error) {
	in := bufio.NewReaderSize(r, 4096)
	var e event
	if err := receive(in, &e); err != nil {
		return event{}, err
	}
	var failed bool
	if a == sandbox.Synthetic && e.Type == "intent" {
		if err := s.intent(e.ID, e.Digest, e.Turn); err != nil {
			return event{}, err
		}
		if err := send(control, writeStatus{Type: "recorded", ID: e.ID}); err != nil {
			return event{}, err
		}
		var result writeStatus
		if err := receive(in, &result); err != nil {
			return event{}, err
		}
		if result.ID != e.ID || (result.Type != "written" && result.Type != "failed") {
			return event{}, errors.New("invalid write result")
		}
		if err := s.outcome(result.Type); err != nil {
			return event{}, err
		}
		failed = result.Type == "failed"
		var terminal struct {
			Type string `json:"type"`
		}
		if err := receive(in, &terminal); err != nil {
			return event{}, err
		}
		e = event{Type: terminal.Type}
	}
	if a == sandbox.Synthetic {
		if failed {
			// A failed write aborts the attempt, without another model turn.
			if e.Type != "disk_full" && e.Type != "invalid" {
				return event{}, errors.New("unexpected terminal event after failed write")
			}
		} else if e.Type != "answer" && e.Type != "invalid" && failureCause(e.Type) == nil {
			return event{}, errors.New("unexpected terminal event")
		}
		if e != (event{Type: e.Type}) {
			return event{}, errors.New("unexpected terminal fields")
		}
	} else if a != sandbox.Validate || e != (event{Type: "inventory", Digest: e.Digest}) {
		return event{}, errors.New("unexpected checker event")
	}
	if _, err := in.ReadByte(); err != io.EOF {
		return event{}, errors.New("unexpected extra worker output")
	}
	return e, nil
}

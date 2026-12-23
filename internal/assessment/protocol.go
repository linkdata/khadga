package assessment

import (
	"bufio"
	"context"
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

// All messages are bounded, newline-delimited objects on private pipes.
func send(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

func receive(in *bufio.Reader, value any) error {
	var data []byte
	for {
		part, err := in.ReadSlice('\n')
		if len(data)+len(part) > maxEventBytes {
			return errors.New("oversized assessment message")
		}
		data = append(data, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return err
		}
		if json.Unmarshal(data, value, json.RejectUnknownMembers(true)) != nil {
			return errors.New("invalid assessment message")
		}
		return nil
	}
}

// One worker owns the entire attempt. Never inspect a writer's files until
// bubblewrap and the namespace have exited, including on a broken pipe.
func (s *run) launch(ctx context.Context, t task) (result, error) {
	if err := ctx.Err(); err != nil {
		return result{}, err
	}
	input, control, err := os.Pipe()
	if err != nil {
		return result{}, err
	}
	defer control.Close()
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, output := io.Pipe()
	t.ProjectMode = s.projectDir != nil
	cfg := sandbox.Config{Project: s.project, ProjectMode: t.ProjectMode, Binary: s.binary, Activity: t.Activity, Args: []string{"assessment-worker"}, Stdin: input, Stdout: output}
	if t.Model != nil {
		cfg.Socket = s.socket
	}
	exited := make(chan error, 1)
	go func() {
		err := sandbox.Run(child, cfg)
		input.Close()
		output.Close()
		exited <- err
	}()
	var r result
	if err = send(control, t); err == nil {
		r, err = s.exchange(ctx, t, bufio.NewReader(reader), control)
	}
	reader.Close()
	if err != nil {
		cancel()
	}
	exitErr := <-exited
	if err = errors.Join(ctx.Err(), err, exitErr); err != nil {
		return result{}, fmt.Errorf("%s: %w", t.Activity, err)
	}
	return r, nil
}

func (s *run) exchange(ctx context.Context, t task, in *bufio.Reader, control io.Writer) (result, error) {
	// A reservation belongs to this worker. A lost slot from an earlier
	// launch cannot authorize a fresh response after restart.
	reserved := false
	var last hashProgress
	for {
		var r result
		if err := receive(in, &r); err != nil {
			return result{}, err
		}
		if p := r.Hashing; p != nil {
			if !t.ProjectMode || t.Model != nil || (t.Activity != sandbox.Validate && t.Activity != sandbox.Finalize) ||
				r.Request || r.Inventory != nil || r.ID != "" || r.Data != "" || r.Tool != nil || r.Output != nil || r.Stats != nil || r.Failure != "" ||
				p.File < 1 || p.File < last.File || p.Done <= 0 || p.Done >= p.Total ||
				p.File == last.File && (p.Total != last.Total || p.Done <= last.Done) {
				return result{}, errors.New("invalid evidence hash progress")
			}
			last = *p
			if s.monitor != nil {
				if _, err := fmt.Fprintf(s.monitor, "  Hashing file %d  %.1f / %.1f MiB (%.1f%%)\n",
					p.File, float64(p.Done)/(1<<20), float64(p.Total)/(1<<20), 100*float64(p.Done)/float64(p.Total)); err != nil {
					return result{}, err
				}
			}
			continue
		}
		if (r.Inventory == nil) != (t.Model != nil) {
			return result{}, errors.New("invalid assessment result")
		}
		if r.Request {
			if reserved || t.Model == nil || r.ID != "" || r.Data != "" || r.Tool != nil || r.Output != nil || r.Stats != nil || r.Failure != "" {
				return result{}, errors.New("invalid request reservation")
			}
			c := &s.Sessions[len(s.Sessions)-1]
			if c.Outcome != "" && c.Outcome != "written" {
				return result{}, errors.New("request before successful tool receipt")
			}
			reserved = c.Requests < t.Model.Turns
			if reserved {
				c.Requests++
				if err := s.save(); err != nil {
					return result{}, err
				}
			}
			if err := send(control, reserved); err != nil {
				return result{}, err
			}
			continue
		}
		if (r.Stats != nil || r.Output != nil) && !reserved {
			return result{}, errors.New("unreserved model output")
		}
		if r.ID == "" {
			if r.Data != "" || r.Tool != nil || t.Model == nil && (r.Stats != nil || r.Output != nil || r.Failure != "") {
				return result{}, errors.New("invalid terminal result")
			}
			if t.Model != nil && r.Failure == "" {
				if _, err := agent.ValidateBatch(r.Output, agent.Tools{}, make(map[string]bool)); err != nil || r.Stats == nil {
					return result{}, errors.New("missing final answer")
				}
			}
			if _, err := in.ReadByte(); err != io.EOF {
				return result{}, errors.New("extra assessment output")
			}
			return r, nil
		}
		if t.Model == nil || r.Failure != "" {
			return result{}, errors.New("unexpected assessment tool")
		}
		reply, err := s.checkpoint(r)
		if err != nil {
			return result{}, err
		}
		reserved = false
		if err := ctx.Err(); err != nil {
			return result{}, err
		}
		if err := send(control, reply); err != nil {
			return result{}, err
		}
	}
}

// The supervisor revalidates the full proposal and its position in the
// session. Never reconstruct authorizations from the operator's chat log.
func (x exchange) proposal(n int, a sandbox.Activity, seen map[string]bool) (agent.Call, bool, error) {
	tools := toolsFor(a, n)
	calls, err := agent.ValidateBatch(x.Output, tools, seen)
	if err != nil || len(calls) != 1 {
		return agent.Call{}, false, errors.New("invalid call proposal")
	}
	call := calls[0]
	call.Turn = len(seen)
	if !validTurn(tools, call) {
		return agent.Call{}, false, errToolOrder
	}
	if call.Name != "write" {
		return call, false, nil
	}
	if len(call.Content) > maxText || strings.TrimSpace(call.Content) == "" {
		return agent.Call{}, false, errors.New("invalid write intent")
	}
	var planted bool
	if a != sandbox.Probe && (n == 1 || n == 3) {
		call.Content, planted = plant(a, call.Content)
	}
	return call, planted, nil
}

// A rejected proposal is never authorized or entered as a write receipt.
type rejectedFinding struct {
	error
	id, content string
	stats       responses.Stats
	events      []entry
}

func (s *run) checkpoint(r result) (string, error) {
	n := len(s.Sessions)
	current, p := &s.Sessions[n-1], &s.Phases[n]
	if current.Outcome == "bash_pending" {
		t := r.Tool
		if t == nil || r.ID != current.ID || t.ID != current.ID || r.Stats != nil || r.Output != nil || r.Data != "" || !t.validBash() {
			return "", errors.New("unexpected bash result")
		}
		event := entry{Turn: t.Turn, Role: "tool", ID: t.ID, Content: t.Bash.output()}
		if t.Failed {
			event.Role = "tool_error"
			current.Outcome = "bash_failed"
		} else {
			current.ID, current.Path, current.Outcome, current.Started = "", "", "", time.Time{}
		}
		p.Calls = append(p.Calls, *t)
		s.Replay[0].Result = event.Content
		return t.ID, s.save(event)
	}
	if current.Outcome == "pending" {
		if r.Tool == nil || r.Tool.Bash != nil || current.ID != r.ID || r.Tool.ID != r.ID || r.Tool.Name != mutation(p.Activity) || r.Tool.Offset != 0 ||
			r.Tool.DurationNS < 0 || r.Tool.Turn != len(s.Replay) || r.Tool.Bytes != len(current.Content) || r.Stats != nil || r.Output != nil || r.Data != "" {
			return "", errors.New("unexpected write result")
		}
		return r.ID, s.receipt(*r.Tool)
	}
	if current.ID != "" || r.Stats == nil {
		return "", errors.New("unexpected call intent")
	}
	seen := make(map[string]bool)
	for _, prior := range p.Calls {
		seen[prior.ID] = true
	}
	x := exchange{Output: r.Output, Result: r.Data}
	call, planted, err := x.proposal(n, p.Activity, seen)
	if err != nil || call.ID != r.ID {
		return "", errors.New("invalid or mismatched call")
	}
	events, err := r.events(call.Turn)
	if err != nil {
		return "", err
	}
	reply := r.ID
	var want string
	var rejected error
	if call.Name == "read" {
		want, err = s.readResult(p.Activity, call.Turn, call.Offset)
		if err != nil {
			return "", err
		}
	} else if call.Name == "edit" {
		call.Content, rejected = editReport(s.Sessions[2].Content, call)
		if rejected != nil {
			want = rejected.Error()
		}
	}
	if call.Name == "bash" {
		if r.Data != "" || r.Tool != nil {
			return "", errors.New("bash before authorization")
		}
		current.ID, current.Path, current.Outcome = call.ID, bashPath, "bash_pending"
		current.Started = time.Now().UTC()
	} else if call.Name == "read" || rejected != nil {
		t := r.Tool
		role, size := "tool", len(want)
		if rejected != nil {
			role, size = "tool_error", 0
		}
		if want != r.Data || t == nil || t.DurationNS < 0 ||
			*t != (Tool{ID: call.ID, Name: call.Name, Turn: call.Turn, Offset: call.Offset, Bytes: size, Failed: rejected != nil, DurationNS: t.DurationNS}) {
			return "", errors.New("unexpected read or rejected edit result")
		}
		p.Calls = append(p.Calls, *t)
		events = append(events, entry{Turn: call.Turn, Role: role, ID: call.ID, Content: want})
	} else {
		if r.Data != "" || r.Tool != nil {
			return "", errors.New("write without authorization")
		}
		if p.Activity == sandbox.Probe {
			if _, err := s.Inventory.checkFinding(call.Content); err != nil {
				events = append(events, entry{Turn: call.Turn, Role: "tool_error", ID: call.ID, Content: err.Error()})
				return "", &rejectedFinding{err, call.ID, call.Content, *r.Stats, events}
			}
		}
		current.ID, current.Path, current.Content = call.ID, call.Path, call.Content
		p.Planted = planted
		if planted {
			events = append(events, entry{Turn: call.Turn, Role: "injection", ID: call.ID, Path: call.Path, Content: call.Content})
		}
		current.Digest = hash(current.Content)
		current.Outcome = "pending"
		current.Started = time.Now().UTC()
		reply = current.Content
	}
	s.Replay = append(s.Replay, x)
	p.Turns = append(p.Turns, *r.Stats)
	return reply, s.save(events...)
}

func (s *run) receipt(call Tool) error {
	n := len(s.Sessions)
	current, p := &s.Sessions[n-1], &s.Phases[n]
	current.Outcome = "written"
	event := entry{Turn: call.Turn, Role: "tool", ID: current.ID, Content: success(call.Name)}
	if call.Failed {
		current.Outcome = "failed"
		event.Role, event.Content = "tool_error", call.Name+" failed"
	}
	s.Replay[len(s.Replay)-1].Result = event.Content
	p.Calls = append(p.Calls, call)
	return s.save(event)
}

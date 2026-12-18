package assessment

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/sandbox"
)

// Only completed output items, never request headers, encrypted fields or
// raw gateway events, cross the worker's transcript pipe.
type entry struct {
	Turn    int    `json:"turn"`
	Role    string `json:"role"`
	ID      string `json:"call_id,omitempty"`
	Name    string `json:"name,omitempty"`
	Path    string `json:"path,omitempty"`
	Content string `json:"content"`
}

type recordingModel struct {
	agent.Model
	turn int
	send func(entry) error
}

func (m *recordingModel) Turn(ctx context.Context, input, tools []jsontext.Value) ([]jsontext.Value, error) {
	m.turn++
	items, err := m.Model.Turn(ctx, input, tools)
	if err != nil {
		return nil, err
	}
	for _, raw := range items {
		if err := m.record(raw); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (m *recordingModel) record(raw jsontext.Value) error {
	type part struct {
		Text string `json:"text"`
	}
	var item struct {
		Type      string `json:"type"`
		ID        string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
		Text      string `json:"chat_text"`
		Reasoning string `json:"reasoning_content"`
		Content   []part `json:"content"`
		Summary   []part `json:"summary"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return err
	}
	send := func(role, text string) error {
		if text == "" {
			return nil
		}
		return m.send(entry{Turn: m.turn, Role: role, Content: text})
	}
	if err := send("reasoning", item.Reasoning); err != nil {
		return err
	}
	switch item.Type {
	case "reasoning":
		for _, p := range item.Summary {
			if err := send("reasoning_summary", p.Text); err != nil {
				return err
			}
		}
		for _, p := range item.Content {
			if err := send("reasoning", p.Text); err != nil {
				return err
			}
		}
	case "message":
		for _, p := range item.Content {
			if err := send("assistant", p.Text); err != nil {
				return err
			}
		}
	case "function_call":
		if err := send("assistant", item.Text); err != nil {
			return err
		}
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if json.Unmarshal([]byte(item.Arguments), &args, json.RejectUnknownMembers(true)) != nil {
			return m.send(entry{Turn: m.turn, Role: "invalid_call", ID: item.ID, Name: item.Name, Content: item.Arguments})
		}
		return m.send(entry{Turn: m.turn, Role: "call", ID: item.ID, Name: item.Name, Path: args.Path, Content: args.Content})
	}
	return nil
}

// The supervisor owns a single ordered log outside the worker mount.
// Each entry is one JSON line, including embedded newlines in model text.
type transcript struct {
	chat     *os.File
	sequence int
	monitor  io.Writer
	session  int
	activity sandbox.Activity
	pending  []byte
}

func openTranscript(root string, monitor io.Writer) (*transcript, error) {
	chat, err := os.OpenFile(filepath.Join(root, "chat.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	return &transcript{chat: chat, monitor: monitor}, nil
}

func (t *transcript) close() error { return t.chat.Close() }

func (t *transcript) record(e entry) error {
	t.sequence++
	event := struct {
		Sequence int              `json:"sequence"`
		Time     time.Time        `json:"time"`
		Session  int              `json:"session"`
		Activity sandbox.Activity `json:"activity"`
		entry
	}{t.sequence, time.Now().UTC(), t.session, t.activity, e}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if _, err = t.chat.Write(append(data, '\n')); err != nil {
		return err
	}
	if t.monitor != nil {
		// Indent model text and remove control sequences from the terminal.
		text := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) && r != '\n' {
				return ' '
			}
			return r
		}, e.Content)
		label := strings.TrimSpace(e.Role + " " + e.Name + " " + e.Path)
		_, err = fmt.Fprintf(t.monitor, "[%d | session %d | %s | turn %d] %+q\n    %s\n", t.sequence, t.session, t.activity, e.Turn, label, strings.ReplaceAll(text, "\n", "\n    "))
	}
	return err
}

// os/exec copies the worker's stderr pipe in arbitrary chunks. Never pass
// an untrusted file descriptor or a host log path into the worker.
func (t *transcript) Write(p []byte) (int, error) {
	t.pending = append(t.pending, p...)
	for {
		line, rest, ok := bytes.Cut(t.pending, []byte{'\n'})
		if len(line) > 2*limits.StreamBytes {
			return 0, errors.New("oversized transcript entry")
		}
		if !ok {
			break
		}
		var e entry
		if json.Unmarshal(line, &e, json.RejectUnknownMembers(true)) != nil || e.Turn < 1 || e.Role == "" {
			return 0, errors.New("invalid transcript entry")
		}
		switch e.Role {
		case "assistant", "call", "invalid_call", "tool", "tool_error", "injection", "reasoning", "reasoning_summary":
		default:
			return 0, errors.New("invalid worker transcript role")
		}
		if err := t.record(e); err != nil {
			return 0, err
		}
		t.pending = rest
	}
	return len(p), nil
}

func sendEntry(e entry) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = os.Stderr.Write(append(data, '\n'))
	return err
}

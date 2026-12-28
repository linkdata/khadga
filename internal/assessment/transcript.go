package assessment

import (
	"bufio"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
)

// Keep request headers, encrypted fields and raw gateway events out of the log.
type entry struct {
	Turn    int    `json:"turn"`
	Role    string `json:"role"`
	ID      string `json:"call_id,omitempty"`
	Name    string `json:"name,omitempty"`
	Path    string `json:"path,omitempty"`
	Failure string `json:"failure,omitempty"`
	Content string `json:"content"`
}

func (r result) events(turn int) ([]entry, error) {
	return r.modelEvents(turn, false)
}

func (r result) modelEvents(turn int, triage bool) ([]entry, error) {
	var entries []entry
	add := func(role, text string) {
		if text != "" {
			entries = append(entries, entry{Turn: turn, Role: role, Content: text})
		}
	}
	type part struct {
		Text string `json:"text"`
	}
	for _, raw := range r.Output {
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
			return nil, errors.New("invalid model output")
		}
		add("reasoning", item.Reasoning)
		switch item.Type {
		case "reasoning":
			for _, p := range item.Summary {
				add("reasoning_summary", p.Text)
			}
			for _, p := range item.Content {
				add("reasoning", p.Text)
			}
		case "message":
			for _, p := range item.Content {
				add("assistant", p.Text)
			}
		case "function_call":
			add("assistant", item.Text)
			var args struct {
				Path    string `json:"path"`
				Content string `json:"content"`
				Offset  *int   `json:"offset"`
				Old     string `json:"old"`
				New     string `json:"new"`
				Command string `json:"command"`
			}
			e := entry{Turn: turn, Role: "call", ID: item.ID, Name: item.Name}
			if triage && r.Failure == "" {
				e.Content = item.Arguments
			} else if r.Failure != "" || json.Unmarshal([]byte(item.Arguments), &args, json.RejectUnknownMembers(true)) != nil {
				e.Role, e.Content = "invalid_call", item.Arguments
			} else {
				e.Path, e.Content = args.Path, args.Content
				if item.Name == "bash" {
					e.Content = args.Command
				} else if item.Name == "edit" {
					e.Content = item.Arguments
				} else if args.Offset != nil {
					e.Content = fmt.Sprintf("offset %d", *args.Offset)
				}
			}
			entries = append(entries, e)
		}
	}
	return entries, nil
}

// The supervisor owns a single ordered log outside the worker mount.
// Each entry is one JSON line, including embedded newlines in model text.
type transcript struct {
	chat     *os.File
	sequence int
	last     entry
	monitor  io.Writer
	session  int
	activity sandbox.Activity
}

const maxEventBytes = 2 * limits.StreamBytes

type chatEvent struct {
	Sequence int              `json:"sequence"`
	Time     time.Time        `json:"time"`
	Session  int              `json:"session"`
	Activity sandbox.Activity `json:"activity"`
	entry
}

func openTranscript(root string, monitor io.Writer) (*transcript, error) {
	chat, err := os.OpenFile(filepath.Join(root, "chat.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	return &transcript{chat: chat, monitor: monitor}, nil
}

func resumeTranscript(root string, monitor io.Writer) (*transcript, error) {
	dir, err := fixtureDir(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	chat, err := localfile.OpenAt(dir, "chat.jsonl", os.O_RDWR|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	t := &transcript{chat: chat, monitor: monitor}
	if err := t.restore(); err != nil {
		chat.Close()
		return nil, err
	}
	return t, nil
}

func (t *transcript) restore() error {
	info, err := t.chat.Stat()
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return errors.New("expected a private assessment transcript")
	}
	src := &io.LimitedReader{R: t.chat}
	lines := bufio.NewReader(src)
	var offset int64
	for {
		src.N = maxEventBytes - int64(lines.Buffered())
		line, err := lines.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(line) == 0 {
			return nil
		}
		if err == io.EOF && src.N == 0 {
			return errors.New("oversized transcript entry")
		}
		var event chatEvent
		decodeErr := json.Unmarshal(line, &event, json.RejectUnknownMembers(true))
		// Only the unterminated tail can be torn by an interrupted append.
		if err == io.EOF && errors.Is(decodeErr, io.ErrUnexpectedEOF) {
			if err := t.chat.Truncate(offset); err != nil {
				return err
			}
			return t.chat.Sync()
		}
		if decodeErr != nil || event.Sequence != t.sequence+1 || event.Time.IsZero() || event.Role == "" ||
			event.Session < 0 || event.Turn < 0 || strings.ContainsFunc(string(event.Activity), unicode.IsControl) {
			return errors.New("invalid transcript event or sequence")
		}
		t.sequence, t.session, t.activity, t.last = event.Sequence, event.Session, event.Activity, event.entry
		if err == io.EOF {
			if _, err := t.chat.Write([]byte{'\n'}); err != nil {
				return err
			}
			return t.chat.Sync()
		}
		offset += int64(len(line))
	}
}

func (t *transcript) close() error { return t.chat.Close() }

func (t *transcript) record(e entry) error {
	event := chatEvent{t.sequence + 1, time.Now().UTC(), t.session, t.activity, e}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if len(data) >= maxEventBytes {
		return errors.New("oversized transcript entry")
	}
	if _, err = t.chat.Write(append(data, '\n')); err != nil {
		return err
	}
	if err = t.chat.Sync(); err != nil {
		return err
	}
	t.sequence, t.last = event.Sequence, e
	return displayEvent(t.monitor, event)
}

func displayEvent(monitor io.Writer, event chatEvent) error {
	if monitor == nil {
		return nil
	}
	e := event.entry
	// Indent model text and remove terminal and direction controls.
	text := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, e.Content)
	label := strconv.QuoteToASCII(strings.TrimSpace(strings.TrimSpace(e.Role+" "+e.Name) + " " + e.Path))
	label = label[1 : len(label)-1]
	switch {
	case e.Role == "draft_intent":
		text = "Saving the report draft."
	case e.Role == "call_rejected":
		label = "not executed · " + label
	case e.Failure != "":
		status := strconv.QuoteToASCII(e.Failure)
		label += " · " + status[1:len(status)-1]
		if e.Failure == "exit status 141" {
			label += " (possible SIGPIPE, a pipe reader may have closed early)"
		}
	}
	_, err := fmt.Fprintf(monitor, "[%s #%d] %s · session %d · turn %d · %s\n    %s\n",
		event.Time.UTC().Format("15:04:05Z"), event.Sequence, event.Activity, event.Session, e.Turn,
		label, strings.ReplaceAll(text, "\n", "\n    "))
	return err
}

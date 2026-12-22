package assessment

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestTurnEvents(t *testing.T) {
	var r result
	for _, raw := range []string{
		`{"type":"reasoning","encrypted_content":"opaque","summary":[{"text":"summary"}],"content":[{"text":"detail"},{}]}`,
		`{"type":"function_call","reasoning_content":"plan","chat_text":"Writing","call_id":"c","name":"write","arguments":"{\"path\":\"a\",\"content\":\"x\\ny\"}"}`,
		`{"type":"function_call","call_id":"bad","name":"write","arguments":"{"}`,
		`{"type":"message","content":[{"text":"Done"},{"text":""},{"text":"."}]}`,
	} {
		r.Output = append(r.Output, jsontext.Value(raw))
	}
	got, err := r.events(2)
	if err != nil {
		t.Fatal(err)
	}
	want := []entry{
		{Turn: 2, Role: "reasoning_summary", Content: "summary"},
		{Turn: 2, Role: "reasoning", Content: "detail"},
		{Turn: 2, Role: "reasoning", Content: "plan"},
		{Turn: 2, Role: "assistant", Content: "Writing"},
		{Turn: 2, Role: "call", ID: "c", Name: "write", Path: "a", Content: "x\ny"},
		{Turn: 2, Role: "invalid_call", ID: "bad", Name: "write", Content: "{"},
		{Turn: 2, Role: "assistant", Content: "Done"},
		{Turn: 2, Role: "assistant", Content: "."},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := (result{Output: []jsontext.Value{jsontext.Value("{")}}).events(1); err == nil {
		t.Fatal("accepted malformed output")
	}
}

func TestTranscriptWrite(t *testing.T) {
	root := t.TempDir()
	var monitor strings.Builder
	log, err := openTranscript(root, &monitor)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	log.session, log.activity = 1, sandbox.Draft
	review := entry{Turn: 1, Role: "user", Content: "Review"}
	want := []entry{
		{Turn: 1, Role: "user", Content: "Draft"},
		{Turn: 1, Role: "reasoning", Content: "Ångström"},
		{Turn: 1, Role: "call", ID: "c", Name: "write", Path: "a\n\x1b", Content: "x\x1b[2J\r\a\u009b\nnext"},
		{Turn: 2, Role: "assistant", Content: "Done\u202e"},
		review,
	}
	for _, e := range want {
		if e == review {
			log.session, log.activity = 2, sandbox.Review
		}
		if err := log.record(e); err != nil {
			t.Fatal(err)
		}
	}

	files, err := os.ReadDir(root)
	if err != nil || len(files) != 1 || files[0].Name() != "chat.jsonl" {
		t.Fatalf("transcript files %v, %v", files, err)
	}
	if info, err := files[0].Info(); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("transcript permissions: %v, %v", info, err)
	}
	data, err := os.ReadFile(filepath.Join(root, "chat.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(data, []byte{'\n'})
	if len(lines) != len(want)+1 || len(lines[len(want)]) != 0 {
		t.Fatalf("expected %d newline-terminated entries", len(want))
	}
	for i, e := range want {
		var got chatEvent
		if err := json.Unmarshal(lines[i], &got, json.RejectUnknownMembers(true)); err != nil {
			t.Fatal(err)
		}
		session, activity := 1, sandbox.Draft
		if e == review {
			session, activity = 2, sandbox.Review
		}
		if got.Sequence != i+1 || got.Time.IsZero() || got.Session != session || got.Activity != activity || got.entry != e {
			t.Fatalf("line %d: %+v", i+1, got)
		}
	}
	text := monitor.String()
	if strings.ContainsFunc(text, func(r rune) bool { return r != '\n' && unicode.IsControl(r) || r == '\u202e' }) ||
		!strings.Contains(text, ` · call write a\n\x1b`) || !strings.Contains(text, "\n    next\n") ||
		!strings.Contains(text, "    Ångström\n") || !strings.Contains(text, "Z #5] review · session 2 · turn 1 · user\n") {
		t.Fatalf("unsafe or incomplete monitor text: %q", text)
	}
}

const firstEvent = `{"sequence":1,"time":"2026-01-02T03:04:05Z","session":1,"activity":"analysis","turn":1,"role":"call","call_id":"c","content":"write"}`

func TestResumeTranscript(t *testing.T) {
	for _, tail := range []string{"\n", "", "\n{\"sequence\":2,\"time\":\"", "\n{\"content\":\"\xc3"} {
		root := t.TempDir()
		path := filepath.Join(root, "chat.jsonl")
		if err := os.WriteFile(path, []byte(firstEvent+tail), 0600); err != nil {
			t.Fatal(err)
		}
		var monitor strings.Builder
		log, err := resumeTranscript(root, &monitor)
		if err != nil {
			t.Fatal(err)
		}
		if log.sequence != 1 || log.session != 1 || log.activity != sandbox.Analysis ||
			log.last.Role != "call" || log.last.ID != "c" || monitor.Len() != 0 {
			t.Fatal("did not recover the last event without replay")
		}
		if err := log.record(entry{Role: "interruption"}); err != nil {
			t.Fatal(err)
		}
		if err := log.close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(data, []byte(firstEvent+"\n{\"sequence\":2,")) ||
			bytes.Count(data, []byte{'\n'}) != 2 || !strings.Contains(monitor.String(), "#2] analysis · session 1") {
			t.Fatalf("tail %q: invalid resumed log %q, %v", tail, data, err)
		}
	}
}

func TestResumeTranscriptRefusesCorruption(t *testing.T) {
	unsafe := strings.NewReplacer(`"sequence":1`, `"sequence":2`, "analysis", `\u001b[2J`).Replace(firstEvent)
	for _, tail := range []string{firstEvent + "\n", unsafe + "\n", "{\n", "{!", "null"} {
		root := t.TempDir()
		path := filepath.Join(root, "chat.jsonl")
		want := firstEvent + "\n" + tail
		if err := os.WriteFile(path, []byte(want), 0600); err != nil {
			t.Fatal(err)
		}
		if log, err := resumeTranscript(root, nil); err == nil {
			log.close()
			t.Fatalf("accepted corrupted tail %q", tail)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("changed corrupt transcript %q: %v", got, err)
		}
	}
}

func TestResumeTranscriptRequiresPrivateFile(t *testing.T) {
	for _, setup := range []func(string, string) error{
		os.Link, os.Symlink,
		func(other, path string) error {
			if err := os.Rename(other, path); err != nil {
				return err
			}
			return os.Chmod(path, 0644)
		},
	} {
		root := t.TempDir()
		other := filepath.Join(root, "other")
		if err := os.WriteFile(other, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := setup(other, filepath.Join(root, "chat.jsonl")); err != nil {
			t.Fatal(err)
		}
		if log, err := resumeTranscript(root, nil); err == nil {
			log.close()
			t.Fatal("accepted unsafe transcript")
		}
	}
}

func TestRejectedCallKeepsArguments(t *testing.T) {
	const args = `{"path":"file","offset":3,"content":"rejected text"}`
	item, err := json.Marshal(map[string]string{"type": "function_call", "name": "write", "call_id": "x", "arguments": args})
	if err != nil {
		t.Fatal(err)
	}
	events, err := (result{Failure: "invalid", Output: []jsontext.Value{item}}).events(1)
	if err != nil || len(events) != 1 || events[0].Role != "invalid_call" || events[0].Content != args {
		t.Fatal("lost rejected arguments")
	}
}

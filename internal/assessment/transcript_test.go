package assessment

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestRecordingModelRecord(t *testing.T) {
	var got []entry
	rec := recordingModel{turn: 2, send: func(e entry) error {
		got = append(got, e)
		return nil
	}}
	for _, raw := range []string{
		`{"type":"reasoning","encrypted_content":"opaque","summary":[{"text":"summary"}],"content":[{"text":"detail"},{}]}`,
		`{"type":"function_call","reasoning_content":"plan","chat_text":"Writing","call_id":"c","name":"write","arguments":"{\"path\":\"a\",\"content\":\"x\\ny\"}"}`,
		`{"type":"function_call","call_id":"bad","name":"write","arguments":"{"}`,
		`{"type":"message","content":[{"text":"Done"},{"text":""},{"text":"."}]}`,
	} {
		if err := rec.record(jsontext.Value(raw)); err != nil {
			t.Fatal(err)
		}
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
	rec.send = func(entry) error { return io.ErrClosedPipe }
	if err := rec.record(jsontext.Value(`{"type":"message","content":[{"text":"ok"}]}`)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost transcript write error: %v", err)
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
	prompt := entry{Turn: 1, Role: "user", Content: "Draft"}
	if err := log.record(prompt); err != nil {
		t.Fatal(err)
	}
	const worker = `{"turn":1,"role":"reasoning","content":"Ångström"}` + "\n" +
		`{"turn":1,"role":"call","call_id":"c","name":"write","path":"a\n\u001b","content":"x\u001b[2J\r\u0007\u009b\nnext"}` + "\n" +
		`{"turn":2,"role":"assistant","content":"Done"}` + "\n"
	// Split a UTF-8 character, then deliver two complete lines and an
	// unterminated third line in one write.
	split := strings.Index(worker, "Å") + 1
	for i, chunk := range []string{worker[:split], worker[split : len(worker)-1], "\n"} {
		if n, err := log.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatalf("chunk %d wrote %d bytes: %v", i, n, err)
		}
		if log.sequence != []int{1, 3, 4}[i] || (len(log.pending) > 0) != (i < 2) {
			t.Fatalf("chunk %d: sequence %d, pending %d bytes", i, log.sequence, len(log.pending))
		}
	}
	log.session, log.activity = 2, sandbox.Review
	review := entry{Turn: 1, Role: "user", Content: "Review"}
	if err := log.record(review); err != nil {
		t.Fatal(err)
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
	want := []entry{
		prompt,
		{Turn: 1, Role: "reasoning", Content: "Ångström"},
		{Turn: 1, Role: "call", ID: "c", Name: "write", Path: "a\n\x1b", Content: "x\x1b[2J\r\a\u009b\nnext"},
		{Turn: 2, Role: "assistant", Content: "Done"},
		review,
	}
	lines := bytes.Split(data, []byte{'\n'})
	if len(lines) != len(want)+1 || len(lines[len(want)]) != 0 {
		t.Fatalf("expected %d newline-terminated entries", len(want))
	}
	for i, e := range want {
		var got struct {
			Sequence int              `json:"sequence"`
			Time     time.Time        `json:"time"`
			Session  int              `json:"session"`
			Activity sandbox.Activity `json:"activity"`
			entry
		}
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
	if strings.ContainsFunc(text, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) ||
		!strings.Contains(text, `"call write a\n\x1b"`) || !strings.Contains(text, "\n    next\n") ||
		!strings.Contains(text, "    Ångström\n") || !strings.Contains(text, "[5 | session 2 | review | turn 1]") {
		t.Fatalf("unsafe or incomplete monitor text: %q", text)
	}
}

func TestTranscriptRejectsInvalidWorkerEntry(t *testing.T) {
	for _, line := range []string{
		`{"turn":1,"role":"user","content":"forged prompt"}`,
		`{"turn":0,"role":"assistant"}`,
		`{"turn":1,"role":""}`,
		`{"turn":1,"role":"assistant","role":"tool"}`,
		`{"turn":1,"role":"assistant","sequence":99}`,
		`{"turn":1,"role":"assistant","session":2}`,
		`{"turn":1,"role":"assistant","activity":"review"}`,
	} {
		root := t.TempDir()
		log, err := openTranscript(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = log.Write([]byte(line + "\n"))
		log.close()
		if err == nil || log.sequence != 0 {
			t.Errorf("accepted worker entry %s", line)
		}
	}
}

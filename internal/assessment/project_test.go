package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/settings"
)

func projectWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := privateRoot(t)
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func readProject(t *testing.T, dir, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestProjectInventory(t *testing.T) {
	dir := projectWith(t, map[string]string{"evidence/b/brief.md": "value=1\n", "evidence/a.txt": "first\n"})
	inv, err := inspectProject(dir)
	if err != nil || inv.Sources != "S1:1 first\nS2:1 value=1\n" || len(inv.Files) != 2 || inv.Files[1] != (evidenceFile{"S2", "b/brief.md", 8, hash("value=1\n")}) {
		t.Fatalf("inventory: %+v %v", inv, err)
	}
	for _, raw := range []string{"", string([]byte{0, 255, 1, 2}), strings.Repeat("x", maxExportBytes+1), strings.Repeat("a\n", 201)} {
		dir := projectWith(t, map[string]string{"evidence/one": "a\nb\n", "evidence/two": raw})
		inv, err := inspectProject(dir)
		if err != nil || inv.Sources != "" || inv.Exports != [maxExports]export{} || len(inv.Files) != 2 || inv.Files[1].SHA256 != hash(raw) {
			t.Fatalf("partial coverage for %d bytes: %v", len(raw), err)
		}
	}
}

func TestProjectRefusesConflicts(t *testing.T) {
	for _, name := range []string{"missing", "empty", "linked evidence", "existing case", "existing report", "orphan state", "linked state", "concurrent"} {
		t.Run(name, func(t *testing.T) {
			dir := privateRoot(t)
			outside := privateRoot(t)
			if name != "missing" && name != "linked evidence" {
				if err := os.Mkdir(filepath.Join(dir, "evidence"), 0700); err != nil {
					t.Fatal(err)
				}
				if name != "empty" {
					if err := os.WriteFile(filepath.Join(dir, "evidence", "data"), []byte("record"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			var err error
			switch name {
			case "linked evidence":
				err = os.Symlink(outside, filepath.Join(dir, "evidence"))
			case "linked state":
				err = os.Symlink(outside, filepath.Join(dir, ".khadga"))
			case "orphan state":
				err = os.Mkdir(filepath.Join(dir, ".khadga"), 0700)
			case "existing case", "existing report":
				err = os.Mkdir(filepath.Join(dir, strings.TrimPrefix(name, "existing ")), 0700)
			case "concurrent":
				f, e := os.Open(dir)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
				err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadDir(dir)
			_, err = RunProject(t.Context(), dir, settings.Defaults(), Options{})
			after, _ := os.ReadDir(dir)
			if err == nil || len(before) != len(after) || name == "concurrent" && !errors.Is(err, syscall.EWOULDBLOCK) {
				t.Fatalf("project conflict: %v", err)
			}
			if files, err := os.ReadDir(outside); err != nil || len(files) != 0 {
				t.Fatal("followed link")
			}
		})
	}
}

func TestSandboxProjectRestart(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	const question = "Check the service port."
	const original = "id=3 port=4312\nid=7 port=4312\n"
	dir := projectWith(t, map[string]string{"questions.txt": question, "brief.md": "Prefer service records.", "evidence/brief.md": original, ".hidden.txt": "hidden text", "other/note.txt": "nested text"})
	state := filepath.Join(dir, ".khadga")
	cfg := settings.Defaults()
	var monitor bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got, err := RunProject(ctx, dir, cfg, Options{Monitor: monitorFunc(func(b []byte) (int, error) {
		if bytes.Contains(b, []byte(`turn 3] "call write`)) {
			cancel()
		}
		return monitor.Write(b)
	})})
	if !errors.Is(err, context.Canceled) || got.Outcome != "INCOMPLETE" {
		t.Fatalf("interrupt: %v, %s", err, got.Outcome)
	}
	r := checkpointFile(t, state, nil)
	if len(r.Guidance) != 2 || r.Guidance[1].SHA256 != hash(question) || r.Sessions[0].Outcome != "pending" || r.Sessions[0].Requests != 3 {
		t.Fatal("lost guidance or write intent")
	}
	chat := readProject(t, state, "chat.jsonl")
	if !strings.Contains(chat, question) || strings.Contains(chat, "hidden text") || strings.Contains(chat, "nested text") || strings.Contains(chat, "Examiner guidance (JSON)\\nS1:1") {
		t.Fatal("incorrect guidance")
	}
	warning, _, ok := strings.Cut(monitor.String(), "session 1")
	if !ok || !strings.Contains(warning, "private chat") || !strings.Contains(warning, "questions.txt") || !strings.Contains(warning, "brief.md") || strings.Index(warning, "brief.md") > strings.Index(warning, "questions.txt") {
		t.Fatal("missing or late notice")
	}
	if readProject(t, dir, findingPath) != "" {
		t.Fatal("wrote despite interruption")
	}
	// Simulate process death after the direct write but before the receipt.
	path := filepath.Join(dir, findingPath)
	if err := os.WriteFile(path, []byte(r.Sessions[0].Content), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1, 0)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	got, err = RunProject(t.Context(), dir, cfg, Options{})
	if err != nil || got.Outcome != probePassed || got.Reviews != 1 {
		t.Fatalf("automatic resume: %v, %s", err, got.Outcome)
	}
	last := checkpointFile(t, state, nil)
	if !last.CaseDeadline.Equal(r.CaseDeadline) || !last.Sessions[0].Deadline.Equal(r.Sessions[0].Deadline) || last.Sessions[0].Requests != 4 {
		t.Fatal("reset budget or repeated request")
	}
	if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(stamp) || readProject(t, dir, "evidence/brief.md") != original {
		t.Fatal("repeated write or changed original")
	}
	after := readProject(t, state, "chat.jsonl")
	if !strings.HasPrefix(after, chat) || strings.Count(after, `"role":"interruption"`) != 1 || strings.Count(after, `"role":"call"`) != 4 || strings.Count(after, question) != 1 {
		t.Fatal("lost, duplicated or leaked guidance in chat")
	}
	var files []evidenceFile
	if json.Unmarshal([]byte(readProject(t, dir, inventoryPath)), &files) != nil || len(files) != 1 || files[0].SHA256 != hash(original) || files[0].Name != "brief.md" {
		t.Fatal("bad inventory")
	}
	if names, err := os.ReadDir(filepath.Join(dir, "report")); err != nil || len(names) != 0 {
		t.Fatal("unexpected report")
	}
	if _, err := Run(t.Context(), state, "", cfg, Options{Resume: true}); err == nil {
		t.Fatal("scratch supervisor accepted project")
	}
}

func TestSandboxProjectRevalidation(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	cfg := settings.Defaults()
	for _, change := range []string{"brief.md", "questions.txt", "remove brief", "evidence/one", "evidence/two", findingPath, reviewPath, inventoryPath, "report/extra", "case/REPORT_DONE", ".khadga/extra", "removed checkpoint", "different project"} {
		t.Run(change, func(t *testing.T) {
			dir := projectWith(t, map[string]string{"brief.md": "A question", "evidence/one": "port=4053\n"})
			if m, err := RunProject(t.Context(), dir, cfg, Options{}); err != nil || m.Outcome != probePassed {
				t.Fatalf("start: %s %v", m.Outcome, err)
			}
			before := readProject(t, dir, ".khadga/chat.jsonl")
			var err error
			switch change {
			case "remove brief":
				err = os.Remove(filepath.Join(dir, "brief.md"))
			case "removed checkpoint":
				err = os.Remove(filepath.Join(dir, ".khadga/run.json"))
			case "different project":
				other := projectWith(t, map[string]string{"brief.md": "A question", "evidence/one": "port=4053\n"})
				for _, name := range []string{".khadga", "case", "report"} {
					if err = os.Rename(filepath.Join(dir, name), filepath.Join(other, name)); err != nil {
						t.Fatal(err)
					}
				}
				dir = other
			default:
				err = os.WriteFile(filepath.Join(dir, change), []byte("altered\n"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			m, err := RunProject(t.Context(), dir, cfg, Options{})
			if err == nil || m.Outcome != "INCOMPLETE" || m.ReviewedSHA256 != "" || readProject(t, dir, ".khadga/chat.jsonl") != before {
				t.Fatalf("accepted or rewrote changed project: %s %v", m.Outcome, err)
			}
			if change == "brief.md" || change == "questions.txt" || change == "remove brief" {
				if !strings.Contains(err.Error(), "examiner guidance") || !strings.Contains(err.Error(), ".md") && !strings.Contains(err.Error(), ".txt") {
					t.Fatal("missing guidance filename")
				}
			}
			if strings.HasPrefix(change, "case/") && readProject(t, dir, change) != "altered\n" {
				t.Fatal("overwrote conflict")
			}
		})
	}
}

func TestSandboxProjectInventoryOnly(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	const binary = "private payload\x00\xff"
	dir := projectWith(t, map[string]string{"evidence/archive.bin": binary, "brief.md": "Describe it."})
	cfg := settings.Defaults()
	cfg.Limits.Turns = 1
	for range 2 {
		var notice bytes.Buffer
		m, err := RunProject(t.Context(), dir, cfg, Options{Monitor: &notice})
		if err != nil || !strings.Contains(notice.String(), "UTF-8") || m.Outcome != inventoried || len(m.Phases) != 1 || readProject(t, dir, ".khadga/chat.jsonl") != "" || strings.Contains(readProject(t, dir, ".khadga/run.json"), "private payload") {
			t.Fatalf("inventory: %v %s", err, m.Outcome)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence/archive.bin"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if m, err := RunProject(t.Context(), dir, cfg, Options{}); err == nil || m.Outcome != "INCOMPLETE" {
		t.Fatalf("changed binary: %v, %s", err, m.Outcome)
	}
}

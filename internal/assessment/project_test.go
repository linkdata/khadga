package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
		if err != nil || inv.Sources != "" || inv.Exports != [maxSources]export{} || len(inv.Files) != 2 || inv.Files[1].SHA256 != hash(raw) {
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

func TestSandboxProjectKeylessHTTP(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	cfg := settings.Defaults()
	cfg.Model.Scheme, cfg.Model.Auth, cfg.Model.ID = "http", "none", "fixture"
	cfg.Model.ReasoningEffort = "high"
	cfg.Model.ReviewerID, cfg.Model.ReviewerReasoningEffort = "reviewer", "low"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		var body struct {
			Reasoning map[string]string `json:"reasoning"`
			Input     []struct {
				Content string `json:"content"`
			} `json:"input"`
		}
		if err != nil || json.Unmarshal(data, &body) != nil || len(body.Input) == 0 {
			t.Error("invalid Responses request")
			return
		}
		id, effort := cfg.Model.ID, cfg.Model.ReasoningEffort
		if strings.HasPrefix(body.Input[0].Content, probeReview) {
			id, effort = cfg.Model.ReviewerID, cfg.Model.ReviewerReasoningEffort
		}
		if body.Reasoning["effort"] != effort {
			t.Error("wrong Responses reasoning effort")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		assessmentStub(id).ServeHTTP(w, r)
	}))
	addr := netip.MustParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
	cfg.Model.Host, cfg.Model.Port = addr.Addr().String(), int(addr.Port())
	files := map[string]string{"evidence/events": "port=3051\n"}
	dir := projectWith(t, files)
	opt := Options{Gateway: true}
	got, err := RunProject(t.Context(), dir, cfg, opt)
	// Only the configured server knows to reject the wrong model ID.
	wrong := cfg
	wrong.Model.ID = "other"
	rejected, rejectErr := RunProject(t.Context(), projectWith(t, files), wrong, opt)
	server.Close()
	if err != nil || !got.Gateway || got.Outcome != probePassed {
		t.Fatalf("keyless HTTP: %s %v", got.Outcome, err)
	}
	if rejectErr == nil || rejected.Outcome != "INCOMPLETE" {
		t.Fatal("ignored the configured gateway")
	}
	chat := readProject(t, dir, ".khadga/chat.jsonl")
	got, err = RunProject(t.Context(), dir, cfg, opt)
	if err != nil || !got.Gateway || got.Outcome != probePassed || readProject(t, dir, ".khadga/chat.jsonl") != chat {
		t.Fatalf("completed gateway restart: %s %v", got.Outcome, err)
	}
	for _, mode := range []string{"offline", "https", "bearer", "effort", "reviewer", "reviewer effort"} {
		changed, options := cfg, opt
		switch mode {
		case "offline":
			options.Gateway = false
		case "https":
			changed.Model.Scheme = "https"
		case "bearer":
			changed.Model.Auth, options.Token = "bearer", "fixture"
		case "effort":
			changed.Model.ReasoningEffort = ""
		case "reviewer":
			changed.Model.ReviewerID = "another"
		case "reviewer effort":
			changed.Model.ReviewerReasoningEffort = ""
		}
		if m, err := RunProject(t.Context(), dir, changed, options); err == nil || m.Outcome != "INCOMPLETE" {
			t.Errorf("resumed with changed gateway mode %s", mode)
		}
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
		if bytes.Contains(b, []byte(`turn 3 · call write`)) {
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

func TestGeneratedImageSelection(t *testing.T) {
	files := make(map[string]string)
	for i := range maxImages {
		name := string(rune('a' + i))
		files["evidence/"+name] = string(fixtureImage("host="+name, "event=open", "destination="+name+".invalid"))
	}
	inv, err := inspectProject(projectWith(t, files))
	if err != nil || len(inv.Origins) != maxSources || !strings.Contains(inv.Sources, "S12:1 destination=d.invalid") {
		t.Fatalf("full image set: %v %q", err, inv.Sources)
	}
	_, finding := stubWrite(probePrompt+inv.imageInstructions()+inv.sourceList(), inv.Sources)
	if _, err := inv.checkFinding(finding); err != nil {
		t.Fatal(err)
	}
	files["evidence/extra"] = string(diskImage())
	for _, mixed := range []map[string]string{
		files,
		{"evidence/a": string(diskImage()), "evidence/b": "another file"},
		{"evidence/a": string(diskImage()), "evidence/b": strings.Repeat("x", diskBytes)},
	} {
		inv, err := inspectProject(projectWith(t, mixed))
		if err != nil || inv.InventoryOnly == "" || len(inv.Images) != 0 || inv.Sources != "" || inv.Exports != [maxSources]export{} {
			t.Fatalf("partial selection: %q, %v", inv.Sources, err)
		}
	}
}

func TestImageCheckpoints(t *testing.T) {
	inv, err := inspectProject(projectWith(t, map[string]string{
		"evidence/one.img": string(fixtureImage("service=ready\n", "event=\x00bad", "destination=\n")),
		"evidence/two.img": string(fixtureImage("", "", "destination=\x00bad")),
	}))
	if err != nil {
		t.Fatal(err)
	}
	p, err := inv.imagePlan()
	if err != nil || len(p.origins) != 1 || p.origins[0] != "I1-BOOT.LOG" || p.items[1].Status != "ACCEPTED" ||
		p.items[2].Reason != "invalid text in AUDIT.LOG" || p.items[3].Status != "BLOCKED" || p.items[7].Reason != "invalid text in REMOTE.CFG" {
		t.Fatalf("bad record classification: %v %+v", err, p.items)
	}
	r := record{Inventory: inv, Metrics: Metrics{Items: p.items, Probe: true, Outcome: "INCOMPLETE"}}
	if !r.validRunbook() {
		t.Fatal("valid pending plan rejected")
	}
	for _, mutate := range []func(*record){
		func(r *record) { r.Items[2].Class = "non-mandatory" },
		func(r *record) { r.Items[2].Status = "N/A" },
		func(r *record) { r.Items[3].Reason = "" },
		func(r *record) { r.Items[7].ID = "1.4@I1" },
		func(r *record) { r.Items[8].Status = "ACCEPTED" },
		func(r *record) { r.Inventory.Exports[0].Text = "changed" },
		func(r *record) { r.Inventory.Sources = "changed" },
		func(r *record) { r.Inventory.Origins[0] = "I2-BOOT.LOG" },
		func(r *record) { r.Inventory.Images[0].Digest = hash("changed") },
	} {
		saved := r
		saved.Items = slices.Clone(r.Items)
		saved.Inventory.Images = slices.Clone(inv.Images)
		saved.Inventory.Origins = slices.Clone(inv.Origins)
		mutate(&saved)
		if saved.validRunbook() {
			t.Fatal("accepted altered runbook")
		}
	}
}

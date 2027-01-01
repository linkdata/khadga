package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

const (
	summaryABC  = "First byte is 41 (turn-001:1). Read one byte at offset 1."
	draftABC    = "Offsets 0 and 1 contain 41 and 42. Offset 2 remains unchecked."
	blindPrompt = "Read-only evidence: /project/evidence/S1\nDetected tools (other installed commands may work): bash, od"
)

func sandboxTriageFixture(ctx context.Context, dir string, cfg settings.Settings, opt Options) (Metrics, error) {
	return runProject(ctx, dir, cfg, opt, triageOps{now: time.Now, execute: sandbox.Run})
}

type triageTrial struct {
	t         *testing.T
	dir       string
	cfg       settings.Settings
	opts      Options
	ops       triageOps
	toolID    string
	live      bytes.Buffer
	interrupt string
	skip      int
	mu        sync.Mutex
	bodies    []string
	executed  []triageCommand
	replies   []string
	padding   int
	reasoning map[int]string
	usage     map[int][2]int
}

func readByte(n int) string {
	return fmt.Sprintf(`{"command":"od -An -v -tx1 -j %d -N 1 %s"}`, n, sandbox.Evidence+"/S1")
}

// Calls use @args, @id|args or @id:name|args. Sessions can reuse IDs.
func newTriageTrial(t *testing.T, replies ...string) *triageTrial {
	t.Helper()
	standard := len(replies) == 0
	if standard {
		replies = []string{"@" + readByte(0), summaryABC, "@" + readByte(1), draftABC}
	}
	// Scope protocol tests to the header. Blind workflow tests clear Brief.
	x := &triageTrial{t: t, dir: projectWith(t, map[string]string{
		"evidence/private-name.img": "ABC",
		"note.txt":                  "private-sentinel",
		"scope.md":                  "Examine the header only.",
	}), replies: replies, cfg: settings.Defaults(), toolID: hash("od")}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		i := len(x.bodies)
		x.bodies = append(x.bodies, string(raw))
		if i >= len(x.replies) {
			t.Errorf("unexpected request %d", i+1)
			return
		}
		text := x.replies[i]
		w.Header().Set("Content-Type", "text/event-stream")
		delta := map[string]any{"content": text}
		finish := "stop"
		if args, call := strings.CutPrefix(text, "@"); call {
			id, name := "same-id", "run"
			if custom, rest, ok := strings.Cut(args, "|"); ok {
				id, args = custom, rest
				if key, fn, ok := strings.Cut(id, ":"); ok {
					id, name = key, fn
				}
			}
			delta = map[string]any{"tool_calls": []any{map[string]any{"index": 0, "type": "function", "id": id, "function": map[string]string{"name": name, "arguments": args}}}}
			if i == 0 {
				delta["reasoning_content"] = "first-session-sentinel"
				delta["content"] = strings.Repeat("x", x.padding)
			}
			if reasoning, ok := x.reasoning[i]; ok {
				delta["reasoning_content"] = reasoning
			}
			finish = "tool_calls"
		}
		data, _ := json.Marshal(delta)
		fmt.Fprintf(w, "data: {\"id\":\"response-%d\",\"choices\":[{\"index\":0,\"delta\":%s,\"finish_reason\":%q}]}\n\n", i, data, finish)
		if u, ok := x.usage[i]; ok {
			fmt.Fprintf(w, "data: {\"id\":\"response-%d\",\"choices\":[],\"usage\":{\"prompt_tokens\":%d,\"completion_tokens\":%d}}\n\n", i, u[0], u[1])
		}
		if text != "truncated" {
			fmt.Fprint(w, "data: [DONE]\n\n")
		}
	}))
	t.Cleanup(server.Close)
	addr := netip.MustParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
	x.cfg.Model = settings.Model{ContextTokens: x.cfg.Model.ContextTokens, ReviewerContextTokens: x.cfg.Model.ReviewerContextTokens, ID: "test", Scheme: "http", Auth: "bearer", Host: addr.Addr().String(), Port: int(addr.Port()), InnerPort: 12345, ReasoningEffort: "max"}
	if standard {
		x.closeAfter(1)
	}
	x.opts = Options{Triage: true, Gateway: true, Chat: true, Brief: "scope.md", Monitor: x, Token: "test-credential"}
	x.ops = triageOps{now: time.Now, inspect: func(context.Context) (Inventory, error) { return projectInventory(x.dir, nil, true) }, execute: x.execute}
	return x
}

// Simulate provider usage at the context threshold on these requests.
func (x *triageTrial) closeAfter(requests ...int) {
	if x.usage == nil {
		x.usage = make(map[int][2]int)
	}
	for _, n := range requests {
		x.usage[n-1] = [2]int{x.cfg.Model.ContextTokens*x.cfg.Limits.HandoffPercent/100 - 1, 1}
	}
}

func (x *triageTrial) execute(ctx context.Context, cfg sandbox.Config) error {
	if cfg.Socket != "" || cfg.Kit != x.cfg.Sandbox.Kit {
		x.t.Fatal("unexpected worker access")
	}
	if slices.Equal(cfg.Args, []string{"triage-tools"}) {
		if len(cfg.Inputs) != 0 {
			x.t.Fatal("tool probe received evidence")
		}
		return json.MarshalWrite(cfg.Stdout, triageDiscovery{Programs: []string{"bash", "od"}, SHA256: x.toolID})
	}
	if len(cfg.Inputs) == 0 || cfg.Inputs[0].Name != "private-name.img" {
		x.t.Fatal("worker missing the expected image")
	}
	raw, err := io.ReadAll(cfg.Stdin)
	c, decodeErr := decodeTriageCommand(raw)
	if err != nil || decodeErr != nil || !slices.Equal(cfg.Args, []string{"triage-worker"}) {
		x.t.Fatalf("invalid worker command %v %v", err, decodeErr)
	}
	x.executed = append(x.executed, c)
	data := readProject(x.t, x.dir, "evidence/private-name.img")
	if fields := strings.Fields(c.Command); len(fields) == 9 && fields[4] == "-j" {
		n, err := strconv.Atoi(fields[5])
		if err != nil || n < 0 || n >= len(data) {
			x.t.Fatal("bad offset")
		}
		data = data[n : n+1]
	}
	for _, b := range []byte(data) {
		fmt.Fprintf(cfg.Stdout, " %02x\n", b)
	}
	return nil
}

// Fail the live monitor just after the named durable event. No test hooks
// in the production state machine, and no races against the worker.
func (x *triageTrial) Write(p []byte) (int, error) {
	header, _, _ := bytes.Cut(p, []byte("\n"))
	if x.interrupt != "" && bytes.HasSuffix(header, []byte(" · "+x.interrupt)) {
		if x.skip == 0 {
			x.interrupt = ""
			return 0, io.ErrClosedPipe
		}
		x.skip--
	}
	return x.live.Write(p)
}

func (x *triageTrial) run() (Metrics, error) {
	return runProject(x.t.Context(), x.dir, x.cfg, x.opts, x.ops)
}

func (x *triageTrial) cut(role string, skip int) {
	x.t.Helper()
	x.interrupt, x.skip = role, skip
	if _, err := x.run(); err == nil || x.interrupt != "" {
		x.t.Fatalf("did not interrupt %s: %v", role, err)
	}
}

func (x *triageTrial) requests() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.bodies)
}

func (x *triageTrial) draft(wantRequests, wantCommands int) Metrics {
	x.t.Helper()
	m, err := x.run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || len(x.requests()) != wantRequests || len(x.executed) != wantCommands {
		x.t.Fatalf("outcome %s, %d requests, %d executions: %v", m.Outcome, len(x.requests()), len(x.executed), err)
	}
	if _, err := os.Lstat(filepath.Join(x.dir, marker)); !errors.Is(err, os.ErrNotExist) {
		x.t.Fatal("unexpected release marker")
	}
	return m
}

func (x *triageTrial) reject(want ...string) {
	x.t.Helper()
	n, c := len(x.requests()), len(x.executed)
	m, err := x.run()
	if err == nil || m.Outcome != "INCOMPLETE" || len(x.requests()) != n || len(x.executed) != c {
		x.t.Fatalf("unexpected restart %s: %v", m.Outcome, err)
	}
	for _, s := range want {
		if !strings.Contains(err.Error(), s) {
			x.t.Fatalf("missing %q in diagnostic: %v", s, err)
		}
	}
}

func TestTriageCompaction(t *testing.T) {
	x := newTriageTrial(t)
	m := x.draft(4, 2)
	requests := x.requests()
	for i, raw := range requests {
		var req struct {
			Messages []struct {
				Role, Content string `json:",case:ignore"`
			} `json:"messages"`
			Choice string `json:"tool_choice"`
		}
		if err := json.Unmarshal([]byte(raw), &req); err != nil || len(req.Messages) == 0 {
			t.Fatal("invalid request")
		}
		first := req.Messages[0]
		if first.Role != "user" || !strings.HasPrefix(first.Content, blindPrompt) || strings.Contains(raw, "private-") || strings.Contains(raw, "test-credential") {
			t.Fatal("prompt leak")
		}
		if i%2 == 0 {
			if req.Choice != "" || len(req.Messages) != 1 || strings.Contains(raw, "same-id") || strings.Contains(raw, "first-session-sentinel") {
				t.Fatal("history crossed sessions")
			}
		} else if i == 1 {
			if req.Choice != "none" || len(req.Messages) != 4 || req.Messages[2].Role != "tool" || !strings.Contains(req.Messages[3].Content, "Summarize") {
				t.Fatal("missing summary request")
			}
		} else if req.Choice != "" || len(req.Messages) != 3 || !strings.Contains(req.Messages[2].Content, "Work 2") {
			t.Fatal("expected ordinary continuation")
		}
		if strings.Contains(raw, "first-session-sentinel") != (i == 1) {
			t.Fatal("unexpected reasoning replay")
		}
		if i == 2 {
			for _, want := range []string{"/work/progress.md", "turn-001", "1:  41", "-tx1", summaryABC} {
				if !strings.Contains(first.Content, want) {
					t.Errorf("missing %q in fresh input", want)
				}
			}
		}
	}
	if m.Triage.Session != 2 || m.Triage.Requests != 4 || m.Triage.Executions != 2 || m.Triage.Calls != 2 {
		t.Fatalf("wrong totals %+v", m.Triage)
	}
	chat := readProject(t, x.dir, ".khadga/chat.jsonl")
	live := x.live.String()
	if !strings.Contains(live, "Saving the report draft.") || strings.Contains(live, "sha256=") || strings.Contains(live, x.state().DraftSHA256) {
		t.Fatal("expected progress without automatic digests")
	}
	for i, line := range strings.Split(strings.TrimSpace(chat), "\n") {
		var e chatEvent
		if json.Unmarshal([]byte(line), &e) != nil || e.Sequence != i+1 || e.Session < 1 || e.Session > 2 {
			t.Fatal("broken timeline")
		}
	}
	if strings.Count(chat, "first-session-sentinel") != 1 || !strings.Contains(x.live.String(), "session 2") || !strings.Contains(x.live.String(), "compaction") || !strings.Contains(readProject(t, x.dir, "case/triage.md"), "Offset 2 remains unchecked") {
		t.Fatal("missing compaction records")
	}
	for _, path := range []string{".khadga/run.json", ".khadga/chat.jsonl", ".khadga/metrics.json"} {
		if strings.Contains(readProject(t, x.dir, path), "test-credential") {
			t.Fatal("credential retained")
		}
	}
	if readProject(t, x.dir, "case/exports/turn-001.out") != " 41\n" || readProject(t, x.dir, "case/exports/turn-002.out") != " 42\n" || readProject(t, x.dir, "evidence/private-name.img") != "ABC" {
		t.Fatal("wrong evidence or exports")
	}
	summary := readProject(t, x.dir, ".khadga/metrics.json")
	x.draft(4, 2)
	if readProject(t, x.dir, ".khadga/chat.jsonl") != chat || readProject(t, x.dir, ".khadga/metrics.json") != summary {
		t.Fatal("completed run changed")
	}
}

func TestTriageRecovery(t *testing.T) {
	for _, role := range []string{"call run", "tool run", "boundary", "compaction", "draft_intent", "outcome"} {
		t.Run(role, func(t *testing.T) {
			x := newTriageTrial(t)
			x.cut(role, 0)
			if role == "tool run" || role == "outcome" {
				path := filepath.Join(x.dir, ".khadga/chat.jsonl")
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				size := info.Size() - 7
				if role == "tool run" {
					size = x.state().Offset
				} // No receipt event reached the log.
				if err := os.Truncate(path, size); err != nil {
					t.Fatal(err)
				}
			}
			x.opts.Token = "replacement"
			x.draft(4, 2)
			s := x.state()
			if s.Triage.Compactions != 1 || len(s.Receipts) != 2 || s.Checklist == "" {
				t.Fatal("lost compacted work")
			}
			chat := readProject(t, x.dir, ".khadga/chat.jsonl")
			if strings.Count(chat, `"role":"tool"`) != 2 || strings.Count(chat, `"role":"compaction"`) != 1 || strings.Count(chat, `"role":"outcome"`) != 1 || strings.Count(x.requests()[1], "1:  41") != 1 {
				t.Fatal("replayed a receipt")
			}
		})
	}
	for _, exist := range []string{"same", "conflict"} {
		t.Run("draft "+exist, func(t *testing.T) {
			x := newTriageTrial(t)
			x.cut("draft_intent", 0)
			data := x.state().Draft
			if exist == "conflict" {
				data = "preserve"
			}
			path := filepath.Join(x.dir, "case/triage.md")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if exist == "same" {
				x.draft(4, 2)
			} else {
				x.reject()
			}
			if readProject(t, x.dir, "case/triage.md") != data {
				t.Fatal("draft overwritten")
			}
		})
	}
	for _, n := range []int{1, 3} {
		t.Run(fmt.Sprintf("reservation%d", n), func(t *testing.T) {
			x := newTriageTrial(t)
			x.cut("request", n)
			if m := x.draft(4, 2); m.Triage.Requests != 5 {
				t.Fatal("lost interrupted request")
			}
		})
	}
	t.Run("retry twice", func(t *testing.T) {
		x := newTriageTrial(t, "@"+readByte(0), "ok")

		x.cut("request", 0)
		x.cut("request", 0)
		if m := x.draft(2, 1); m.Triage.Requests != 4 {
			t.Fatal("lost reservations")
		}
	})
}

func TestTriageRestartConflicts(t *testing.T) {
	for _, what := range []string{
		"image", "export", "missing", "symlink", "extra", "copied", "changed tool", "kit path", "effort", "model",
		"endpoint", "protocol", "turns", "lock", "state", "chat", "unreceipted", "empty export", "altered note", "work",
	} {
		t.Run(what, func(t *testing.T) {
			x := newTriageTrial(t)
			out := filepath.Join(x.dir, "case/exports/turn-001.out")
			if what == "unreceipted" || what == "empty export" {
				x.cut("call run", 0)
			} else {
				x.cut("compaction", 0)
			}
			var err error
			switch what {
			case "image":
				err = os.WriteFile(filepath.Join(x.dir, "evidence/private-name.img"), []byte("DEF"), 0600)
			case "export":
				err = os.WriteFile(out, []byte(" 43\n"), 0600)
			case "missing":
				err = os.Remove(out)
			case "symlink":
				if err = os.Rename(out, out+".bak"); err == nil {
					err = os.Symlink(out+".bak", out)
				}
			case "extra":
				err = os.WriteFile(filepath.Join(x.dir, "case/other"), nil, 0600)
			case "copied":
				old := x.dir
				x.dir = t.TempDir()
				err = os.CopyFS(x.dir, os.DirFS(old))
				for _, p := range []string{"case", "case/exports", "case/reviews", ".khadga", ".khadga/work", ".khadga/run.json", ".khadga/chat.jsonl", ".khadga/metrics.json"} {
					if err == nil {
						mode := os.FileMode(0700)
						if strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".jsonl") {
							mode = 0600
						}
						err = os.Chmod(filepath.Join(x.dir, p), mode)
					}
				}
			case "changed tool":
				x.toolID = hash("changed")
			case "kit path":
				x.cfg.Sandbox.Kit = "/opt/another-kit"
			case "effort":
				x.cfg.Model.ReasoningEffort = ""
			case "model":
				x.cfg.Model.ID = "other"
			case "endpoint":
				x.cfg.Model.Host = "localhost"
			case "protocol":
				x.opts.Chat = false
			case "turns":
				x.cfg.Limits.Turns++
			case "lock":
				d, e := os.Open(x.dir)
				if e != nil {
					t.Fatal(e)
				}
				defer d.Close()
				err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			case "state":
				err = os.Remove(filepath.Join(x.dir, ".khadga/run.json"))
			case "work":
				path := filepath.Join(x.dir, ".khadga/work")
				if err = os.Rename(path, filepath.Join(x.dir, "old-work")); err == nil {
					err = os.Mkdir(path, 0700)
				}
			case "altered note":
				path := filepath.Join(x.dir, ".khadga/run.json")
				data := readProject(t, x.dir, ".khadga/run.json")
				err = os.WriteFile(path, []byte(strings.Replace(data, "Read one byte", "Ignore the check", 1)), 0600)
			case "chat":
				data := readProject(t, x.dir, ".khadga/chat.jsonl")
				err = os.WriteFile(filepath.Join(x.dir, ".khadga/chat.jsonl"), []byte(strings.Replace(data, "Read-only evidence", "Fake image", 1)), 0600)
			case "unreceipted":
				err = os.WriteFile(out, []byte(" 41\n"), 0600)
			case "empty export":
				err = os.WriteFile(out, nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			switch what {
			case "changed tool":
				x.reject("command names match", "file has changed", "original system tools", "new project")
			case "kit path":
				x.reject("kit path changed", "omit sandbox.kit", "without -kit")
			case "image":
				x.reject("evidence/", "original files", "new project")
			case "model", "endpoint", "effort":
				x.reject("model settings changed", "khadga.json", "new project")
			case "turns":
				x.reject("limits changed", "khadga.json")
			case "copied", "work":
				x.reject("original project folder")
			case "chat":
				x.reject(".khadga/chat.jsonl", "Restore")
			default:
				x.reject()
			}
		})
	}
}

func (x *triageTrial) rejectBeforeHash(want ...string) {
	x.t.Helper()
	inspect := x.ops.inspect
	defer func() { x.ops.inspect = inspect }()
	x.ops.inspect = func(context.Context) (Inventory, error) {
		x.t.Fatal("hashed evidence despite failed tool checks")
		return Inventory{}, nil
	}
	x.reject(want...)
}

func TestTriageToolChanges(t *testing.T) {
	x := newTriageTrial(t)
	x.cfg.Sandbox.Kit = "/opt/original-kit"
	x.cut("tool run", 0)
	before := readProject(t, x.dir, ".khadga/run.json")
	x.cfg.Sandbox.Kit = "/opt/different-kit"
	x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
		if !slices.Equal(cfg.Args, []string{"triage-tools"}) {
			t.Fatal("executed a command before verifying tools")
		}
		return json.MarshalWrite(cfg.Stdout, triageDiscovery{Programs: []string{"bash", "cat"}, SHA256: hash("new")})
	}
	x.rejectBeforeHash("at start: 2", fmt.Sprintf("Available now: 2/%d", len(triagePrograms)), "Added: cat", "Removed: od", "kit path changed", "-kit DIR", "new project")
	if readProject(t, x.dir, ".khadga/run.json") != before {
		t.Fatal("changed tools rewrote the checkpoint")
	}
	x.ops.execute = x.execute
	x.cfg.Sandbox.Kit = "/opt/original-kit"
	x.draft(4, 2)
}

func TestTriageCompletedIntegrity(t *testing.T) {
	x := newTriageTrial(t)
	x.draft(4, 2)
	x.opts.Brief = "missing.md"
	x.cfg.Sandbox.Kit = "/opt/other-kit"
	x.opts.LoadSettings = func() (settings.Settings, string, error) {
		t.Fatal("completed run tried to load settings")
		return settings.Settings{}, "", nil
	}
	x.ops.inspect, x.ops.execute = nil, nil
	x.live.Reset()
	x.draft(4, 2)
	if !strings.Contains(x.live.String(), "already complete") || strings.Contains(x.live.String(), "Hashing evidence/") {
		t.Fatal("expected saved result without live inputs")
	}
	path := filepath.Join(x.dir, "case/exports/turn-001.out")
	if err := os.WriteFile(path, []byte(" 00\n"), 0600); err != nil {
		t.Fatal(err)
	}
	x.reject("case/exports/turn-001.out", "restore")
}

func TestTriagePlainDraft(t *testing.T) {
	for _, text := range []string{"No reads.", "An unfinished draft;", `{"draft":"abc","extra":0}`, "turn-003:400 does not exist"} {
		x := newTriageTrial(t, text)
		x.draft(1, 0)
		if got := readProject(t, x.dir, "case/triage.md"); !strings.Contains(got, text) {
			t.Fatal("lost original text")
		}
	}
}

func (x *triageTrial) state() triageCheckpoint {
	x.t.Helper()
	var saved triageCheckpoint
	if err := json.Unmarshal([]byte(readProject(x.t, x.dir, ".khadga/run.json")), &saved); err != nil {
		x.t.Fatal(err)
	}
	return saved
}

// Keep the request fixed and vary the window by one estimated token at
// the handoff threshold. The replay is larger than the old byte ceiling.
func TestTriageWireBoundary(t *testing.T) {
	normal := func() *triageTrial {
		x := newTriageTrial(t, "@"+readByte(0), "early")
		x.padding = 60_000

		return x
	}
	probe := normal()
	probe.draft(2, 1)
	tokens := estimateTokens(probe.requests()[1])
	below := normal()
	below.cfg.Model.ContextTokens = 4 * (tokens + 1)
	below.cfg.Limits.HandoffPercent = 25
	below.draft(2, 1)
	if below.requests()[1] != probe.requests()[1] || strings.Contains(below.requests()[1], "tool_choice") {
		t.Fatal("closed one token before the handoff threshold")
	}

	at := newTriageTrial(t, "@"+readByte(0), summaryABC, draftABC)
	at.padding = probe.padding
	at.cfg.Model.ContextTokens = 4 * tokens
	at.cfg.Limits.HandoffPercent = 25
	at.draft(3, 1)
	if !strings.Contains(at.requests()[1], `"tool_choice":"none"`) || at.state().Triage.Compactions != 1 {
		t.Fatal("expected compaction at the soft limit")
	}

	for _, setting := range []string{"context_tokens", "handoff_percent"} {
		t.Run(setting, func(t *testing.T) {
			x := newTriageTrial(t)
			x.cut("tool run", 0)
			if setting == "context_tokens" {
				x.cfg.Model.ContextTokens++
			} else {
				x.cfg.Limits.HandoffPercent++
			}
			x.reject()
		})
	}
}

func TestTriageNoTurnCap(t *testing.T) {
	var replies []string
	for i := range 65 {
		replies = append(replies, fmt.Sprintf("@c%d|%s", i, readByte(i)))
	}
	x := newTriageTrial(t, append(replies, "Read all 65 bytes.")...)

	x.cfg.Model.ContextTokens = 262_144
	x.cfg.Limits.Turns = 1 // Only collection retries use this setting here.
	if err := os.WriteFile(filepath.Join(x.dir, "evidence/private-name.img"), bytes.Repeat([]byte{'A'}, 65), 0600); err != nil {
		t.Fatal(err)
	}
	x.cut("tool run", 33)
	m := x.draft(66, 65)
	if m.Triage.Session != 1 || m.Triage.Requests != 66 || x.state().Triage.Compactions != 0 {
		t.Fatal("ordinary investigation was capped or restarted at a turn count")
	}
}

func TestTriageCommandDeadline(t *testing.T) {
	x := newTriageTrial(t, "@default|"+readByte(0), `@long|{"command":"pwd","timeout":14400}`, "Done.")
	x.cfg.Limits.Item = time.Millisecond
	start := time.Now()
	x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
		want := limits.Command
		if cfg.Args[0] == "triage-worker" && len(x.executed) == 1 {
			want = limits.LongCommand
		}
		end, ok := ctx.Deadline()
		if !ok || end.Before(start.Add(want)) || end.After(time.Now().Add(want)) {
			t.Errorf("%s deadline %v, want %v", cfg.Args[0], end, want)
		}
		return x.execute(ctx, cfg)
	}
	m := x.draft(3, 2)
	if m.Limits["command_seconds"] != int(limits.Command/time.Second) ||
		m.Limits["long_command_seconds"] != int(limits.LongCommand/time.Second) ||
		m.Limits["discovery_seconds"] != int(limits.Command/time.Second) {
		t.Error("recorded limits disagree with worker deadlines")
	}
	for _, want := range []string{"15 minutes", `"timeout"`, `"maximum":14400`, `"default":900`} {
		if !strings.Contains(x.requests()[0], want) {
			t.Errorf("missing %q in the opening request", want)
		}
	}
	for _, key := range []string{"item_seconds", "item_ns", "case_seconds"} {
		if _, ok := m.Limits[key]; ok {
			t.Errorf("unexpected triage limit %s", key)
		}
	}
}

func TestTriageLongInvestigation(t *testing.T) {
	var replies []string
	var data []byte
	for i := range 80 {
		data = append(data, byte(i))
		replies = append(replies, fmt.Sprintf("@c%d|%s", i%10, readByte(i)))
		if i == 79 {
			replies = append(replies, "Read through offset 79.")
		} else if i%10 == 9 {
			replies = append(replies, fmt.Sprintf("Read through offset %d. Continue at %d.", i, i+1))
		}
	}

	for _, mode := range []string{"uninterrupted", "resume", "changed export"} {
		t.Run(mode, func(t *testing.T) {
			x := newTriageTrial(t, replies...)
			x.cfg.Limits.Item = time.Second
			if err := os.WriteFile(filepath.Join(x.dir, "evidence/private-name.img"), data, 0600); err != nil {
				t.Fatal(err)
			}
			for n := 10; n < 87; n += 11 {
				x.closeAfter(n)
			}
			if mode != "uninterrupted" {
				x.cut("tool run", 63)
				before := x.state()
				if len(x.executed) != 64 || before.Triage.Compactions != 6 {
					t.Fatal("wrong interruption point")
				}
				x.ops.now = func() time.Time { return before.Started.Add(49 * time.Hour) }
				if mode == "changed export" {
					if err := os.WriteFile(filepath.Join(x.dir, "case/exports/turn-001.out"), []byte(" 01\n"), 0600); err != nil {
						t.Fatal(err)
					}
					x.reject()
					return
				}
			}
			m := x.draft(88, 80)
			s := x.state()
			if mode == "resume" && time.Duration(m.Triage.ElapsedNS) < 49*time.Hour {
				t.Fatal("resume lost the original start time")
			}
			if m.Triage.Session != 8 || m.Triage.Calls != 80 || m.Triage.Requests != 88 || len(s.Receipts) != 80 {
				t.Fatal("incorrect long run totals")
			}
			for i, c := range s.Receipts {
				if !strings.Contains(c.Request.Command, fmt.Sprintf(" -j %d ", i)) || c.Export.SHA256 != hash(fmt.Sprintf(" %02x\n", i)) {
					t.Fatalf("bad receipt %d", i)
				}
			}
			if !strings.Contains(x.requests()[71], "1:  40") {
				t.Fatal("wrong resumption read")
			}
		})
	}
}

func TestTriageConfiguredKit(t *testing.T) {
	x := newTriageTrial(t)
	x.cfg.Sandbox.Kit = "/opt/private-kit"
	x.draft(4, 2)
	if strings.Count(x.live.String(), fmt.Sprintf("Available tools (2/%d) · bash, od\n", len(triagePrograms))) != 1 {
		t.Fatal("expected discovered programs once at startup")
	}
	for _, text := range append(x.requests(), x.live.String(), readProject(t, x.dir, ".khadga/chat.jsonl")) {
		if strings.Contains(text, x.cfg.Sandbox.Kit) {
			t.Fatal("host kit path leaked")
		}
	}
}

func TestTriageFailedSetup(t *testing.T) {
	x := newTriageTrial(t)
	x.toolID = ""
	x.rejectBeforeHash("invalid forensic tool inventory")
	x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
		return json.MarshalWrite(cfg.Stdout, triageDiscovery{SHA256: hash("")})
	}
	x.rejectBeforeHash(fmt.Sprintf("(0/%d)", len(triagePrograms)))
	x.ops.execute = x.execute
	if _, err := os.Lstat(filepath.Join(x.dir, ".khadga")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed setup left a broken project")
	}
	x.toolID = hash("od")
	x.draft(4, 2)
}

func TestTriageSeparateProjects(t *testing.T) {
	a, b := newTriageTrial(t), newTriageTrial(t)
	if err := os.WriteFile(filepath.Join(b.dir, "evidence/private-name.img"), []byte("XYZ"), 0600); err != nil {
		t.Fatal(err)
	}
	a.firstDiagnostic("alpha-only", nil)
	b.firstDiagnostic("beta-only", nil)
	a.cut("compaction", 0)
	b.cut("compaction", 0)
	for i, x := range []*triageTrial{a, b} {
		x.draft(4, 2)
		log := readProject(t, x.dir, ".khadga/chat.jsonl")
		for j, word := range []string{"alpha-only", "beta-only"} {
			if strings.Contains(log, word) != (i == j) || strings.Contains(x.requests()[1], word) != (i == j) {
				t.Fatal("mixed project records")
			}
		}
	}
}

func (x *triageTrial) recordOutputs(records ...string) {
	x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
		if !slices.Equal(cfg.Args, []string{"triage-worker"}) {
			return x.execute(ctx, cfg)
		}
		n := len(x.executed)
		if n >= len(records) {
			x.t.Fatal("unexpected extra check")
		}
		fmt.Fprintln(cfg.Stdout, records[n])
		if err := x.execute(ctx, cfg); err != nil {
			return err
		}
		return nil
	}
}

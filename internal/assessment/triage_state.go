package assessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	digest "hash"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/internal/settings"
)

type triageOps struct {
	now     func() time.Time
	inspect func(context.Context) (Inventory, error)
	execute func(context.Context, sandbox.Config) error
}

type triageTotals struct {
	EstimatedTokens int    `json:"estimated_input_tokens"`
	Compactions     int    `json:"compactions"`
	Session         int    `json:"session"`
	Requests        int    `json:"requests"`
	Calls           int    `json:"calls"`
	Executions      int    `json:"executions"`
	ElapsedNS       int64  `json:"elapsed_ns"`
	Reason          string `json:"reason,omitempty"`
}

type triageReceipt struct {
	Session       int           `json:"session"`
	Turn          int           `json:"turn"`
	CallID        string        `json:"call_id"`
	Request       triageRequest `json:"request"`
	Export        triageExport  `json:"export"`
	Budget        outputBudget  `json:"output_budget"`
	View          triageView    `json:"view"`
	PreviewSHA256 string        `json:"preview_sha256"`
	Reused        bool          `json:"reused"`
}

// Only the active session needs raw exchanges. Retain the source and
// coverage records for all sessions, independently of model summaries.
type triageCheckpoint struct {
	Mapping         bool            `json:"mapping"`
	Reviews         []savedReview   `json:"reviews,omitempty"`
	Parent          *analystSession `json:"parent,omitempty"`
	Checklist       string          `json:"checklist,omitempty"`
	Note            string          `json:"note,omitempty"`
	ResumePrompt    string          `json:"resume_prompt,omitempty"`
	PriorProgress   string          `json:"prior_progress_sha256,omitempty"`
	Checksum        string          `json:"checksum,omitempty"`
	Identity        string          `json:"identity"`
	ToolSHA256      string          `json:"tools_sha256"`
	InventorySHA256 string          `json:"inventory_sha256"`
	Started         time.Time       `json:"started"`

	Metrics    `json:"metrics"`
	Turn       int    `json:"turn"`
	Reserved   bool   `json:"reserved"`
	Boundary   string `json:"boundary,omitempty"`
	NextTokens int    `json:"next_input_tokens,omitempty"`

	History  []jsontext.Value `json:"history,omitempty"`
	Intent   jsontext.Value   `json:"intent,omitempty"`
	Receipts []triageReceipt  `json:"receipts,omitempty"`

	Draft       string `json:"draft,omitempty"`
	DraftSHA256 string `json:"draft_sha256,omitempty"`
	Stopped     bool   `json:"stopped"`

	// The suffix is committed before the append. Only an exact prefix of
	// that suffix may already exist after interruption.
	Sequence int         `json:"sequence"`
	Offset   int64       `json:"chat_offset"`
	Prefix   string      `json:"chat_sha256"`
	Events   []chatEvent `json:"events"`
}

type triageRun struct {
	triageCheckpoint
	triageOps
	root, dir, exports, chat, work, reviews *os.File
	transcript                              digest.Hash
	monitor                                 io.Writer
	worker                                  sandbox.Config
	tools                                   []string
	runTool                                 jsontext.Value
	model                                   responses.Chat
	method, skillDigest, rendered           string
	reviewer                                responses.Chat
}

func (s *run) triage(ctx context.Context, cfg settings.Settings, opt Options, ops triageOps) (Metrics, error) {
	if !opt.Gateway || !opt.Chat {
		return s.Metrics, errors.New("investigation requires a Chat Completions gateway")
	}
	var err error
	s.binary, err = os.Executable()
	if err != nil {
		return s.Metrics, err
	}
	if ops.inspect == nil {
		ops.inspect = func(ctx context.Context) (Inventory, error) {
			r, err := s.launch(ctx, task{Activity: sandbox.Validate, Probe: true})
			if err != nil {
				return Inventory{}, err
			}
			return *r.Inventory, nil
		}
	}
	r := &triageRun{triageOps: ops, monitor: opt.Monitor, transcript: sha256.New(),
		worker: sandbox.Config{Binary: s.binary, Project: s.project, Kit: opt.Kit, ProjectMode: true, Activity: sandbox.Validate}}
	r.Outcome = "INCOMPLETE"
	err = r.start(ctx, s.projectDir, cfg, opt)
	if err != nil {
		r.Outcome = "INCOMPLETE"
		if r.Triage != nil && !r.Stopped {
			r.Triage.Reason = err.Error()
		}
	}
	return r.Metrics, err
}

// Startup messages belong to the live monitor, outside the saved conversation.
func (r *triageRun) status(format string, args ...any) error {
	if r.monitor == nil {
		return nil
	}
	_, err := fmt.Fprintf(r.monitor, format+"\n", args...)
	return err
}

func (r *triageRun) start(ctx context.Context, project *os.File, cfg settings.Settings, opt Options) error {
	if err := r.prepareChecklist(); err != nil {
		return err
	}
	if opt.Brief != "" {
		files, err := readGuidanceFiles(project, []string{opt.Brief})
		if err != nil {
			return err
		}
		if !nonblank(files[0].Text) {
			return errors.New("empty examiner brief")
		}
		r.method += "\n" + guidancePrompt(files)
	}
	r.Started = r.now().UTC()
	if opt.Resume {
		if err := r.status("Loading the saved investigation from .khadga/run.json..."); err != nil {
			return err
		}
		root, err := localfile.OpenAt(project, ".khadga", syscall.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer root.Close()
		r.root = root
		if err := checkStateFiles(root, true); err != nil {
			return err
		}
		if err := r.load(); err != nil {
			return err
		}
	} else if err := r.status("Starting a new investigation."); err != nil {
		return err
	}
	inventory, err := r.inputs(ctx, opt.Resume)
	if err != nil {
		return err
	}
	if !opt.Resume {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, name := range []string{".khadga", "case"} {
			if err := syscall.Mkdirat(int(project.Fd()), name, 0700); err != nil {
				return err
			}
		}
		r.root, err = localfile.OpenAt(project, ".khadga", syscall.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer r.root.Close()
	}
	r.dir, err = localfile.OpenAt(project, "case", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer r.dir.Close()
	if !opt.Resume {
		if err := syscall.Mkdirat(int(r.root.Fd()), "work", 0700); err != nil {
			return err
		}
		for _, name := range []string{"exports", "reviews"} {
			if err := syscall.Mkdirat(int(r.dir.Fd()), name, 0700); err != nil {
				return err
			}
		}
	}
	r.reviews, err = localfile.OpenAt(r.dir, "reviews", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer r.reviews.Close()
	r.exports, err = localfile.OpenAt(r.dir, "exports", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer r.exports.Close()
	r.work, err = localfile.OpenAt(r.root, "work", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer r.work.Close()

	// A copied case must never spend another project's reservations.
	identity := fmt.Sprintf("%#v %q %q %q %q %q %q", cfg, opt.Kit, runSchema+submitSchema, summaryPrompt+runReminder+reportReminder, reviewSchema+recordSchema+finishReview, r.skillDigest, r.method)
	for _, dir := range []*os.File{project, r.root, r.dir, r.exports, r.work, r.reviews} {
		info, err := dir.Stat()
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if dir != project && (info.Mode().Perm() != 0700 || st.Uid != uint32(os.Geteuid())) {
			return errors.New("expected private triage directories")
		}
		identity += fmt.Sprintf(" %d:%d", st.Dev, st.Ino)
	}
	flags := os.O_RDWR | os.O_APPEND
	if !opt.Resume {
		flags |= os.O_CREATE | os.O_EXCL
	}
	r.chat, err = localfile.OpenAt(r.root, "chat.jsonl", flags)
	if err != nil {
		return err
	}
	defer r.chat.Close()

	if opt.Resume {
		if hash(identity) != r.Identity {
			return errors.New("triage project, settings, examiner brief or investigation skill changed")
		}
		if err := r.status("Verifying the saved inventory, exports and chat..."); err != nil {
			return err
		}
		if err := r.verify(ctx, project, inventory); err != nil {
			return err
		}
		if err := r.restoreChat(); err != nil {
			return err
		}
		if r.Outcome == "TRIAGE_DRAFT" || r.Stopped {
			// A crash can land between the checkpoint and metrics writes.
			// Leave an already matching summary untouched.
			data, err := localfile.Read(r.root, "metrics.json", 4*maxEventBytes)
			var saved Metrics
			if err != nil || json.Unmarshal(data, &saved) != nil || !reflect.DeepEqual(saved, r.Metrics) {
				if err := r.writeMetrics(); err != nil {
					return err
				}
			}
			if r.Stopped {
				return errors.New(r.Triage.Reason)
			}
			return r.status("Verified the completed investigation. The draft is in case/triage.md.")
		}
		if r.Draft != "" {
			return r.publishDraft(ctx)
		}
	} else {
		r.Identity, r.InventorySHA256 = hash(identity), hash(string(inventory))
		// An examiner's brief can restrict the investigation to a single question.
		r.Mapping = opt.Brief == ""
		if err := r.seedChecklist(); err != nil {
			return err
		}
		if err := localfile.Create(r.dir, "inventory.json", inventory); err != nil {
			return err
		}
		if err := errors.Join(r.dir.Sync(), project.Sync()); err != nil {
			return err
		}
		r.Metrics = Metrics{Outcome: "INCOMPLETE", Gateway: true, Chat: true, DiskBytes: r.DiskBytes, Triage: &triageTotals{},
			Limits: limits.Common(cfg.Limits.FirstOutput),
			Phases: []Phase{{Activity: sandbox.Validate, DurationNS: r.now().Sub(r.Started).Nanoseconds()}}}
		r.Limits["discovery_seconds"] = int(limits.Command / time.Second)
		r.Limits["command_seconds"] = int(limits.LongCommand / time.Second)
		r.Limits["review_attempts"] = cfg.Limits.Turns
		r.Limits["context_tokens"] = cfg.Model.ContextTokens
		r.Limits["reviewer_context_tokens"] = cfg.Model.Reviewer().ContextTokens
		r.Limits["handoff_percent"] = cfg.Limits.HandoffPercent
		r.Limits["request_bytes"] = maxRequestBytes
		r.Limits["export_bytes"] = triageOutputLimit
	}
	if err := r.collect(ctx, cfg, opt); err != nil {
		return err
	}
	if err := r.status("Rechecking evidence and tools before saving the draft."); err != nil {
		return err
	}
	inventory, err = r.inputs(ctx, true)
	if err != nil {
		return err
	}
	if err := r.verify(ctx, project, inventory); err != nil {
		return err
	}
	return r.publishDraft(ctx)
}

func (r *triageRun) inputs(ctx context.Context, resume bool) ([]byte, error) {
	if err := r.status("Hashing evidence/ with SHA-256 in the read-only sandbox..."); err != nil {
		return nil, err
	}
	inv, err := r.inspect(ctx)
	if err != nil {
		return nil, err
	}
	if len(inv.Files) != 1 || inv.Files[0].Bytes == 0 {
		return nil, errors.New("triage requires a single raw disk or memory image in evidence/")
	}
	r.worker.Image = inv.Files[0].Name
	r.DiskBytes = int(inv.Files[0].Bytes)
	if err := r.status("Hashed %d bytes. Checking forensic tools in the sandbox...", r.DiskBytes); err != nil {
		return nil, err
	}
	d, err := availableTools(ctx, r.worker, r.execute)
	if err != nil {
		return nil, err
	}
	id := hash(fmt.Sprintf("%q %s", d.Programs, d.SHA256))
	if resume && id != r.ToolSHA256 {
		return nil, errors.New("triage tool selection or identity changed")
	}
	r.ToolSHA256, r.tools = id, d.Programs
	if err := r.status("Found %d available tools.", len(r.tools)); err != nil {
		return nil, err
	}
	return inv.inventoryJSON()
}

func (r *triageRun) collect(ctx context.Context, cfg settings.Settings, opt Options) error {
	if opt.Monitor != nil {
		fmt.Fprintf(opt.Monitor, "To request an interim report from the project directory, run touch .khadga/%s\n", reportMarker)
		var unavailable []string
		for _, name := range triagePrograms {
			if !slices.Contains(r.tools, name) {
				unavailable = append(unavailable, name)
			}
		}
		if len(unavailable) > 0 {
			fmt.Fprintf(opt.Monitor, "Unavailable in the sandbox: %s\n", strings.Join(unavailable, ", "))
		}
	}
	names, _ := json.Marshal(r.tools)
	r.runTool = jsontext.Value(fmt.Sprintf(runSchema, names))
	if !opt.Resume {
		if err := r.beginSession(); err != nil {
			return err
		}
	}
	if r.Reserved {
		r.Reserved = false
		if err := r.save(entry{Turn: r.Turn, Role: "interruption", Content: "Request interrupted. The reserved turn is spent."}); err != nil {
			return err
		}
	}
	if err := r.status("Preparing the model connection for session %d...", r.Triage.Session); err != nil {
		return err
	}
	relay, err := sandbox.StartGateway(ctx, cfg.Model, opt.Token, true)
	if err != nil {
		return err
	}
	defer relay.Close()
	client := responses.NewWithFirstOutput("http://model", cfg.Model.ID, relay.Transport(), cfg.Limits.FirstOutput)
	client.ReasoningEffort = cfg.Model.ReasoningEffort
	r.model = responses.Chat{Client: client}
	if err := client.Measure(maxRequestBytes, func(stats responses.Stats) {
		p := &r.Phases[r.Triage.Session]
		p.Turns = append(p.Turns, stats)
		p.DurationNS += stats.DurationNS
	}); err != nil {
		return err
	}
	reviewer := cfg.Model.Reviewer()
	r.reviewer = r.model.WithModel(reviewer.ID, reviewer.ReasoningEffort)
	return r.investigate(ctx)
}

func (r *triageRun) verify(ctx context.Context, project *os.File, inventory []byte) error {
	if hash(string(inventory)) != r.InventorySHA256 {
		return errors.New("evidence changed during triage")
	}
	data, err := localfile.Read(r.dir, "inventory.json", maxInventoryBytes)
	if err != nil || !bytes.Equal(inventory, data) {
		return errors.Join(err, errors.New("triage inventory changed"))
	}
	for _, item := range []struct{ parent, file *os.File }{{project, r.root}, {project, r.dir}, {r.dir, r.exports}, {r.root, r.chat}, {r.root, r.work}, {r.dir, r.reviews}} {
		if err := verifyPinned(item.parent, item.file); err != nil {
			return err
		}
	}
	count := 3
	if _, err := localfile.Read(r.dir, progressFile, maxEventBytes); err == nil {
		count++
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	draft, err := localfile.Read(r.dir, "triage.md", maxEventBytes)
	if err == nil {
		if r.Draft == "" || string(draft) != r.Draft {
			return errors.New("conflicting triage draft")
		}
		count++
	} else if !errors.Is(err, os.ErrNotExist) || r.Outcome == "TRIAGE_DRAFT" {
		return err
	}
	for _, check := range []struct {
		dir   *os.File
		count int
	}{{r.dir, count}, {r.exports, r.Triage.Executions}} {
		if _, err := check.dir.Seek(0, io.SeekStart); err != nil {
			return err
		}
		names, err := check.dir.Readdirnames(-1)
		if err != nil {
			return err
		}
		if len(names) != check.count {
			return fmt.Errorf("unexpected or missing files in %s, inspect any uncommitted export", check.dir.Name())
		}
	}
	for _, c := range r.Receipts {
		if !c.Reused {
			if _, err := c.reopen(ctx, r.exports); err != nil {
				return err
			}
		}
	}
	if err := r.syncReviews(true); err != nil {
		return err
	}
	return r.syncProgress(r.progressText())
}

func (c triageReceipt) reopen(ctx context.Context, exports *os.File) (triageView, error) {
	view, err := c.Export.view(ctx, exports, c.Request.Match, c.Request.Start, c.Budget)
	if err == nil && (hash(view.Text) != c.PreviewSHA256 || !slices.Equal(view.Lines, c.View.Lines) || !slices.Equal(view.Complete, c.View.Complete)) {
		return triageView{}, errors.New("triage preview changed")
	}
	return view, err
}

func verifyPinned(parent, file *os.File) error {
	current, err := localfile.OpenAt(parent, file.Name(), os.O_RDONLY)
	if err != nil {
		return err
	}
	defer current.Close()
	info, err := current.Stat()
	pinned, pinErr := file.Stat()
	if err != nil || pinErr != nil || !os.SameFile(info, pinned) {
		return errors.New("triage directory or chat replaced")
	}
	return nil
}

func (r *triageRun) verifyTranscript() error {
	chatHash := sha256.New()
	n, err := io.Copy(chatHash, io.NewSectionReader(r.chat, 0, r.Offset+1))
	if err != nil || n != r.Offset || !bytes.Equal(chatHash.Sum(nil), r.transcript.Sum(nil)) {
		return errors.Join(err, errors.New("chat changed before saving result"))
	}
	return nil
}

func (r *triageRun) publish(ctx context.Context, name, content string) error {
	if _, err := r.root.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := checkStateFiles(r.root, true); err != nil {
		return err
	}
	if err := r.verifyTranscript(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := localfile.Create(r.dir, name, []byte(content)); errors.Is(err, os.ErrExist) {
		data, err := localfile.Read(r.dir, name, 4*maxEventBytes)
		if err != nil || string(data) != content {
			return errors.Join(err, fmt.Errorf("conflicting %s", name))
		}
	} else if err != nil {
		return err
	}
	return r.dir.Sync()
}

func (r *triageRun) publishDraft(ctx context.Context) error {
	if err := r.publish(ctx, "triage.md", r.Draft); err != nil {
		return err
	}
	r.Outcome = "TRIAGE_DRAFT"
	r.Triage.Reason = "automated draft for examiner review"
	return r.save(entry{Role: "outcome", Turn: r.Turn, Content: r.Outcome})
}

func (r *triageRun) load() error {
	data, err := localfile.Read(r.root, "run.json", 4*maxEventBytes)
	if err != nil {
		return err
	}
	var saved triageCheckpoint
	if err := json.Unmarshal(data, &saved, json.RejectUnknownMembers(true)); err != nil {
		return errors.New("invalid triage checkpoint")
	}
	checksum := saved.Checksum
	saved.Checksum = ""
	raw, err := json.Marshal(saved, json.Deterministic(true))
	if err != nil || checksum != hash(string(raw)) || saved.Triage == nil || saved.Triage.Session < 1 || saved.Triage.Session >= len(saved.Phases) || !saved.validReviewState() ||
		saved.Offset < 0 || saved.Sequence < 0 || saved.Turn < 0 || saved.Turn > saved.Triage.Requests || saved.Triage.Calls != len(saved.Receipts) ||
		saved.Boundary != "" && (len(saved.Intent) != 0 || len(saved.History) < 3) ||
		saved.Draft != "" && saved.DraftSHA256 != hash(saved.Draft) || saved.Outcome == "TRIAGE_DRAFT" && saved.Draft == "" {
		return errors.New("inconsistent triage checkpoint")
	}
	saved.Checksum = checksum
	r.triageCheckpoint = saved
	return nil
}

func (r *triageRun) stop(err error, events ...entry) error {
	r.Stopped = true
	r.Triage.Reason = err.Error()
	return errors.Join(err, r.save(append(events, entry{Turn: r.Turn, Role: "stop", Content: r.Triage.Reason})...))
}

func (r *triageRun) save(entries ...entry) error {
	r.Triage.ElapsedNS = r.now().Sub(r.Started).Nanoseconds()
	r.Events = nil
	for _, e := range entries {
		r.Sequence++
		r.Events = append(r.Events, chatEvent{r.Sequence, r.now().UTC(), r.Triage.Session, r.Phases[r.Triage.Session].Activity, e})
	}
	progress := r.progressText()
	if len(progress) > maxEventBytes {
		return errors.New("triage progress too large")
	}
	r.PriorProgress = r.rendered
	r.Prefix = fmt.Sprintf("%x", r.transcript.Sum(nil))
	r.Checksum = ""
	raw, err := json.Marshal(r.triageCheckpoint, json.Deterministic(true))
	if err != nil {
		return err
	}
	r.Checksum = hash(string(raw))
	data, err := json.Marshal(r.triageCheckpoint)
	if err != nil {
		return err
	}
	if len(data) > 4*maxEventBytes {
		return errors.New("triage checkpoint too large")
	}
	if err := localfile.Replace(r.root, "run.json", data); err != nil {
		return err
	}
	if err := r.writeMetrics(); err != nil {
		return err
	}
	if err := r.appendEvents(nil); err != nil {
		return err
	}
	return r.syncProgress(progress)
}

func (r *triageRun) writeMetrics() error {
	data, err := json.Marshal(r.Metrics, json.Deterministic(true))
	if err != nil {
		return err
	}
	return localfile.Replace(r.root, "metrics.json", append(data, '\n'))
}

func (r *triageRun) restoreChat() error {
	if _, err := io.CopyN(r.transcript, r.chat, r.Offset); err != nil || fmt.Sprintf("%x", r.transcript.Sum(nil)) != r.Prefix {
		return errors.New("triage transcript prefix changed")
	}
	remaining, err := io.ReadAll(io.LimitReader(r.chat, 4*maxEventBytes+1))
	if err != nil {
		return err
	}
	return r.appendEvents(remaining)
}

func (r *triageRun) appendEvents(existing []byte) error {
	var tail []byte
	for _, event := range r.Events {
		raw, err := json.Marshal(event)
		if err != nil {
			return err
		}
		tail = append(tail, raw...)
		tail = append(tail, '\n')
	}
	if !bytes.HasPrefix(tail, existing) {
		return errors.New("triage transcript disagrees with checkpoint")
	}
	if len(existing) < len(tail) {
		if _, err := r.chat.Write(tail[len(existing):]); err != nil {
			return err
		}
		if err := r.chat.Sync(); err != nil {
			return err
		}
		for _, event := range r.Events {
			if err := displayEvent(r.monitor, event); err != nil {
				return err
			}
		}
	}
	r.transcript.Write(tail)
	r.Offset += int64(len(tail))
	return nil
}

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
	"github.com/linkdata/khadga/internal/virustotal"
)

type triageOps struct {
	vt      virustotal.Client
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
	Bindings        triageBindings  `json:"bindings,omitzero"`
	Programs        []string        `json:"programs,omitempty"`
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
	model                                   responses.Chat
	method, skillDigest, rendered           string
	reviewer                                responses.Chat
}

func (s *run) triage(ctx context.Context, cfg settings.Settings, opt Options, ops triageOps) (Metrics, error) {
	var err error
	s.binary, err = os.Executable()
	if err != nil {
		return s.Metrics, err
	}
	if ops.inspect == nil {
		ops.inspect = func(ctx context.Context) (Inventory, error) {
			r, err := s.launch(ctx, task{Activity: sandbox.Validate, Triage: true})
			if err != nil {
				return Inventory{}, err
			}
			return *r.Inventory, nil
		}
	}
	r := &triageRun{triageOps: ops, monitor: opt.Monitor, transcript: sha256.New(),
		worker: sandbox.Config{Binary: s.binary, Project: s.project, ProjectMode: true, Activity: sandbox.Validate}}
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
	r.Started = r.now().UTC()
	if opt.Resume {
		if err := r.status("Checking the saved investigation in .khadga/run.json..."); err != nil {
			return err
		}
		root, err := localfile.OpenAt(project, ".khadga", syscall.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer root.Close()
		r.root = root
		if err := checkStateFiles(root, true); err != nil {
			return fmt.Errorf("cannot verify .khadga/: %w. Restore the original private project files from backup. %s", err, freshProject)
		}
		if err := r.load(); err != nil {
			return fmt.Errorf("cannot read .khadga/run.json: %w. Restore the original checkpoint or use the Khadga build that saved it. %s", err, freshProject)
		}
	}
	// A terminal checkpoint needs only the saved project, never a live environment.
	finished := r.Outcome == "TRIAGE_DRAFT" || r.Stopped
	var inventory []byte
	var err error
	if !finished {
		if opt.Resume {
			if err := r.status("Checking whether the interrupted investigation can resume..."); err != nil {
				return err
			}
		} else if err := r.status("Starting a new investigation."); err != nil {
			return err
		}
		if opt.LoadSettings != nil {
			cfg, opt.Token, err = opt.LoadSettings()
			if err != nil {
				if opt.Resume {
					return fmt.Errorf("%w\nRestore the original settings in khadga.json and repeat the same command", err)
				}
				return err
			}
		}
		if err := r.prepareInvestigation(project, cfg, opt); err != nil {
			return err
		}
		lookupMode := "VirusTotal cache only. No hashes will be sent to VirusTotal."
		if r.vt.Key != "" {
			lookupMode = "VirusTotal online lookups enabled. Requested SHA-256 hashes may be sent to VirusTotal. Use -no-virustotal for cache only."
		}
		if err := r.status(lookupMode); err != nil {
			return err
		}
		if err := r.checkTools(ctx, opt.Resume); err != nil {
			return err
		}
		if err := r.status("Available tools (%d/%d) · %s", len(r.Programs), len(triagePrograms), strings.Join(r.Programs, ", ")); err != nil {
			return err
		}
		if missing := toolDifference(triagePrograms, r.Programs); len(missing) > 0 {
			if err := r.status("Unavailable in the sandbox: %s", strings.Join(missing, ", ")); err != nil {
				return err
			}
		}
		inventory, err = r.hashEvidence(ctx, opt.Resume)
		if err != nil {
			return err
		}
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
		return fmt.Errorf("cannot open case/: %w. Restore the original case directory before retrying", err)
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
		return fmt.Errorf("cannot open case/reviews/: %w. Restore the original review directory before retrying", err)
	}
	defer r.reviews.Close()
	r.exports, err = localfile.OpenAt(r.dir, "exports", syscall.O_DIRECTORY)
	if err != nil {
		return fmt.Errorf("cannot open case/exports/: %w. Restore the original exports directory before retrying", err)
	}
	defer r.exports.Close()
	r.work, err = localfile.OpenAt(r.root, "work", syscall.O_DIRECTORY)
	if err != nil {
		return fmt.Errorf("cannot open .khadga/work/: %w. Restore the original working directory before retrying", err)
	}
	defer r.work.Close()

	// A copied case must never spend another project's reservations.
	var identity string
	for _, dir := range []*os.File{project, r.root, r.dir, r.exports, r.work, r.reviews} {
		info, err := dir.Stat()
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if dir != project && (info.Mode().Perm() != 0700 || st.Uid != uint32(os.Geteuid())) {
			return fmt.Errorf("project directory %q must be private. Check that you own it and its permissions are 0700", dir.Name())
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
		if !finished && hash(identity) != r.Identity {
			return fmt.Errorf("cannot resume because the project or a working directory was copied or replaced. Run khadga in the original project folder. %s", freshProject)
		}
		if err := r.status("Verifying the saved inventory, exports and chat..."); err != nil {
			return err
		}
		if err := r.verify(ctx, project); err != nil {
			return fmt.Errorf("cannot verify the saved investigation: %w. Preserve the current files and restore the matching originals from backup. %s", err, freshProject)
		}
		if err := r.restoreChat(); err != nil {
			return fmt.Errorf("cannot verify .khadga/chat.jsonl: %w. Restore the original chat for this checkpoint. %s", err, freshProject)
		}
		if finished {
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
				return stoppedInvestigation(errors.New(r.Triage.Reason))
			}
			return r.status("Investigation already complete. Review the saved draft in case/triage.md.\nVerified the saved files. The evidence and current tools were not checked.\n%s", freshProject)
		}
		if r.Draft != "" {
			if err := r.status("Recovering the interrupted draft submission without another model request."); err != nil {
				return err
			}
			return r.publishDraft(ctx)
		}
		if err := r.status("Resuming the interrupted investigation from the saved checkpoint."); err != nil {
			return err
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
			Limits: limits.Common(cfg.Limits.FirstOutput, true),
			Phases: []Phase{{Activity: sandbox.Validate, DurationNS: r.now().Sub(r.Started).Nanoseconds()}}}
		r.Limits["discovery_seconds"] = int(limits.Command / time.Second)
		r.Limits["command_seconds"] = defaultRunSeconds
		r.Limits["long_command_seconds"] = maxRunSeconds
		r.Limits["review_attempts"] = cfg.Limits.Turns
		r.Limits["context_tokens"] = cfg.Model.ContextTokens
		r.Limits["reviewer_context_tokens"] = cfg.Model.Reviewer().ContextTokens
		r.Limits["handoff_percent"] = cfg.Limits.HandoffPercent
		r.Limits["request_bytes"] = maxRequestBytes
		r.Limits["export_bytes"] = triageOutputLimit
	}
	if err := r.collect(ctx, cfg, opt); err != nil {
		if r.Stopped {
			return stoppedInvestigation(err)
		}
		return fmt.Errorf("investigation interrupted: %w\nKeep this project intact. Repeat the same khadga command to check the saved work and resume", err)
	}
	if err := r.status("Rechecking evidence and tools before saving the draft."); err != nil {
		return err
	}
	if _, err := r.hashEvidence(ctx, true); err != nil {
		return fmt.Errorf("cannot finish saving the draft: %w", err)
	}
	if err := r.checkTools(ctx, true); err != nil {
		return fmt.Errorf("cannot finish saving the draft: %w", err)
	}
	if err := r.verify(ctx, project); err != nil {
		return err
	}
	return r.publishDraft(ctx)
}

func (r *triageRun) hashEvidence(ctx context.Context, resume bool) ([]byte, error) {
	if err := r.status("Hashing evidence/ with SHA-256 in the read-only sandbox..."); err != nil {
		return nil, err
	}
	inv, err := r.inspect(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot read evidence/: %w. Check the original files and their permissions", err)
	}
	inventory, err := inv.inventoryJSON()
	if err != nil {
		return nil, err
	}
	if resume && hash(string(inventory)) != r.InventorySHA256 {
		return nil, fmt.Errorf("evidence/ no longer matches case/inventory.json. Restore the original files with their original paths and SHA-256 hashes. %s", freshProject)
	}
	r.worker.Inputs = inv.Inputs
	r.DiskBytes = 0
	for _, file := range inv.Files {
		r.DiskBytes += int(file.Bytes)
	}
	return inventory, r.status("Hashed %d bytes. Evidence files: %d.", r.DiskBytes, len(inv.Files))
}

func (r *triageRun) checkTools(ctx context.Context, resume bool) error {
	if err := r.status("Checking forensic tools in the sandbox..."); err != nil {
		return err
	}
	d, err := availableTools(ctx, r.worker, r.execute)
	if err != nil {
		if resume {
			return fmt.Errorf("%w\n%s", err, r.toolChange(nil))
		}
		return fmt.Errorf("%w. Check the sandbox and the trusted kit selected by sandbox.kit or -kit", err)
	}
	if resume && (d.SHA256 != r.ToolSHA256 || !slices.Equal(r.Programs, d.Programs) || r.Bindings.Kit != hash(r.worker.Kit)) {
		return r.toolChange(d.Programs)
	}
	r.ToolSHA256, r.Programs = d.SHA256, d.Programs
	return nil
}

func (r *triageRun) collect(ctx context.Context, cfg settings.Settings, opt Options) error {
	if opt.Monitor != nil {
		fmt.Fprintf(opt.Monitor, "To request an interim report from the project directory, run touch .khadga/%s\n", reportMarker)
	}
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

func (r *triageRun) verify(ctx context.Context, project *os.File) error {
	data, err := localfile.Read(r.dir, "inventory.json", maxInventoryBytes)
	if err != nil || hash(string(data)) != r.InventorySHA256 {
		return errors.Join(err, errors.New("case/inventory.json is missing or differs from the saved checkpoint"))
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
			return errors.New("case/triage.md differs from the saved draft")
		}
		count++
	} else if !errors.Is(err, os.ErrNotExist) || r.Outcome == "TRIAGE_DRAFT" {
		return fmt.Errorf("case/triage.md is missing or unreadable: %w", err)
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
				return fmt.Errorf("cannot verify case/exports/%s.out: %w", c.Export.ID, err)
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
	if err != nil || checksum != hash(string(raw)) || saved.Triage == nil || saved.Triage.Session < 1 || saved.Triage.Session >= len(saved.Phases) || !saved.validSession() ||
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
		role := r.monitorRole()
		for _, event := range r.Events {
			if err := displayEvent(r.monitor, event, role); err != nil {
				return err
			}
		}
	}
	r.transcript.Write(tail)
	r.Offset += int64(len(tail))
	return nil
}

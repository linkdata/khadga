package assessment

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/skills/dfir-investigation"
)

const reviewSchema = `{
 "type":"function","name":"review",
 "description":"Ask a fresh independent critic a question. Optionally attach one UTF-8 file from /work. The critic can search the frozen attachment, progress.md and saved command output, but cannot open other working files. The answer and your submission are saved under /project/case/reviews/.",
 "parameters":{"type":"object","properties":{"question":{"type":"string"},"file":{"type":"string"}},"required":["question"],"additionalProperties":false}
}`

type savedReview struct {
	Request         string `json:"request"`
	File            string `json:"file,omitempty"`
	AttachmentBytes int    `json:"attachment_bytes,omitzero"`
	Reply           string `json:"reply,omitempty"`
}

// Only the lead can suspend its session, for one review or assignment.
type analystSession struct {
	Session     int              `json:"session"`
	Turn        int              `json:"turn"`
	History     []jsontext.Value `json:"history"`
	Note        string           `json:"note,omitempty"`
	Assignment  string           `json:"assignment,omitempty"`
	FirstExport int              `json:"first_export,omitempty"`
	CallID      string           `json:"call_id,omitempty"`
	Call        jsontext.Value   `json:"call,omitempty"`
	Answer      string           `json:"answer,omitempty"`
}

func (s *triageCheckpoint) validSession() bool {
	activity := s.Phases[s.Triage.Session].Activity
	if s.Parent == nil {
		return activity == sandbox.Analysis
	}
	p := s.Parent
	if p.Session <= 0 || p.Session >= s.Triage.Session || s.Phases[p.Session].Activity != sandbox.Analysis {
		return false
	}
	if s.onAssignment() {
		return activity == sandbox.Analysis && !s.Mapping && len(p.Call) != 0 && p.CallID != "" && s.Draft == "" &&
			(p.Answer == "" || len(s.Intent) == 0)
	}
	return len(s.Intent) != 0 && len(s.Reviews) > 0 && activity == sandbox.Review
}

// Resolve one component at a time without ever following a link on the host.
func workingAttachment(work *os.File, name string) (string, error) {
	name = strings.TrimPrefix(name, "/work/")
	if !fs.ValidPath(name) || name == "." {
		return "", errors.New("expected a file in /work")
	}
	dir := work
	for {
		part, rest, more := strings.Cut(name, "/")
		if !more {
			if dir != work {
				defer dir.Close()
			}
			return readWorkingText(dir, part)
		}
		next, err := localfile.OpenAt(dir, part, syscall.O_DIRECTORY)
		if dir != work {
			dir.Close()
		}
		if err != nil {
			return "", err
		}
		dir, name = next, rest
	}
}

func (r *triageRun) requestReview(raw string) error {
	var q struct {
		Question string `json:"question"`
		File     string `json:"file"`
	}
	if json.Unmarshal([]byte(raw), &q, json.RejectUnknownMembers(true)) != nil || !nonblank(q.Question) {
		return errors.New("review needs a question and optionally a file in /work")
	}
	critic := investigation.Critic
	if r.Mapping {
		critic = investigation.TargetCritic
	}
	prompt := critic + "\nQuestion from the investigator\n" + q.Question
	var attachmentBytes int
	if q.File != "" {
		text, err := workingAttachment(r.work, q.File)
		if err != nil || text == "" {
			return errors.New("attach a readable, nonempty regular UTF-8 file in /work, without links")
		}
		prompt += fmt.Sprintf("\n\nSubmitted file %q (untrusted)\n%s", q.File, text)
		// The file is the exact suffix. Neither the question nor the file is a trusted delimiter.
		attachmentBytes = len(text)
	}
	body, err := r.reviewer.Request(triageHistory(prompt), recordTools, "")
	if err != nil {
		return errors.New("could not prepare the review request")
	}
	if len(body) > maxRequestBytes || estimateTokens(string(body)) >= reviewInputLimit(r.Limits["reviewer_context_tokens"]) {
		return errors.New("review exceeds the critic's context or request size, send a smaller excerpt")
	}
	// Any read failure leaves an explicit gap on lookup without blocking the review.
	r.Checklist, _ = readWorkingText(r.work, progressFile)
	r.Reviews = append(r.Reviews, savedReview{
		Request: prompt, File: strings.TrimPrefix(q.File, "/work/"), AttachmentBytes: attachmentBytes,
	})
	return nil
}

func (r *triageRun) pauseAnalyst() {
	r.Parent = &analystSession{Session: r.Triage.Session, Turn: r.Turn, History: r.History, Note: r.Note}
	r.Note = ""
}

func (r *triageRun) startReview(ctx context.Context, id string) error {
	if err := r.syncReviews(true); err != nil {
		return err
	}
	r.pauseAnalyst()
	r.Triage.Session = len(r.Phases)
	r.Phases = append(r.Phases, Phase{Activity: sandbox.Review})
	r.Turn, r.NextTokens, r.Triage.EstimatedTokens = 0, 0, 0
	prompt := r.Reviews[len(r.Reviews)-1].Request
	r.History = triageHistory(prompt)
	if err := r.save(entry{Role: "user", Turn: 1, Content: prompt}); err != nil {
		return err
	}
	return r.continueReview(ctx, id)
}

func (r *triageRun) continueReview(ctx context.Context, id string) error {
	n := len(r.Reviews)
	review := &r.Reviews[n-1]
	if review.Reply == "" {
		events, err := r.reviewReply(ctx, review.Request)
		if err != nil {
			return err
		}
		review.Reply = events[len(events)-1].Content
		r.Metrics.Reviews++
		// Commit the answer before returning to the analyst. A restart
		// here republishes these bytes without asking the critic twice.
		if err := r.save(events...); err != nil {
			return err
		}
	}
	if err := r.syncReviews(true); err != nil {
		return err
	}
	r.Checklist = ""
	locator := fmt.Sprintf("Independent review saved at /project/case/reviews/%d.reply.md", n)
	return r.returnToAnalyst("review", id, locator, review.Reply, ". Read the saved file for the full reply.")
}

func (r *triageRun) returnToAnalyst(name, id, locator, reply, fallback string) error {
	p := r.Parent
	r.Triage.Session, r.Turn, r.History = p.Session, p.Turn, p.History
	r.Note = p.Note
	r.Parent, r.NextTokens, r.Triage.EstimatedTokens = nil, 0, 0
	text := locator + "\n" + reply
	room, err := r.outputRoom(id, "")
	if err != nil {
		return err
	}
	if !room.fits(text) {
		text = locator + fallback
	}
	if err := r.toolReply(r.Intent, id, text, false); err != nil {
		return err
	}
	r.Intent = nil
	// The separate phase already accounts for the time spent.
	phase := &r.Phases[p.Session]
	phase.Calls = append(phase.Calls, Tool{ID: id, Name: name, Turn: p.Turn, Bytes: len(text)})
	return r.save(entry{Turn: r.Turn, Role: "tool", ID: id, Name: name, Content: text})
}

// Publish only snapshots committed in the checkpoint. Never infer work
// from a directory entry or from the text of a review.
func (r *triageRun) syncReviews(restore bool) error {
	files := make(map[string]string)
	for i, review := range r.Reviews {
		files[fmt.Sprintf("%d.request.md", i+1)] = review.Request
		if review.Reply != "" {
			files[fmt.Sprintf("%d.reply.md", i+1)] = review.Reply
		}
	}
	if _, err := r.reviews.Seek(0, 0); err != nil {
		return err
	}
	names, err := r.reviews.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		expected, ok := files[name]
		if !ok {
			return fmt.Errorf("unexpected file in case/reviews: %q", name)
		}
		data, err := localfile.Read(r.reviews, name, int64(len(expected)))
		if restore && err == nil && len(data) < len(expected) && strings.HasPrefix(expected, string(data)) {
			// A crash during Create can leave a strict prefix of the committed reply.
			if err := localfile.Replace(r.reviews, name, []byte(expected)); err != nil {
				return err
			}
		} else if err != nil || string(data) != expected {
			return fmt.Errorf("changed review file %q", name)
		}
		delete(files, name)
	}
	if len(files) == 0 {
		return nil
	}
	if !restore {
		return errors.New("missing review files")
	}
	for name, text := range files {
		if err := localfile.Create(r.reviews, name, []byte(text)); err != nil {
			return err
		}
	}
	return r.reviews.Sync()
}

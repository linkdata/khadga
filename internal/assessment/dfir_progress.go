package assessment

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
)

const progressFile = "progress.md"

// The examiner's view is derived, never parsed as input. Only the exact
// previous rendering may remain between a checkpoint and its publication.
func (r *triageRun) syncProgress(text string) error {
	data, err := localfile.Read(r.dir, progressFile, maxEventBytes)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case string(data) == text:
		r.rendered = hash(text)
		return nil
	case hash(string(data)) != r.PriorProgress:
		return errors.New("conflicting case/progress.md")
	}
	if err := localfile.Replace(r.dir, progressFile, []byte(text)); err != nil {
		return err
	}
	r.rendered = hash(text)
	return nil
}

func (r *triageRun) monitorRole() string {
	switch {
	case r.Phases[r.Triage.Session].Activity == sandbox.Review:
		return "critic"
	// The survey clears Mapping when it commits its final answer and handoff.
	case r.Mapping || len(r.Events) > 0 && r.Events[len(r.Events)-1].Role == "handoff":
		return "survey"
	case r.onAssignment():
		return "worker"
	case r.canAssign():
		return "lead"
	default:
		return "analyst"
	}
}

func (r *triageRun) progressText() string {
	var b strings.Builder
	b.WriteString("# Investigation progress\n\n[Analyst's working checklist](../.khadga/work/progress.md) · [Private chat and commands](../.khadga/chat.jsonl)\n\n")
	phase := r.Phases[r.Triage.Session]
	fmt.Fprintf(&b, "%s · session %d · %d requests · %d compactions\n\n", r.monitorRole(), r.Triage.Session, r.Triage.Requests, r.Triage.Compactions)
	fmt.Fprintf(&b, "Context window %d tokens", r.contextWindow())
	if r.Turn > 0 && r.Triage.EstimatedTokens > 0 {
		fmt.Fprintf(&b, " · estimated input %d tokens", r.Triage.EstimatedTokens)
	}
	if !r.Reserved && len(phase.Turns) > 0 {
		last := phase.Turns[len(phase.Turns)-1]
		if last.InputTokens > 0 {
			fmt.Fprintf(&b, " · last request used %d input and %d output tokens", last.InputTokens, last.OutputTokens)
		}
	}
	b.WriteString("\n\n")
	for i, review := range r.Reviews {
		fmt.Fprintf(&b, "[Review %d](reviews/%d.request.md)", i+1, i+1)
		if review.Reply != "" {
			fmt.Fprintf(&b, " · [reply](reviews/%d.reply.md)", i+1)
		}
		b.WriteString("\n\n")
	}
	if r.Draft != "" {
		b.WriteString("Automated draft awaiting examiner review.\n\n")
	}
	if len(r.Receipts) == 0 {
		b.WriteString("No commands recorded.\n")
		return b.String()
	}
	b.WriteString("| Work | Session | Export | Result |\n|---|---|---|---|\n")
	for i, work := range r.Receipts {
		result := "completed"
		switch {
		case work.Export.Failure != "":
			result = "failed"
		case work.Reused:
			result = "reused"
		case work.Export.Guide:
			result = "guide"
		}
		fmt.Fprintf(&b, "| %d | %d | [%s](exports/%s.out) | %s |\n", i+1, work.Session, work.Export.ID, work.Export.ID, result)
	}
	return b.String()
}

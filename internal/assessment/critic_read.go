package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"strings"
)

// Read only the checkpointed snapshots and committed exports, never the live workspace.
func (r *triageRun) readRecord(ctx context.Context, args string, budget outputBudget) (string, error) {
	var q struct {
		File  string `json:"file"`
		Start int    `json:"start"`
		End   *int   `json:"end"`
		Match string `json:"match"`
	}
	q.Start = 1
	if json.Unmarshal([]byte(args), &q, json.RejectUnknownMembers(true)) != nil || q.Start < 1 || q.End != nil && *q.End < q.Start {
		return "Invalid record lookup. Omit file to list exports or supply a filename such as turn-003.out. Optional start and end are inclusive (1 <= start <= end). Use match for a regex.", nil
	}
	if q.End != nil {
		budget.endLine = *q.End
	}
	var filter *regexp.Regexp
	if q.Match != "" {
		var err error
		if filter, err = regexp.Compile(q.Match); err != nil {
			return "Invalid record lookup. Use a valid match regex.", nil
		}
	}
	switch q.File {
	case progressFile, "/work/" + progressFile:
		if r.Checklist == "" {
			return "No readable progress.md snapshot for this review. Report the gap.", nil
		}
		budget.header = "Investigator notes (untrusted progress.md snapshot) " + completeLinesHeader
		v, err := triagePreview(ctx, strings.NewReader(r.Checklist), filter, q.Start, budget)
		return v.Text, err
	case "":
		index, err := r.exportIndex(ctx)
		if err != nil {
			return "", err
		}
		v, err := triagePreview(ctx, bytes.NewReader(index), filter, q.Start, budget)
		return v.Text, err
	}
	id := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(q.File, "/project/"), "case/exports/"), ".out")
	for i, c := range r.Receipts {
		if c.Reused || c.Export.ID != id {
			continue
		}
		command, err := json.Marshal(c.Request.triageCommand)
		if err != nil {
			return "", err
		}
		budget.readOnly = true
		budget.header = fmt.Sprintf("Work %d %s\n", i+1, command)
		// Leave room for the status, record and continuation notice.
		half := outputBudget{Bytes: budget.Bytes / 2, Tokens: budget.Tokens / 2}
		if half.fits(budget.header) {
			v, err := c.Export.view(ctx, r.exports, q.Match, q.Start, budget)
			if err != errPreviewSpace {
				return v.Text, err
			}
		}
		budget.header = fmt.Sprintf("Work %d (command omitted for size)\n", i+1)
		v, err := c.Export.view(ctx, r.exports, q.Match, q.Start, budget)
		return v.Text, err
	}
	// A submitted filename must never shadow the notes or an evidence export.
	if len(r.Reviews) > 0 {
		review := r.Reviews[len(r.Reviews)-1]
		n := review.AttachmentBytes
		if review.Reply == "" && n > 0 && n <= len(review.Request) &&
			(q.File == "attachment" || strings.TrimPrefix(q.File, "/work/") == review.File) {
			text := review.Request[len(review.Request)-n:]
			budget.header = "Submitted file (untrusted attachment) " + completeLinesHeader
			v, err := triagePreview(ctx, strings.NewReader(text), filter, q.Start, budget)
			return v.Text, err
		}
	}
	if q.File == "attachment" {
		return "No attachment for this review.", nil
	}
	return "Invalid record lookup. Use file=attachment for the submitted file or progress.md for notes. Omit file to list exports.", nil
}

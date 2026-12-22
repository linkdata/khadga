package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"strings"
)

// Resolve only committed exports. A lookup never runs a command or inherits
// the investigator's preview filter, even when the command failed.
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
	if q.File == "" {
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
		// A short command can still crowd out a record once the status,
		// digest and continuation notice are included.
		half := outputBudget{Bytes: budget.Bytes / 2, Tokens: budget.Tokens / 2}
		if half.fits(budget.header) {
			v, err := c.Export.view(ctx, r.exports, q.Match, q.Start, budget)
			if err != errPreviewSpace {
				return v.Text, err
			}
		}
		budget.header = fmt.Sprintf("Work %d %s (arguments omitted for size)\n", i+1, c.Request.Program)
		v, err := c.Export.view(ctx, r.exports, q.Match, q.Start, budget)
		return v.Text, err
	}
	return "Invalid record lookup. No such saved export. Omit file to list exports.", nil
}

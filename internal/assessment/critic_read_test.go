package assessment

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func savedRecords(t *testing.T, data ...string) *triageRun {
	t.Helper()
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	r := &triageRun{exports: dir}
	r.Triage = &triageTotals{Executions: len(data)}
	for i, raw := range data {
		x := triageExport{ID: fmt.Sprintf("turn-%03d", i+1), Bytes: len(raw), SHA256: hash(raw)}
		if err := os.WriteFile(filepath.Join(dir.Name(), x.ID+".out"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		q := triageRequest{triageCommand: triageCommand{"cat /project/evidence/image.raw"}, Match: "^shown"}
		r.Receipts = append(r.Receipts, triageReceipt{Request: q, Export: x})
	}
	return r
}

func TestReadRecord(t *testing.T) {
	const raw = "shown\nfiltered\nother\nfiltered again\n"
	explicit := "sha256=" + hash("sample")
	r := savedRecords(t, raw, "guide text\n", "short read\npartial result\nerror\n", explicit+"\n")
	r.Receipts[1].Export.Guide = true
	r.Receipts[2].Export.Failure = "exit status 1"
	reused := r.Receipts[0]
	reused.Reused = true
	r.Receipts = append(r.Receipts, reused)
	budget := outputBudget{Bytes: 1024, Tokens: 1024}
	for _, tt := range []struct {
		args string
		want []string
		skip string
	}{
		{`{"file":"{}"}`, []string{"Invalid record lookup.", "Omit file to list exports"}, "turn-001.out"},
		{`{"file":"attachment"}`, []string{"No attachment for this review"}, "turn-001.out"},
		{`{}`, []string{"turn-001.out\tsuccess\t", "turn-002.out\tguide", "turn-003.out\tfailed/partial"}, "filtered"},
		{`{"file":"","match":"guide"}`, []string{"turn-002.out"}, "turn-001.out"},
		{`{"end":2}`, []string{"turn-001.out"}, "turn-002.out"},
		{`{"file":"turn-001","match":"filtered","end":1}`, []string{"no lines selected in range", "Omit line bounds"}, "2: filtered"},
		{`{"file":"turn-001","match":"shown","start":2}`, []string{"no lines selected in range", "Omit line bounds"}, "1: shown"},
		{`{"file":"turn-001","match":"absent"}`, []string{"no lines selected"}, "Omit line bounds"},
		{`{"file":"turn-001","match":"absent","end":4}`, []string{"no lines selected"}, "Omit line bounds"},
		{`{"file":"turn-001","start":5}`, []string{"no lines selected"}, "Omit line bounds"},
		{`{"file":"turn-001","start":2,"end":3,"match":"^filtered"}`, []string{"complete lines=2\n", "2: filtered"}, "4: filtered again"},
		{`{"file":"turn-003","start":2,"end":2}`, []string{"partial=true", "Cite only the failure or limitation", "2: partial result"}, "3: error"},
		{`{"file":"turn-001","match":"^filtered","start":3}`, []string{`Work 1 {"command"`, "success", "4: filtered again"}, "2: filtered"},
		{`{"file":"turn-002.out"}`, []string{"case/exports/turn-002.out", "skill", "1: guide text"}, "filtered"},
		{`{"file":"turn-004"}`, []string{"1: " + explicit}, hash(explicit + "\n")},
		{`{"file":"/project/case/exports/turn-003.out","start":2,"match":"result"}`, []string{"failed", "partial=true", "2: partial result"}, "1: short read"},
	} {
		got, err := r.readRecord(t.Context(), tt.args, budget)
		if err != nil || !budget.fits(got) || strings.Contains(got, tt.skip) || strings.Contains(got, hash(raw)) || strings.Count(got, "turn-001.out") > 1 {
			t.Fatalf("%s: %q, %v", tt.args, got, err)
		}
		for _, want := range tt.want {
			if !strings.Contains(got, want) {
				t.Fatalf("%s: missing %q in %q", tt.args, want, got)
			}
		}
	}
}

func TestAttachmentDoesNotShadowRecords(t *testing.T) {
	r := savedRecords(t, "evidence")
	r.Checklist = "notes"
	for file, original := range map[string]string{"turn-001.out": "1: evidence", "progress.md": "1: notes"} {
		r.Reviews = []savedReview{{Request: "draft", File: file, AttachmentBytes: len("draft")}}
		for name, want := range map[string]string{file: original, "attachment": "1: draft", "other.md": "Invalid record lookup"} {
			got, err := r.readRecord(t.Context(), fmt.Sprintf(`{"file":%q}`, name), outputBudget{Bytes: 1024, Tokens: 1024})
			if err != nil || !strings.Contains(got, want) {
				t.Fatalf("attachment %s, lookup %s: %q, %v", file, name, got, err)
			}
		}
	}
}

func TestReadRecordPages(t *testing.T) {
	data := make([]string, 12)
	data[0] = strings.Repeat("diagnostic\n", 70)
	r := savedRecords(t, data...)
	r.Checklist = strings.Repeat("Keep — exception\n", 70)
	r.Reviews = []savedReview{{Request: "Question\n" + r.Checklist, File: "draft.md", AttachmentBytes: len(r.Checklist)}}
	r.Receipts[0].Export.Failure = "exit status 1"
	r.Receipts[0].Request.Command = strings.Repeat("long script", 512)
	budget := outputBudget{Bytes: 512, Tokens: 256}
	page, err := r.readRecord(t.Context(), `{"file":"turn-001","start":5,"end":65}`, budget)
	if err != nil || !strings.Contains(page, "continue with start=") || !strings.Contains(page, " end=65]") {
		t.Fatalf("lost page range: %q, %v", page, err)
	}
	for file, last := range map[string]int{"": len(data) + 1, "turn-001.out": 70, "progress.md": 70, "attachment": 70, "/work/draft.md": 70} {
		for start := 1; start <= last; {
			args := fmt.Sprintf(`{"file":%q,"start":%d}`, file, start)
			got, err := r.readRecord(t.Context(), args, budget)
			if err != nil || !budget.fits(got) {
				t.Fatalf("page %s: %q, %v", args, got, err)
			}
			before := start
			for line := range strings.SplitSeq(got, "\n") {
				if strings.HasPrefix(line, fmt.Sprintf("%d: ", start)) {
					start++
				}
			}
			if start == before || (start <= last && !strings.Contains(got, fmt.Sprintf("continue with start=%d]", start))) {
				t.Fatalf("invalid continuation for %s: %q", args, got)
			}
		}
	}
}

func TestReadRecordFailedCommandFits(t *testing.T) {
	r := savedRecords(t, strings.Repeat("diagnostic\n", 200))
	r.Receipts[0].Export.Failure = errTriageOutputLimit.Error()
	budget := outputBudget{Bytes: 512, Tokens: 256}
	for _, size := range []int{130, 184} {
		r.Receipts[0].Request.Command = strings.Repeat("x", size)
		page, err := r.readRecord(t.Context(), `{"file":"turn-001.out","start":100,"end":200}`, budget)
		if err != nil || !budget.fits(page) || !strings.Contains(page, "100: diagnostic") ||
			!strings.Contains(page, "Cite only the failure or limitation") || !strings.Contains(page, "continue with start=") {
			t.Fatalf("command length %d, missing a usable page for a failed command: %q, %v", size, page, err)
		}
	}
}

func TestReadRecordRangeAfterClippedLine(t *testing.T) {
	r := savedRecords(t, strings.Repeat("x", 1024)+"\nnext\noutside\n")
	budget := outputBudget{Bytes: 512, Tokens: 256}
	page, err := r.readRecord(t.Context(), `{"file":"turn-001","end":2}`, budget)
	if err != nil || !strings.Contains(page, "line clipped") || !strings.Contains(page, "continue with start=2 end=2") {
		t.Fatalf("no way past a clipped first row: %q, %v", page, err)
	}
	page, err = r.readRecord(t.Context(), `{"file":"turn-001","start":2,"end":2}`, budget)
	if err != nil || !strings.HasSuffix(page, "2: next\n") {
		t.Fatalf("wrong last page: %q, %v", page, err)
	}
}

func TestReadRecordErrors(t *testing.T) {
	// Alter a byte beyond both the requested range and the reader's buffer.
	prefix := "shown\n" + strings.Repeat("x\n", maxLineBytes/2)
	r := savedRecords(t, prefix+"unseen\n")
	budget := outputBudget{Bytes: 512, Tokens: 256}
	for _, args := range []string{`null`, `{`, `{"file":1}`, `{"start":0}`, `{"match":"["}`, `{"program":"bash"}`,
		`{"end":0}`, `{"start":4,"end":3}`, `{"end":"4"}`,
		`{"file":"turn-002.out"}`, `{"file":"../pending.out"}`, `{"file":"case/exports/../turn-001.out"}`, `{"file":"/work/file"}`} {
		got, err := r.readRecord(t.Context(), args, budget)
		if err != nil || !strings.HasPrefix(got, "Invalid record lookup.") {
			t.Fatalf("expected a recoverable error for %s: %q, %v", args, got, err)
		}
	}
	path := filepath.Join(r.exports.Name(), "turn-001.out")
	if err := os.WriteFile(path, []byte(prefix+"change\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{`{"file":"turn-001","match":"shown"}`, `{"file":"turn-001","end":1}`, `{}`} {
		if got, err := r.readRecord(t.Context(), args, budget); err == nil || got != "" {
			t.Fatalf("accepted modified record: %q, %v", got, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got, err := r.readRecord(t.Context(), `{"file":"turn-001"}`, budget); !os.IsNotExist(err) || got != "" {
		t.Fatalf("expected a missing file error: %q, %v", got, err)
	}
}

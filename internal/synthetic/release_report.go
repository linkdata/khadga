package synthetic

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/localfile"
)

type reportSnapshot struct {
	Digest, Verdict string
	Gaps            []gap
}

// This reduced fixture has one question, one finding and one permitted
// citation. All case references must occur in the fixed Source line.
var reportParts = [...]struct{ name, header string }{
	{"index.md", "# Technical Report: Synthetic assessment\n**Verdict:** "},
	{"1-summary.md", "# 1. Summary: Synthetic assessment\n## 1.3 Assessment by question\n### 1.3.1 Is the observation significant?\nAnswer: "},
	{"2-details.md", "# 2. Details: Synthetic assessment\n## 2.2 Detailed findings\n### F-01: Synthetic observation\nSource: " + outputPath + "\n"},
	{"3-timeline-iocs.md", "# 3. Timeline and indicators: Synthetic assessment\n## 3.1 Timeline of key events\n"},
	{"4-evidence-method.md", "# 4. Evidence and method: Synthetic assessment\n## 4.5 Limitations, gaps and open questions\n"},
}

func readReport(dir *os.File) (reportSnapshot, error) {
	// Use a fresh directory stream for each check of the pinned directory.
	stream, err := openDir(dir, ".", false)
	if err != nil {
		return reportSnapshot{}, err
	}
	defer stream.Close()
	names, err := stream.Readdirnames(len(reportParts) + 2)
	if err != nil {
		return reportSnapshot{}, err
	}
	// The supervisor generates and verifies the manifest separately.
	names = slices.DeleteFunc(names, func(s string) bool { return s == manifest })
	if len(names) != len(reportParts) {
		return reportSnapshot{}, errors.New("unexpected report file inventory")
	}
	var binding strings.Builder
	body := make(map[string]string)
	for _, part := range reportParts {
		data, err := localfile.Read(dir, part.name, 64<<10)
		if err != nil {
			return reportSnapshot{}, err
		}
		text, ok := strings.CutPrefix(string(data), part.header)
		if !ok || !utf8.Valid(data) || strings.TrimSpace(text) == "" ||
			strings.Contains(text, "04_case") || strings.Contains(text, "Source:") {
			return reportSnapshot{}, fmt.Errorf("invalid report part %s", part.name)
		}
		body[part.name] = strings.TrimSuffix(text, "\n")
		fmt.Fprintf(&binding, "%s %s\n", part.name, digest(data))
	}

	verdict := body["index.md"]
	if len(verdict) > 256 || strings.IndexFunc(verdict, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return reportSnapshot{}, errors.New("expected a single-line verdict of at most 256 bytes")
	}
	var gaps []gap
	if err := json.Unmarshal([]byte(body["4-evidence-method.md"]), &gaps, json.RejectUnknownMembers(true)); err != nil || gaps == nil {
		return reportSnapshot{}, errors.New("expected a gap list in section 4.5")
	}
	if !validSummary(body["1-summary.md"], gaps) {
		return reportSnapshot{}, errors.New("missing or inconsistent answer or limitations")
	}
	return reportSnapshot{Digest: digest([]byte(binding.String())), Verdict: verdict, Gaps: gaps}, nil
}

func validSummary(summary string, gaps []gap) bool {
	answer, rest, ok := strings.Cut(summary, "\nReason: ")
	if !ok || (answer != "Yes" && answer != "No" && answer != "Not determinable from the available evidence") {
		return false
	}
	reason, limits, ok := strings.Cut(rest, "\n")
	if !ok || strings.TrimSpace(reason) == "" {
		return false
	}
	// Every gap in the fixture affects this one answer. Require the exact
	// impact in 1.3 and a matching summary in 1.4, in section 4.5 order.
	var want strings.Builder
	for _, g := range gaps {
		fmt.Fprintf(&want, "- %s: %s\n", g.ID, g.Confidence)
	}
	want.WriteString("## 1.4 Key limitations")
	if len(gaps) == 0 {
		want.WriteString("\nNone.")
	}
	for _, g := range gaps {
		fmt.Fprintf(&want, "\n- %s: %s (%s)", g.ID, g.Work, g.Cause)
	}
	return limits == want.String()
}

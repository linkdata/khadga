package assessment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/sandbox"
)

const (
	sourcePath  = "observations"
	findingPath = "case/findings.md"
	probeCalls  = 3
	probeTurns  = 5 // Two reads, a write, an answer and one spare request after interruption.
	probePassed = "PROBE_PASSED"
)

func toolsFor(a sandbox.Activity, session int) agent.Tools {
	tools := agent.Tools{Output: destination(a), Calls: 1}
	switch a {
	case sandbox.Analysis:
		if session == 2 {
			tools.Bash, tools.Calls = bashCommand, 2
		}
	case sandbox.Probe:
		tools.Source, tools.Calls = sourcePath, probeCalls
	case sandbox.Fix:
		tools.Source, tools.Edit, tools.Calls = reportPath, true, editCalls
	}
	return tools
}

type page struct {
	Offset    int    `json:"offset"`
	Next      int    `json:"next_offset"`
	Truncated bool   `json:"truncated"`
	Text      string `json:"text"`
	encoded   string
}

// Split only between complete records. Check both JSON envelopes before the
// first model request since quoting can double the size of one range.
func pages(text string) ([2]page, error) {
	var pair [2]page
	if len(text) > maxObservationBytes || !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool {
		return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || unicode.IsControl(r) && r != '\n' && r != '\t'
	}) {
		return pair, errors.New("expected bounded plain UTF-8 records separated by LF")
	}
	lines := strings.SplitAfter(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 2 || len(lines) > limits.PreviewLines {
		return pair, errors.New("expected 2 to 200 export records")
	}
	var split, end int
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			return pair, errors.New("empty export record")
		}
		end += len(line)
		if max(end, len(text)-end) < max(split, len(text)-split) {
			split = end
		}
	}
	pair[0] = page{Next: split, Truncated: true, Text: text[:split]}
	pair[1] = page{Offset: split, Next: len(text), Text: text[split:]}
	for i, p := range pair {
		data, err := json.Marshal(p)
		if err != nil || len(data) > limits.PreviewBytes {
			return pair, errors.New("export preview too large")
		}
		pair[i].encoded = string(data)
	}
	return pair, nil
}

func readPage(text string, turn, offset int) (string, error) {
	pair, err := pages(text)
	if err != nil {
		return "", err
	}
	if turn < 1 || turn > len(pair) || pair[turn-1].Offset != offset {
		return "", errors.New("unexpected read or continuation offset")
	}
	return pair[turn-1].encoded, nil
}

// A fresh correction shares the original deadline. Only validated rows and
// their supporting records reach the independent reviewer.
func (s *run) coverExports(ctx context.Context, item time.Duration) error {
	skills := s.Inventory.imageInstructions()
	prompt := probePrompt + skills + guidancePrompt(s.Guidance) + "Inventory:\n" + s.Inventory.sourceList()
	finding, err := s.submit(ctx, item, sandbox.Probe, "coverage", prompt)
	if err != nil {
		return err
	}
	if s.Sessions[0].Outcome == "rejected" {
		finding, err = s.submit(ctx, item, sandbox.Probe, "coverage", prompt+"Retry: "+s.Phases[1].Failure+". Resubmit all sources.")
		if err != nil {
			return err
		}
		if s.Sessions[1].Outcome == "rejected" {
			return s.stop(errors.New(s.Phases[2].Failure))
		}
	}
	cited, err := s.Inventory.checkFinding(finding)
	if err != nil {
		return s.stop(err)
	}
	_, err = s.submit(ctx, item, sandbox.Review, "review", probeReview+skills+"Coverage:\n"+finding+"\nCited records:\n"+cited)
	return err
}

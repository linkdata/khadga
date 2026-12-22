package assessment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/settings"
	"github.com/linkdata/khadga/skills/findings-report"
)

func reportTrial(t *testing.T, replies ...string) (*triageTrial, func() (Metrics, error)) {
	t.Helper()
	x := newTriageTrial(t, replies...)
	x.dir = privateRoot(t)
	x.opts.FullReport, x.opts.Triage, x.opts.Brief = true, false, ""
	return x, func() (Metrics, error) {
		m, err := Run(t.Context(), x.dir, "", x.cfg, x.opts)
		x.opts.Resume = true
		return m, err
	}
}

func noReportMarker(t *testing.T, root string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(root, "project", marker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected report marker", err)
	}
}

func checkChatModel(t *testing.T, raw, id, effort string) {
	t.Helper()
	var req struct {
		Model  string `json:"model"`
		Effort string `json:"reasoning_effort"`
	}
	if json.Unmarshal([]byte(raw), &req) != nil || req.Model != id || req.Effort != effort || effort == "" && strings.Contains(raw, `"reasoning_effort":`) {
		t.Fatalf("expected model %q with effort %q", id, effort)
	}
}

func TestReportReviewer(t *testing.T) {
	for _, effort := range []string{"", "low"} {
		x, run := reportTrial(t, stubReport(true), "REVISE\nclarify", stubReport(true), "PASS")
		x.cfg.Model.ReviewerID, x.cfg.Model.ReviewerReasoningEffort = "reviewer", effort
		x.interrupt, x.skip = "request", 1
		if _, err := run(); !errors.Is(err, errCheckpoint) || len(x.requests()) != 1 {
			t.Fatalf("expected interruption before reviewer dispatch: %v", err)
		}
		x.cfg.Model.ReviewerID = "other"
		if _, err := run(); err == nil || len(x.requests()) != 1 {
			t.Fatal("resumed with changed reviewer")
		}
		x.cfg.Model.ReviewerID = "reviewer"
		x.interrupt = "approval"
		if _, err := run(); !errors.Is(err, errCheckpoint) || len(x.requests()) != 4 {
			t.Fatalf("expected interruption after approval: %v", err)
		}
		for i, raw := range x.requests() {
			if i%2 == 0 {
				checkChatModel(t, raw, "test", "max")
			} else {
				checkChatModel(t, raw, "reviewer", effort)
			}
		}
		if !strings.Contains(readProject(t, x.dir, "project/case/scope.txt"), "Writer and automated reviewer use different models in separate sessions.") {
			t.Fatal("missing reviewer disclosure")
		}
	}
}

func TestReportCorrectionLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replies []string
	}{
		{"rejected", []string{stubReport(true), "REVISE\nfirst issue", stubReport(true), "REVISE\nstill unsupported"}},
		{"bad source", []string{"incomplete", "PASS", strings.Replace(stubReport(true), "offset 3584", "offset 3585", 1), "PASS"}},
		{"bad review", []string{stubReport(true), "PASS with exceptions"}},
		{"clipped", []string{stubReport(true), "truncated"}},
		{"tool", []string{"@" + readByte(0)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, run := reportTrial(t, tc.replies...)
			for range 2 {
				m, err := run()
				if err == nil || m.Outcome != "INCOMPLETE" || m.Reviews != len(tc.replies)/2 || len(x.requests()) != len(tc.replies) {
					t.Fatalf("outcome %s, reviews %d requests %d: %v", m.Outcome, m.Reviews, len(x.requests()), err)
				}
				noReportMarker(t, x.dir)
			}
		})
	}
}

func TestReportCorrectionContext(t *testing.T) {
	first := strings.Replace(stubReport(true), "Service startup", "DraftOne", 1)
	second := strings.Replace(first, "DraftOne", "DraftTwo", 1)
	x, run := reportTrial(t, first, "REVISE\nunique feedback", second, "PASS")
	x.interrupt = "approval"
	if _, err := run(); !errors.Is(err, errCheckpoint) || x.interrupt != "" {
		t.Fatalf("expected interruption after approval: %v", err)
	}
	noReportMarker(t, x.dir)
	if len(x.requests()) != 4 {
		t.Fatal("wrong session count")
	}
	for i, raw := range x.requests() {
		checkChatModel(t, raw, "test", "max")
		var req struct {
			Messages []map[string]string `json:"messages"`
		}
		if err := json.Unmarshal([]byte(raw), &req); err != nil || len(req.Messages) != 1 || req.Messages[0]["role"] != "user" || strings.Contains(raw, `"tools":`) {
			t.Fatal("not a fresh, tool-free request")
		}
		p := req.Messages[0]["content"]
		if strings.Count(p, reportReviewAssignment) != i%2 {
			t.Fatalf("expected verdict instructions only for exercise reviewers, session %d", i+1)
		}
		for _, want := range []string{findings.Skill, findings.Template, reportObservations(), reportBrief(), "G1 (non-mandatory)"} {
			if !strings.Contains(p, want) {
				t.Fatalf("missing trusted material in session %d", i+1)
			}
		}
		if strings.Contains(p, "unique feedback") != (i == 2) || strings.Contains(p, first) != (i > 0) || strings.Contains(p, second) != (i == 3) {
			t.Fatalf("wrong revision history or verdict leak in session %d", i+1)
		}
	}
	chat := readProject(t, x.dir, "chat.jsonl")
	if strings.Contains(chat, x.opts.Token) || !strings.Contains(x.live.String(), "DraftTwo") {
		t.Fatal("missing monitor or credential leak")
	}
	// The current draft alone cannot substantiate the amendment.
	path := filepath.Join(x.dir, "project", "report", "draft-1.md")
	if err := os.WriteFile(path, []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	if m, err := run(); err == nil || m.Outcome != "INCOMPLETE" || len(x.requests()) != 4 {
		t.Fatal("changed amendment source accepted")
	}
	noReportMarker(t, x.dir)
}

func TestSandboxFullReport(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	t.Run("no blocked work", func(t *testing.T) {
		s := run{record: record{Report: &reportPlan{}}}
		root := privateRoot(t)
		m, err := s.execute(t.Context(), root, "", settings.Defaults(), Options{FullReport: true})
		if err != nil || m.Outcome != "COMPLETE" || !strings.Contains(readProject(t, root, "project/"+marker), "\tCOMPLETE\t") {
			t.Fatalf("no gap outcome %s: %v", m.Outcome, err)
		}
	})
	for _, cut := range []string{"request", "assistant", "saved report/draft-1.md", "approval", "release_decision", "outcome"} {
		t.Run(cut, func(t *testing.T) {
			x, run := reportTrial(t, strings.Replace(stubReport(true), "port 8080", "port 8081", 1), "REVISE\nwrong excerpt", stubReport(true), "PASS")
			x.interrupt = cut
			if _, err := run(); err == nil || x.interrupt != "" {
				t.Fatalf("missing interruption %s: %v", cut, err)
			}
			if cut != "outcome" {
				noReportMarker(t, x.dir)
			}
			for range 2 {
				m, err := run()
				if err != nil || m.Outcome != "COMPLETE_WITH_LIMITATIONS" || m.Reviews != 2 || m.ReviewedSHA256 == "" || len(x.requests()) != 4 {
					t.Fatalf("bad correction or repeated request: %s %d %d %v", m.Outcome, m.Reviews, len(x.requests()), err)
				}
				if !strings.Contains(readProject(t, x.dir, "metrics.json"), "COMPLETE_WITH_LIMITATIONS") {
					t.Fatal("missing published metrics")
				}
				if got := readProject(t, x.dir, "project/"+reportPath); got != stubReport(true) {
					t.Fatal("final report differs from reviewed bytes")
				}
			}
		})
	}
	for _, path := range []string{"case/observations.txt", "case/scope.txt", "case-brief.md", "case/review-1.md", "case/review-1.sha256", "evidence/mem.raw", "report/draft-1.md", manifestPath, reportPath} {
		t.Run("stale "+path, func(t *testing.T) {
			x, run := reportTrial(t, stubReport(true), "PASS")
			if _, err := run(); err != nil {
				t.Fatal(err)
			}
			done := readProject(t, x.dir, "project/"+marker)
			if err := os.Remove(filepath.Join(x.dir, "project", marker)); err != nil {
				t.Fatal(err)
			}
			if _, err := run(); err != nil || done != readProject(t, x.dir, "project/"+marker) {
				t.Fatal("missing marker recovery", err)
			}
			if err := os.WriteFile(filepath.Join(x.dir, "project", path), []byte("altered"), 0600); err != nil {
				t.Fatal(err)
			}
			if m, err := run(); err == nil || m.Outcome != "INCOMPLETE" || len(x.requests()) != 2 {
				t.Fatal("stale approval accepted")
			}
			noReportMarker(t, x.dir)
		})
	}
}

func TestFullReportOnlyGenerated(t *testing.T) {
	for _, opt := range []Options{{FullReport: true, Exports: []string{"external"}}, {FullReport: true, Gateway: true}, {FullReport: true, Chat: true}} {
		if _, err := Run(context.Background(), privateRoot(t), "", settings.Defaults(), opt); err == nil {
			t.Fatal("accepted invalid report flags")
		}
	}
	if _, err := Run(t.Context(), privateRoot(t), "guest", settings.Defaults(), Options{FullReport: true}); err == nil {
		t.Fatal("accepted external guest")
	}
}

func TestReportExpiredReservation(t *testing.T) {
	for _, cut := range []string{"request", "approval"} {
		x, run := reportTrial(t, stubReport(true), "PASS")
		x.interrupt = cut
		if _, err := run(); err == nil || x.interrupt != "" {
			t.Fatal("missing reservation boundary", err)
		}
		n := len(x.requests())
		var state record
		if err := json.Unmarshal([]byte(readProject(t, x.dir, "run.json")), &state); err != nil {
			t.Fatal(err)
		}
		if cut == "approval" {
			state.FinalDeadline = time.Unix(1, 0)
		} else {
			state.Sessions[0].Deadline = time.Unix(1, 0)
		}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(x.dir, "run.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := run(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		state = record{}
		if err := json.Unmarshal([]byte(readProject(t, x.dir, "run.json")), &state); err != nil || !state.Stopped || state.ReviewedSHA256 != "" || state.Outcome != "INCOMPLETE" {
			t.Fatal("lost expiry", err)
		}
		if _, err := run(); err == nil || len(x.requests()) != n {
			t.Fatal("retried expired request")
		}
		noReportMarker(t, x.dir)
	}
}

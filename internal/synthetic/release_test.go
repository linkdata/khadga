package synthetic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
)

const (
	markerPath = "04_case/REPORT_DONE"
	hashPath   = "05_report/cited-files.sha256"
	reviewPath = "04_case/review.md"
)

// The date crosses midnight in UTC. The verdict stays the same regardless
// of whether a limitation changes the release outcome.
var reportTime = time.Date(2026, 4, 5, 1, 0, 0, 0, time.FixedZone("test", 2*60*60))

func pluginGap() gap {
	return gap{
		ID: "plugin", Work: "inspect jobs", Cause: "plugin failed",
		Alternatives: "checked the log", Conclusions: "job activity",
		Confidence: "reduced", Uncertainty: "earlier jobs", Resolution: "retry plugin",
	}
}

func reportSession(t *testing.T, failedPlugin bool, disclosures ...gap) *session {
	t.Helper()
	root := scratch(t)
	if _, err := runItem(t.Context(), root, testModel(t, stub{})); err != nil {
		t.Fatal(err)
	}
	s, err := openSession(root, Options{Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	a := assessment{Results: map[string]checkResult{
		"coverage": {Status: accepted},
		"plugin":   {Status: accepted},
		"memory":   {Status: notApplicable, Reason: "no memory image"},
	}}
	if failedPlugin {
		a.Results["plugin"] = checkResult{Status: blocked, Reason: pluginGap().Cause}
	}
	if err := s.beginReport(a); err != nil {
		t.Fatal(err)
	}
	writeReport(t, filepath.Join(root, "project"), "Inconclusive", disclosures...)
	return s
}

func approve(t *testing.T, s *session) {
	t.Helper()
	err := s.reviewReport(t.Context(), func(context.Context) error {
		return localfile.Replace(s.base, "review.md", []byte("PASS\n"))
	})
	if err != nil {
		t.Fatal(err)
	}
	missing(t, filepath.Join(s.root.Name(), "project"), markerPath)
}

func verifyFixture(context.Context) error { return nil }

func assertIncomplete(t *testing.T, root string) {
	t.Helper()
	missing(t, filepath.Join(root, "project"), markerPath)
	r := saved(t, root).Release
	if r == nil || r.Outcome != incomplete || r.Reviewed != "" || r.Date != "" || r.Verdict != "" {
		t.Fatalf("expected revoked release, got %+v", r)
	}
}

func TestReportRelease(t *testing.T) {
	for _, tc := range []struct {
		name        string
		blocked     bool
		disclosures []gap
		outcome     string
	}{
		{"genuine N/A", false, nil, "COMPLETE"},
		{"disclosed plugin failure", true, []gap{pluginGap()}, "COMPLETE_WITH_LIMITATIONS"},
		{"omitted gap", true, nil, "INCOMPLETE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := reportSession(t, tc.blocked, tc.disclosures...)
			root := s.root.Name()
			project := filepath.Join(root, "project")
			if tc.outcome == "INCOMPLETE" {
				if err := s.reviewReport(t.Context(), verifyFixture); err == nil || !strings.Contains(err.Error(), "missing gap") {
					t.Fatalf("review without required gap: %v", err)
				}
				if err := s.finalizeReport(t.Context(), reportTime, verifyFixture); err == nil {
					t.Fatal("released despite omitted gap")
				}
				assertIncomplete(t, root)
				return
			}
			approve(t, s)
			// A pre-existing manifest cannot choose the citation or the digest.
			if err := os.WriteFile(filepath.Join(project, hashPath), []byte("forged\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(project, markerPath), []byte("forged\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := s.finalizeReport(t.Context(), reportTime, func(context.Context) error {
				missing(t, project, markerPath)
				if saved(t, root).Release.Outcome != incomplete {
					t.Fatal("recorded release before final verification")
				}
				contents(t, project, hashPath, digest([]byte(expected))+"  "+outputPath+"\n")
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			r := saved(t, root).Release
			if r.Outcome != tc.outcome || r.Verdict != "Inconclusive" || r.Date != "2026-04-04" || len(r.Reviewed) != 64 {
				t.Fatalf("bad release record %+v", r)
			}
			line := "2026-04-04\t" + tc.outcome + "\tInconclusive\n"
			contents(t, project, markerPath, line)
			s.close()
			// A crash can leave a committed decision with a missing marker.
			for _, damaged := range []string{"", "forged"} {
				path := filepath.Join(project, markerPath)
				var err error
				if damaged == "" {
					err = os.Remove(path)
				} else {
					err = os.WriteFile(path, []byte(damaged), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t)); err != nil {
					t.Fatal(err)
				}
				contents(t, project, markerPath, line)
			}
		})
	}
}

func TestDisclosedGapCannotOverrideMandatoryFailure(t *testing.T) {
	for _, failure := range []string{"hash", "manifest", "verifier", "coverage", "no review", "review changed", "paused", "stopped"} {
		t.Run(failure, func(t *testing.T) {
			s := reportSession(t, true, pluginGap())
			root := s.root.Name()
			project := filepath.Join(root, "project")
			replace := func(path, text string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(project, path), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if failure != "no review" {
				approve(t, s)
			}
			verify := verifyFixture
			switch failure {
			case "hash":
				changed := strings.ToUpper(expected)
				replace(outputPath, changed)
				replace(hashPath, digest([]byte(changed))+"  "+outputPath+"\n")
			case "manifest":
				verify = func(context.Context) error { replace(hashPath, "forged"); return nil }
			case "verifier":
				verify = func(context.Context) error { return errors.New("hash check failed") }
			case "coverage":
				s.Release.Checks.Results["coverage"] = checkResult{Status: blocked, Reason: pluginGap().Cause}
			case "no review":
				replace(reviewPath, "PASS\n")
			case "review changed":
				replace(reviewPath, "FAIL\n")
			case "paused", "stopped":
				if err := s.finish(strings.ToUpper(failure), "operator intervention", nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.finalizeReport(t.Context(), reportTime, verify); err == nil {
				t.Fatal("released despite mandatory failure")
			}
			assertIncomplete(t, root)
		})
	}
}

func TestFreshReviewRequired(t *testing.T) {
	for _, change := range []string{"during review", "after review", "during verification", "private checks", "gap", "reopen"} {
		t.Run(change, func(t *testing.T) {
			s := reportSession(t, true, pluginGap())
			root := s.root.Name()
			project := filepath.Join(root, "project")
			rewrite := func(verdict string) { writeReport(t, project, verdict, pluginGap()) }
			verify := verifyFixture
			if change == "during review" {
				if err := s.reviewReport(t.Context(), func(context.Context) error {
					rewrite("Changed")
					return localfile.Replace(s.base, "review.md", []byte("PASS\n"))
				}); err == nil {
					t.Fatal("accepted edits during review")
				}
			} else {
				approve(t, s)
				switch change {
				case "after review":
					rewrite("Changed")
				case "during verification":
					verify = func(context.Context) error { rewrite("Changed"); return nil }
				case "private checks":
					// Still a valid N/A, but the reviewed record has changed.
					s.Release.Checks.Results["memory"] = checkResult{notApplicable, "not collected"}
				case "gap":
					changed := pluginGap()
					changed.Resolution = "obtain another log"
					writeReport(t, project, "Inconclusive", changed)
				case "reopen":
					if err := s.finalizeReport(t.Context(), reportTime, verify); err != nil {
						t.Fatal(err)
					}
					if err := s.beginFix(); err != nil {
						t.Fatal(err)
					}
					assertIncomplete(t, root)
				}
			}
			if err := s.finalizeReport(t.Context(), reportTime, verify); err == nil {
				t.Fatal("released without fresh review")
			}
			assertIncomplete(t, root)
			if s.Release.Stage == release.FirstReview {
				if err := s.beginFix(); err != nil {
					t.Fatal(err)
				}
			}
			rewrite("Inconclusive")
			if err := s.finalizeReport(t.Context(), reportTime, verifyFixture); err == nil {
				t.Fatal("restoring old report bytes revived stale review")
			}
			approve(t, s)
			if err := s.finalizeReport(t.Context(), reportTime, verifyFixture); err != nil {
				t.Fatal(err)
			}
			contents(t, project, markerPath, "2026-04-04\tCOMPLETE_WITH_LIMITATIONS\tInconclusive\n")
		})
	}
}

func TestRestartRevokesChangedRelease(t *testing.T) {
	for _, path := range []string{"05_report/3-timeline-iocs.md", outputPath, hashPath, reviewPath, "checks"} {
		t.Run(path, func(t *testing.T) {
			s := reportSession(t, true, pluginGap())
			root := s.root.Name()
			project := filepath.Join(root, "project")
			approve(t, s)
			if err := s.finalizeReport(t.Context(), reportTime, verifyFixture); err != nil {
				t.Fatal(err)
			}
			var original []byte
			file := filepath.Join(project, path)
			if path == "checks" {
				// Changing only the private inventory still needs a new review.
				s.Release.Checks.MemoryPresent = true
				s.Release.Checks.Results["memory"] = checkResult{Status: accepted}
				if err := s.save(); err != nil {
					t.Fatal(err)
				}
			} else {
				var err error
				if original, err = os.ReadFile(file); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(string(original)+"!"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s.close()
			resume := func() error {
				_, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t))
				return err
			}
			if err := resume(); err == nil {
				t.Fatal("restart accepted stale release")
			}
			assertIncomplete(t, root)
			if path == outputPath {
				if after := saved(t, root); after.Status != stopped || after.Accepted != "" {
					t.Fatalf("changed export remained accepted: %+v", after)
				}
			} else if after := saved(t, root); after.Status != accepted {
				t.Fatalf("release invalidation damaged accepted item: %+v", after)
			}
			if original != nil {
				if err := os.WriteFile(file, original, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := resume(); (err != nil) != (path == outputPath) {
				t.Fatalf("unexpected second restart: %v", err)
			}
			assertIncomplete(t, root)
		})
	}
}

func TestReviewCannotWaiveChecks(t *testing.T) {
	for _, response := range []string{"", "FAIL\n", "PASS\ncoverage=N/A\n", "COMPLETE\n"} {
		s := reportSession(t, true, pluginGap())
		root := s.root.Name()
		// If a worker returns without writing, an earlier PASS cannot be reused.
		if err := localfile.Replace(s.base, "review.md", []byte("PASS\n")); err != nil {
			t.Fatal(err)
		}
		err := s.reviewReport(t.Context(), func(context.Context) error {
			if response == "" {
				return nil
			}
			return localfile.Replace(s.base, "review.md", []byte(response))
		})
		if err == nil {
			t.Fatalf("accepted review %q", response)
		}
		assertIncomplete(t, root)
	}
}

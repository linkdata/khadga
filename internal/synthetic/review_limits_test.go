package synthetic

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
)

func TestOneReviewCorrection(t *testing.T) {
	for _, tc := range []struct {
		name, order string
		passOn      int
	}{
		{"initial approval", "R", 1},
		{"corrected", "RFR", 2},
		{"second rejection", "RFR", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := reportSession(t, false)
			root := s.root.Name()
			project := filepath.Join(root, "project")
			var last context.Context
			var order string
			phase := func(ctx context.Context, kind string) {
				t.Helper()
				if ctx.Err() != nil || (last != nil && last.Err() == nil) {
					t.Fatal("expected a fresh session after the last one ended")
				}
				last = ctx
				order += kind
				r := saved(t, root).Release
				if r.Stage != map[string]string{"R": "first_review", "RF": "fix", "RFR": "final_review"}[order] || r.Outcome != incomplete {
					t.Fatalf("session not reserved before %s: %+v", order, r)
				}
				missing(t, project, markerPath)
			}
			review := func(ctx context.Context) error {
				phase(ctx, "R")
				prior, err := localfile.Read(s.base, "review.md", 64)
				if err != nil || len(prior) != 0 {
					t.Fatal("previous review leaked into new session")
				}
				result := "FAIL\n"
				if strings.Count(order, "R") == tc.passOn {
					result = "PASS\n"
				}
				return localfile.Replace(s.base, "review.md", []byte(result))
			}
			fix := func(ctx context.Context) error {
				phase(ctx, "F")
				writeReport(t, project, "Corrected")
				return nil
			}
			err := s.reviewCycle(t.Context(), review, fix)
			if order != tc.order {
				t.Fatalf("ran %q, want %q", order, tc.order)
			}
			if tc.passOn != 0 {
				if err != nil {
					t.Fatal(err)
				}
				// Restart after approval. Replaying the supervisor steps may
				// neither spend another session nor revoke the recorded release.
				s.close()
				resumed, err := openSession(root, Options{Resume: true})
				if err != nil {
					t.Fatal(err)
				}
				defer resumed.close()
				unexpected := func(context.Context) error {
					t.Fatal("repeated a completed phase")
					return nil
				}
				if err := resumed.reviewCycle(t.Context(), unexpected, unexpected); err != nil {
					t.Fatal(err)
				}
				if err := resumed.finalizeReport(t.Context(), reportTime, verifyFixture); err != nil {
					t.Fatal(err)
				}
				if err := resumed.finalizeReport(t.Context(), reportTime.Add(24*time.Hour), unexpected); err != nil {
					t.Fatal(err)
				}
				verdict := "Inconclusive"
				if tc.passOn == 2 {
					verdict = "Corrected"
				}
				contents(t, project, markerPath, "2026-04-04\tCOMPLETE\t"+verdict+"\n")
				return
			}
			if !errors.Is(err, errReviewFailed) {
				t.Fatalf("second review: %v", err)
			}
			assertIncomplete(t, root)
			s.close()
			// A new supervisor and an item retry cannot replenish the cycle.
			restarted, err := openSession(root, Options{Resume: true})
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.close()
			if err := restarted.reviewCycle(t.Context(), review, fix); !errors.Is(err, release.ErrReviewLimit) {
				t.Fatalf("review after restart: %v", err)
			}
			if err := restarted.beginReport(restarted.Release.Checks); !errors.Is(err, release.ErrReviewLimit) {
				t.Fatalf("reopened writer after final rejection: %v", err)
			}
			if err := restarted.finalizeReport(t.Context(), reportTime, verifyFixture); err == nil || order != "RFR" {
				t.Fatalf("released or repeated after failed final review: %q, %v", order, err)
			}
			assertIncomplete(t, root)
		})
	}
}

func TestCaseDeadlineCoversRelease(t *testing.T) {
	for _, expire := range []string{"review", "fix", "final review", "verification"} {
		t.Run(expire, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				s := reportSession(t, false)
				root := s.root.Name()
				// The export was accepted before its item deadline. The
				// independent report sessions share the remaining case time.
				time.Sleep(47 * time.Hour)
				var last string
				run := func(ctx context.Context, phase string) error {
					if last == expire {
						t.Fatal("started another phase after expiry")
					}
					last = phase
					if until, ok := ctx.Deadline(); !ok || !until.Equal(start.Add(48*time.Hour)) {
						t.Fatalf("unexpected %s deadline %v", phase, until)
					}
					if phase == expire {
						<-ctx.Done()
						return nil // even a success result at expiry cannot pass
					}
					time.Sleep(5 * time.Minute)
					return nil
				}
				review := func(ctx context.Context) error {
					name, result := "review", "FAIL\n"
					if s.Release.Stage == release.FinalReview {
						name, result = "final review", "PASS\n"
					}
					if err := run(ctx, name); err != nil {
						return err
					}
					return localfile.Replace(s.base, "review.md", []byte(result))
				}
				err := s.reviewCycle(t.Context(), review, func(ctx context.Context) error { return run(ctx, "fix") })
				if err == nil {
					err = s.finalizeReport(t.Context(), reportTime, func(ctx context.Context) error { return run(ctx, "verification") })
				}
				r := saved(t, root)
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 48*time.Hour || last != expire ||
					r.Status != paused || r.Reason != "case deadline expired" || r.Accepted != digest([]byte(expected)) || !r.valid(s.Case, s.cfg) {
					t.Fatalf("expired in %s after %v: %+v, %v", last, time.Since(start), r, err)
				}
				assertIncomplete(t, root)
			})
		})
	}
}

func TestReviewInterruptedAfterAcceptance(t *testing.T) {
	s := reportSession(t, false)
	checkPlan(t, s, []caseCheck{{ID: "S.2", DependsOn: itemID, Attempt: verifyFixture}}, running, 0)
	root := s.root.Name()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := s.reviewReport(ctx, func(context.Context) error {
		cancel()
		return nil
	})
	pausedRecord := saved(t, root)
	if !errors.Is(err, context.Canceled) || pausedRecord.Status != paused || pausedRecord.Reason != "interrupted" ||
		pausedRecord.Accepted != digest([]byte(expected)) || pausedRecord.Release.Stage != release.FirstReview {
		t.Fatalf("interrupted review: %+v, %v", pausedRecord, err)
	}
	if err := s.beginFix(); !errors.Is(err, release.ErrReviewLimit) || s.Release.Stage != release.FirstReview {
		t.Fatal("paused run started a fix")
	}
	assertIncomplete(t, root)
	s.close()
	if _, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t)); err != nil {
		t.Fatal(err)
	}
	resumed, err := openSession(root, Options{Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close()
	if resumed.Run.Status != running || resumed.Status != accepted || resumed.Attempts != 1 || resumed.Accepted != pausedRecord.Accepted {
		t.Fatalf("restart lost verified item: %+v", resumed.record)
	}
	if err := resumed.reviewReport(t.Context(), verifyFixture); !errors.Is(err, release.ErrReviewLimit) {
		t.Fatal("started second review without a fix")
	}
	fixes := 0
	err = resumed.reviewCycle(t.Context(), func(context.Context) error {
		return localfile.Replace(resumed.base, "review.md", []byte("PASS\n"))
	}, func(context.Context) error { fixes++; return nil })
	if err != nil || fixes != 1 || resumed.Release.Stage != release.FinalReview {
		t.Fatalf("resumed correction: %d fixes, %+v, %v", fixes, resumed.Release, err)
	}
}

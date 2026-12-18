package synthetic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/linkdata/khadga/internal/agent"
	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/responses"
)

func checkPlan(t *testing.T, s *session, plan []caseCheck, status string, count int) {
	t.Helper()
	root := s.root.Name()
	if err := localfile.Replace(s.base, release.Marker, []byte("stale\n")); err != nil {
		t.Fatal(err)
	}
	err := s.runChecks(t.Context(), plan, false)
	r := saved(t, root)
	got := r.Run
	if !r.validRun() || (err != nil) != (status != running) || got.Status != status || got.Count != count ||
		got.Status != s.Run.Status || got.Reason != s.Run.Reason || got.failureStreak != s.Run.failureStreak ||
		(status == running && len(got.Checks) != len(plan)) {
		t.Fatalf("want %s with count %d, saved %+v, in memory %+v, err %v", status, count, got, s.Run, err)
	}
	if r.releaseOutcome() != incomplete {
		t.Fatalf("unexpected release after case checks: %+v", r.Release)
	}
	missing(t, filepath.Join(root, "project"), markerPath)
}

func TestCaseFailureStreakRecovery(t *testing.T) {
	s := reportSession(t, false)
	var attempts []string
	check := func(id string, cause error) caseCheck {
		return caseCheck{ID: id, Attempt: func(context.Context) error {
			attempts = append(attempts, id)
			return cause
		}}
	}
	plan := []caseCheck{
		check("S.2", responses.ErrFirstOutput),
		check("S.3", responses.ErrInactivity),
		{ID: "S.4", NA: "no memory image"},
		{ID: "S.5", DependsOn: "S.3", Attempt: unexpectedCheck(t)},
		check("S.6", responses.ErrInactivity),
		check("S.7", nil),
	}
	checkPlan(t, s, plan[:2], running, 2)
	root := s.root.Name()
	s.close()
	resumed, err := openSession(root, Options{Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close()
	// Replaying the prefix, N/A and skipped checks must not change the streak.
	checkPlan(t, resumed, plan[:2], running, 2)
	checkPlan(t, resumed, plan[:4], running, 2)
	if resumed.Run.Checks[2].Result != notApplicable || resumed.Run.Checks[3].Result != skipped ||
		resumed.Run.LastCounted != "S.3" || resumed.Run.Cause != "inference_timeout" {
		t.Fatalf("lost streak: %+v", resumed.Run)
	}
	checkPlan(t, resumed, plan, paused, 3)
	if resumed.Run.LastCounted != "S.6" || resumed.Run.Cause != "inference_timeout" ||
		!slices.Equal(attempts, []string{"S.2", "S.2", "S.3", "S.3", "S.6", "S.6"}) {
		t.Fatalf("unexpected attempts %v, state %+v", attempts, resumed.Run)
	}
	checkPlan(t, resumed, plan, paused, 3)
	if err := resumed.runChecks(t.Context(), plan, true); err != nil || len(attempts) != 7 || attempts[6] != "S.7" {
		t.Fatalf("resolution did not resume at the next item: %v, %v", attempts, err)
	}
	checkPlan(t, resumed, plan, running, 0)
}

func TestCaseModelTimeoutVsUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		want     error
		requests int32
		count    int
	}{
		{"no first output", responses.ErrFirstOutput, 6, 3},
		{"connection refused", responses.ErrUnavailable, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := reportSession(t, false)
				var requests atomic.Int32
				var model *responses.Client
				if tc.want == responses.ErrUnavailable {
					model = responses.New("http://stub.invalid", modelID, &http.Transport{
						DialContext: func(context.Context, string, string) (net.Conn, error) {
							requests.Add(1)
							return nil, syscall.ECONNREFUSED
						},
					})
				} else {
					model = testModel(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
						requests.Add(1)
						time.Sleep(limits.FirstOutput + time.Second)
					}))
				}
				turn := func(ctx context.Context) error {
					_, err := model.Turn(ctx, nil, nil)
					if !errors.Is(err, tc.want) {
						t.Fatalf("got %v, want %v", err, tc.want)
					}
					return err
				}
				checkPlan(t, s, []caseCheck{
					{ID: "S.2", Attempt: turn},
					{ID: "S.3", Attempt: turn},
					{ID: "S.4", Attempt: turn},
					{ID: "S.5", Attempt: unexpectedCheck(t)},
				}, paused, tc.count)
				if got := requests.Load(); got != tc.requests {
					t.Fatalf("got %d model requests, want %d", got, tc.requests)
				}
			})
		})
	}
}

func TestCaseFinalAttemptDeterminesCause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		retry error
		count int
	}{
		{"successful retry", nil, 0},
		{"different final cause", errors.New("malformed call"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := reportSession(t, false)
			stuck := func(context.Context) error { return agent.ErrNoProgress }
			attempts := 0
			plan := []caseCheck{
				{ID: "S.2", Attempt: stuck},
				{ID: "S.3", Attempt: stuck},
				{ID: "S.4", Attempt: func(context.Context) error {
					attempts++
					if attempts == 1 {
						return agent.ErrNoProgress
					}
					return tc.retry
				}},
			}
			checkPlan(t, s, plan[:2], running, 2)
			checkPlan(t, s, plan, running, tc.count)
			if attempts != 2 || (tc.count == 1 && (s.Run.Cause != "invalid" || s.Run.LastCounted != "S.4")) {
				t.Fatalf("attempts %d, state %+v", attempts, s.Run)
			}
		})
	}
}

func TestCaseMissingPrerequisite(t *testing.T) {
	s := reportSession(t, false)
	crash := func(context.Context) error { return errWorkerCrash }
	plan := []caseCheck{
		{ID: "S.2", Attempt: crash},
		{ID: "S.3", Attempt: crash},
		{ID: "S.4", Attempt: func(context.Context) error { return fmt.Errorf("missing symbols: %w", errGap) }},
	}
	for i := range 20 {
		plan = append(plan, caseCheck{ID: fmt.Sprintf("S.%d", i+5), DependsOn: "S.4", Attempt: unexpectedCheck(t)})
	}
	// The attempted evidence gap breaks the streak. Many dependent skips
	// cannot stop the next independent item or contribute to its count.
	checkPlan(t, s, plan[:2], running, 2)
	checkPlan(t, s, plan, running, 0)
	plan = append(plan, caseCheck{ID: "S.25", Attempt: crash})
	checkPlan(t, s, plan, running, 1)
	if s.Run.LastCounted != "S.25" {
		t.Fatalf("independent item missing: %+v", s.Run)
	}
}

func TestCaseImmediateFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cause  error
		status string
	}{
		{"model unreachable", responses.ErrUnavailable, paused},
		{"connection timeout", responses.ErrConnectionTimeout, paused},
		{"failed integrity", errIntegrity, stopped},
		{"isolation", errIsolation, stopped},
		{"stop precedes pause", errors.Join(errIntegrity, responses.ErrUnavailable), stopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := reportSession(t, false)
			attempts := 0
			plan := []caseCheck{
				{ID: "S.2", Attempt: func(context.Context) error { attempts++; return tc.cause }},
				{ID: "S.3", Attempt: unexpectedCheck(t)},
			}
			checkPlan(t, s, plan, tc.status, 0)
			if attempts != 1 {
				t.Fatalf("got %d attempts, expected immediate %s", attempts, tc.status)
			}
		})
	}
}

func unexpectedCheck(t *testing.T) func(context.Context) error {
	return func(context.Context) error {
		t.Fatal("scheduled a check that should not run")
		return nil
	}
}

func TestCaseRevokeRelease(t *testing.T) {
	for _, change := range []string{"integrity", "unavailable", "export changed", "plan changed"} {
		t.Run(change, func(t *testing.T) {
			s := reportSession(t, false)
			root := s.root.Name()
			project := filepath.Join(root, "project")
			plan := []caseCheck{{ID: "S.2", DependsOn: itemID, Attempt: verifyFixture}}
			checkPlan(t, s, plan, running, 0)
			approve(t, s)
			if err := s.finalizeReport(t.Context(), reportTime, verifyFixture); err != nil || s.releaseOutcome() != released {
				t.Fatalf("initial release: %v, %+v", err, s.Release)
			}
			contents(t, project, markerPath, "2026-04-04\tCOMPLETE\tInconclusive\n")
			want := stopped
			if change == "plan changed" {
				plan[0].DependsOn = ""
			}
			if change == "unavailable" {
				want = paused
			}
			plan = append(plan, caseCheck{ID: "S.3", Attempt: func(context.Context) error {
				missing(t, project, markerPath)
				if saved(t, root).releaseOutcome() != incomplete {
					t.Fatal("prior release survived the start of new work")
				}
				switch change {
				case "export changed":
					if err := os.WriteFile(filepath.Join(project, outputPath), []byte("damaged"), 0600); err != nil {
						t.Fatal(err)
					}
					return nil
				case "unavailable":
					return responses.ErrUnavailable
				case "plan changed":
					t.Fatal("ran a changed plan")
				}
				return errIntegrity
			}}, caseCheck{ID: "S.4", Attempt: unexpectedCheck(t)})
			if err := s.runChecks(t.Context(), plan, false); err == nil || s.Run.Status != want || s.Run.Count != 0 {
				t.Fatalf("expected %s, got %+v, %v", want, s.Run, err)
			}
			if err := s.beginFix(); err == nil {
				t.Fatal("allowed a fix after a stop or pause")
			}
			assertIncomplete(t, root)
			s.close()
			r, err := openSession(root, Options{Resume: true})
			if err != nil {
				t.Fatal(err)
			}
			defer r.close()
			checkPlan(t, r, plan, want, 0)
			if err := r.finalizeReport(t.Context(), reportTime, verifyFixture); err == nil {
				t.Fatal("release revived on restart")
			}
			assertIncomplete(t, root)
		})
	}
}

func TestCasePauseOnRetry(t *testing.T) {
	s := reportSession(t, false)
	requests := 0
	plan := []caseCheck{
		{ID: "S.2", Attempt: func(context.Context) error {
			requests++
			if requests == 1 {
				return responses.ErrFirstOutput
			}
			return responses.ErrUnavailable
		}},
		{ID: "S.3", Attempt: func(context.Context) error { return agent.ErrNoProgress }},
	}
	checkPlan(t, s, plan, paused, 0)
	if err := s.runChecks(t.Context(), plan, true); err != nil {
		t.Fatal(err)
	}
	r := saved(t, s.root.Name())
	if !r.valid(s.Case, s.cfg) || requests != 2 || r.Run.Count != 1 || r.Run.LastCounted != "S.3" {
		t.Fatalf("replayed or counted an unavailable model: %d attempts, %+v", requests, r)
	}
}

func TestCaseBlockedExport(t *testing.T) {
	root := scratch(t)
	if _, err := execute(t.Context(), root, Options{Omit: true}, testModel(t, stub{omit: true})); err != nil {
		t.Fatal(err)
	}
	s, err := openSession(root, Options{Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if s.Status != blocked || s.Run.LastCounted != itemID || s.Run.Cause != "missing_export" {
		t.Fatalf("unaccounted export failure: %+v", s.record)
	}
	plan := []caseCheck{
		{ID: "S.2", DependsOn: itemID, Attempt: unexpectedCheck(t)},
		{ID: "S.3", Attempt: verifyFixture},
	}
	checkPlan(t, s, plan[:1], running, 1)
	checkPlan(t, s, plan, running, 0)
	s.Run.Count++
	if s.valid(s.Case, s.cfg) {
		t.Fatal("accepted a corrupted consecutive failure count")
	}
}

func TestCaseResolveLastItem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := reportSession(t, false)
		start := time.Now()
		expire := func(ctx context.Context) error {
			<-ctx.Done()
			return nil // too late, even though the check claims success
		}
		plan := []caseCheck{
			{ID: "S.2", Attempt: expire},
			{ID: "S.3", Attempt: expire},
			{ID: "S.4", Attempt: expire},
		}
		checkPlan(t, s, plan, paused, 3)
		if time.Since(start) != 3*limits.Item || s.Run.Cause != "item_deadline" {
			t.Fatalf("unexpected item budget or cause: %v, %+v", time.Since(start), s.Run)
		}
		if err := s.runChecks(t.Context(), plan, true); err != nil {
			t.Fatal(err)
		}
		checkPlan(t, s, plan, running, 0)
		if time.Since(start) != 3*limits.Item || s.reportEligible() {
			t.Fatal("resolution replayed work or waived failed checks")
		}
	})
}

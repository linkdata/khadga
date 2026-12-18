package synthetic

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestDeadlineDuringRetry(t *testing.T) {
	const hour = time.Hour
	for _, tc := range []struct {
		name                string
		opt                 Options
		item, remainingCase time.Duration
		status, reason      string
	}{
		{"ordinary", Options{}, 4 * hour, 48 * hour, blocked, "item deadline expired"},
		{"heavy", Options{heavy: true}, 12 * hour, 48 * hour, blocked, "item deadline expired"},
		{"unlimited case", Options{NoCaseDeadline: true}, 4 * hour, 0, blocked, "item deadline expired"},
		{"case first", Options{}, 4 * hour, 70 * time.Minute, paused, "case deadline expired"},
		{"simultaneous", Options{}, 4 * hour, 4 * hour, paused, "case deadline expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				root := scratch(t)
				s, err := openSession(root, tc.opt)
				if err != nil {
					t.Fatal(err)
				}
				defer s.close()
				if s.Deadline.Sub(start) != tc.item || (tc.opt.NoCaseDeadline && !s.CaseDeadline.IsZero()) ||
					(!tc.opt.NoCaseDeadline && s.CaseDeadline.Sub(start) != 48*hour) {
					t.Fatalf("unexpected clocks: %+v", s.record)
				}
				want := tc.item
				if tc.remainingCase != 0 {
					// Model an item scheduled late in an existing assessment.
					s.CaseDeadline = start.Add(tc.remainingCase)
					want = min(want, tc.remainingCase)
				}
				var requests atomic.Int32
				model := testModel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					if requests.Add(1) == 1 {
						time.Sleep(55 * time.Minute)
						complete(w, answer) // missing export triggers the only retry
						return
					}
					// Meaningful output keeps the request alive until the outer
					// deadline interrupts the retry, even for the heavy item.
					for {
						if _, err := io.WriteString(w, "data: {\"type\":\"response.reasoning_text.delta\",\"output_index\":0,\"delta\":\"x\"}\n\n"); err != nil {
							return
						}
						if err := http.NewResponseController(w).Flush(); err != nil {
							return
						}
						select {
						case <-r.Context().Done():
							return
						case <-time.After(9 * time.Minute):
						}
					}
				}))
				got, err := s.execute(t.Context(), localWorkers{s, model, writeExport})
				after := saved(t, root)
				if errors.Is(err, context.DeadlineExceeded) != (tc.status == paused) || (err != nil && tc.status == blocked) ||
					time.Since(start) != want || got.Attempts != 2 || requests.Load() != 2 || after.Status != tc.status || after.Reason != tc.reason ||
					!after.Deadline.Equal(start.Add(tc.item)) || !after.CaseDeadline.Equal(s.CaseDeadline) || !after.validLimits(s.cfg) {
					t.Fatalf("after %v: %+v, %v", time.Since(start), after, err)
				}
				missing(t, filepath.Join(root, "project"), outputPath)
				missing(t, filepath.Join(root, "project"), markerPath)
			})
		})
	}
}

func TestStreamClockStopsForTool(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := scratch(t)
		s, err := openSession(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		const elapsed = 70 * time.Minute
		tool := func(base *os.File, content string) (string, error) {
			// Longer than both request timers, shorter than the item budget.
			time.Sleep(elapsed)
			return writeExport(base, content)
		}
		start := time.Now()
		got, err := s.execute(t.Context(), localWorkers{s, testModel(t, stub{}), tool})
		if err != nil || time.Since(start) != elapsed || s.Status != accepted || len(got.Calls) != 1 || got.Calls[0].ElapsedNS != elapsed.Nanoseconds() {
			t.Fatalf("tool duration: %+v, %v", s.record, err)
		}
	})
}

// Simulate slow verification after the direct write has returned. An
// item deadline cannot make this write safe to repeat or accept.
type slowCheck struct {
	localWorkers
}

func (w slowCheck) inspect(ctx context.Context) (string, error) {
	if len(w.Calls) != 0 {
		<-ctx.Done()
		return "", ctx.Err()
	}
	return w.localWorkers.inspect(ctx)
}

func TestDeadlineDuringCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := scratch(t)
		s, err := openSession(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		w := slowCheck{localWorkers{s, testModel(t, stub{}), writeExport}}
		_, err = s.execute(t.Context(), w)
		r := saved(t, root)
		if !errors.Is(err, context.DeadlineExceeded) || !time.Now().Equal(r.Deadline) || r.Status != paused ||
			r.Reason != "unverified write: item deadline expired" || r.Accepted != "" || r.Attempts != 1 || len(r.Calls) != 1 {
			t.Fatalf("check result %+v, %v", r, err)
		}
		contents(t, filepath.Join(root, "project"), outputPath, expected)
	})
}

func TestClockRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := scratch(t)
		s, err := openSession(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		s.Attempts, s.Status = 1, running
		s.CaseDeadline = time.Now().Add(time.Minute)
		deadline := s.Deadline
		if err := s.save(); err != nil {
			t.Fatal(err)
		}
		s.close()
		time.Sleep(time.Minute)
		if _, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expired case not paused: %v", err)
		}
		r := saved(t, root)
		if r.Status != paused || r.Attempts != 1 || r.Reason != "case deadline expired" {
			t.Fatalf("unexpected pause: %+v", r)
		}
		// Only the explicit operator option may disable the case deadline.
		if _, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t)); err == nil {
			t.Fatal("expired case resumed")
		}
		if _, err := execute(t.Context(), root, Options{Resume: true, NoCaseDeadline: true}, testModel(t, stub{})); err != nil {
			t.Fatal(err)
		}
		r = saved(t, root)
		if r.Status != accepted || r.Attempts != 2 || !r.CaseDeadline.IsZero() || !r.Deadline.Equal(deadline) || !r.validLimits(s.cfg) {
			t.Fatalf("unexpected resumed clocks: %+v", r)
		}
	})
}

func TestOldRunKeepsItemDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := scratch(t)
		s, err := openSession(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		s.Version, s.Status, s.Attempts = 1, running, 1
		s.Run = caseState{}
		s.CaseDeadline, s.Limits = time.Time{}, nil
		if err := s.save(); err != nil {
			t.Fatal(err)
		}
		deadline := s.Deadline
		s.close()
		time.Sleep(49 * time.Hour)
		if _, err := execute(t.Context(), root, Options{Resume: true}, noRequests(t)); err != nil {
			t.Fatal(err)
		}
		r := saved(t, root)
		if r.Version != 3 || r.Status != blocked || !r.Deadline.Equal(deadline) || !r.CaseDeadline.IsZero() || r.Reason != "item deadline expired" {
			t.Fatalf("unexpected migration: %+v", r)
		}
		r.Limits["item_seconds"] = 12 * 60 * 60
		if r.validLimits(s.cfg) {
			t.Fatal("upgraded ordinary item from a modified limits snapshot")
		}
	})
}

package synthetic

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/linkdata/khadga/internal/localfile"
)

func TestDiskFullDuringExport(t *testing.T) {
	const prefix = "Synthetic"
	shortWrite := func(base *os.File, content string) (string, error) {
		if _, err := writeExport(base, content[:len(prefix)]); err != nil {
			return "", err
		}
		return "", &os.PathError{Op: "write", Path: outputPath, Err: syscall.ENOSPC}
	}
	for _, tc := range []struct {
		name     string
		failSave bool
	}{
		{"pause saved", false},
		{"pause not saved", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := scratch(t)
			project := filepath.Join(root, "project")
			s, err := openSession(root, Options{})
			if err != nil {
				t.Fatal(err)
			}
			pauseErr := &os.PathError{Op: "write", Path: "run.json", Err: syscall.ENOSPC}
			if tc.failSave {
				// The intent commits normally. Once the export fills the
				// disk, neither the tool outcome nor the pause can commit.
				s.saveRecord = func(dir *os.File, name string, data []byte) error {
					if s.Run.Status == paused {
						return pauseErr
					}
					if len(s.Calls) != 0 && s.Calls[0].Outcome != "pending" {
						return syscall.ENOSPC
					}
					return localfile.Replace(dir, name, data)
				}
			}
			_, err = s.execute(t.Context(), localWorkers{s, testModel(t, stub{}), shortWrite})
			s.close()
			check := func(r record, status, outcome string) {
				t.Helper()
				if r.Status != status || r.Run.Status != status || r.Run.Count != 0 ||
					r.Attempts != 1 || len(r.Calls) != 1 || r.Calls[0].Outcome != outcome ||
					r.Calls[0].Digest != digest([]byte(expected)) || r.Accepted != "" || r.releaseOutcome() != incomplete {
					t.Fatalf("want %s with one %s write and no release, got %+v", status, outcome, r)
				}
			}
			if !errors.Is(err, syscall.ENOSPC) || s.Run.Reason != "disk full" {
				t.Fatalf("expected immediate disk-full pause: %+v, %v", s.record, err)
			}
			check(s.record, paused, "failed")
			before := saved(t, root)
			if tc.failSave {
				if !errors.Is(err, pauseErr) || !strings.Contains(err.Error(), "save pause") {
					t.Fatalf("missing pause save attempt or diagnostic: %v", err)
				}
				check(before, running, "pending")
			} else {
				check(before, paused, "failed")
				if before.Run.Reason != "disk full" {
					t.Fatalf("lost pause reason: %+v", before.Run)
				}
			}
			contents(t, project, outputPath, prefix)
			missing(t, project, markerPath)

			forged := []byte("2026-04-04\tCOMPLETE\tInconclusive\n")
			if err := os.WriteFile(filepath.Join(project, markerPath), forged, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = execute(t.Context(), root, Options{Resume: true}, noRequests(t))
			after := saved(t, root)
			check(after, paused, before.Calls[0].Outcome)
			if err == nil || after.Calls[0] != before.Calls[0] ||
				(tc.failSave && after.Run.Reason != "interrupted or unverified write") {
				t.Fatalf("restart did not reconcile the partial export: %+v, %v", after, err)
			}
			contents(t, project, outputPath, prefix)
			missing(t, project, markerPath)
		})
	}
}

func TestDiskFullReservingAttempt(t *testing.T) {
	for _, id := range []string{itemID, "S.2"} {
		t.Run(id, func(t *testing.T) {
			var s *session
			if id == itemID {
				var err error
				s, err = openSession(scratch(t), Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer s.close()
			} else {
				s = reportSession(t, false)
			}
			s.saveRecord = func(dir *os.File, name string, data []byte) error {
				if s.Run.Status == running && (id == itemID || len(s.Run.Checks) > 0) {
					return syscall.ENOSPC
				}
				return localfile.Replace(dir, name, data)
			}
			var err error
			if id == itemID {
				_, err = s.execute(t.Context(), localWorkers{s, noRequests(t), writeExport})
			} else {
				err = s.runChecks(t.Context(), []caseCheck{{ID: id, Attempt: unexpectedCheck(t)}}, false)
			}
			r := saved(t, s.root.Name())
			if !errors.Is(err, syscall.ENOSPC) || !r.valid(s.Case, s.cfg) || r.Run.Status != paused || r.Run.Count != 0 ||
				len(r.Run.Checks) != 0 || (id == itemID && r.Attempts != 0) {
				t.Fatalf("spent an attempt without launching a worker: %+v, %v", r, err)
			}
		})
	}
}

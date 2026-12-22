package assessment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/release"
	"github.com/linkdata/khadga/internal/sandbox"
)

// Only supervisor-selected paths occur here. Each review covers both the
// exact draft and all earlier versions, which are amendment history only.
func (r record) reportBinding(n int) string {
	var b strings.Builder
	b.WriteString(r.Inventory.manifest())
	add := func(path, text string) { fmt.Fprintf(&b, "%s  %s\n", hash(text), path) }
	add("case-brief.md", reportBrief())
	add("case/hashes.sha256", r.Inventory.manifest())
	add("case/observations.txt", reportObservations())
	add("case/scope.txt", r.Report.scope())
	for _, c := range r.Sessions[:n] {
		add(c.Path, c.Content)
	}
	return b.String()
}

func (r record) fullManifest() string {
	n := len(r.Sessions)
	return r.reportBinding(n) + r.Sessions[n-2].Digest + "  " + reportPath + "\n"
}

func (s *run) reportFile(path, want string, pending bool) error {
	got, err := read(s.project, path)
	if pending && errors.Is(err, os.ErrNotExist) {
		dir, err := fixtureDir(filepath.Join(s.project, filepath.Dir(path)))
		if err != nil {
			return err
		}
		defer dir.Close()
		if err := localfile.Create(dir, filepath.Base(path), []byte(want)); err != nil {
			return err
		}
		if err := dir.Sync(); err != nil {
			return err
		}
		return s.reportFile(path, want, false)
	}
	if err != nil || got != want {
		return errors.Join(err, fmt.Errorf("report input or output changed: %s", path))
	}
	return nil
}

// Repair only a pending publication, never an already accepted file.
func (s *run) checkReportFiles() error {
	inv, err := reportEvidence(s.project)
	if err != nil || !reflect.DeepEqual(inv, s.Inventory) {
		return errors.Join(err, errors.New("report inventory changed"))
	}
	if err := s.reportFile("case/scope.txt", s.Report.scope(), false); err != nil {
		return err
	}
	counts := map[string]int{".": 4, "case": 3, "report": 0}
	for i, c := range s.Sessions {
		if c.Content == "" {
			continue
		}
		if err := s.reportFile(c.Path, c.Content, !c.Done); err != nil {
			return err
		}
		counts[filepath.Dir(c.Path)]++
		if i%2 == 1 {
			if err := s.reportFile(fmt.Sprintf("case/review-%d.sha256", i/2+1), s.reportBinding(i+1), !c.Done); err != nil {
				return err
			}
			counts["case"]++
		}
	}
	if s.ReviewedSHA256 != "" {
		text := s.Sessions[len(s.Sessions)-2].Content
		if err := checkFullReport(text, s.Report.Blocked); err != nil {
			return err
		}
		if err := release.CheckReviewed(s.ReviewedSHA256, hash(s.fullManifest())); err != nil {
			return err
		}
		if err := s.reportFile(reportPath, text, s.Date == ""); err != nil {
			return err
		}
		if err := s.reportFile(manifestPath, s.fullManifest(), s.Date == ""); err != nil {
			return err
		}
		counts["report"] += 2
	}
	if s.Date != "" {
		if _, err := os.Lstat(filepath.Join(s.project, marker)); err == nil {
			counts["case"]++
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for path, n := range counts {
		dir, err := fixtureDir(filepath.Join(s.project, path))
		if err != nil {
			return err
		}
		names, err := dir.Readdirnames(-1)
		dir.Close()
		if err != nil || len(names) != n {
			return fmt.Errorf("unexpected generated report files in %s", path)
		}
	}
	return nil
}

// The finalizer has a read-only project, no relay and a digest supplied
// by the supervisor. Never open a path from an unverified manifest.
func verifyReport(project string, inv Inventory, approved string, blocked bool) error {
	manifest, err := read(project, manifestPath)
	if err != nil || release.CheckReviewed(approved, hash(manifest)) != nil {
		return errors.New("unapproved report manifest")
	}
	rows, ok := strings.CutPrefix(manifest, inv.manifest())
	if !ok {
		return errors.New("report evidence digest changed")
	}
	for row := range strings.SplitSeq(strings.TrimSuffix(rows, "\n"), "\n") {
		digest, path, ok := strings.Cut(row, "  ")
		if !ok || !filepath.IsLocal(path) {
			return errors.New("invalid report citation")
		}
		text, err := read(project, path)
		if err != nil || hash(text) != digest {
			return errors.New("stale report citation")
		}
	}
	text, err := read(project, reportPath)
	if err != nil {
		return err
	}
	return checkFullReport(text, blocked)
}

func (s *run) finishReport(ctx context.Context) error {
	ctx, cancel := context.WithDeadline(ctx, s.FinalDeadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkReportFiles(); err != nil {
		return s.stopReport(err)
	}
	verified, err := s.launch(ctx, task{Activity: sandbox.Finalize, ApprovedReport: s.ReviewedSHA256, TrafficBlocked: s.Report.Blocked})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || verified.Inventory == nil || !reflect.DeepEqual(*verified.Inventory, s.Inventory) {
		return s.stopReport(errors.Join(err, errors.New("report finalization failed")))
	}
	s.Date = time.Now().UTC().Format(time.DateOnly)
	if err := s.save(entry{Role: "release_decision", Turn: 1, Content: s.Report.outcome() + " — automated exercise, examiner authorization pending"}); err != nil {
		return err
	}
	return s.publishReport(ctx)
}

func (s *run) publishReport(ctx context.Context) error {
	if err := s.checkReportFiles(); err != nil {
		return s.stopReport(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := fixtureDir(filepath.Join(s.project, "case"))
	if err != nil {
		return err
	}
	defer dir.Close()
	outcome := s.Report.outcome()
	if err := release.Publish(dir, s.Date+"\t"+outcome+"\tInconclusive\n"); err != nil {
		return errors.Join(err, release.RemoveMarker(dir))
	}
	if s.Outcome != outcome {
		s.Outcome = outcome
		return s.save(entry{Role: "outcome", Turn: 1, Content: outcome})
	}
	// The outcome checkpoint and chat append precede the metrics write.
	data, err := localfile.Read(s.root, "metrics.json", 4*maxEventBytes)
	var saved Metrics
	if err != nil || json.Unmarshal(data, &saved) != nil || !reflect.DeepEqual(saved, s.Metrics) {
		return s.writeMetrics()
	}
	return nil
}

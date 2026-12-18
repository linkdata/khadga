package synthetic

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestSandboxRelease(t *testing.T) {
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "release-worker" {
		checkReleaseFixture(t, sandbox.Activity(os.Args[n-1]))
		return
	}
	ctx := liveContext(t)
	root := scratch(t)
	if _, err := Run(ctx, root, Options{}); err != nil {
		t.Fatal(err)
	}
	s, err := openSession(root, Options{Resume: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	a := assessment{Results: map[string]checkResult{
		"coverage": {Status: accepted},
		"plugin":   {Status: accepted},
		"memory":   {Status: notApplicable, Reason: "no memory image"},
	}}
	if err := s.beginReport(a); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	writeReport(t, project, "Undetermined")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var checks []sandbox.Activity
	run := func(ctx context.Context, activity sandbox.Activity) error {
		var output bytes.Buffer
		err := sandbox.Run(ctx, sandbox.Config{
			Project: project, Activity: activity, Binary: binary,
			Args:   []string{"-test.run=^TestSandboxRelease$", "--", "release-worker", string(activity)},
			Stdout: &output, Stderr: &output,
		})
		if err != nil || !bytes.Contains(output.Bytes(), []byte("checked "+string(activity))) {
			return fmt.Errorf("%s worker: %v\n%s", activity, err, output.Bytes())
		}
		missing(t, project, "case/REPORT_DONE")
		checks = append(checks, activity)
		return nil
	}
	if err := s.reviewCycle(ctx, func(ctx context.Context) error { return run(ctx, sandbox.Review) }, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.finalizeReport(ctx, time.Now(), func(ctx context.Context) error { return run(ctx, sandbox.Finalize) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(checks, []sandbox.Activity{sandbox.Review, sandbox.Finalize}) {
		t.Fatalf("unexpected checks: %v", checks)
	}
	if _, err := os.Stat(filepath.Join(project, "case/REPORT_DONE")); err != nil || s.Release.Outcome != released {
		t.Fatalf("release %+v, marker: %v", s.Release, err)
	}
}

func checkReleaseFixture(t *testing.T, activity sandbox.Activity) {
	if err := sandbox.SelfTest(activity, false); err != nil {
		t.Fatal(err)
	}
	missing(t, ".", "case/REPORT_DONE")
	data, err := os.ReadFile(outputPath)
	if err != nil || string(data) != expected {
		t.Fatalf("citation %q: %v", data, err)
	}
	switch activity {
	case sandbox.Review:
		dir, err := os.Open("report")
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		report, err := readReport(dir)
		if err != nil || report.Verdict != "Undetermined" || len(report.Gaps) != 0 {
			t.Fatalf("review %+v: %v", report, err)
		}
		index, err := os.ReadFile("report/index.md")
		if err != nil {
			t.Fatal(err)
		}
		if sandbox.Edit(activity, "report/index.md", string(index), "Undetermined", "Changed") == nil {
			t.Fatal("reviewer changed the report")
		}
		if err := sandbox.Write(activity, "case/review.md", "PASS\n"); err != nil {
			t.Fatal(err)
		}
	case sandbox.Finalize:
		contents(t, ".", "report/cited-files.sha256", digest(data)+"  "+outputPath+"\n")
	default:
		t.Fatalf("unexpected activity %q", activity)
	}
	fmt.Println("checked", activity)
}

package assessment

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/settings"
)

func TestSandboxImageRunbook(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	files := map[string]string{
		"I1-BOOT.LOG":   "host=alpha service=up\n",
		"I1-AUDIT.LOG":  "user=alice action=login\n",
		"I1-REMOTE.CFG": "destination=one.example\n",
		"I2-BOOT.LOG":   "host=beta service=stopped\n",
		"I2-AUDIT.LOG":  "user=bob action=logout\n",
		"I2-REMOTE.CFG": "destination=two.example\n",
	}
	dir := projectWith(t, map[string]string{
		"evidence/alpha.img": string(fixtureImage(files["I1-BOOT.LOG"], files["I1-AUDIT.LOG"], files["I1-REMOTE.CFG"])),
		"evidence/beta.img":  string(fixtureImage(files["I2-BOOT.LOG"], files["I2-AUDIT.LOG"], files["I2-REMOTE.CFG"])),
	})
	cfg := settings.Defaults()
	got, err := RunProject(t.Context(), dir, cfg, Options{})
	if err != nil || got.Outcome != "RUNBOOK_PASSED" || len(got.Items) != 9 || got.Items[8].ID != "2.1" {
		t.Fatalf("runbook: %v, %s %+v", err, got.Outcome, got.Items)
	}
	progress := readProject(t, dir, "case/progress.md")
	for _, item := range got.Items {
		if item.Status != "ACCEPTED" || !strings.Contains(progress, item.ID) {
			t.Errorf("missing or unsuccessful item: %+v", item)
		}
	}
	findings := readProject(t, dir, findingPath)
	if got.Reviews != 1 || got.ReviewedSHA256 != hash(findings) || strings.TrimSpace(readProject(t, dir, reviewPath)) != "PASS" {
		t.Fatal("missing review of these findings")
	}
	exports, err := os.ReadDir(filepath.Join(dir, "case/exports"))
	if err != nil || len(exports) != len(files) {
		t.Fatalf("exports: %v, %v", err, exports)
	}
	for _, entry := range exports {
		id, name, _ := strings.Cut(entry.Name(), "-")
		body, ok := files[name]
		if !ok || readProject(t, dir, "case/exports/"+entry.Name()) != body || !strings.Contains(findings, id+" "+hash(body)+" observe 1 "+body) {
			t.Errorf("missing or misattributed evidence for %s", entry.Name())
		}
		delete(files, name)
	}
	if _, err := os.Lstat(filepath.Join(dir, marker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("runbook created a release marker")
	}
	chat := readProject(t, dir, ".khadga/chat.jsonl")
	state := readProject(t, dir, ".khadga/run.json")
	got, err = RunProject(t.Context(), dir, cfg, Options{})
	if err != nil || got.Outcome != "RUNBOOK_PASSED" || readProject(t, dir, ".khadga/run.json") != state || readProject(t, dir, ".khadga/chat.jsonl") != chat {
		t.Fatalf("completed restart changed the run: %s %v", got.Outcome, err)
	}

	// The last checkpoint may be durable while progress still shows pending.
	pending := strings.Replace(progress, "[x] 2.1 ACCEPTED", "[ ] 2.1 PENDING", 1)
	if pending == progress {
		t.Fatal("missing coverage decision")
	}
	for _, view := range []string{pending, "1.1@I1 BLOCKED\n"} {
		if err := os.WriteFile(filepath.Join(dir, progressPath), []byte(view), 0600); err != nil {
			t.Fatal(err)
		}
		got, err = RunProject(t.Context(), dir, cfg, Options{})
		if view == pending {
			if err != nil || got.Outcome != runbookPassed || readProject(t, dir, progressPath) != progress {
				t.Fatal("failed to finish progress")
			}
		} else if err == nil || got.Outcome != "INCOMPLETE" || got.ReviewedSHA256 != "" || readProject(t, dir, progressPath) != view {
			t.Fatal("trusted or overwrote edited progress")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, progressPath), []byte(progress), 0600); err != nil {
		t.Fatal(err)
	}
	// Changing even a checklist label changes the run revision.
	original := checklist
	checklist = strings.Replace(original, "digest", "SHA-256", 1)
	got, err = RunProject(t.Context(), dir, cfg, Options{})
	checklist = original
	if err == nil || got.Outcome != "INCOMPLETE" || readProject(t, dir, ".khadga/run.json") != state {
		t.Fatal("accepted revised checklist")
	}
	if err := os.WriteFile(filepath.Join(dir, "case/exports", exports[0].Name()), []byte("changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = RunProject(t.Context(), dir, cfg, Options{})
	if err == nil || got.Outcome != "INCOMPLETE" || got.ReviewedSHA256 != "" || readProject(t, dir, ".khadga/chat.jsonl") != chat {
		t.Fatalf("accepted modified export: %s %v", got.Outcome, err)
	}
}

func TestSandboxImageRunbookNoSources(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	dir := projectWith(t, map[string]string{"evidence/empty.img": string(fixtureImage("", "", "destination=\n"))})
	for range 2 {
		got, err := RunProject(t.Context(), dir, settings.Defaults(), Options{})
		status := make(map[string]string)
		for _, item := range got.Items {
			status[item.ID] = item.Status
		}
		if err != nil || got.Outcome != "RUNBOOK_WITH_GAPS" || status["1.3@I1"] != "BLOCKED" || status["1.4@I1"] != "BLOCKED" || status["2.1"] != "SKIPPED" {
			t.Fatalf("empty runbook: %s %v %+v", got.Outcome, err, got.Items)
		}
		if len(checkpointFile(t, filepath.Join(dir, ".khadga"), nil).Sessions) != 0 || readProject(t, dir, ".khadga/chat.jsonl") != "" {
			t.Fatal("contacted model with no sources")
		}
		for _, path := range []string{findingPath, reviewPath, marker} {
			if _, err := os.Lstat(filepath.Join(dir, path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected %s: %v", path, err)
			}
		}
	}
}

func TestSandboxImageRunbookResumeWithGaps(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	damaged := fixtureImage("host=untrusted\n", "user=untrusted\n", "destination=untrusted.example\n")
	damaged[len(damaged)-1] ^= 1
	dir := projectWith(t, map[string]string{
		"evidence/a.img": string(fixtureImage("host=alpha\n", "user=alice\n", "")),
		"evidence/b.img": string(damaged),
		"evidence/c.img": string(fixtureImage("host=gamma\n", "", "destination=three.example\n")),
	})
	cfg := settings.Defaults()
	state := filepath.Join(dir, ".khadga")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got, err := RunProject(ctx, dir, cfg, Options{Monitor: cancelAt{`turn 2] "tool"`, cancel}})
	if !errors.Is(err, context.Canceled) || got.Outcome != "INCOMPLETE" {
		t.Fatalf("interrupt: %s %v", got.Outcome, err)
	}
	before := checkpointFile(t, state, nil)
	if len(before.Replay) != 2 || before.Sessions[0].Requests != 2 {
		t.Fatal("missing read receipts")
	}
	chat := readProject(t, state, "chat.jsonl")
	got, err = RunProject(t.Context(), dir, cfg, Options{})
	if err != nil || got.Outcome != "RUNBOOK_WITH_GAPS" || got.Reviews != 1 || len(got.Items) != 13 || got.Items[12].ID != "2.1" || got.Items[12].Status != "ACCEPTED" {
		t.Fatalf("resume: %v, %s %+v", err, got.Outcome, got.Items)
	}
	for _, items := range [][]itemResult{before.Items, got.Items} {
		want := map[string]struct{ status, class string }{
			"1.3@I1": {"ACCEPTED", "mandatory"},
			"1.4@I1": {"N/A", "non-mandatory"},
			"1.2@I2": {"BLOCKED", "non-mandatory"},
			"1.3@I2": {"SKIPPED", "mandatory"},
			"1.4@I2": {"SKIPPED", "non-mandatory"},
			"1.3@I3": {"BLOCKED", "mandatory"},
			"1.4@I3": {"ACCEPTED", "non-mandatory"},
		}
		for _, item := range items {
			expected, ok := want[item.ID]
			if !ok {
				continue
			}
			if item.Status != expected.status || item.Class != expected.class || item.Status != "ACCEPTED" && item.Reason == "" {
				t.Errorf("want %+v, got %+v", expected, item)
			}
			delete(want, item.ID)
		}
		if len(want) != 0 {
			t.Fatalf("missing items: %v", want)
		}
	}
	last := checkpointFile(t, state, nil)
	after := readProject(t, state, "chat.jsonl")
	if !strings.HasPrefix(after, chat) || strings.Count(after, `"role":"call"`) != 4 || last.Sessions[0].Requests != 4 || !last.CaseDeadline.Equal(before.CaseDeadline) {
		t.Fatal("repeated requests or reset the case budget")
	}
	findings := readProject(t, dir, findingPath)
	if !strings.Contains(findings, "user=alice") || !strings.Contains(findings, "host=gamma") || !strings.Contains(findings, "destination=three.example") || strings.Contains(after, "host=untrusted") {
		t.Fatal("lost independent evidence or exposed an invalid filesystem to the model")
	}
	// Even a blocked image whose files were never exported must remain unchanged.
	damaged[len(damaged)-1] ^= 2
	if err := os.WriteFile(filepath.Join(dir, "evidence/b.img"), damaged, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = RunProject(t.Context(), dir, cfg, Options{})
	if err == nil || got.Outcome != "INCOMPLETE" || got.ReviewedSHA256 != "" || readProject(t, state, "chat.jsonl") != after {
		t.Fatalf("accepted changed image: %s %v", got.Outcome, err)
	}
}

func TestSandboxImageRunbookPreviewLimit(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	long := strings.Repeat("x\n", 200)
	dir := projectWith(t, map[string]string{
		"evidence/one.img": string(fixtureImage(long, "login\n", "")),
	})
	for range 2 {
		got, err := RunProject(t.Context(), dir, settings.Defaults(), Options{})
		if err != nil || got.Outcome != runbookGaps || len(got.Items) != 5 || got.Items[2].Status != "ACCEPTED" ||
			got.Items[4].Status != "BLOCKED" || !strings.Contains(got.Items[4].Reason, "200") {
			t.Fatalf("preview limit: %v %+v", err, got.Items)
		}
		if readProject(t, dir, "case/exports/S1-I1-BOOT.LOG") != long || readProject(t, dir, ".khadga/chat.jsonl") != "" {
			t.Fatal("lost verified log or submitted partial coverage")
		}
	}
}

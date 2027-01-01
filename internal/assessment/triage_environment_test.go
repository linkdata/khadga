package assessment

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestChangedInputBeforeDispatch(t *testing.T) {
	for _, change := range []string{"rewrite", "hard link"} {
		t.Run(change, func(t *testing.T) {
			x := newTriageTrial(t, "@"+readByte(0), draftABC)
			second := filepath.Join(x.dir, "evidence", "secret-name")
			if err := os.WriteFile(second, []byte("xyz"), 0600); err != nil {
				t.Fatal(err)
			}
			x.ops.execute = func(ctx context.Context, cfg sandbox.Config) error {
				if len(cfg.Inputs) == 0 {
					return x.execute(ctx, cfg)
				}
				if change == "hard link" {
					if err := os.Link(second, second+".link"); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(second, []byte("zyx"), 0600); err != nil {
					t.Fatal(err)
				}
				return sandbox.Run(ctx, cfg)
			}
			_, err := x.run()
			if err == nil || len(x.requests()) != 1 || strings.Contains(readProject(t, x.dir, ".khadga/chat.jsonl"), "secret-name") {
				t.Fatalf("changed file reached the model: %v", err)
			}
			if change == "rewrite" && !strings.Contains(err.Error(), "S2 changed") {
				t.Fatal(err)
			}
		})
	}
}

func TestSandboxMultipleInputs(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	const check = `set -eu
cd /project/evidence
[[ $(ls -A) == $'S1\nS2\nS3\nS4' && ! -e /project/case/inventory.json ]]
for path in *; do
    if { : >> "$path"; } 2>/dev/null; then exit 1; fi
done
sha256sum *`
	x := newTriageTrial(t, "Survey complete.", fmt.Sprintf(`@read|{"command":%q}`, check), "Compared all four files.")
	x.opts.Brief = ""
	x.dir = projectWith(t, map[string]string{
		"evidence/private-a": "abc", "evidence/private-b/a": "defg",
		"evidence/private-b/b": "hijkl", "evidence/private-c": "mnopqr",
	})
	x.interrupt = "call run"
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	if _, err := run(); err == nil || x.interrupt != "" {
		t.Fatal("expected interruption before dispatch")
	}
	m, err := run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.DiskBytes != 18 || m.Triage.Executions != 1 {
		t.Fatalf("resume: %v, %s", err, x.live.String())
	}
	want := []evidenceFile{
		{"S1", "private-a", 3, hash("abc")}, {"S2", "private-b/a", 4, hash("defg")},
		{"S3", "private-b/b", 5, hash("hijkl")}, {"S4", "private-c", 6, hash("mnopqr")},
	}
	var files []evidenceFile
	if err := json.Unmarshal([]byte(readProject(t, x.dir, "case/inventory.json")), &files); err != nil || !slices.Equal(files, want) {
		t.Fatalf("unexpected inventory %v, %v", files, err)
	}
	var sums string
	for _, file := range want {
		sums += file.SHA256 + "  " + file.ID + "\n"
	}
	if got := readProject(t, x.dir, "case/exports/turn-001.out"); got != sums {
		t.Fatalf("worker read %q", got)
	}
	for _, req := range x.requests() {
		if !strings.Contains(req, "/project/evidence/S1 through /project/evidence/S4") || strings.Contains(req, "private-") {
			t.Fatal("source missing or host name exposed")
		}
	}
}

func TestTriageChangedInputs(t *testing.T) {
	for _, change := range []string{"rewrite", "rename", "remove", "add", "empty", "before submission"} {
		t.Run(change, func(t *testing.T) {
			x := newTriageTrial(t, "@"+readByte(0), draftABC)
			second := filepath.Join(x.dir, "evidence", "second")
			if err := os.WriteFile(second, []byte("xyz"), 0600); err != nil {
				t.Fatal(err)
			}
			if change == "before submission" {
				inspect := x.ops.inspect
				x.ops.inspect = func(ctx context.Context) (Inventory, error) {
					if len(x.requests()) > 0 {
						if err := os.WriteFile(second, []byte("zyx"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return inspect(ctx)
				}
				if _, err := x.run(); err == nil || !strings.Contains(err.Error(), "case/inventory.json") || len(x.requests()) != 2 {
					t.Fatalf("missing final evidence check: %v", err)
				}
				if _, err := os.Stat(filepath.Join(x.dir, "case", "triage.md")); !os.IsNotExist(err) {
					t.Fatal("draft published despite changed input")
				}
				return
			}
			x.cut("call run", 0)
			var err error
			switch change {
			case "rewrite":
				err = os.WriteFile(second, []byte("zyx"), 0600)
			case "rename":
				err = os.Rename(second, second+".renamed")
			case "remove":
				err = os.Remove(second)
			case "add":
				err = os.WriteFile(filepath.Join(x.dir, "evidence", "first"), []byte("xyz"), 0600)
			case "empty":
				err = os.Truncate(second, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			x.reject("evidence/")
		})
	}
}

func TestSandboxRunMonitor(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	x := newTriageTrial(t,
		`@bad|{"command":["pwd"]}`,
		`@fail|{"command":"false | true"}`,
		`@pipe|{"command":"yes | head -n 1"}`,
		`@ok|{"command":"printf '%s\n' 'literal ; *'","match":"literal|$(touch unexpected)"}`,
		`@check|{"command":"test ! -e unexpected && cat /project/case/exports/turn-003.out"}`,
		"Checked.")
	m, err := sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts)
	if err != nil || m.Triage.Executions != 4 {
		t.Fatalf("run: %+v, %v", m.Triage, err)
	}
	if m.Limits["chat_content_bytes"] != 16<<20 || m.Limits["stream_bytes"] != 0 {
		t.Fatalf("invalid chat limits: %v", m.Limits)
	}
	for _, status := range []string{"not executed · call_rejected run", "tool run · exit status 1\n", "tool run · exit status 141\n"} {
		if !strings.Contains(x.live.String(), status) {
			t.Errorf("missing monitor status %q", status)
		}
	}
	requests := x.requests()
	if strings.Contains(requests[2], "SIGPIPE") {
		t.Fatal("SIGPIPE hint on ordinary failure")
	}
	for _, text := range []string{requests[3], x.live.String(), readProject(t, x.dir, ".khadga/chat.jsonl")} {
		if strings.Count(text, "Possible SIGPIPE") != 1 || !strings.Contains(text, "save the output in /work") ||
			!strings.Contains(text, "failed (exit status 141) partial=true") {
			t.Fatal("expected one pipe hint and a partial result")
		}
	}
	if got := readProject(t, x.dir, "case/exports/turn-002.out"); got != "y\n" {
		t.Fatalf("unexpected pipeline output: %q", got)
	}
	if got := readProject(t, x.dir, "case/exports/turn-004.out"); got != "literal ; *\n" {
		t.Fatalf("command or filter changed shell behavior: %q", got)
	}
}

func TestSandboxTriageEnvironment(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	const python = `import sys
from pathlib import Path
Path('/tmp/worker-scratch').write_text('temporary')
print(Path(sys.argv[1]).read_text())`
	const pipeline = `set -euo pipefail
src=/project/case/exports/turn-002.out
[[ $(cat /project/case/exports/turn-001.out) == diagnostic && ! -e /project/case/inventory.json ]]
[[ ! -e /project/case/pending.out && ! -e /project/case/exports/turn-003.out && -d /project/case/reviews ]]
[[ $(ls /project/case/exports | wc -l) == 2 ]]
grep -q 'turn-001.out.*failed' /project/case/exports.tsv
grep -q 'turn-002.out.*success' /project/case/exports.tsv
if { : > /project/case/reviews/overwrite; } 2>/dev/null; then exit 1; fi
if { : > /project/case/exports/overwrite; } 2>/dev/null; then exit 1; fi
[[ ! -e /project/.khadga && ! -e /project/note.txt && ! -e /tmp/worker-scratch ]]
for path in "$src" /project/evidence/S1 /project/case/exports/turn-001.out /project/case/exports.tsv; do
    [[ -r "$path" ]]
    if { : >> "$path"; } 2>/dev/null; then exit 1; fi
done
tr A-Z a-z < "$src" | head -n 1`
	const draft = "The exported bytes ABC become abc in lowercase."
	x := newTriageTrial(t,
		`@fail|{"command":"echo diagnostic >&2; exit 7"}`,
		fmt.Sprintf(`@read|{"command":%q}`, "python3 - /project/evidence/S1 <<'PY'\n"+python+"\nPY"),
		"Earlier read failed. Convert the exported line to lowercase.",
		fmt.Sprintf(`@convert|{"command":%q}`, pipeline),
		draft)
	x.usage = map[int][2]int{1: {32767, 10}}
	// Interrupt after committing the pipeline intent, before mounting its input.
	x.interrupt, x.skip = "call run", 2
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	m, err := run()
	if err == nil || x.interrupt != "" || m.Triage.Executions != 2 || len(x.requests()) != 4 {
		t.Fatalf("expected interruption before pipeline, got %+v, %v", m.Triage, err)
	}
	m, err = run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Session != 2 || m.Triage.Executions != 3 || len(x.requests()) != 5 {
		t.Fatalf("resume got %+v, %v", m.Triage, err)
	}
	requests := x.requests()
	if !strings.Contains(requests[3], "1: ABC") || !strings.Contains(requests[2], "partial=true") || !strings.Contains(requests[3], "Earlier read failed") ||
		!strings.Contains(requests[4], "1: abc") {
		t.Fatal("missing source, failure or pipeline result in the new session")
	}
	for i, want := range []string{"diagnostic\n", "ABC\n", "abc\n"} {
		path := fmt.Sprintf("case/exports/turn-%03d.out", i+1)
		if got := readProject(t, x.dir, path); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if !strings.Contains(readProject(t, x.dir, "case/triage.md"), draft) || readProject(t, x.dir, "evidence/private-name.img") != "ABC" {
		t.Fatal("missing draft or changed evidence")
	}
	chat := readProject(t, x.dir, ".khadga/chat.jsonl")
	if m, err = run(); err != nil || m.Triage.Executions != 3 || len(x.requests()) != 5 || readProject(t, x.dir, ".khadga/chat.jsonl") != chat {
		t.Fatalf("completed restart repeated work: %v", err)
	}
}

func TestSandboxTriageWork(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires Linux namespaces")
	}
	// Each identical command must run again because it reads and writes the working directory.
	const script = `set -eu
[[ $PWD == /work && ! -e /scratch && ! -e /project/.khadga && ! -e /work/../run.json && ! -e /work/../chat.jsonl ]]
echo 'raise RuntimeError("shadow module")' > json.py
python3 -c 'import json'
for dir in /tmp "$HOME"; do
    [[ ! -e "$dir/transient" ]]
    : > "$dir/transient"
done
cat /project/evidence/S1 >> letters
if [[ ! -L alias ]]; then ln -s letters alias; fi
cat alias
echo`
	call := func(id string) string {
		return fmt.Sprintf(`@%s|{"command":%q}`, id, script)
	}
	x := newTriageTrial(t, call("first"), call("second"),
		"Append a third copy.",
		call("third"), "The source contains ABC.")
	x.closeAfter(2)
	x.interrupt = "compaction"
	run := func() (Metrics, error) { return sandboxTriageFixture(t.Context(), x.dir, x.cfg, x.opts) }
	m, err := run()
	if err == nil || x.interrupt != "" || m.Triage.Executions != 2 || len(x.requests()) != 3 {
		t.Fatalf("expected interruption at compaction, got %+v, %v", m.Triage, err)
	}
	if info, err := os.Lstat(x.dir + "/.khadga/work"); err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatalf("expected a private working directory, got %v, %v", info, err)
	}
	if got := readProject(t, x.dir, ".khadga/work/letters"); got != "ABCABC" {
		t.Fatalf("/work at compaction = %q", got)
	}
	m, err = run()
	if err != nil || m.Outcome != "TRIAGE_DRAFT" || m.Triage.Session != 2 || m.Triage.Executions != 3 || len(x.requests()) != 5 {
		t.Fatalf("resume got %+v, %v", m.Triage, err)
	}
	for i, want := range []string{"ABC\n", "ABCABC\n", "ABCABCABC\n"} {
		path := fmt.Sprintf("case/exports/turn-%03d.out", i+1)
		if got := readProject(t, x.dir, path); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if readProject(t, x.dir, ".khadga/work/letters") != "ABCABCABC" || readProject(t, x.dir, "evidence/private-name.img") != "ABC" {
		t.Fatal("/work did not survive restart or evidence changed")
	}
}

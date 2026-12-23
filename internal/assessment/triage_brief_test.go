package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestTriageBrief(t *testing.T) {
	const scope = "Compare both header bytes."
	for _, name := range []string{"scope.md", "questions.txt"} {
		t.Run(name, func(t *testing.T) {
			x := newTriageTrial(t)
			write := func(text string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(x.dir, name), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(scope)
			x.opts.Brief = name
			x.cut("compaction", 0)
			x.opts.Brief = ""
			x.reject("examiner brief changed", "-brief", "new project")
			x.opts.Brief = name
			write("Inspect only the first byte.")
			x.reject("examiner brief changed", "-brief")
			write(scope)
			x.draft(4, 2)
			for i, raw := range x.requests() {
				if !strings.Contains(raw, scope) || strings.Contains(raw, "private-sentinel") {
					t.Fatalf("request %d lost the selected brief or included unrelated notes", i+1)
				}
			}
		})
	}
}

func TestTriageBriefStaysWithInvestigator(t *testing.T) {
	x := newTriageTrial(t, `@ask:review|{"question":"Check the header."}`, "No records yet.", "Done.")
	x.opts.Brief = "note.txt"
	x.draft(3, 0)
	q := x.requests()
	if !strings.Contains(q[0], "private-sentinel") || strings.Contains(q[1], "private-sentinel") {
		t.Fatal("only the investigator should receive the selected file automatically")
	}
}

func TestTriageInvalidBrief(t *testing.T) {
	for name, text := range map[string]string{
		"missing.md": "", ".hidden.md": "hidden", "scope.json": "wrong type",
		"evidence/../note.txt": "", "link.md": "", "hard.md": "",
		"fifo.md": "", "dir.md": "",
		"blank.md": " \n\t", "binary.txt": "a\x00b", "large.txt": strings.Repeat("x", maxGuidanceBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			x := newTriageTrial(t)
			x.opts.Brief = name
			path := filepath.Join(x.dir, name)
			var err error
			switch name {
			case "link.md":
				err = os.Symlink("note.txt", path)
			case "hard.md":
				err = os.Link(filepath.Join(x.dir, "note.txt"), path)
			case "fifo.md":
				err = syscall.Mkfifo(path, 0600)
			case "dir.md":
				err = os.Mkdir(path, 0700)
			default:
				if text != "" {
					err = os.WriteFile(path, []byte(text), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			x.reject()
		})
	}
}

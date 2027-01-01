package assessment

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
	"github.com/linkdata/khadga/internal/sandbox"
	"github.com/linkdata/khadga/skills/dfir-investigation"
	"github.com/linkdata/khadga/skills/findings-report"
)

// The embedded method and all on-demand guides belong to the run identity.
func (r *triageRun) prepareChecklist() error {
	skill, err := investigation.Files.ReadFile("SKILL.md")
	if err != nil {
		return err
	}
	r.method = string(skill)
	var files strings.Builder
	err = fs.WalkDir(investigation.Files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := investigation.Files.ReadFile(path)
		if err != nil {
			return err
		}
		if len(body) == 0 {
			return fmt.Errorf("missing DFIR guide %s", path)
		}
		fmt.Fprintf(&files, "%q%q", path, body)
		return nil
	})
	if err != nil {
		return err
	}
	r.skillDigest = hash(fmt.Sprintf("%s%q%q", files.String(), findings.Skill, findings.Template))
	return nil
}

func (r *triageRun) basePrompt() string {
	if r.onAssignment() {
		return r.Parent.Assignment
	}
	method := r.method
	if r.Mapping {
		method = investigation.Targets + "\n" + investigation.Checklist
	} else if r.canAssign() {
		method += "\n" + investigation.Questions
	}
	return r.taskPrompt(method)
}

func (r *triageRun) taskPrompt(method string) string {
	path := sandbox.Evidence + "/S1"
	if n := len(r.worker.Inputs); n > 1 {
		path += fmt.Sprintf(" through %s/S%d", sandbox.Evidence, n)
	}
	return fmt.Sprintf("Read-only evidence: %s\nDetected tools (other installed commands may work): %s\n"+
		"Commands default to %d minutes. Set timeout in seconds for a shorter check or a known slow job (up to %d hours).\n\n%s",
		path, strings.Join(r.Programs, ", "), limits.Command/time.Minute, limits.LongCommand/time.Hour, method)
}

func (r *triageRun) seedChecklist() error {
	text := "# Working notes\n"
	if r.Mapping {
		text = investigation.Checklist
	}
	if err := localfile.Create(r.work, progressFile, []byte(text)); err != nil {
		return err
	}
	return r.work.Sync()
}

// Freeze the analyst's notes with the draft. Never interpret their contents.
func (r *triageRun) snapshotChecklist() (string, error) {
	text, err := readWorkingText(r.work, progressFile)
	if err == nil && text == "" {
		return "Checklist unavailable (missing, unreadable, oversized or non-text).", nil
	}
	return text, err
}

// A missing or unsuitable note is a gap. Unsafe paths are errors.
func readWorkingText(dir *os.File, name string) (string, error) {
	f, err := localfile.OpenAt(dir, name, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return "", fmt.Errorf("unsafe working file %q", name)
	}
	if info.Size() > maxRequestBytes {
		return "", nil
	}
	body, err := io.ReadAll(io.LimitReader(f, maxRequestBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxRequestBytes || len(bytes.TrimSpace(body)) == 0 || !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
		return "", nil
	}
	return string(body), nil
}

const workingIndexBytes = 8 << 10

func (r *triageRun) workingIndex() (string, error) {
	text, err := r.snapshotChecklist()
	if len(text) > workingIndexBytes {
		return "Long index. Read /work/progress.md as needed.", err
	}
	return text, err
}

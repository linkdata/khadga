package assessment

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/linkdata/khadga/internal/settings"
)

const freshProject = "To investigate again, create a new project folder, put verified evidence copies in its evidence/ directory and run khadga there."

func stoppedInvestigation(reason error) error {
	return fmt.Errorf("investigation stopped and cannot resume: %w\nReview case/progress.md and .khadga/chat.jsonl. %s", reason, freshProject)
}

// Keep separate digests so a mismatch can identify the input without
// recording a host path, endpoint, credential or examiner file in the diagnostic.
type triageBindings struct {
	Model  string `json:"model"`
	Limits string `json:"limits"`
	Mounts string `json:"mounts"`
	Kit    string `json:"kit"`
	Brief  string `json:"brief"`
	Method string `json:"method"`
}

func (r *triageRun) prepareInvestigation(project *os.File, cfg settings.Settings, opt Options) error {
	if !opt.Gateway || !opt.Chat {
		return errors.New("investigation requires a Chat Completions gateway")
	}
	if err := opt.checkGateway(cfg.Model); err != nil {
		return err
	}
	if err := checkEvidenceDir(project); err != nil {
		return fmt.Errorf("%w. Place the original files in evidence/", err)
	}
	if err := r.prepareChecklist(); err != nil {
		return err
	}
	var brief string
	if opt.Brief != "" {
		files, err := readGuidanceFiles(project, []string{opt.Brief})
		if err != nil {
			return fmt.Errorf("%w. Check the -brief filename and restore the original project file", err)
		}
		if !nonblank(files[0].Text) {
			return errors.New("empty examiner brief. Supply a nonempty .md or .txt file with -brief")
		}
		brief = guidancePrompt(files)
	}
	r.vt.CacheBytes = cfg.VirusTotal.CacheBytes
	if opt.VirusTotal {
		if cfg.VirusTotal.APIKey == "" {
			return errors.New("-virustotal requires virustotal.api_key in khadga.json. Omit the flag for cache-only lookups")
		}
		r.vt.Key = cfg.VirusTotal.APIKey
	}
	current := triageBindings{
		Model:  hash(fmt.Sprintf("%#v", cfg.Model)),
		Limits: hash(fmt.Sprintf("%#v", cfg.Limits)),
		Mounts: hash(fmt.Sprintf("%#v", cfg.Sandbox.ReadOnlyMounts)),
		Kit:    hash(cfg.Sandbox.Kit),
		Brief:  hash(brief),
		Method: hash(fmt.Sprintf("%q %q %q %q %q", runSchema+assignSchema+submitSchema+virusTotalSchema, summaryPrompt+runReminder+reportReminder, reviewSchema+recordSchema+finishReview, r.skillDigest, r.method)),
	}
	if opt.Resume {
		switch {
		case r.Bindings.Method != current.Method:
			return fmt.Errorf("cannot resume with different investigation instructions. Use the original Khadga build and skills. %s", freshProject)
		case r.Bindings.Brief != current.Brief:
			return fmt.Errorf("the examiner brief changed. Repeat the original command with the same -brief selection and file contents. %s", freshProject)
		case r.Bindings.Model != current.Model:
			return fmt.Errorf("the model settings changed. Restore the original model and reviewer settings in khadga.json. %s", freshProject)
		case r.Bindings.Limits != current.Limits:
			return fmt.Errorf("the investigation limits changed. Restore the original limits in khadga.json. %s", freshProject)
		case r.Bindings.Mounts != current.Mounts:
			return fmt.Errorf("the sandbox mounts changed. Restore sandbox.read_only_mounts in khadga.json. %s", freshProject)
		}
	} else {
		r.Bindings = current
	}
	r.worker.Kit = cfg.Sandbox.Kit
	if brief != "" {
		r.method += "\n" + brief
	}
	return nil
}

func toolDifference(names, other []string) []string {
	var diff []string
	for _, name := range names {
		if !slices.Contains(other, name) {
			diff = append(diff, name)
		}
	}
	return diff
}

func (r *triageRun) toolChange(current []string) error {
	var msg strings.Builder
	if current == nil {
		msg.WriteString("Khadga could not verify the original tools. ")
	} else {
		fmt.Fprintf(&msg, "cannot continue because the forensic tools changed.\nAvailable tools at start: %d · Available now: %d/%d\n", len(r.Programs), len(current), len(triagePrograms))
		if added := toolDifference(current, r.Programs); len(added) > 0 {
			fmt.Fprintf(&msg, "Added: %s\n", strings.Join(added, ", "))
		}
		if removed := toolDifference(r.Programs, current); len(removed) > 0 {
			fmt.Fprintf(&msg, "Removed: %s\n", strings.Join(removed, ", "))
		}
	}
	if r.Bindings.Kit != hash(r.worker.Kit) {
		msg.WriteString("The selected kit path changed. ")
	} else if slices.Equal(r.Programs, current) {
		msg.WriteString("The command names match, but a tool or mounted file has changed. ")
	}
	if r.Bindings.Kit == hash("") {
		msg.WriteString("Restore the original system tools, omit sandbox.kit from khadga.json and retry without -kit.")
	} else {
		msg.WriteString("Restore the original tools and select the original kit with sandbox.kit or -kit DIR, then retry.")
	}
	return errors.New(msg.String() + "\n" + freshProject)
}

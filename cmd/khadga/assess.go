package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/linkdata/khadga/internal/assessment"
	"github.com/linkdata/khadga/internal/settings"
)

const projectUsage = `usage: khadga [-brief FILE] [-kit DIR] [-no-virustotal]`

const projectGuide = `Start or resume an investigation using the configured Chat Completions model.
Use a private project folder for one machine. Put its disk images, memory
captures and supporting files in evidence/. Use nonempty regular files.
Match S1, S2 and later sources to their names and hashes in case/inventory.json.
Run khadga from that folder. Repeat the same command after an interruption.
If the investigation is complete, khadga checks the saved files and shows
the draft location. For another investigation, use a new project folder.

  khadga                       Survey the evidence and investigate
  khadga -brief questions.md   Start with questions from the project folder
  khadga -no-virustotal        Use only the local VirusTotal cache for this invocation
  khadga check-settings        Validate ~/.config/khadga/khadga.json
  khadga synthetic             Test the sandbox offline
  khadga practice              Check text exports or generated images offline
  khadga assess -h             Show separate assessment options

Set model.token for bearer authentication or model.auth to "none" for keyless
access. Keep khadga.json private (chmod 600).
Set sandbox.kit to the absolute path of a trusted forensic tool kit outside
the project. Omit it for system tools only. Startup lists the tools and
shows how many passed sandbox checks before hashing evidence. Resume
with the same kit and contents.

With virustotal.api_key configured, the analyst can send SHA-256 hashes to
VirusTotal by default. No files are uploaded. Without a key, or with
-no-virustotal, lookups use only the local cache. Repeat the flag on resume.

Running khadga allows case data to reach the configured models. Keep stdout
private. Follow case/progress.md and review the draft in case/triage.md.
Read past turns in .khadga/chat.jsonl and metrics in .khadga/metrics.json.`

const practiceUsage = "usage: khadga practice [-gateway [-chat]]"

const practiceGuide = `Inventory evidence/ and check small text exports or generated practice images.
This uses an offline stub by default. Top-level .md and .txt files supply
examiner guidance. Repeat the command in the same project folder to resume.`

const assessUsage = `usage: khadga assess -report [-resume DIR] [-gateway -chat]
       khadga assess -guest DIR [-keep] [-gateway [-chat]]
       khadga assess -export FILE [-export FILE ...] [-gateway [-chat]]
       khadga assess -resume DIR [-gateway [-chat]]`

const assessGuide = `Run a separate assessment with the offline stub or a configured gateway.
The private directory and live chat go to stderr. JSON metrics go to stdout.
To resume, use the printed directory and repeat the original model flags.`

func assess(args []string) error {
	flags := flag.NewFlagSet("khadga", flag.ContinueOnError)
	var guest, resume, kit, brief string
	var keep, report, gateway, chat, noVirusTotal bool
	var exports []string
	scratch := len(args) > 0 && args[0] == "assess"
	practice := len(args) > 0 && args[0] == "practice"
	usage, guide := projectUsage, projectGuide
	if !scratch && !practice {
		gateway, chat = true, true
		flags.BoolVar(&noVirusTotal, "no-virustotal", false, "disable online VirusTotal queries for this invocation")
		flags.StringVar(&brief, "brief", "", "focus on questions in a project-root .md or .txt `FILE`")
		flags.StringVar(&kit, "kit", "", "override sandbox.kit with trusted tools from `DIR` (absolute path)")
	} else {
		args = args[1:]
		usage, guide = practiceUsage, practiceGuide
		flags.BoolVar(&gateway, "gateway", false, "send case data to the configured model")
		flags.BoolVar(&chat, "chat", false, "use Chat Completions with -gateway (default protocol is Responses)")
	}
	if scratch {
		usage, guide = assessUsage, assessGuide
		flags.BoolVar(&report, "report", false, "write and review a full report on generated evidence")
		flags.StringVar(&guest, "guest", "", "read serial.log and mem.raw from synthetic guest capture `DIR`")
		flags.Func("export", "check a text export `FILE` and keep the result (repeat for each file)", func(path string) error {
			if path == "" {
				return errors.New("empty export path")
			}
			exports = append(exports, path)
			return nil
		})
		flags.StringVar(&resume, "resume", "", "resume a private assessment in `DIR`")
		flags.BoolVar(&keep, "keep", false, "also keep the synthetic project and images")
	}
	err := parseFlags(flags, args, usage, guide)
	if err == flag.ErrHelp {
		return nil
	}
	// An explicitly empty path must never select a different mode.
	flags.Visit(func(f *flag.Flag) {
		if (f.Name == "guest" || f.Name == "resume" || f.Name == "brief" || f.Name == "kit") && f.Value.String() == "" {
			err = errors.New("empty assessment path")
		}
	})
	modes := 0
	for _, selected := range []bool{!scratch || report || resume != "", guest != "", len(exports) > 0} {
		if selected {
			modes++
		}
	}
	if err != nil || flags.NArg() != 0 || modes != 1 || (guest == "" && keep) ||
		(chat && !gateway) || (report && gateway && !chat) {
		return errors.New(usage)
	}
	if kit != "" && !settings.ValidMountPath(kit) {
		return errors.New("-kit requires a clean absolute path to a dedicated tool kit directory")
	}
	loadSettings := func() (settings.Settings, string, error) {
		cfg, token, err := settings.Load()
		if err != nil {
			return cfg, "", err
		}
		if kit != "" {
			cfg.Sandbox.Kit = kit
		}
		if cfg.Model.Scheme == "http" {
			fmt.Fprintln(os.Stderr, "Warning! HTTP sends model traffic and any bearer token without encryption.")
		}
		return cfg, token, nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opt := assessment.Options{FullReport: report, Exports: exports, Resume: resume != "", Gateway: gateway, Chat: chat, Monitor: os.Stderr}
	cfg := settings.Defaults()
	if !scratch && !practice {
		opt.Triage, opt.Brief, opt.LoadSettings = true, brief, loadSettings
		opt.NoVirusTotal = noVirusTotal
	} else if gateway {
		cfg, opt.Token, err = loadSettings()
		if err != nil {
			return err
		}
	}
	if !scratch {
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		if _, err := fmt.Printf("Project state in %q\n", filepath.Join(dir, ".khadga")); err != nil {
			return err
		}
		opt.Monitor = os.Stdout
		result, runErr := assessment.RunProject(ctx, dir, cfg, opt)
		if opt.Triage && runErr != nil {
			return runErr // A failed check does not change the saved outcome.
		}
		_, err = fmt.Println(result.Outcome)
		return errors.Join(runErr, err)
	}
	root := resume
	if root == "" {
		root, err = newAssessmentDir()
		if err != nil {
			return err
		}
	}
	fmt.Fprintln(os.Stderr, "assessment:", root)
	result, runErr := assessment.Run(ctx, root, guest, cfg, opt)
	if resume == "" && !report && !keep && (len(exports) == 0 || runErr != nil) {
		// Keep interrupted projects once the supervisor has saved a checkpoint.
		if _, err := os.Lstat(filepath.Join(root, "run.json")); runErr == nil || errors.Is(err, os.ErrNotExist) {
			if runErr != nil {
				os.Remove(filepath.Join(root, "chat.jsonl"))
			}
			os.RemoveAll(filepath.Join(root, "project"))
			os.Remove(root) // Only succeeds when no log has been created.
		}
	}
	return writeMetrics(result, runErr)
}

func writeMetrics(result assessment.Metrics, runErr error) error {
	data, err := json.Marshal(result)
	if err != nil {
		return errors.Join(runErr, err)
	}
	_, err = os.Stdout.Write(append(data, '\n'))
	return errors.Join(runErr, err)
}

func newAssessmentDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("assessment logs require an absolute HOME")
	}
	base := filepath.Join(home, ".local/state/khadga/assessments")
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", errors.New("assessment logs require a private, user-owned directory")
	}
	return os.MkdirTemp(base, "khadga-")
}

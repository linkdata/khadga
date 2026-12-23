package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/assessment"
	"github.com/linkdata/khadga/internal/settings"
)

const projectUsage = `usage: khadga [-gateway [-chat]]
       khadga -triage -gateway -chat [-brief FILE] [-kit DIR]`

const projectGuide = `Create a private project folder and put the original files in evidence/.
Run Khadga from the project folder. Repeat the same command to resume.

  khadga                         Inventory files and check small text exports
  khadga -triage -gateway -chat  Investigate one raw disk or memory image
  khadga check-settings          Validate ~/.config/khadga/local.json
  khadga synthetic               Test the sandbox offline
  khadga assess -h               Show practice and export options

The default model is an offline stub. Live chat goes to stdout. Keep it private.
Read past turns in .khadga/chat.jsonl and metrics in .khadga/metrics.json.
During triage, follow case/progress.md and review the draft in case/triage.md.`

const assessUsage = `usage: khadga assess -report [-resume DIR] [-gateway -chat]
       khadga assess -guest DIR [-keep] [-gateway [-chat]]
       khadga assess -export FILE [-export FILE ...] [-gateway [-chat]]
       khadga assess -resume DIR [-gateway [-chat]]`

const assessGuide = `Run a separate assessment with the offline stub or a configured gateway.
The private directory and live chat go to stderr. JSON metrics go to stdout.
To resume, use the printed directory and repeat the original model flags.`

func assess(args []string, stdin io.Reader) error {
	flags := flag.NewFlagSet("khadga", flag.ContinueOnError)
	gateway := flags.Bool("gateway", false, "send case data to the configured model (bearer token on stdin if needed)")
	chat := flags.Bool("chat", false, "use Chat Completions with -gateway (default protocol is Responses)")
	var guest, resume, kit, brief string
	var keep, report, triage bool
	var exports []string
	project := len(args) == 0 || args[0] != "assess"
	usage, guide := projectUsage, projectGuide
	if project {
		flags.BoolVar(&triage, "triage", false, "examine one image with -gateway -chat (otherwise inventory only)")
		flags.StringVar(&brief, "brief", "", "focus triage on questions in a project-root .md or .txt `FILE`")
		flags.StringVar(&kit, "kit", "", "add trusted triage tools from `DIR` (absolute path)")
	} else {
		args = args[1:]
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
		if (f.Name == "guest" || f.Name == "resume" || f.Name == "brief") && f.Value.String() == "" {
			err = errors.New("empty assessment path")
		}
	})
	modes := 0
	for _, selected := range []bool{project || report || resume != "", guest != "", len(exports) > 0} {
		if selected {
			modes++
		}
	}
	if err != nil || flags.NArg() != 0 || modes != 1 || (guest == "" && keep) ||
		(*chat && !*gateway) || (report && *gateway && !*chat) || (triage && !*chat) || ((kit != "" || brief != "") && !triage) {
		return errors.New(usage)
	}
	cfg := settings.Defaults()
	var token string
	if *gateway {
		cfg, err = settings.Load()
		if err != nil {
			return err
		}
		if cfg.Model.Scheme == "http" {
			fmt.Fprintln(os.Stderr, "Warning! HTTP sends model traffic and any bearer token without encryption.")
		}
		if cfg.Model.Auth == "bearer" {
			token, err = readToken(stdin)
			if err != nil {
				return err
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opt := assessment.Options{FullReport: report, Exports: exports, Resume: resume != "", Gateway: *gateway, Token: token, Chat: *chat, Monitor: os.Stderr}
	if project {
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		if _, err := fmt.Printf("Project state in %q\n", filepath.Join(dir, ".khadga")); err != nil {
			return err
		}
		opt.Monitor = os.Stdout
		opt.Triage, opt.Kit, opt.Brief = triage, kit, brief
		result, runErr := assessment.RunProject(ctx, dir, cfg, opt)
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

func readToken(stdin io.Reader) (string, error) {
	if f, ok := stdin.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprintln(os.Stderr, "Waiting for a bearer token on stdin until EOF. Pipe it from a credential helper.")
		}
	}
	// Allow one trailing LF or CRLF and keep an extra byte to detect overflow.
	raw, err := io.ReadAll(io.LimitReader(stdin, settings.MaxTokenBytes+3))
	if err != nil {
		return "", errors.New("invalid gateway credential")
	}
	token, newline := strings.CutSuffix(string(raw), "\n")
	if newline {
		token = strings.TrimSuffix(token, "\r")
	}
	if token == "" {
		return "", errors.New("expected a gateway credential on stdin")
	}
	return token, nil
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

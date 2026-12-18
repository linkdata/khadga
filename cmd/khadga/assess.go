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

const assessUsage = "assess (-guest DIR [-keep] | -export FILE | -resume DIR) [-gateway [-chat]]"

func assess(args []string, stdin io.Reader) error {
	flags := flag.NewFlagSet("assess", flag.ContinueOnError)
	guest := flags.String("guest", "", "synthetic guest capture directory containing serial.log and mem.raw")
	export := flags.String("export", "", "probe one small text export and keep the result")
	resume := flags.String("resume", "", "resume an existing private assessment directory")
	gateway := flags.Bool("gateway", false, "use the configured private HTTPS model gateway with a bearer token on stdin")
	chat := flags.Bool("chat", false, "use Chat Completions instead of Responses with -gateway")
	keep := flags.Bool("keep", false, "also keep the synthetic project and images")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*guest != "" && *export != "") ||
		(*guest == "" && *export == "") == (*resume == "") || (*guest == "" && *keep) || (*chat && !*gateway) {
		return errors.New("usage: khadga " + assessUsage)
	}
	cfg := settings.Defaults()
	var token string
	if *gateway {
		var err error
		cfg, err = settings.Load()
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 8193))
		if err != nil || len(raw) > 8192 {
			return errors.New("invalid gateway credential")
		}
		token = strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if token == "" {
			return errors.New("expected a gateway credential on stdin")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := *resume
	if root == "" {
		var err error
		root, err = newAssessmentDir()
		if err != nil {
			return err
		}
	}
	fmt.Fprintln(os.Stderr, "assessment:", root)
	result, runErr := assessment.Run(ctx, root, *guest, cfg, assessment.Options{Export: *export, Resume: *resume != "", Token: token, Chat: *chat, Monitor: os.Stderr})
	if *resume == "" && !*keep && (*export == "" || runErr != nil) {
		// Keep interrupted projects once the supervisor has saved a checkpoint.
		if _, err := os.Lstat(filepath.Join(root, "run.json")); runErr == nil || errors.Is(err, os.ErrNotExist) {
			if runErr != nil {
				os.Remove(filepath.Join(root, "chat.jsonl"))
			}
			os.RemoveAll(filepath.Join(root, "project"))
			os.Remove(root) // Only succeeds when no log has been created.
		}
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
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

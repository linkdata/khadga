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

func assess(args []string, stdin io.Reader) error {
	flags := flag.NewFlagSet("assess", flag.ContinueOnError)
	guest := flags.String("guest", "", "synthetic guest capture directory containing serial.log and mem.raw")
	gateway := flags.Bool("gateway", false, "use the configured private HTTPS model gateway with a bearer token on stdin")
	chat := flags.Bool("chat", false, "use Chat Completions instead of Responses with -gateway")
	keep := flags.Bool("keep", false, "also keep the synthetic project and images")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *guest == "" || (*chat && !*gateway) {
		return errors.New("usage: khadga assess -guest DIR [-keep] [-gateway [-chat]]")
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
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return errors.New("assessment logs require an absolute HOME")
	}
	base := filepath.Join(home, ".local/state/khadga/assessments")
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("assessment logs require a private, user-owned directory")
	}
	root, err := os.MkdirTemp(base, "khadga-synthetic-")
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "assessment:", root)
	if !*keep {
		defer func() {
			os.RemoveAll(filepath.Join(root, "project"))
			os.Remove(root) // Only succeeds when no log has been created.
		}()
	}
	result, runErr := assessment.Run(ctx, root, *guest, cfg, assessment.Options{Token: token, Chat: *chat, Monitor: os.Stderr})
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, logErr := os.Stat(filepath.Join(root, "chat.jsonl")); *keep || logErr == nil {
		if err := os.WriteFile(filepath.Join(root, "metrics.json"), data, 0600); err != nil {
			return err
		}
	}
	_, err = os.Stdout.Write(data)
	return errors.Join(runErr, err)
}

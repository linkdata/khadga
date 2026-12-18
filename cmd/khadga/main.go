package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/assessment"
	"github.com/linkdata/khadga/internal/settings"
	"github.com/linkdata/khadga/internal/synthetic"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 {
		if worker := assessment.WorkerCommand(args[0]); worker != nil {
			if err := worker(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			return 0
		}
	}
	if len(args) == 0 || args[0] == "assess" || strings.HasPrefix(args[0], "-") {
		if err := assess(args, os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "khadga:", err)
			return 1
		}
		return 0
	}
	if len(args) == 1 && args[0] == "worker" {
		if err := synthetic.Worker(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "khadga worker:", err)
			return 1
		}
		return 0
	}
	flags := flag.NewFlagSet("synthetic", flag.ContinueOnError)
	useSettings := flags.Bool("settings", false, "apply local settings to the stub run")
	omit := flags.Bool("omit", false, "omit the export on both attempts")
	keep := flags.Bool("keep", false, "keep a new synthetic scratch directory")
	noCaseDeadline := flags.Bool("no-case-deadline", false, "disable only the 48-hour case deadline")
	resume := flags.String("resume", "", "reconcile an existing synthetic run")
	check := len(args) == 1 && args[0] == "check-settings"
	if !check && (args[0] != "synthetic" || flags.Parse(args[1:]) != nil || flags.NArg() != 0 ||
		(*resume != "" && (*keep || *omit))) {
		fmt.Fprintln(os.Stderr, "usage: khadga "+assessUsage+" | check-settings | synthetic [-settings] [-no-case-deadline] ([-omit] [-keep] | -resume DIR)")
		return 2
	}
	opt := synthetic.Options{Omit: *omit, Resume: *resume != "", NoCaseDeadline: *noCaseDeadline}
	if check || *useSettings {
		cfg, err := settings.Load()
		if err != nil {
			fmt.Fprintln(os.Stderr, "khadga:", err)
			return 1
		}
		if check {
			fmt.Println("Settings valid")
			return 0
		}
		opt.Settings = &cfg
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := *resume
	if root == "" {
		var err error
		root, err = os.MkdirTemp("", "khadga-synthetic-")
		if err != nil {
			fmt.Fprintln(os.Stderr, "khadga:", err)
			return 1
		}
		if *keep {
			fmt.Println("scratch:", root)
		} else {
			defer os.RemoveAll(root)
		}
	}
	result, err := synthetic.Run(ctx, root, opt)
	if result.Progress != "" {
		fmt.Printf("%s\nattempts=%d calls=%d\n", result.Progress, result.Attempts, len(result.Calls))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "khadga:", err)
		return 1
	}
	if result.Blocked {
		return 1
	}
	return 0
}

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

// Keep flag errors on stderr and print the full guide only on request.
func parseFlags(flags *flag.FlagSet, args []string, usage, guide string) error {
	flags.Usage = func() {}
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Printf("%s\n\n%s\n\n", usage, guide)
		flags.SetOutput(os.Stdout)
		flags.PrintDefaults()
	}
	return err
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
		if args[0] == "help" {
			args = []string{"-help"}
		}
	}
	if len(args) == 0 || args[0] == "practice" || args[0] == "assess" || strings.HasPrefix(args[0], "-") {
		if err := assess(args); err != nil {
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
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	var opt synthetic.Options
	var useSettings, keep bool
	var usage, guide, root string
	switch args[0] {
	case "check-settings":
		usage = "usage: khadga check-settings"
		guide = `Validate ~/.config/khadga/khadga.json without contacting the model.
Set model.host, model.port and model.id. Supply model.token for bearer
authentication or set model.auth to "none". Keep the file private (chmod 600).
For an optional tool kit, set sandbox.kit to its absolute path. This command
checks the path syntax. Investigation startup checks the installed tools.`
	case "synthetic":
		usage = `usage: khadga synthetic [-settings] [-no-case-deadline] [-omit] [-keep]
       khadga synthetic [-settings] [-no-case-deadline] -resume DIR`
		guide = "Test the Linux sandbox offline with generated data."
		flags.BoolVar(&useSettings, "settings", false, "apply local settings to the stub run")
		flags.BoolVar(&opt.Omit, "omit", false, "omit the export on both attempts")
		flags.BoolVar(&keep, "keep", false, "keep the new run and print its directory")
		flags.BoolVar(&opt.NoCaseDeadline, "no-case-deadline", false, "disable only the 48-hour case deadline")
		flags.StringVar(&root, "resume", "", "resume a saved synthetic run in `DIR`")
	default:
		fmt.Fprintln(os.Stderr, "Run 'khadga -h' for project options and commands.")
		return 2
	}
	err := parseFlags(flags, args[1:], usage, guide)
	if err == flag.ErrHelp {
		return 0
	}
	opt.Resume = root != ""
	if err != nil || flags.NArg() != 0 || (opt.Resume && (keep || opt.Omit)) {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	check := args[0] == "check-settings"
	if check || useSettings {
		cfg, _, err := settings.Load()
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
	if root == "" {
		root, err = os.MkdirTemp("", "khadga-synthetic-")
		if err != nil {
			fmt.Fprintln(os.Stderr, "khadga:", err)
			return 1
		}
		if keep {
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

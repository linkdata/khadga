package assessment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/sandbox"
)

var triagePrograms = []string{
	"target-info", "target-query", "mmls", "fsstat", "fls", "istat", "icat",
	"ifind", "ffind", "ils", "file", "od", "strings",
}

// WorkerCommand is shared by the CLI and the re-executed test binary.
func WorkerCommand(name string) func() error {
	switch name {
	case "triage-worker":
		return triageWorker
	case "triage-tools":
		return triageTools
	case "assessment-worker":
		return func() error { return Worker(context.Background()) }
	}
	return nil
}

type triageCommand struct {
	Program string   `json:"program"`
	Args    []string `json:"args"`
}

func (c triageCommand) valid() bool {
	if !slices.Contains(triagePrograms, c.Program) || c.Args == nil {
		return false
	}
	for _, arg := range c.Args {
		if arg == "" || strings.IndexByte(arg, 0) >= 0 {
			return false
		}
		// In particular, /proc can disclose the host's mount sources.
		if strings.Contains(arg, "/") && arg != "evidence/image.raw" && arg != sandbox.ImagePath {
			return false
		}
		// file can interpret its input as a list of other paths or a magic database.
		if c.Program == "file" && strings.HasPrefix(arg, "-") && !slices.Contains([]string{"-b", "-i", "-s", "--brief", "--mime", "--help", "--version"}, arg) {
			return false
		}
		// argparse accepts abbreviations and --option=value. Never load external plugins.
		opt, _, _ := strings.Cut(arg, "=")
		if strings.HasPrefix(c.Program, "target-") && len(opt) > 2 && strings.HasPrefix("--plugin-path", opt) {
			return false
		}
		if strings.HasPrefix(arg, "@") {
			return false // Do not expand response files as options.
		}
	}
	return true
}

const maxTriageCommand = 4 << 10

func decodeTriageCommand(data []byte) (triageCommand, error) {
	var c triageCommand
	if len(data) > maxTriageCommand || json.Unmarshal(data, &c, json.RejectUnknownMembers(true)) != nil || !c.valid() {
		return triageCommand{}, errors.New("invalid triage command")
	}
	return c, nil
}

const dissectCLI = `import sys
sys.path.append('/opt/venv/lib/python%d.%d/site-packages' % sys.version_info[:2])
sys.argv = sys.argv[1:]
if sys.argv[0] == 'target-info':
    from dissect.target.tools.info import main
else:
    from dissect.target.tools.query import main
sys.exit(main())`

// Replace the worker with one tool in a fresh read-only namespace.
func triageWorker() error {
	if err := sandbox.SelfTest(sandbox.Validate, false); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, maxTriageCommand+1))
	if err != nil {
		return err
	}
	c, err := decodeTriageCommand(data)
	if err != nil {
		return err
	}
	cmd := c.command(false)
	return syscall.Exec(cmd.Path, cmd.Args, cmd.Env)
}

// Probe each command using the same mounts as the examination.
func triageTools() error {
	if err := sandbox.SelfTest(sandbox.Validate, false); err != nil {
		return err
	}
	var available []string
	for _, name := range triagePrograms {
		cmd := triageCommand{Program: name}.command(true)
		if cmd.Run() == nil {
			available = append(available, name)
		}
	}
	return json.MarshalWrite(os.Stdout, available)
}

func (c triageCommand) command(probe bool) *exec.Cmd {
	argv := []string{c.Program}
	probeArg := "--version"
	path := "/usr/bin/" + c.Program
	env := []string{"PATH=/usr/bin:/bin", "HOME=/home/worker", "LANG=C", "TZ=UTC", "TERM=dumb", "NO_COLOR=1"}
	switch c.Program {
	case "target-info", "target-query":
		probeArg = "--help" // target-info requires a target even with --version.
		if _, err := os.Stat(sandbox.DissectPython); err != nil {
			break
		}
		path = sandbox.DissectPython
		argv = []string{path, "-I", "-B", "-S", "-c", dissectCLI, c.Program}
	case "file":
		probeArg = "/khadga" // A version check succeeds even without the magic database.
		env = append(env, "MAGIC=/usr/lib/file/magic.mgc")
	case "od", "strings":
	default:
		probeArg = "-V"
		kit := "/opt/kit/bin/" + c.Program
		if _, err := os.Stat(kit); err != nil {
			break
		}
		path = kit
		arch := "x86_64"
		if runtime.GOARCH == "arm64" {
			arch = "aarch64"
		}
		env = append(env, "LD_LIBRARY_PATH=/opt/kit/lib/"+arch+"-linux-gnu:/opt/kit/lib")
	}
	if probe {
		c.Args = []string{probeArg}
	}
	return &exec.Cmd{Path: path, Args: append(argv, c.Args...), Env: env}
}

package assessment

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/sandbox"
)

var triagePrograms = []string{
	"bash", "cat", "python3", "target-info", "target-query", "target-fs", "target-reg",
	"vol", "vmlinux-to-elf", "dwarf2json", "ksrc_build.py", "isf_type_hunt.sh", "isf_merge.py", "check_candidate.py",
	"mmls", "fsstat", "fls", "istat", "icat",
	"ifind", "ffind", "ils", "file", "od", "strings", "tcpdump", "clamscan",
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
	Command string `json:"command"`
}

func (c triageCommand) validate() error {
	if !nonblank(c.Command) || strings.IndexByte(c.Command, 0) >= 0 {
		return errors.New("command must contain a Bash script without NUL bytes")
	}
	// Linux MAX_ARG_STRLEN includes the terminating NUL.
	if limit := 32 * os.Getpagesize(); len(c.Command) >= limit {
		return fmt.Errorf("command exceeds %d bytes, split the script into smaller calls", limit-1)
	}
	return nil
}

const maxTriageCommand = 1 << 20

func decodeTriageCommand(data []byte) (triageCommand, error) {
	var c triageCommand
	if len(data) > maxTriageCommand || json.Unmarshal(data, &c, json.RejectUnknownMembers(true)) != nil {
		return triageCommand{}, errors.New("invalid triage command")
	}
	return c, c.validate()
}

// Replace the worker with the requested process in the offline analysis namespace.
func triageWorker() error {
	if err := prepareTriage(false); err != nil {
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
	cmd := c.command()
	if cmd.Err != nil {
		return cmd.Err
	}
	// No supervisor or runtime descriptors may reach scripts. The worker
	// has no procfs to enumerate them. close_range is common to both ABIs.
	runtime.LockOSThread()
	const closeRangeCloexec = 4
	if _, _, errno := syscall.Syscall(436, 3, uintptr(^uint32(0)), closeRangeCloexec); errno != 0 {
		return errno
	}
	err = syscall.Exec(cmd.Path, cmd.Args, os.Environ())
	if errors.Is(err, syscall.E2BIG) {
		return errors.New("Linux rejected the argument list, split the command into smaller calls")
	}
	return err
}

type triageDiscovery struct {
	Programs []string `json:"programs"`
	SHA256   string   `json:"sha256"`
}

// Probe each command with the examination's tool mounts and no evidence.
func triageTools() error {
	if err := prepareTriage(true); err != nil {
		return err
	}
	var available triageDiscovery
	h := sha256.New()
	if _, err := os.Stat("/opt"); err == nil {
		if err := hashToolPath(h, "/opt"); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, name := range triagePrograms {
		cmd := probeCommand(name)
		if cmd.Run() != nil {
			continue
		}
		available.Programs = append(available.Programs, name)
		fmt.Fprintf(h, "tool %q %q\n", name, cmd.Path)
		if err := hashToolPath(h, cmd.Path); err != nil {
			return err
		}
		if name == "file" {
			if err := hashToolPath(h, "/usr/lib/file/magic.mgc"); err != nil {
				return err
			}
		}
	}
	available.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	return json.MarshalWrite(os.Stdout, available)
}

// WalkDir visits files in lexical order. Hash a selected executable through
// its symlink, but record library aliases without following them out of the kit.
func hashToolPath(h io.Writer, root string) error {
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 && path != root {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "link %q %q\n", path, target)
			return nil
		}
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("invalid tool file %q", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		digest := sha256.New()
		if _, err := io.Copy(digest, f); err != nil {
			return err
		}
		fmt.Fprintf(h, "file %q %x\n", path, digest.Sum(nil))
		return nil
	})
}

func (c triageCommand) command() *exec.Cmd {
	return exec.Command("bash", "-o", "pipefail", "-c", "--", c.Command)
}

func probeCommand(name string) *exec.Cmd {
	flag := "--help"
	switch name {
	case "bash", "python3", "od", "strings", "tcpdump", "dwarf2json", "clamscan":
		flag = "--version"
	case "file":
		flag = "/khadga"
	case "isf_type_hunt.sh":
		flag = "/dev/null"
	case "mmls", "fsstat", "fls", "istat", "icat", "ifind", "ffind", "ils":
		flag = "-V"
	}
	return exec.Command(name, flag)
}

// Discovery and analysis must see the same tools, Python imports and data.
func prepareTriage(probe bool) error {
	if err := sandbox.ImageSelfTest(probe); err != nil {
		return err
	}
	if err := os.Chdir("/work"); err != nil {
		return err
	}
	triplet := "x86_64-linux-gnu"
	if runtime.GOARCH == "arm64" {
		triplet = "aarch64-linux-gnu"
	}
	var packages []string
	for _, env := range []string{"venv", "volatility3"} {
		paths, err := filepath.Glob("/opt/" + env + "/lib/python3.*/site-packages")
		if err != nil {
			return err
		}
		packages = append(packages, paths...)
	}
	os.Clearenv()
	for name, value := range map[string]string{
		"PATH": "/tmp/bin:/opt/python/bin:/opt/isf/scripts:/opt/isf/bin:/opt/isf/root/usr/bin:/opt/kit/bin:/usr/bin:/bin",
		"HOME": "/home/worker", "LANG": "C.UTF-8", "TZ": "UTC", "TERM": "dumb", "NO_COLOR": "1",
		// A name left in /work must not shadow a forensic tool's imports.
		"PYTHONSAFEPATH": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1", "PYTHONPATH": strings.Join(packages, ":"),
		"MAGIC":           "/usr/lib/file/magic.mgc",
		"LD_LIBRARY_PATH": "/opt/kit/lib/" + triplet + ":/opt/kit/lib",
		"ISF_TOOLS":       "/opt/isf", "KERNEL_SRC_DIR": "/opt/isf/source",
		"BISON_PKGDATADIR": "/opt/isf/root/usr/share/bison",
		"M4":               "/opt/isf/root/usr/bin/m4",
		"CPATH":            "/opt/isf/root/usr/include:/opt/isf/root/usr/include/" + triplet,
		"LIBRARY_PATH":     "/opt/isf/root/usr/lib/" + triplet,
	} {
		if err := os.Setenv(name, value); err != nil {
			return err
		}
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		return nil // No Python tools on this host.
	}
	if err := os.Mkdir("/tmp/bin", 0700); err != nil {
		return err
	}
	if err := os.Symlink(python, "/tmp/bin/python"); err != nil {
		return err
	}
	// Virtualenv entry points embed absolute host paths in their shebangs.
	// Recreate only the supported commands using the mounted interpreter.
	if len(packages) == 0 {
		return nil
	}
	for name, module := range map[string]string{
		"target-info": "dissect.target.tools.info", "target-query": "dissect.target.tools.query",
		"target-fs": "dissect.target.tools.fs", "target-reg": "dissect.target.tools.reg",
		"vol": "volatility3.cli", "volshell": "volatility3.cli.volshell",
		"vmlinux-to-elf": "vmlinux_to_elf.scripts.vmlinux_to_elf",
	} {
		script := "#!" + python + "\nimport sys\nfrom " + module + " import main\n"
		if name == "vol" || name == "volshell" {
			script += "sys.argv.insert(1, '--offline')\n"
			if _, err := os.Stat("/opt/symbols"); err == nil {
				script += "sys.argv[1:1] = ['-s', '/opt/symbols']\n"
			}
		}
		if err := os.WriteFile("/tmp/bin/"+name, []byte(script+"raise SystemExit(main())\n"), 0700); err != nil {
			return err
		}
	}
	return nil
}

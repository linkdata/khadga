package sandbox

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Specify the expected mounts independently of Activity.Allows. A missing
// file tests creation, while an existing one tests in-place modification.
var matrix = []struct {
	path     string
	initial  string
	writable []Activity
}{
	{"case-brief.md", "brief", nil},
	{"evidence/sample", "evidence", nil},
	{"03_venv/case/bin/fixture", "tool", nil},
	{"04_case/progress.md", "progress", nil},
	{"04_case/REPORT_DONE", "protected", nil},
	{"04_case/unlisted", "", nil},
	{"04_case/log.md", "log", []Activity{Analysis}},
	{"04_case/findings.md", "findings", []Activity{Analysis, Probe}},
	{"04_case/review.md", "review", []Activity{Review}},
	{"04_case/exports/prior.txt", "prior", []Activity{Analysis, Synthetic}},
	{"04_case/exports/synthetic.txt", "", []Activity{Analysis, Synthetic}},
	{"05_report/index.md", "report", []Activity{Draft, Fix}},
	{"05_report/part.md", "", []Activity{Draft, Fix}},
	{"05_report/cited-files.sha256", "manifest", nil},
}

type matrixTask struct {
	Activity   Activity
	HostSocket string
	HostTCP    string
}

func TestActivityMatrix(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("set KHADGA_SANDBOX_TEST=1 to run bubblewrap tests")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	socket := filepath.Join(private, "host.sock")
	unix, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close()
	t.Setenv("SSH_AUTH_SOCK", socket)
	host, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()

	for _, activity := range []Activity{Analysis, Probe, Draft, Fix, Review, Validate, Finalize, Synthetic} {
		t.Run(string(activity), func(t *testing.T) {
			project := t.TempDir()
			for _, target := range matrix {
				path := filepath.Join(project, target.path)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if target.initial != "" {
					if err := os.WriteFile(path, []byte(target.initial), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			task, err := json.Marshal(matrixTask{activity, socket, host.Addr().String()})
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			err = Run(ctx, Config{
				Project: project, Activity: activity, Binary: binary,
				Args:  []string{"-test.run=^TestMatrixWorker$", "--", "matrix-worker"},
				Stdin: bytes.NewReader(task), Stdout: &stdout, Stderr: &stderr,
			})
			if err != nil || !bytes.Contains(stdout.Bytes(), []byte("matrix complete")) {
				t.Fatalf("worker failed: %v\n%s%s", err, stdout.Bytes(), stderr.Bytes())
			}
			// Inspect the actual live paths after the namespace is gone.
			for _, target := range matrix {
				want := target.initial
				if slices.Contains(target.writable, activity) {
					want = "shell"
				}
				matrixContents(t, filepath.Join(project, target.path), want)
			}
		})
	}
}

func matrixContents(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if want == "" && errors.Is(err, os.ErrNotExist) {
		return
	}
	if want == "" || err != nil || string(data) != want {
		t.Errorf("%s = %q, %v; want %q (empty means absent)", path, data, err, want)
	}
}

func bashWrite(path string) error {
	return exec.Command("/bin/bash", "--noprofile", "--norc", "-c", `printf shell > "$1"`, "bash", path).Run()
}

// Run the very same Go test binary inside each fresh namespace. The marker
// in Args prevents the normal host test invocation from performing any writes.
func TestMatrixWorker(t *testing.T) {
	if os.Args[len(os.Args)-1] != "matrix-worker" {
		return
	}
	var task matrixTask
	if err := json.UnmarshalRead(os.Stdin, &task); err != nil {
		t.Fatal(err)
	}
	a := task.Activity
	if err := SelfTest(a, false); err != nil {
		t.Fatal(err)
	}
	if cwd, err := os.Getwd(); err != nil || cwd != Project {
		t.Fatalf("unexpected working directory %s: %v", cwd, err)
	}
	if _, err := os.Lstat(task.HostSocket); !errors.Is(err, os.ErrNotExist) || os.Getenv("SSH_AUTH_SOCK") != "" {
		t.Fatal("host socket or environment exposed")
	}
	if conn, err := net.DialTimeout("tcp4", task.HostTCP, time.Second); err == nil {
		conn.Close()
		t.Fatal("host loopback reachable")
	}
	// The same name must be fresh in every activity, even after a worker
	// left data in its temporary home and /tmp.
	for _, dir := range []string{"/tmp", os.Getenv("HOME")} {
		path := filepath.Join(dir, "matrix-canary")
		matrixContents(t, path, "")
		if err := os.WriteFile(path, []byte("scratch"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", ":").Run(); err != nil {
		t.Fatal(err)
	}
	for _, target := range matrix {
		path, want := target.path, target.initial
		matrixContents(t, path, want)
		check := func(tool string, allowed bool, err error) {
			if (err == nil) != allowed {
				t.Errorf("%s %s: error %v, allowed %t", tool, path, err, allowed)
			}
			if allowed {
				want = tool
			}
			matrixContents(t, path, want)
		}
		writable := slices.Contains(target.writable, a)
		// The synthetic file tool permits only one new export. The
		// underlying writable directory still permits shell writes.
		check("write", writable && (a != Synthetic || want == ""), Write(a, path, "write"))
		check("edit", writable && a != Synthetic, Edit(a, path, want, "edit"))
		check("shell", writable, bashWrite(path))
	}

	switch a {
	case Analysis:
		// Swap an allowed file for a symlink after the mount checks.
		const pivot = "04_case/exports/pivot"
		if err := Write(a, pivot, "original"); err != nil {
			t.Fatal(err)
		}
		for _, dest := range []string{"prior.txt", "../progress.md"} {
			if err := os.Remove(pivot); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dest, pivot); err != nil {
				t.Fatal(err)
			}
			if Write(a, pivot, "forged") == nil || Edit(a, pivot, "shell", "forged") == nil {
				t.Fatal("file tool accepted swapped symlink")
			}
		}
		if bashWrite(pivot) == nil {
			t.Fatal("shell wrote progress through a symlink")
		}
	case Draft, Fix:
		// Replacing a protected name must fail even with a writable parent.
		if err := os.Rename("05_report/part.md", "05_report/cited-files.sha256"); err == nil {
			t.Fatal("replaced citation manifest")
		}
	}
	fmt.Println("matrix complete")
}

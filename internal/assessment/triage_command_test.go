package assessment

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestTriageCommandValidation(t *testing.T) {
	for _, name := range triagePrograms {
		for _, probe := range []bool{false, true} {
			cmd := triageCommand{Program: name}.command(probe)
			if !slices.Contains(cmd.Env, "TERM=dumb") || !slices.Contains(cmd.Env, "NO_COLOR=1") {
				t.Fatalf("missing plain output settings for %s", name)
			}
		}
	}
	for _, raw := range []string{
		`null`, `{}`, `{"program":"od"}`, `{"program":"od","args":null}`,
		`{"program":"od","args":[null]}`, `{"program":"od","args":["x\u0000y"]}`,
		`{"program":"od","args":[],"extra":true}`, `{"program":"od","program":"od","args":[]}`,
		`{"program":"/usr/bin/od","args":[]}`, `{"program":"sh","args":["-c","id"]}`,
		`{"program":"target-query","args":["--plugin-path","evidence"]}`,
		`{"program":"target-info","args":["--pl=evidence"]}`,
		`{"program":"strings","args":["@evidence"]}`,
		`{"program":"target-query","args":["@evidence"]}`,
		`{"program":"od","args":[]}` + strings.Repeat(" ", maxTriageCommand),
		`{"program":"strings","args":["../proc/self/mountinfo"]}`,
		`{"program":"od","args":["/proc/self/environ"]}`,
		`{"program":"file","args":["-bf","evidence/image.raw"]}`,
		`{"program":"file","args":["--files-from","evidence/image.raw"]}`,
	} {
		if _, err := decodeTriageCommand([]byte(raw)); err == nil {
			t.Fatalf("accepted %.80q", raw)
		}
	}
	c, err := decodeTriageCommand([]byte(`{"program":"target-query","args":["-f","* ; b","evidence/image.raw"]}`))
	if err != nil {
		t.Fatal(err)
	}
	cmd := c.command(false)
	if !slices.Contains([]string{sandbox.DissectPython, "/usr/bin/target-query"}, cmd.Path) ||
		!slices.Equal(cmd.Args[len(cmd.Args)-4:], []string{"target-query", "-f", "* ; b", "evidence/image.raw"}) {
		t.Fatalf("arguments changed: %q", cmd.Args)
	}
}

func TestTriageCommandSandbox(t *testing.T) {
	kit := os.Getenv("KHADGA_TEST_KIT")
	if kit == "" || os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires a trusted KHADGA_TEST_KIT and bubblewrap")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := sandbox.Config{
		Project: projectWith(t, map[string]string{"evidence/test.img": string(diskImage())}), Image: "test.img",
		Activity: sandbox.Validate, ProjectMode: true, Kit: kit, Binary: binary,
	}
	got, err := availableTools(t.Context(), cfg)
	if err != nil || !slices.Contains(got, "target-info") || !slices.Contains(got, "target-query") || !slices.Contains(got, "mmls") {
		t.Fatalf("discovery: %q, %v", got, err)
	}
	var out, diag bytes.Buffer
	cfg.Args = []string{"triage-worker"}
	cfg.Stdout, cfg.Stderr = &out, &diag
	cfg.Stdin = strings.NewReader(`{"program":"target-info","args":["-j","evidence/image.raw"]}`)
	if err := sandbox.Run(t.Context(), cfg); err != nil || !strings.Contains(out.String(), `"disks"`) {
		t.Fatalf("target-info: %s %s: %v", &out, &diag, err)
	}
}

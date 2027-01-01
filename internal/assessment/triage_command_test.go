package assessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

func testInputs(t *testing.T, project string) []sandbox.Input {
	t.Helper()
	inv, err := projectInventory(project, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	return inv.Inputs
}

func TestTriageRequiresBash(t *testing.T) {
	probe := func(_ context.Context, cfg sandbox.Config) error {
		return json.MarshalWrite(cfg.Stdout, triageDiscovery{Programs: []string{"od"}, SHA256: hash("od")})
	}
	if _, err := availableTools(t.Context(), sandbox.Config{}, probe); err == nil || !strings.Contains(err.Error(), "Bash") {
		t.Fatalf("expected a missing Bash diagnostic, got %v", err)
	}
}

func TestTriageCommandValidation(t *testing.T) {
	for _, name := range []string{"tcpdump", "clamscan"} {
		if !slices.Equal(probeCommand(name).Args, []string{name, "--version"}) {
			t.Fatalf("expected a version probe for %s", name)
		}
	}
	for _, raw := range []string{
		`null`, `{}`, `{"command":null}`, `{"command":" "}`, `{"command":["pwd"]}`,
		`{"command":"x\u0000y"}`, `{"command":"pwd","extra":true}`, `{"command":"pwd","command":"od"}`,
		`{"program":"bash","args":["-c","id"]}`, `{"command":"od"}` + strings.Repeat(" ", maxTriageCommand),
	} {
		if _, err := decodeTriageCommand([]byte(raw)); err == nil {
			t.Fatalf("accepted %.80q", raw)
		}
	}
	c, err := decodeTriageCommand([]byte(`{"command":"target-query -f '* ; b' /project/evidence/S1"}`))
	if err != nil {
		t.Fatal(err)
	}
	cmd := c.command()
	if !slices.Equal(cmd.Args, []string{"bash", "-o", "pipefail", "-c", "--", "target-query -f '* ; b' /project/evidence/S1"}) {
		t.Fatalf("arguments changed: %q", cmd.Args)
	}
}

func TestTriageToolFingerprint(t *testing.T) {
	dir := projectWith(t, map[string]string{"bin/probe": "original", "lib/pkg/module.py": "original"})
	path := filepath.Join(dir, "bin/tool")
	if err := os.Symlink("probe", path); err != nil {
		t.Fatal(err)
	}
	digest := func() string {
		t.Helper()
		h := sha256.New()
		for _, root := range []string{path, filepath.Join(dir, "lib")} {
			if err := hashToolPath(h, root); err != nil {
				t.Fatal(err)
			}
		}
		return string(h.Sum(nil))
	}
	before := digest()
	if digest() != before {
		t.Fatal("unstable tool fingerprint")
	}
	for _, file := range []string{"bin/probe", "lib/pkg/module.py"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("modified"), 0600); err != nil {
			t.Fatal(err)
		}
		after := digest()
		if after == before {
			t.Fatalf("missed change to %s", file)
		}
		before = after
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
		Project:  projectWith(t, map[string]string{"evidence/test.img": string(diskImage())}),
		Activity: sandbox.Validate, ProjectMode: true, Kit: kit, Binary: binary,
	}
	cfg.Inputs = testInputs(t, cfg.Project)
	got, err := availableTools(t.Context(), cfg, sandbox.Run)
	if err != nil || len(got.SHA256) != 64 || !slices.Contains(got.Programs, "target-info") || !slices.Contains(got.Programs, "target-query") || !slices.Contains(got.Programs, "mmls") {
		t.Fatalf("discovery: %+v, %v", got, err)
	}
	var out, diag bytes.Buffer
	cfg.Args = []string{"triage-worker"}
	cfg.Stdout, cfg.Stderr = &out, &diag
	cfg.Stdin = strings.NewReader(`{"command":"target-info -j /project/evidence/S1"}`)
	if err := sandbox.Run(t.Context(), cfg); err != nil || !strings.Contains(out.String(), `"disks"`) {
		t.Fatalf("target-info: %s %s: %v", &out, &diag, err)
	}
}

// Exercise the optional memory tools against a generated banner. A banner
// hit alone makes no claim about kernel structures or process enumeration.
func TestTriageMemorySandbox(t *testing.T) {
	kit := os.Getenv("KHADGA_TEST_KIT")
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" || kit == "" {
		t.Skip("requires a trusted KHADGA_TEST_KIT and bubblewrap")
	}
	if _, err := os.Stat(filepath.Join(kit, "volatility3")); os.IsNotExist(err) {
		t.Skip("optional Volatility environment absent")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const banner = "Linux version 6.1.23-generated (build) #1 SMP"
	mem := make([]byte, 1<<20)
	copy(mem[0x1200:], banner)
	cfg := sandbox.Config{
		Project:  projectWith(t, map[string]string{"evidence/private-name.img": string(mem), "note.txt": "private"}),
		Activity: sandbox.Validate, ProjectMode: true, Kit: kit, Binary: binary,
	}
	cfg.Inputs = testInputs(t, cfg.Project)
	got, err := availableTools(t.Context(), cfg, sandbox.Run)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bash", "python3", "vol"}
	if _, err := os.Stat(filepath.Join(kit, "linux-isf/scripts/GUIDE.md")); err == nil {
		want = append(want, "ksrc_build.py", "dwarf2json", "isf_type_hunt.sh", "isf_merge.py", "check_candidate.py", "vmlinux-to-elf")
	}
	for _, tool := range want {
		if !slices.Contains(got.Programs, tool) {
			t.Errorf("missing %s from %v", tool, got.Programs)
		}
	}
	const script = `set -eu
[[ "$PWD" == /work && "$TERM" == dumb && "$NO_COLOR" == 1 ]]
[[ ! -e /project/note.txt && ! -e /project/evidence/private-name.img && ! -e /proc/self/mountinfo ]]
[[ ! -e case && ! -e evidence && ! -e /run/khadga.sock ]]
[[ -z "${PRIVATE_SENTINEL-}" && -z "${KHADGA_OUTER_NET-}" ]]
if false | true; then exit 1; fi
if command -v ksrc_build.py >/dev/null; then
    [[ -r "$ISF_TOOLS/scripts/GUIDE.md" && ! -w "$ISF_TOOLS/scripts/GUIDE.md" ]]
fi
python - <<'PY'
import os, socket, sqlite3, zipfile, volatility3
assert os.listdir('/proc') == []
assert [name for _, name in socket.if_nameindex()] == ['lo']
for fd in range(3, 64):
    try:
        os.fstat(fd)
    except OSError:
        continue
    raise AssertionError(f"unexpected open descriptor {fd}")
with zipfile.ZipFile("test.zip", "w") as archive:
    archive.writestr("event", "sample".encode("utf-16"))
with zipfile.ZipFile("test.zip") as archive, sqlite3.connect("test.db") as db:
    db.execute("create table events(name)")
    db.execute("insert into events values(?)", (archive.read("event").decode("utf-16"),))
    print(db.execute("select name from events").fetchone()[0])
PY
vol -q -f /project/evidence/S1 banners.Banners | awk '/Linux version/ {print}'`
	raw, err := json.Marshal(triageCommand{Command: script})
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	cfg.Args = []string{"triage-worker"}
	cfg.Stdout, cfg.Stderr = &out, &diag
	cfg.Stdin = bytes.NewReader(raw)
	t.Setenv("PRIVATE_SENTINEL", "hidden")
	if err := sandbox.Run(t.Context(), cfg); err != nil || !strings.HasPrefix(out.String(), "sample\n") || !strings.Contains(out.String(), banner) || !strings.Contains(out.String(), "0x1200") {
		t.Fatalf("analysis: %v\n%s\n%s", err, &out, &diag)
	}
}

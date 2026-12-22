package assessment

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

func TestSandboxTriageKernelBuild(t *testing.T) {
	kit, tag := os.Getenv("KHADGA_TEST_KIT"), os.Getenv("KHADGA_TEST_KERNEL_TAG")
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" || kit == "" || tag != "v4.9.337" {
		t.Skip("requires KHADGA_SANDBOX_TEST=1, KHADGA_TEST_KIT and KHADGA_TEST_KERNEL_TAG=v4.9.337")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Verify the donor before the sandbox discards its scratch filesystem.
	const script = `set -eu
[[ "$PWD" == /work && "$ISF_TOOLS" == /opt/isf && "$KERNEL_SRC_DIR" == /opt/isf/source ]]
trap 'if [[ -f build/build.log ]]; then tail -n 40 build/build.log >&2; fi' ERR
ksrc_build.py --tag "$1" --arch "$(uname -m)" --defconfig --jobs 2 --out build --no-default-objs --objs fs/file.o >&2
schemas=$(python -c 'from pathlib import Path; import volatility3; print(Path(volatility3.__file__).parent / "schemas")')
python "$ISF_TOOLS/tests/validate_isf.py" "$schemas" build/donor.json.xz >&2
python3 - "$1" <<'PY'
import hashlib, json, lzma, sys
from pathlib import Path

manifest = json.loads(Path("build/manifest.json").read_bytes())
assert manifest["tag"] == sys.argv[1]
assert manifest["objects"] == ["fs/file.o"] and not manifest["objects_failed"]
data = Path("build/donor.json.xz").read_bytes()
assert hashlib.sha256(data).hexdigest() == manifest["donor_sha256"]
types = json.loads(lzma.decompress(data))["user_types"]
assert types["files_struct"]["size"] > 0
print("verified files_struct")
PY`
	raw, err := json.Marshal(triageCommand{Program: "bash", Args: []string{"-c", script, "build-test", tag}})
	if err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	cfg := sandbox.Config{
		Project: projectWith(t, map[string]string{"evidence/test.img": string(diskImage())}), Image: "test.img",
		Activity: sandbox.Validate, ProjectMode: true, Kit: kit, Binary: binary,
		Args: []string{"triage-worker"}, Stdin: bytes.NewReader(raw), Stdout: &out, Stderr: &diag,
	}
	if err := sandbox.Run(t.Context(), cfg); err != nil || out.String() != "verified files_struct\n" {
		t.Fatalf("offline kernel build: %v\n%s%s", err, &out, &diag)
	}
}

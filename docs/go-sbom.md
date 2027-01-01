# Go agent software bill of materials

| Component | Version | Origin and supplier |
|---|---|---|
| `github.com/linkdata/khadga` | Development checkout | Khadga project, local source in `cmd/khadga`, `internal/` and `skills/` |
| Go toolchain and bundled standard library, including test support | 1.27.3 | [Origin at Google](https://go.dev/doc/faq#creating_a_new_language), [Go team at Google and contributors](https://go.dev/project), [official Go distribution](https://go.dev/dl/#go1.27.3) |

No external Go modules, C libraries, model weights or forensic tools are
part of the synthetic agent. Both Linux targets use the same Go release.

The binary embeds the [investigation guides](../skills/dfir-investigation/SKILL.md)
and [report skill and template](../skills/findings-report/). Live triage
can consult them offline. The generated report exercise uses the report
materials with its own fixture and checks.

The Linux host supplies [bubblewrap](https://github.com/containers/bubblewrap)
at `/usr/bin/bwrap` for sandboxed execution (tested with 0.11.1). The guest
exercise uses `/bin/bash` and `/usr/bin/od` with hex and ASCII output
(tested with Bash 5.3.9 and uutils coreutils 0.10.0). Khadga records their
versions with the command. The tests also use `/bin/sleep`. These programs are separate
from the static Go binary and are never downloaded by the build.

The supervisor embeds a [cache helper](../internal/virustotal/cache.py)
for [VirusTotal lookups](settings.md#virustotal-lookups). It runs with
the host's isolated `/usr/bin/python3` and its standard `sqlite3` module.

The [optional triage tools](development.md#triage-tools) include
Bash, Python 3, `file`, `od`, `strings`, Sleuth Kit, Dissect and Volatility 3.
Linux symbol preparation can also use `dwarf2json`, `vmlinux-to-elf`,
the offline ISF scripts, Git, a compiler and preverified kernel sources.
The examiner supplies these separately. Record the versions installed
on the examination host when retaining a run.

QEMU and a Linux guest are optional inputs to fixture preparation for the
[synthetic assessment](go-assessment.md). Khadga consumes a capture and
generates the disk image in Go. The test suite requires no VM, model server
or gateway credentials.

## Toolchain verification

Compare the build host's distribution archive with the [published
SHA-256 checksums](https://go.dev/dl/#go1.27.3) before extracting it into
an empty directory.

```text
65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40  go1.27.3.linux-amd64.tar.gz
a06e99309dbcbdca1a8ccd2282c3ee146e55930886e26b4f1193269587165f49  go1.27.3.linux-arm64.tar.gz
```

For the first build, Go's `cmd/distpack` repacked a scratch copy of the
installed Linux amd64 tree. The archive matched the amd64 checksum above.
The extracted files matched the installed tree. The arm64 target was
cross-compiled on amd64.

## Offline build and inspection

Run from the module root. The non-standard package list should contain only
Khadga packages and their test binaries. Each binary should show the main
module, no dependency modules, the target architecture and `CGO_ENABLED=0`.

```sh
set -eu
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOWORK=off CGO_ENABLED=0
test "$(go env GOVERSION)" = go1.27.3
go list -m all
go list -buildvcs=false -deps -test -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./...
out=$(mktemp -d)
for arch in amd64 arm64; do
    bin="$out/khadga-linux-$arch"
    GOOS=linux GOARCH="$arch" go build -buildvcs=false -trimpath -o "$bin" ./cmd/khadga
    go version -m "$bin"
    sha256sum "$bin"
done
```

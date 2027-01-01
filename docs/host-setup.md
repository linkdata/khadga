# Prepare a Khadga host

Use a **Linux amd64 or arm64** host for both Windows and Linux evidence.
Run Khadga as an unprivileged user. The package names below are for Ubuntu
26.04. Use equivalent packages on other distributions.

| Goal | Install |
|---|---|
| Offline practice, inventory and text projects | Khadga, bubblewrap, Bash and coreutils |
| Build or test the kit | Go as specified in [go.mod](../go.mod) and a source checkout |
| Blind triage | A permitted Chat Completions gateway and useful tools for the target |
| Disk analysis | Sleuth Kit, Dissect, file, binutils and data processing utilities |
| Memory analysis | Volatility 3 and matching offline symbols |
| Build Linux symbols locally | Optional ISF tools, build dependencies and verified kernel sources |

## 1. Prepare Linux

Use a merged `/usr` system with working unprivileged user namespaces,
loopback networking and [these kernel features](development.md#linux-sandbox).
For triage, allow temporary executables in `/var/tmp` for the Python wrappers.
Leave space there and on the project volume for exported data, logs and
working files. Khadga sets no disk quota. After a crash, treat any leftover
`/var/tmp/khadga-*` directories as sensitive case material.

An administrator can install the base packages with APT. Git is useful
for obtaining the source. Install CA certificates for HTTPS.

```sh
sudo apt-get update
sudo apt-get install bubblewrap bash coreutils git ca-certificates
uname -m
/usr/bin/bwrap --help | grep -E 'bind-fd|disable-userns|assert-userns-disabled'
```

Look for `x86_64` or `aarch64` and all four options `--bind-fd`,
`--ro-bind-fd`, `--disable-userns` and `--assert-userns-disabled`.
Khadga calls `/usr/bin/bwrap` directly. Version 0.11.1 has these options.

## 2. Install and check Khadga

If you already have the binary on `PATH`, skip to `khadga synthetic`.
Otherwise install Go 1.27.3 for this checkout. Check
[the archive checksum](go-sbom.md#toolchain-verification) and put the
toolchain's `bin` directory on `PATH`. Check the version even if Go came
from the distribution. From the repository root, as the examiner, run

```sh
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOWORK=off CGO_ENABLED=0
go version
mkdir -p "$HOME/.local/bin"
GOBIN="$HOME/.local/bin" go install -buildvcs=false -trimpath ./cmd/khadga
export PATH="$HOME/.local/bin:$PATH"
command -v khadga
khadga synthetic
```

Keep `$HOME/.local/bin` on your login `PATH`. Expect a checked
`[x] S.1` and exit status 0. This exercises the sandbox with a local stub
and generated data. It needs no settings, credentials or evidence. If
bubblewrap reports a permission error, check the host's user namespace,
AppArmor and container policies with the administrator. Preserve isolation.

For [offline practice](go-assessment.md#offline-practice), stop here and
run `khadga practice` in a separate project with generated records.

## 3. Add forensic tools for triage

For [VirusTotal hash lookups](settings.md#virustotal-lookups) and the
offline cache tests, verify the host Python SQLite module with
`/usr/bin/python3 -I -S -c 'import sqlite3; print(sqlite3.sqlite_version)'`.
The model needs no network access or API key in its tool kit.

Choose the groups you need. These packages add commands for the worker's
shell. Khadga advertises a [subset](../internal/assessment/triage_command.go)
to the model after checking that each command starts.

```sh
# General analysis, text, archives, JSON, SQLite and arithmetic
sudo apt-get install python3 file libmagic-mgc binutils grep sed gawk findutils \
  jq sqlite3 unzip bc ripgrep

# Partitions, filesystems, timelines and file recovery
sudo apt-get install sleuthkit

# Offline packet capture analysis
sudo apt-get install tcpdump

# Optional Windows event logs, Registry, ESE databases and shadow copies
sudo apt-get install libevtx-utils libregf-utils libesedb-utils libvshadow-utils
```

Check for `/usr/lib/file/magic.mgc` and try `mmls -V` for disk analysis.
The worker mounts `/usr/bin` and `/usr/lib` read-only. Tools installed in
a home directory or `/usr/local` need a configured kit. Dependencies in
`/usr/share` or `/etc` can also be unavailable. Verify important features
inside the sandbox with generated inputs.

For optional antivirus checks, provision `clamscan` and signed ClamAV
databases on the host. A system installation alone may depend on
`/var/lib/clamav`, which is outside the worker. Place a verified snapshot
under `$kit/root/usr/lib/clamav/db` and supply a launcher under
`$kit/root/usr/bin/clamscan` that runs the scanner with
`--database=/opt/kit/lib/clamav/db`. Include its certificate directory
and required libraries. Keep the updater outside the worker. Verify a
file scan and signature loading offline before use. Freeze the snapshot
for the investigation and record its age.

### Python kit for Dissect and Volatility

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) for
this recipe. Use a new, private kit directory outside any project. Keep
credentials, evidence and personal files out of the kit. Both environments
must resolve to the **same Python executable**. Use Python 3.13 here.
Dissect Target 3.25.1 imports `glob._Globber`, which fails on Python 3.14.

With `dissect.eventlog` 3.11, buffering EVTX records can silently change
timestamps and user IDs. The [event log guide](../skills/dfir-investigation/references/windows-events.md)
shows how to copy field values as each record is read.

Run as the examiner during provisioning, with access to the Python
runtime and package downloads. Omit either tool group if unused.

```sh
umask 077
kit="$HOME/.local/share/khadga-kit"
mkdir -p "$kit"
export UV_PYTHON_INSTALL_DIR="$kit/runtimes"
uv python install --no-bin 3.13
py=$(uv python find --managed-python --no-project 3.13)

# Disk
uv venv --no-project --python "$py" "$kit/venv"
uv pip install --python "$kit/venv/bin/python3" --only-binary :all: \
  'dissect.target==3.25.1' dissect.extfs dissect.fat dissect.esedb dissect.shellitem backports.zstd

# Memory
uv venv --no-project --python "$py" "$kit/volatility3"
uv pip install --python "$kit/volatility3/bin/python3" --only-binary :all: \
  'volatility3==2.28.2' capstone pycryptodome yara-python
```

For broader disk coverage, install the groups you need in the Dissect
environment. The first adds Jump Lists, WMI, event traces, thumbnail
caches and Common Log File System logs. The second adds filesystem and
archive readers. The Dissect `icat` plugin imports `dissect.xfs` even for
NTFS. Sleuth Kit's `icat` works independently.

```sh
uv pip install --python "$kit/venv/bin/python3" --only-binary :all: \
  'dissect.ole>=3,<4' 'dissect.cim>=3,<4' 'dissect.etl>=3,<4' \
  'dissect.thumbcache>=1,<2' 'dissect.clfs>=1,<2'
uv pip install --python "$kit/venv/bin/python3" --only-binary :all: \
  'dissect.xfs>=3,<4' 'dissect.squashfs>=1,<2' 'dissect.ffs>=3,<4' 'dissect.archive>=1,<2'
uv pip check --python "$kit/venv/bin/python3"
PYTHONDONTWRITEBYTECODE=1 "$kit/venv/bin/target-query" -f jumplist.automatic_destination --help
```

The last command checks the Jump List plugin. Substitute another required
function if needed. A startup check cannot establish that the reader
supports a specific artifact version.

Volatility runs offline. Stage matching symbols under `$kit/symbols/`.
For Windows, match the kernel PDB name, GUID and age. Use the
[official symbol packs and checksums](https://github.com/volatilityfoundation/volatility3#symbol-tables)
or [convert a matching PDB](https://volatility3.readthedocs.io/en/latest/symbol-tables.html#windows-symbol-tables)
on the host. Preserve the `windows/<name>.pdb/<GUID>-<age>.json.xz`
layout for individual compressed tables. A small set of matching tables
reduces indexing time because each sandbox command starts with a fresh home.
Check the installed identifiers before a run.

```sh
PYTHONDONTWRITEBYTECODE=1 "$kit/volatility3/bin/vol" -q --offline \
  -s "$kit/symbols" isfinfo.IsfInfo
```

Listing a table confirms discovery. Use `windows.info` in the sandbox
to check that Volatility can use it with the capture.

For Linux kernel builds, separately supply the ISF scripts, `dwarf2json`,
`vmlinux-to-elf`, Git, GCC, make, binutils, flex, bison, m4, headers and
verified source. See the [kit layout](development.md#triage-tools) and
[optional build test](development.md#triage-tests). The repository does
not supply this build kit.

## 4. Verify the kit before opening a case

These checks require Go and the source checkout. Run from the repository
root, adjusting the kit path if needed. No gateway is contacted.

```sh
kit="$HOME/.local/share/khadga-kit"
KHADGA_SANDBOX_TEST=1 KHADGA_TEST_KIT="$kit" \
  go test -count=1 -v -run '^TestTriage(Command|Memory)Sandbox$' ./internal/assessment
```

Look for `PASS` on each intended test. `TestTriageCommandSandbox` needs
Dissect and `mmls`. `TestTriageMemorySandbox` skips if the Volatility
environment is absent. Its generated banner check does not verify symbols
for a specific target. For a memory-only kit, select just
`^TestTriageMemorySandbox$`. Record package versions and keep the kit and
system tools unchanged across restarts. Khadga fingerprints mounted kit
files. Set `PYTHONDONTWRITEBYTECODE=1` when running kit tools on the host
to avoid adding Python cache files.

## 5. Configure the model and tools

Use [private settings](settings.md) in `~/.config/khadga/khadga.json`.
Choose a gateway and models authorized to receive data from any
evidence file. Store a bearer credential in `model.token`, or set `model.auth` to
`none` for a keyless server. Protect the file with mode `0600`.

If you prepared a kit above, run `realpath "$kit"` and copy the resulting
absolute path into [`sandbox.kit`](settings.md#forensic-tool-kit). Omit
that field to use system tools alone. Run `khadga check-settings` to
validate the settings locally without contacting the server.

Follow [blind triage](go-assessment.md#blind-disk-and-memory-triage) to
prepare a private project with one verified raw working copy. From that
project run `khadga` and check the tool list printed at startup. Use
`-kit DIR` to override the configured path. Repeat the same command to
resume. Protect the project, chat and exports as case material.

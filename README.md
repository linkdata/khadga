# Khadga

Khadga investigates disk images and memory captures on Linux. It runs forensic
tools in a sandbox and writes a draft for an examiner to verify.

## Set up once

[Prepare the host](docs/host-setup.md) and run `khadga synthetic` to test
the sandbox offline. Configure a [Chat Completions model](docs/settings.md)
in `~/.config/khadga/khadga.json`, including `model.token` for bearer
authentication. If you installed a forensic tool kit, set
[`sandbox.kit`](docs/settings.md#forensic-tool-kit) to its absolute path.
Run `khadga check-settings` to validate the private file.

**Starting an investigation allows the configured model and reviewer to
receive data from any evidence file.** Use only approved servers.
A configured [VirusTotal key](docs/settings.md#virustotal-lookups) also
allows SHA-256 queries by default. To keep them local, pass
`-no-virustotal` on every start or resume.

## Start or resume

Create a private folder outside the checkout for **one machine**. Put
verified copies of its disks, memory captures and any supporting files
in `evidence/`. Start Khadga from the parent folder.

```sh
umask 077
mkdir -p foobar/evidence
# Place the files in foobar/evidence/ before continuing.
cd foobar
khadga
```

Repeat the same command in the same folder after an interruption. Keep
the evidence, settings, tools and project files intact. For a directed
investigation, put questions in `questions.md` alongside `evidence/` and
start with `khadga -brief questions.md`. Otherwise the investigation starts
blind. Use `khadga -kit DIR` to override the configured kit or `khadga -h`
for help.

## Follow and verify

- Before hashing evidence, Khadga lists available and missing tools.
  The count shows how many passed the sandbox checks out of those tested.
  Check that the tools you need are available.
- Watch the live chat on stdout or read `.khadga/chat.jsonl` later.
  Keep both private. JSON metrics are in `.khadga/metrics.json`.
- Match source names such as `S1` to files and hashes in `case/inventory.json`.
- Follow `case/progress.md`. To request an interim report, run
  `touch .khadga/report-now` from another terminal in the project folder.
- At `TRIAGE_DRAFT`, check `case/triage.md` against the evidence and read
  any critiques in `case/reviews/`. Only the examiner can authorize release.
- Run `khadga` again in a completed project to verify the saved files and
  locate the draft offline. To investigate again, preserve the original
  project and start in a new folder with verified copies of the evidence.

For offline text checks and generated images, use
[`khadga practice`](docs/go-assessment.md#offline-practice).

[Investigation and assessment guide](docs/go-assessment.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)

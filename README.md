# Khadga

Khadga checks observations against small text exports from forensic tools.
It runs on Linux. The default model is an offline stub.

The planned workflow is one folder per investigation. Put evidence in
`foobar/evidence/`, enter `foobar/` and run `khadga` to start or resume.
Optional text files in the project root will give the model instructions
and context. Today, bare `khadga` prints usage. Use the export check below.

## Install

Use Linux on amd64 or arm64 with [bubblewrap and user namespaces](docs/development.md#linux-sandbox).
From the checkout, build once with Go 1.27.3.

```sh
CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go install -buildvcs=false ./cmd/khadga
export PATH="$(go env GOPATH)/bin:$PATH"
```

## Check text exports

Select 1–8 regular UTF-8 files with 2–200 nonblank lines and at most
8 KiB **in total**. Use LF line endings. Try this offline example.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
printf 'time=09:00 port=3051\ntime=09:05 port=3051\n' > service.txt
printf 'time=09:02 path=/data/example\n' > access.txt
khadga assess -export service.txt -export access.txt
```

Khadga prints a private run directory and shows the chat as it works.
Open `project/04_case/findings.md` there. Check each cited line against
`project/evidence/S1.txt`, `S2.txt` and so on, in command-line order.
**`PROBE_PASSED`** means each source has a supported literal observation
and the review passed. The offline stub scripts the review. Assess the
significance of the observations yourself.

Before using a [private model](docs/go-assessment.md#use-a-private-model),
check that **every selected line** may be shared with it. Keep the run
directory private.

After an interruption, use `khadga assess -resume DIR` with the printed
directory and repeat any gateway flags.

[Practice assessment and chat logs](docs/go-assessment.md) · [Settings](docs/settings.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)

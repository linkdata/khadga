# Local settings

Starting or resuming an investigation uses the configured Chat Completions
model. Choose a server and any reviewer authorized to receive case data.
Verifying a [completed investigation](go-assessment.md#reopen-or-resume),
[offline practice](go-assessment.md#offline-practice) and `khadga synthetic`
need no configuration.

Create `~/.config/khadga/khadga.json` outside the checkout and all projects.
Use a private editor and restrict access **before** entering a real token.

```sh
umask 077
mkdir -p ~/.config/khadga
touch ~/.config/khadga/khadga.json
chmod 600 ~/.config/khadga/khadga.json
```

Use the following example with your own host, port, model ID and token.
Replace `sandbox.kit` with your tool kit path or omit it for system tools only.
The token is stored in plaintext. Keep the file and any backups private.
Run `khadga check-settings` to validate it locally without contacting the
model. For a keyless server, see [connection and authentication](#connection-and-authentication).

```json
{
  "model": {
    "scheme": "https",
    "host": "stub.invalid",
    "port": 8080,
    "auth": "bearer",
    "token": "replace-with-your-token",
    "id": "synthetic",
    "context_tokens": 65536,
    "inner_port": 11434
  },
  "limits": {
    "first_output": "60m",
    "item": "4h",
    "turns": 32,
    "handoff_percent": 50
  },
  "sandbox": {
    "kit": "/opt/khadga-kit",
    "read_only_mounts": []
  }
}
```

Set `model.host`, `model.port` and `model.id`. Bearer authentication also
requires `model.token`. Use a hostname or
IP address without a URL scheme, a port from 1 to 65535 and a nonblank model
ID of at most 512 bytes. The relay port uses the same range. Time limits
take positive Go durations such as `250ms` or `1h15m`. Mount entries must
be clean absolute paths.

`limits.item` and the 48-hour case deadline apply to practice runs.
Live triage has no overall deadline. Commands default to 15 minutes.
The model can set `timeout` on an individual `run` call in whole seconds
from 1 to 14,400. This field belongs to the tool call.
To request an interim report, run `touch .khadga/report-now` in the project.

`limits.turns` is a positive integer (default 32). It limits practice
sessions. The export check requires at least four turns and caps each
session at five. In blind triage the investigator has no turn cap.
The same setting limits attempts to complete a critic request after
interruptions. Completed record lookups do not consume those attempts.

The [investigation skill](../skills/dfir-investigation/steps/collection.md)
guides follow-up. The analyst pursues material questions while useful
checks remain. Live triage has no revision count. The
[generated report exercise](go-assessment.md#full-report-exercise)
has its own fixed correction limit.

### VirusTotal lookups

The analyst can look up one file SHA-256 at a time. **Configuring a key
enables online queries by default** for new and resumed investigations.
Without a key, Khadga only checks the local cache.

Use `khadga -no-virustotal` for cache-only access even with a key.
Repeat the flag on each resume. The current invocation's setting also
applies to a pending lookup. Startup shows the effective mode.

Only configure a key when authorized to disclose hashes. Add a top-level
`virustotal` object to `khadga.json` with your private key.

```json
"virustotal": {
  "api_key": "replace-with-your-key",
  "cache_bytes": 1000000000
}
```

When online, a cache miss, expired negative entry or explicit `refresh: true`
lets the supervisor request a [file report](https://docs.virustotal.com/reference/file-info)
by hash over HTTPS. No file is uploaded. The sandbox stays offline.
Check the [API terms and quotas](https://docs.virustotal.com/reference/public-vs-premium-api)
before use. The key stays out of the model conversation and project.

The private cache in `~/.cache/khadga/virustotal/` is shared
across this user's projects. Protect it as case data. Only usable hits
and successful writes count as recent use.
A confirmed “not found” expires **24 hours after retrieval**. Reading it
does not extend its lifetime. After expiry, cache-only mode returns no
verdict. The next authorized online lookup checks again. Expired entries
may remain on disk until replaced or evicted. Reports for known files,
including those with zero detections, last until refreshed or evicted.

A failed request never creates or renews an entry. Khadga checks the
requested group's checksum before treating a missing hash as a cache
miss. A read error or a 15-second wait for the cache lock stops even
an explicit refresh before any external request.

The default byte limit is 1 GB (1,000,000,000 bytes). Both settings are
optional. Set `cache_bytes` to at least 32,768. The limit covers combined
file lengths, including headers and checksums. Khadga groups entries
by the first byte of the digest. A group that would exceed 64 MiB evicts
its own least recently used entries first. Khadga then enforces the total
limit across all 256 groups in least recently used order. A full 1 GB
cache averages about 4 MB per group. Filesystem overhead and temporary
space for an atomic replacement are extra.

### Forensic tool kit

Set `sandbox.kit` to the absolute path of a dedicated, trusted
[tool kit](host-setup.md#3-add-forensic-tools-for-triage) outside the
project. Use the [kit root](development.md#triage-tools) without a
trailing slash or `..` components. Khadga uses the path literally, so
expand `~` or `$HOME` before pasting it into JSON.

New and resumed investigations mount the configured tools read-only
alongside system tools. Use `khadga -kit /absolute/path/to/another-kit`
to override the setting for that invocation. Resume with the same kit
path and contents.
`khadga check-settings` validates the path syntax. At startup Khadga
shows how many known tools passed the sandbox checks and lists available
and missing commands before hashing evidence.

### Triage context windows

Set `model.context_tokens` to the window available to the investigator
on the server. With a separate reviewer, set `model.reviewer_context_tokens`
for that model. Both take positive integers and default independently to
65,536 tokens. A non-default reviewer window requires `model.reviewer_id`.
With one model, both roles use `model.context_tokens`.

Triage critics reserve a quarter of their window for reasoning and the
reply. When space runs low, Khadga ends lookups and asks for a decision.
If the closing request needs a shorter history, the critic and the chat
log show which lookups it omits. The full exchanges remain in the log.

`limits.handoff_percent` takes an integer from 1 to 99. At the default
50%, a 65,536-token window triggers automatic compaction after a tool
result brings the estimated next input to 32,768 tokens. A `run` display
gets up to 10% of the full window (6,553 tokens by default). Near the
threshold, Khadga shortens the page to fit the remaining space, with a
256-token minimum for the receipt. Larger results stay available in the
[saved export](development.md#triage-commands-and-exports).
Khadga also reserves room for a reply. A separate 16 MiB ceiling protects
the relay if a serialized request grows too large. For incoming chat,
Khadga limits each event to 1 MiB and the combined decoded reply to
16 MiB. Framing counts toward each event and the wire-size metric.
Leave room for replies and estimation error. Practice exercises use
separate limits.

### Reasoning effort

Khadga has no default for `model.reasoning_effort`. Omit it or leave it
empty to let the server choose. To request maximum effort on a model that
supports it, add `"reasoning_effort": "max"` inside `model`.

Use the server's own effort name, up to 64 printable ASCII characters
without spaces. Khadga sends it unchanged as `reasoning_effort` for Chat
Completions and `reasoning.effort` for Responses. It applies to every
request made by that model. A server may reject or ignore an unsupported
value. Keep the setting unchanged when resuming a project or assessment.

### Optional reviewer

Use `model.reviewer_id` to send reviews to a second model on the same
gateway with the same credential. For example, add these fields inside
`model` alongside the primary model ID.

```json
{
  "reviewer_id": "review-model",
  "reviewer_context_tokens": 65536,
  "reviewer_reasoning_effort": "high"
}
```

Omit `reviewer_reasoning_effort` for the reviewer's server default.
Omit all three fields to use the primary model, window and effort for reviews.

In triage the primary model investigates, asks for critiques and writes
the draft. Each `review` call starts a fresh critic session. The reviewer
can inspect any saved command output. The same selection applies to
reviews in the practice exercises. Make sure both models may receive
the supplied material and support the selected protocol. If the
reviewer is unavailable, Khadga reports the failure without reassigning
the review to the writer. Keep both selections and their effort settings
unchanged on restart.

### Connection and authentication

Choose the connection and authentication independently. Both options apply
to Responses and Chat Completions.

| Setting | Default | Other choice |
|---|---|---|
| `model.scheme` | `https` verifies the server certificate | `http` sends traffic in cleartext |
| `model.auth` | `bearer` reads `model.token` | `none` omits the authorization header and requires no token |

Set `model.token` to the token alone, without a `Bearer ` prefix. Use 1–8192
printable ASCII characters without spaces. For `"auth": "none"`, omit
`token`. Khadga never prompts for a token or reads one from stdin.
Only the supervisor uses the token, on the connection to the configured
server. You can rotate it between runs without invalidating the checkpoint.

For a keyless HTTP test server, a minimal file looks like this.

```json
{
  "model": {
    "scheme": "http",
    "host": "localhost",
    "port": 8080,
    "auth": "none",
    "id": "test-model"
  }
}
```

Replace the host, port and model ID with the server's values. Keep `/v1`
out of the host field. Run `khadga check-settings`, then use
`khadga` in the project folder.
**HTTP exposes all prompts, evidence records, replies and any bearer token
to anyone who can read traffic along the route.** Use HTTPS for sensitive data.

The supervisor reads the file once when starting or resuming an
investigation. Exercises with `-gateway` also read it. Use a regular file
owned by the account running Khadga, with one link and no group or other
permissions. Khadga accepts a
single JSON object up to 1 MiB and rejects duplicate or unknown fields,
`null` and trailing data. The path from the home directory to `khadga.json`
must contain no symlinks. Field names are case-sensitive. Values stay
literal. Project settings, `local.conf` and shell expansion are ignored.

Use `khadga synthetic -settings` to exercise the model ID, effort, relay
port and limits against the stub. The command validates the upstream
address and additional mounts without connecting to that address or
mounting those paths. Independent checks get no model settings.

Use `khadga synthetic -settings -resume DIR` with the same model ID,
effort, relay port and limits. Restart preserves the original deadline.
Start a fresh run after upgrading from a build that predates the effort
setting. Earlier checkpoints use a different settings fingerprint.

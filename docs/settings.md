# Local settings

Offline projects and scratch exercises need no settings file. For a private gateway,
see [model access](go-assessment.md#use-a-private-model).

Use `khadga check-settings` to validate `~/.config/khadga/local.json` without
starting a worker or contacting a model. Keep the file outside the checkout.
This example uses a fictitious host and shows all five optional settings
with their defaults.

```json
{
  "model": {
    "host": "stub.invalid",
    "port": 8080,
    "id": "synthetic",
    "inner_port": 11434
  },
  "limits": {
    "first_output": "60m",
    "item": "4h",
    "turns": 32
  },
  "sandbox": {
    "read_only_mounts": []
  }
}
```

Only `model.host`, `model.port` and `model.id` are required. Use a hostname or
IP address without a URL scheme, a port from 1 to 65535 and a nonblank model
ID of at most 512 bytes. The relay port uses the same range. Time limits
take positive Go durations such as `250ms` or `1h15m`. Turns must be a positive
integer. The export check requires at least four turns and caps each session
at five turns.
Mount entries must be clean absolute paths.

With `-gateway` the supervisor reads the file once before starting work. It accepts a
single JSON object up to 1 MiB and rejects duplicate or unknown fields,
`null` and trailing data. The path from the home directory to `local.json`
must contain no symlinks. Field names are case-sensitive. Values stay
literal. Project settings, `local.conf` and shell expansion are ignored.

Use `khadga synthetic -settings` to exercise the model ID, private relay
port and limits against the stub. The configured upstream address and
additional mounts are validated only. This command never connects to
that address or mounts those paths. Independent checks get no model settings.
For a retained run, use `khadga synthetic -settings -resume DIR` with the
same effective settings. Restart refuses a changed model ID, relay port
or limit and preserves the original deadline.

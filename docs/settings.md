# Local settings

Offline projects and scratch exercises need no settings file. For a private gateway,
see [model access](go-assessment.md#use-a-private-model).

Use `khadga check-settings` to validate `~/.config/khadga/local.json` without
starting a worker or contacting a model. Keep the file outside the checkout.
This example uses a fictitious host and shows the optional settings
with their defaults.

```json
{
  "model": {
    "scheme": "https",
    "host": "stub.invalid",
    "port": 8080,
    "auth": "bearer",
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

Choose the connection and authentication independently. Both options apply
to Responses and Chat Completions.

| Setting | Default | Other choice |
|---|---|---|
| `model.scheme` | `https` verifies the server certificate | `http` sends traffic in cleartext |
| `model.auth` | `bearer` reads a token from stdin | `none` leaves stdin untouched and omits the authorization header |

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
`khadga -gateway -chat` in the project for Chat Completions.
**HTTP exposes all prompts, evidence records, replies and any bearer token
to anyone who can read traffic along the route.** Use HTTPS for sensitive data.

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

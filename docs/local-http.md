# Local Streamable HTTP downstream

Stdio remains the default. To expose one downstream MCP session on numeric
loopback instead, the host supplies a dedicated Bearer token in an environment
variable, then starts the same proxy:

```sh
douve --listen 127.0.0.1:8080 --listen-auth-env DOUVE_HTTP_TOKEN -- ./mcp-server
```

The client connects to `http://127.0.0.1:8080/mcp` and sends
`Authorization: Bearer <token>` on every request, including session deletion.
Supply the token securely outside the command line; the example is not a real
credential. Use a randomly generated, high-entropy token of at least 32
characters from the Bearer token character set. Douve checks syntax and length,
not randomness or expiration. The host owns provisioning and rotation.

Both options are mandatory together. The address must be a numeric IPv4 or
IPv6 loopback address with a fixed, nonzero port; hostnames, wildcard and remote
addresses are rejected. The port is not printed. The listener starts only after
the upstream connection and catalog are ready. `douve check FILE` remains
standalone. Either existing upstream mode and the same policy, schema checks,
sanitization and tool-only capabilities are supported.

The downstream token must be different from the upstream HTTP token and the
pseudonymization key. Configuration fails if the token is selected for, or
appears in, the child environment, upstream command, endpoint, or upstream
credential. A downstream request containing the token, including common escaped
JSON forms, is rejected before the SDK receives it. Authentication headers and
other HTTP metadata are not passed upstream. Do not put credentials in tool
arguments, paths, policy files, or command arguments. Detection cannot prove
that a token has not been transformed or split, and does not replace trusted
host configuration.

## Protocol and lifecycle

The endpoint accepts one initialized MCP session per process. A second
initialization or an incorrect session ID is refused. Closing the session with
DELETE, an initialization failure, 15 minutes without an authenticated session
request, a signal, or upstream failure closes the listener and upstream; start a new
process for another session. Individual calls use the configured call timeout;
MCP cancellation notifications propagate upstream but cannot undo completed
actions. An HTTP disconnect alone may leave a call running until its timeout;
an upstream operation may continue after abrupt shutdown if the upstream does
not cancel it on disconnect.
The SDK's stateful legacy Streamable HTTP protocol is used, with JSON POST
responses, no standalone GET stream, no event replay, and no server-initiated
channels. Clients may need to select protocol `2025-11-25` if their negotiation
does not fall back automatically.

Every request requires the token. `Host` must match the configured numeric
address and port; an `Origin`, if present, must be the same HTTP origin.
Cross-origin access is not enabled. POST bodies are bounded and checked for
valid, unambiguous JSON-RPC and nesting before SDK decoding; batches and
compressed bodies are rejected. Response frames, HTTP headers, simultaneous
connections and requests, and read/write times are bounded. Failure responses
are generic. These limits are not a complete memory bound or rate limiter.

Loopback is not isolation from other local processes. HTTP is not encrypted;
protect the process environment and token, use external access controls and
isolation, and do not expose the port through a proxy or tunnel. This is a
development spike, not a production-ready security boundary. Use only synthetic
local servers and data while developing or testing.

# Streamable HTTP upstream

Douve serves one downstream MCP client over stdio by default, or optional
[local HTTP](local-http.md), and connects to exactly one host-configured
Streamable HTTP upstream:

```sh
douve [--config FILE] [--auth-env NAME] --url URL
```

For example, after the host has securely provided a synthetic token in the
named variable:

```sh
douve --auth-env MCP_TOKEN --url https://mcp.example.com/mcp
```

`--url` and the command after `--` are mutually exclusive. `douve check FILE`
continues to validate the policy without connecting. The same policy,
allowlist, schema validation, and sanitizer apply to either upstream and either
downstream. Without a policy all discovered tools are eligible.

## Host configuration and authentication

- HTTPS uses the standard Go certificate verification and system trust roots.
  Plain HTTP is permitted only for a numeric loopback address, for synthetic
  local testing. Endpoint URLs cannot contain user information, a query, or a
  fragment. Never put credentials or sensitive data anywhere in the URL.
- `--auth-env NAME` selects one host environment variable containing the Bearer
  token, not a complete `Authorization` header. The value must be nonempty,
  at most 4,096 bytes, and conform to the Bearer token character set. Missing,
  malformed, or duplicate variables fail closed. The selected value is kept
  in process memory and sent only as an Authorization header to the configured
  endpoint. Without the option no Authorization header is sent. Policy
  `upstream.pass_env` applies to child processes, not HTTP authentication.
  The dedicated `DOUVE_PSEUDONYM_KEY` variable cannot be selected, and a
  Bearer token containing its encoded or raw value is rejected before connecting,
  even when pseudonymization is not enabled. Use a separate credential.
- No OAuth flow, token refresh, client certificate, cookie jar, custom header,
  proxy environment variable, redirect, or automatic call retry is supported.
  TLS verification must not be disabled. Configure and renew credentials outside
  Douve. HTTP/1 connections are not reused.

## Protocol and limits

The pinned official MCP SDK handles session setup, calls, and session
termination. HTTP uses the `2025-11-25` initialization path to avoid automatic
protocol discovery and subscriptions. Servers advertising tool catalog change
notifications or selecting a protocol outside `2025-03-26` to `2025-11-25`
are rejected; the catalog is static for the connection. Standalone and resumed
SSE streams are disabled. The host must use an upstream with a stable catalog;
changes that the server does not advertise cannot be detected.
Unsolicited requests, notifications, progress events, binary content, and
other unapproved channels are not relayed.

POST responses may be JSON or SSE. For SSE, comments and empty priming events
are accepted before one JSON-RPC response; a different event, unsupported
field, incomplete stream, or server message instead of the response fails
closed. The HTTP boundary validates the complete response, matching JSON-RPC
ID, encoding, unique keys, depth, and size before the SDK receives it. It then
closes the stream; it does not resume or process subsequent events. This
restricted profile will not interoperate with servers that require streaming
notifications or resumption.

The configured request and response frame limits include the same 64 KiB
protocol overhead as stdio; HTTP SSE allows at most 8 KiB additional framing
per response. The JSON depth limit is the configured maximum plus four envelope
levels. Response headers are capped at 16 KiB and session IDs at 256 printable
ASCII bytes. Compression is refused. The existing call deadline and concurrency
limit apply, and HTTP requests also have a bounded deadline and concurrency
limit. Cancellation closes the active HTTP request; it cannot undo an operation
already accepted by the upstream. Session termination may send one bounded
DELETE. Errors and response bodies from failed HTTP requests are not relayed.
An unexpected HTTP or protocol failure closes the session; reconnect manually.

## Security limitations

An upstream response containing the configured token, including common escaped
JSON forms, is rejected before SDK decoding. Sanitized catalogs and results are
also rejected if they contain the token. This is not a general guarantee
against a server transforming, encoding, splitting, or otherwise disclosing a
credential. Trust the endpoint and protect the process environment; a malicious
upstream already receives its own Bearer token. The sanitizer is best-effort,
and this spike is not an OS isolation boundary, a production-ready security
boundary, or a substitute for external authorization and network controls.
Use only synthetic local servers and data while developing or testing.

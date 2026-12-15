# Bounded MCP transports

This package implements `mcp.Transport` for the pinned official SDK. It is
transport infrastructure only: it is **not a guard** and must not be used as
a raw proxy. The HTTP upstream contract and its additional restrictions are
described in [upstream HTTP](../../docs/upstream-http.md).
The authenticated, single-session downstream is described in
[local HTTP](../../docs/local-http.md).

## Contract

- `IO` connects one SDK server or client to owned `io.ReadCloser` and
  `io.WriteCloser` streams. Their `Close` methods must unblock pending I/O.
- `Command` starts one trusted host-configured executable for an SDK client.
  Supply a lifetime context, executable, argument vector, explicit
  `NAME=value` environment entries, directional `Limits`, and a positive `Grace` no greater than
  `MaxGrace`. A transport instance is single-use. Do not mutate it after
  connecting. The application must close its SDK session on EOF, shutdown,
  failure, or downstream disconnect.
- `ReadBytes` and `WriteBytes` limit each frame before the newline, including
  a carriage return if present. `ReadDepth` and `WriteDepth` count nested JSON
  objects and arrays, including the outer object. All limits are mandatory and
  cannot exceed `MaxFrameBytes` (64 MiB) or `MaxJSONDepth` (256).
  Oversized or invalid frames terminate SDK sessions; no partial incoming
  frame is delivered. A failed write may leave partial bytes on the wire and
  closes the connection. JSON-RPC batches, unknown envelope fields, duplicate or
  case-fold-colliding keys, invalid UTF-8/surrogates, fractional or null IDs,
  and ambiguous envelopes are rejected. This is intentionally stricter than
  generic JSON-RPC.
- Inbound frames are bounded and checked before SDK decoding. Outbound SDK
  messages are checked before writing, and large raw fields are rejected
  before wire encoding. The SDK may already have allocated outgoing payloads
  before the transport is called; these limits are not a total memory or
  concurrency bound.
- Responses to peer-cancelled calls are discarded even if a handler finishes
  later. At most 1,024 such unfinished cancellations are tracked per
  connection; exceeding that bound closes the connection.
- Transport and process errors are predefined and do not contain peer bytes,
  stderr, command arguments, or paths. Wire errors in either direction are
  replaced with a fixed message and no data; only standard parse, invalid
  request, method-not-found, and invalid-params codes are retained. The SDK
  and application can still produce errors containing untrusted data: callers
  must replace those errors before logging or returning them.
- `Command` starts with only `PATH=/usr/bin:/bin` and `LANG=C`, plus the exact
  environment entries supplied by its caller. Explicit `PATH` or `LANG`
  replaces the default. Missing separators, duplicate or invalid names, and
  NUL values are errors. Bare executables are resolved only in absolute
  directories of that selected PATH. Arguments are passed directly without a
  shell. Child stderr goes to the null device.
- On close or lifetime cancellation the child's stdin is closed, then its
  process group receives TERM after one grace period and KILL after another.
  The direct child is reaped, and shutdown waits at most one more grace period
  for that reap. The group is not an OS sandbox: a descendant that leaves the
  group or changes identity can evade cleanup. Such servers require external
  isolation. A child that exits while a descendant retains stdout can delay
  EOF until a caller's deadline or lifetime cancellation.

The application owns the other trust boundaries: configure minimal SDK
capabilities and reject unsupported methods and notifications, apply request
deadlines and concurrency quotas, validate and sanitize all results and
metadata, and never relay SDK errors or child output directly. Successful
transport decoding does not make MCP data safe to expose.

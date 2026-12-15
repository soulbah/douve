# Policy package

This package is an integration component, not an MCP guard or a proxy. It
does not launch a server, filter tool metadata, sanitize responses, enforce
concurrency or timeouts, or implement audit logging.

## Integration contract

1. Load a trusted host policy with `Load`. Pass `nil` to `New` only when no
   policy was supplied: all discovered tools are then eligible. A loaded
   policy with an absent or empty `tools.allow` permits no tools.
2. Obtain `Settings` and initialize `NewRedactor` once during assembly.
   `Environment` selects the child environment from a trusted host snapshot.
3. Bound upstream discovery and build `[]Tool` from the exact raw input and
   optional output schema bytes, then call `New`. Filter discovery using
   `Names` or `Allowed`; independently sanitize or reject all tool metadata.
4. Before **every** forwarding, call `ValidateCall` with the exact request
   argument bytes to be forwarded. Do not forward on any error or replace
   rejected arguments with defaults.
5. After sanitization, call `ValidateOutput` for each `structuredContent`
   object, and refuse the complete response on error. If no output schema was
   advertised, this checks only that the object is valid bounded JSON.

`SDKCatalog`, `ValidateSDKCall`, and `ValidateSDKOutput` are convenience
adapters for SDK values. `ValidateSDKCall` returns the exact bytes to forward.
An SDK-decoded object cannot reveal duplicate keys or invalid Unicode already
discarded during decoding. Therefore adapters alone do not satisfy the raw
JSON ambiguity requirement: call `ValidateRequestFrame` or
`ValidateResponseFrame` at a bounded transport boundary **before** SDK
decoding. Those checks do not authorize a request or validate JSON-RPC
semantics. Do not rely on post-marshal limits as transport or memory limits.
The caller must enforce limits while reading complete MCP frames, enforce
timeouts and concurrency, protect every result channel, and use only generic
errors.

Errors returned by this package contain no input values or upstream errors.
`ErrDenied`, `ErrInvalidInput`, `ErrInvalidOutput`, `ErrCatalog`, `ErrConfig`,
and `ErrCustomRules` distinguish the main failure categories.

## Configuration and limits

The loader accepts one YAML document, at most 1 MiB and 64 levels deep. Before
parsing it also limits potential collection openers to 4096, including those
in quoted text, to bound the parser's recursive work conservatively.
`version: 1` is required. Unknown keys, duplicate keys and list entries,
aliases, explicit tags, missing values, multiple documents, non-string keys
and non-JSON numeric spellings are rejected. Limits must be positive integers
and cannot exceed 64 MiB per frame, depth 256, 256 concurrent calls or a
10-minute timeout. Defaults are 1 MiB response, 256 KiB request, depth 64,
four concurrent calls and a 60-second timeout. Audit defaults to enabled.

The default replacement is `[REDACTED]`. Additional `sensitive_fields` extend
the default list; they do not replace it. Betterleaks default rules are
precompiled by `NewRedactor`. `rules_file` is explicitly rejected: the
pinned API cannot establish that combining arbitrary custom rules or
successive scans preserves all default and custom detections. Do not silently
drop the configuration or fall back to a weaker scanner.

The minimal inherited environment is `PATH`, `HOME`, `TMPDIR`, `TMP`, `TEMP`,
`LANG`, `LANGUAGE`, and `LC_*`; `upstream.pass_env` adds named host variables.
No environment value is read from an MCP request. Policy constraints use the
documented closed subset: `type`, `properties`, `required`,
`additionalProperties: false`, `enum`, `const`, `minimum`, `maximum`,
`minLength`, `maxLength`, `items`, `maxItems`, and anchored `pattern` up to
256 bytes. Patterns must anchor the entire expression to the start and end of
the string, without multiline anchors. Nested objects must also be closed;
arrays require an item schema.

Upstream schemas are compiled with the pinned JSON Schema library. Root
schemas must describe objects. Unknown or ignored keywords, including
`format`, `multipleOf`, and all references, including local references, are
rejected rather than silently weakened. No schema is fetched externally.
This intentionally restricts compatibility; an unsupported tool must not be
exposed. The SDK's `format` keyword is not validated by the pinned library,
and its floating-point `multipleOf` validation is unsuitable as an
authorization boundary. Regular expressions use Go syntax, not ECMA-262.

JSON input, output and raw schemas reject duplicate keys, invalid UTF-8 or
surrogate pairs, trailing documents, excessive depth, and numbers that cannot
round-trip through the schema library's floating-point representation. This
conservative numeric restriction can reject otherwise valid JSON. Validation
does not add defaults, coerce strings, or mutate the forwarded bytes.

# Policy package

This package provides the host-policy parser and tool-schema validator. The
`internal/proxy` package assembles it with the bounded stdio transport and
sanitizer; the policy package alone is not a guard or a complete security
boundary.

## Integration contract

1. Load a trusted host policy with `Load`. Pass `nil` to `New` only when no
   policy was supplied: all discovered tools are then eligible. A loaded
   policy with an absent or empty `tools.allow` permits no tools.
2. Obtain `Settings` and select the child environment from a trusted host
   snapshot with `Environment`. `NewRedactor` remains available to standalone
   users; the assembled proxy passes additive custom rules to the sanitizer.
3. Bound and paginate upstream discovery, build `[]Tool` from SDK schemas, and
   call `New`. The proxy filters the catalog, sanitizes the allowed tools, and
   builds a second engine from the sanitized schemas before advertising them.
4. Before **every** forwarding, call `ValidateCall` with the exact request
   argument bytes to be forwarded. Do not forward on any error or replace
   rejected arguments with defaults.
5. After sanitization, validate `structuredContent` against its declared
   output schema, when present, and refuse the complete response on error.
   The current policy validator supports object-shaped structured output.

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
the default list; they do not replace it. `redaction.rules_file` accepts a
bounded TOML file containing 1–64 rules with unique `id` and `regex` fields
(and optional descriptions). Paths loaded with `LoadFile` are resolved beside
the policy; paths loaded from an `io.Reader` are resolved from the process
working directory. Other rule features are rejected. The rules are compiled
as an additive Betterleaks scanner; the embedded defaults remain enabled, and
the same configured replacement is used by both scanners.

Optional business-field projections, masking and pseudonymization are
documented in [privacy.md](../../docs/privacy.md), including the dedicated
host-supplied key and their fail-closed limitations.

The policy loader accepts up to 64 MiB per request or response frame, depth
256, and 256 concurrent calls. The assembled proxy validates compatibility
before launch: response size is capped by the sanitizer at 16 MiB, request
size must leave 64 KiB of frame overhead below the transport's 64 MiB limit,
depth is capped at 128, and concurrency at 32. The transport applies the
configured payload bound plus 64 KiB before SDK decoding. Catalog discovery is
limited to 1,024 tools, 16 MiB total, 64 pages, and 4 KiB per pagination
cursor; the local catalog is paginated in pages of 32. `douve check FILE`
performs these cross-component checks without starting the upstream command.

The policy selects only host-provided values named by the minimal environment
set `PATH`, `HOME`, `TMPDIR`, `TMP`, `TEMP`, `LANG`, `LANGUAGE`, and `LC_*`;
`upstream.pass_env` adds named host variables. The command transport receives
explicit `NAME=value` entries and does not reread or inherit the process
environment. No environment value is read from an MCP request. Policy constraints use the
documented closed subset: `type`, `properties`, `required`,
`additionalProperties: false`, `enum`, `const`, `minimum`, `maximum`,
`minLength`, `maxLength`, `items`, `maxItems`, and anchored `pattern` up to
256 bytes. Patterns must anchor the entire expression to the start and end of
the string, without multiline anchors. Nested objects must also be closed;
arrays require an item schema.

Upstream schemas are compiled with the pinned JSON Schema library. Input
schemas must have root `type: object`; output schemas may instead use a
root `oneOf`, but structured outputs must still be JSON objects. Local
references to top-level `#/$defs/name` or `#/definitions/name` are supported
for names made of ASCII letters, digits, `_`, `-`, and `.`. Other pointers,
anchors, URI escapes, external references, missing definitions, cycles,
graphs over 2048 schema nodes, reference/application paths over 64 nodes,
and expanded graphs over 4096 nodes are rejected. No schema is fetched from
the network or files. For schemas using references or formats, an estimate
based on expanded schema nodes, enums, required fields and patterns multiplied
by the JSON message size is limited to 512 MiB; format-bearing schemas use
three times that estimate. When invalid timestamp values require
instance-specific assertions, the estimate is additionally multiplied by
their distinct count. Excess work is rejected; this estimate is not a
wall-clock deadline or a replacement for the caller's resource controls.

The only supported `format` is `date-time`, asserted as RFC 3339 even though
the pinned library ignores `format`. Calendar dates, timezone offsets,
fractions, lowercase `t`/`z`, and known leap seconds are checked. The
included [IANA leap-second table](https://data.iana.org/time-zones/data/leap-seconds.list)
ends on 2016-12-31; unknown future leap seconds are rejected until the table
is updated. Validation also fails closed
if an instance contains more than 64 distinct syntactically plausible but
invalid timestamps, over 4096 bytes of such timestamps, or their combined
size multiplied by the number of format assertions exceeds 1 MiB. This
conservative bound includes property names and unrelated strings.

Unknown or ignored keywords, other formats and `multipleOf` are rejected
rather than silently weakened. The library's floating-point `multipleOf`
validation is unsuitable as an authorization boundary. Regular expressions
use Go syntax, not ECMA-262.

The offline catalog fixtures under `testdata/github-actions-v2.3.0` are the
[public GitHub MCP Server v2.3.0 snapshots](https://github.com/github/github-mcp-server/tree/c6b62954c062b3ad779f4e208716e09cb4a723e0/pkg/github/__toolsnaps__)
at commit `c6b62954c062b3ad779f4e208716e09cb4a723e0`, including their
original license.
They cover `actions_list`, `actions_get`, `actions_run_trigger`, and the
Actions variant of `get_job_logs`; all calls and results in the tests are
synthetic. The older `get_job_logs` snapshot has no output schema. These
schemas alone do not authorize a method, ensure `return_content`, remove
download URLs, correlate a response with its call, or sanitize any channel.
Callers must apply the appropriate closed policy, transformations and
post-transformation validation before forwarding.

JSON input, output and raw schemas reject duplicate keys, invalid UTF-8 or
surrogate pairs, trailing documents, excessive depth, and numbers that cannot
round-trip through the schema library's floating-point representation. This
conservative numeric restriction can reject otherwise valid JSON. Validation
does not add defaults, coerce strings, or mutate the forwarded bytes.

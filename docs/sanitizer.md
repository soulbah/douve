# MCP response sanitizer

`internal/sanitize` protects decoded MCP tool results and tool-catalogue metadata before they are returned to a caller. It returns a fresh SDK value or the generic `sanitize.ErrRejected`; callers must replace rejected results with `SafeToolErrorResult` or `SafeProtocolError` rather than forwarding upstream errors.

The sanitizer is not a proxy, authorization policy, schema implementation, or prompt-injection defense. Tool output and catalogue text remain untrusted data. Keep it separate from trusted instructions, and let the policy layer authorize tools and validate tool arguments.

## API contract

- `SanitizeToolResult` accepts an already-decoded `*mcp.CallToolResult`. It supports `*mcp.TextContent` and JSON-object `StructuredContent`; any other content type, non-object structured content, input request, or request state rejects the complete result.
- Text is treated as plain text, strict JSON, or strict YAML. Duplicate object keys, malformed documents, YAML aliases, multiple YAML documents, unsupported values, and excessive nesting are rejected. Plain-text assignment patterns are also inspected.
- Sensitive values are collected across the result before transformation. This catches copies between `content`, `structuredContent`, and inspected metadata. Sensitive values in Kubernetes `Secret.data`/`stringData` and sensitive environment-variable `value` fields are replaced. `oldValue`/`newValue` diffs require a non-empty field context; sensitive diffs redact both values while retaining the context path.
- Built-in sensitive field and URL names cannot be disabled. `SensitiveFields`, `SensitiveURLFields`, and Betterleaks `AdditionalRules` only add coverage. Additional rules are scanned on the original text so a default or contextual replacement cannot hide an overlapping custom match. Ambiguous structured matches or overlapping contextual transformations reject the response instead of returning partially masked data.
- Signed HTTP(S) capability URLs and URL user-info are removed, and their parsed values are collected to redact copies. Ordinary remote-target URLs are preserved unless they contain capability material or their field is explicitly configured as sensitive. Malformed URLs or capability queries that cannot be parsed safely reject the result.
- A non-error result is checked with `OutputSchemaValidator` when one is supplied. The policy assembler must pass the validator for a tool with an output schema; the sanitizer cannot infer which tool or schema was selected. Validation runs after redaction, and validator diagnostics are never returned.
- Tool catalogue pages are all-or-nothing. Tool descriptions, titles, annotation titles, and schema description/title strings are sanitized; tool names and schema semantics must remain unchanged. Defaults, examples, and references for recognized sensitive fields or URL properties reject the tool rather than expose or resolve their values. Untrusted metadata and icons are not returned; a pagination cursor is retained only if it can be passed through unchanged.

The sanitizer inspects but does not return MCP metadata. `CallToolResult.Meta`, `TextContent.Meta` and content annotations, and tool metadata/icons are dropped. Safe `ToolAnnotations` hints and title are retained. `IsError` and safe content are preserved. Callers must not use `SanitizeTool` or `SanitizeToolCatalog` as an authorization decision.

## Limits

Limits apply to decoded SDK values, not the transport frame that was already parsed. The receiver must enforce a frame-size limit before SDK decoding; sanitizer limits do not protect that earlier boundary.

| Setting | Default | Maximum |
| --- | ---: | ---: |
| `MaxResponseBytes` | 1 MiB | 16 MiB |
| `MaxDepth` | 64 | 128 |
| `MaxConcurrentCalls` | 4 | 32 |
| `MaxSpanMatches` | 4,096 | 65,536 |
| `MaxCatalogTools` | 256 | 4,096 |

The decoded-value budget also caps tree nodes at `min(MaxResponseBytes / 4, 100,000)`. `MaxSpanMatches` bounds scanner/assignment/URL matches and the number of unique collected secrets. Custom rules are limited to 64 definitions of at most 4,096 bytes each; replacement strings are limited to 64 bytes. Zero-valued limits select defaults, and out-of-range values reject configuration.

The configured replacement must not contain any collected secret. Secrets shorter than four bytes are replaced only when they are the complete value; an embedded occurrence that cannot be distinguished safely rejects the result.

## Integration and remaining scope

Apply the sanitizer to every successful and tool-error result before it crosses the trust boundary. Convert every `ErrRejected` into a fixed generic failure; do not log or relay upstream bodies, metadata, stderr, parser output, scanner errors, or schema diagnostics. Keep transport framing, policy authorization, schema selection, and downstream validation in their respective layers.

Optional projections, targeted masking and pseudonymization are described in [privacy.md](privacy.md). They do not claim complete personal-data or secret detection. Built-in and custom scanners are best-effort; contextual rules cover only the documented shapes. This development spike is not production-ready and must be integrated and verified with synthetic fixtures before any non-test use.

The synthetic regression corpus includes a YAML block scalar in a sensitive
field, a base64-encoded value in a sensitive field and its text copy, and a
recognized token alongside an ignore directive. The encoded-value test relies
on the field context; it does not claim that arbitrary base64 strings or every
multiline secret are detected.

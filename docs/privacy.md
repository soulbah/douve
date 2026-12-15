# Business-field privacy controls

Douve can optionally project result fields, mask selected values and pseudonymize selected identifiers. These controls are configured per policy and apply to **every allowed tool result**, not to tool arguments or a particular resource. They supplement the existing secret sanitizer.

The fictitious [example policy](../examples/privacy.yaml) keeps `customer`, `customer_id`, `email` and `status` in every object, masks `email`, and pseudonymizes `customer_id`. The selected field names are exact and case-sensitive at every level of objects and arrays; they are not paths. Include container names as well as leaf names in `allow_fields`. Names that normalize to a configured name but differ in case or `_`/`-` separators are rejected, not silently treated as a match. Missing fields are permitted.

Input:

```json
{"customer":{"customer_id":"customer-789","email":"person@example.test","status":"ready","internal_note":"synthetic-private-note"}}
```

Output (the token is shown as a placeholder):

```json
{"customer":{"customer_id":"pseudonym:<64 hex characters>","email":"[REDACTED]","status":"ready"}}
```

All three non-empty lists are optional; omit `privacy` entirely for existing behavior. `allow_fields` activates projection. Every object is restricted to that list, including objects in arrays and parsed JSON/YAML text. `mask_fields` replaces selected values and their observed copies. `pseudonym_fields` accepts non-empty strings or null only; other types reject the result. A field cannot be both masked and pseudonymized, and fields selected for either action must be included in `allow_fields` when projection is enabled. Duplicate, ambiguous or invalid names are configuration errors.

## Dedicated host key

When pseudonymization is enabled, the host must supply `DOUVE_PSEUDONYM_KEY` as canonical standard Base64 encoding of exactly 32 cryptographically random bytes. Provision it through an approved host secret mechanism, not in YAML, command arguments, fixtures, logs, or shell history. Use a dedicated key, never a credential. The variable cannot be included in `upstream.pass_env` and is not passed to the upstream process. A forwarded environment value containing its encoded or raw form is also rejected. Missing, duplicate, malformed or wrong-length keys, or a replacement containing the key, reject configuration before upstream launch; `douve check examples/privacy.yaml` requires the same key. It cannot be selected for HTTP authentication, and a Bearer value containing its encoded or raw form is rejected before connecting, even without a privacy policy.

Tokens are `pseudonym:` followed by the lowercase hexadecimal HMAC-SHA-256 of the exact UTF-8 value with a fixed Douve domain prefix. The same value and key produce the same token across fields, calls and restarts. Different spelling or case produces a different token. A key change changes all tokens; protect the key, control rotation and use separate keys when cross-policy correlation is not wanted. Pseudonyms remain linkable personal data and a key holder can test guesses; they are not encryption or anonymization.

## Boundaries and refusals

The sanitizer collects selected and excluded values before transforming the complete response. It handles structured content, strict JSON/YAML text, simple plaintext `field=value` assignments, and observed literal copies across result channels, including discarded metadata. Secret detection and masking take precedence over pseudonymization. A numeric or boolean scalar whose text exactly matches an observed identifier is replaced by the same string pseudonym, which can make a schema incompatible. A value that cannot be safely distinguished from a short copied value, a malformed or ambiguous structure, or an unsupported result type rejects the entire result. No rejected body, key or upstream diagnostic is returned.

Projection rejects unstructured text and structured-looking strings nested inside a projected value, because their fields cannot be safely projected. This includes ordinary prose returned as a separate content item. Plaintext without projection is not a DLP scan: only selected assignments and observed literal copies are protected. Encoded, transformed, unlabelled, or otherwise unobserved copies and personal data in unselected fields may remain visible. Projection controls object fields, not the meaning of arbitrary scalar text. Use only tools and fields whose actual formats have been reviewed.

The existing output schema remains advertised and is checked after transformation. A removed required field, incompatible replacement type, or other schema mismatch rejects the result rather than weakening the schema. Catalogue schemas containing defaults, examples, enumerations or references for protected properties can also be rejected. Check compatibility against the actual upstream catalog and outputs before relying on a policy. No guarantee is made for undetected sensitive data in descriptions or other unselected catalogue text.

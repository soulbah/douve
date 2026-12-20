# Douve

**Douve is a lightweight MCP proxy that controls which tools your agent can call and redacts secrets from tool responses.**

Douve uses [Betterleaks](https://github.com/betterleaks/betterleaks) to detect secrets and automatically masks matches before they reach your agent. A YAML policy lets you restrict tool access, validate arguments and mask additional fields.

With a policy that allows only `get_service_logs`, an agent can investigate a payment failure without being able to issue a refund:

![Douve masks the signed URL in payment logs and blocks refund requests.](docs/assets/douve-sequence.svg)

A checkout request fails with a `502`. Your agent can see that the payment provider timed out after 30 seconds and use the trace ID to investigate. Douve’s built-in URL rules mask the signed link that would let someone resume checkout:

```diff
 {
   "status": 502,
   "error": "payment_provider_timeout",
   "duration_ms": 30000,
   "trace_id": "trace-42",
-  "checkout_url": "https://checkout.example.com/resume?expires=1893456000&signature=example-signature"
+  "checkout_url": "[REDACTED]"
 }
```

## Install

```sh
curl -fsSL https://soulbah.github.io/douve/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

See [installation options and source builds](docs/distribution.md) for macOS ARM64, Linux AMD64/ARM64 and Windows AMD64/ARM64.

## Connect your MCP client

If your client starts the MCP server over stdio, keep the server command and its arguments together after `--`. For example, change this entry in your client configuration:

```json
{
  "command": "/path/to/your-mcp-server",
  "args": ["--service", "payments"]
}
```

To run the same server through Douve, use:

```json
{
  "command": "douve",
  "args": ["--", "/path/to/your-mcp-server", "--service", "payments"]
}
```

Reconnect your client. By default, all discovered tools remain available and Douve filters their responses.

Douve requests MCP protocol version `2025-11-25` from the upstream server and
accepts negotiated versions from `2025-03-26` through `2025-11-25`. A stdio
server can advertise tool catalog changes; Douve closes the session if its
catalog changes, so reconnect to refresh it.

## Investigate a pending refund

Your agent needs to read payment logs, but it shouldn’t be able to issue refunds. In `policy.yaml`, allow only the server’s log tool and mask the customer’s email and IP address:

```yaml
version: 1
redaction:
  sensitive_fields: [customer_email, client_ip]
tools:
  allow: [get_service_logs]
```

Replace `get_service_logs` with the tool name your server exposes. Validate the policy, then add its absolute path to the client configuration:

```sh
douve check policy.yaml
```

```json
{
  "command": "douve",
  "args": ["--config", "/path/to/policy.yaml", "--", "/path/to/your-mcp-server", "--service", "payments"]
}
```

After you reconnect, Douve blocks `issue_refund` before the call reaches the server. A call to `get_service_logs` still returns the refund reference and status:

```diff
 {
   "status": "pending",
   "refund_id": "refund-42",
-  "customer_email": "customer@example.com",
-  "client_ip": "192.0.2.42"
+  "customer_email": "[REDACTED]",
+  "client_ip": "[REDACTED]"
 }
```

With a policy loaded, an empty or missing `tools.allow` blocks every tool.

## Security model

Douve enforces policy only on calls that pass through it. It doesn’t isolate the MCP server or change its permissions. Give the server only the access it needs and remove any direct connection from the agent that would bypass Douve.

Secret detection can miss unfamiliar formats. For data that must stay private regardless of its value, [mask fields by name or allow only specific fields](docs/privacy.md).

## Go further

- [Limit Kubernetes log reads to one namespace](examples/kubernetes.yaml) or [explore other policies](examples/README.md).
- [Keep identifiers consistent across calls without exposing their original values](docs/privacy.md).
- [Connect to a remote MCP server](docs/upstream-http.md) or [serve a local HTTP client](docs/local-http.md).
- [Report a vulnerability privately](SECURITY.md).

## License

Douve is distributed under the [MIT License](LICENSE). Dependencies have their own licenses and notices, included in the release archives.

See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## Acknowledgments

Special thanks to the Betterleaks maintainers and contributors.

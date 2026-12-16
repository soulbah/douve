# Douve

**Douve is a lightweight security proxy for MCP.**

Douve uses [Betterleaks](https://github.com/betterleaks/betterleaks) to detect secrets in MCP tool responses and automatically redacts matches before they reach your agent.

A payment times out during checkout. Your agent needs the error, duration and trace ID to investigate. Douve's built-in contextual rules redact the signed checkout URL without a policy:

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

[Installation options and source builds](docs/distribution.md) for macOS ARM64, Linux AMD64/ARM64, and Windows AMD64/ARM64.

## Connect your MCP client

In your client's stdio server configuration, wrap its existing command and arguments with Douve. For example, change:

```json
{
  "command": "/path/to/your-mcp-server",
  "args": ["--service", "payments"]
}
```

to:

```json
{
  "command": "douve",
  "args": ["--", "/path/to/your-mcp-server", "--service", "payments"]
}
```

Reconnect the client. Without a policy, Douve filters responses from all discovered tools.

## Investigate a pending refund

Your agent needs to investigate a pending refund, but should not issue one. Allow `get_service_logs` and mask the customer email and IP address:

`policy.yaml`:

```yaml
version: 1
redaction:
  sensitive_fields: [customer_email, client_ip]
tools:
  allow: [get_service_logs]
```

For example, the log returned to your agent becomes:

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

```sh
douve check policy.yaml
```

Use the policy's absolute path in the client configuration:

```json
{
  "command": "douve",
  "args": ["--config", "/path/to/policy.yaml", "--", "/path/to/your-mcp-server", "--service", "payments"]
}
```

Reconnect your client. Only `get_service_logs` is available; calls to other tools, including `issue_refund`, are blocked. Replace `get_service_logs` with your server's log tool name. With a policy, an empty or missing `tools.allow` blocks every tool.

## Go further

- [Limit Kubernetes log reads to one namespace](examples/kubernetes.yaml) or [choose another policy](examples/README.md).
- [Mask customer emails and keep IDs consistent across calls](docs/privacy.md).
- [Connect to a remote MCP server](docs/upstream-http.md) or [serve a local HTTP client](docs/local-http.md).

## License

Douve is distributed under the [MIT License](LICENSE). Dependencies have their own licenses and notices, included in the release archives.

See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## Acknowledgments

Special thanks to the Betterleaks maintainers and contributors.

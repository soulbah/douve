# Douve

**Douve is a lightweight security proxy for MCP.**

With a single YAML policy, Douve controls which tools your agent can call, validates arguments and redacts sensitive data from responses.

A payment times out during checkout. Your agent needs the error and trace ID to investigate, but the same log entry contains customer details and a signed checkout link:

```diff
 {
   "status": 502,
   "error": "payment_provider_timeout",
   "duration_ms": 30000,
   "trace_id": "trace-42",
-  "customer_email": "customer@example.com",
-  "client_ip": "192.0.2.42",
-  "checkout_url": "https://checkout.example.com/resume?expires=1893456000&signature=example-signature"
+  "customer_email": "[REDACTED]",
+  "client_ip": "[REDACTED]",
+  "checkout_url": "[REDACTED]"
 }
```

## Install

```sh
curl -fsSL https://soulbah.github.io/douve/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

[Installation options and source builds](docs/distribution.md) for macOS ARM64, Linux AMD64/ARM64, and Windows AMD64/ARM64.

## Give your agent access to logs

Replace `get_service_logs` with the name of the log tool your server exposes.

`policy.yaml`:

```yaml
version: 1
redaction:
  sensitive_fields: [customer_email, client_ip, checkout_url]
tools:
  allow: [get_service_logs]
```

```sh
douve check policy.yaml
douve --config policy.yaml -- ./your-mcp-server
```

In your MCP client, replace the server’s launch command with `douve`. Put the original command and its arguments after `--`:

```json
{
  "command": "douve",
  "args": ["--config", "/path/to/policy.yaml", "--", "/path/to/your-mcp-server"]
}
```

Reconnect your client. It should list only `get_service_logs` for this connection. Douve also blocks calls to unlisted tools by name before they reach the server.

> **Policy defaults:** Without `--config`, Douve filters responses from all discovered tools. With a policy, an empty or missing `tools.allow` blocks every tool.

## Go further

- [Limit Kubernetes log reads to one namespace](examples/kubernetes.yaml) or [choose another policy](examples/README.md).
- [Mask customer emails and keep IDs consistent across calls](docs/privacy.md).
- [Connect to a remote MCP server](docs/upstream-http.md) or [serve a local HTTP client](docs/local-http.md).

## License

Douve is distributed under the [MIT License](LICENSE). Dependencies have their own licenses and notices, included in the release archives.

See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## Acknowledgments

Douve uses [Betterleaks](https://github.com/betterleaks/betterleaks) for secret detection. Special thanks to its maintainers and contributors.

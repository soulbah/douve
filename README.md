# Douve

Douve is an MCP stdio tool proxy with the `mcp-guard` CLI. It connects one
host-configured upstream command to one downstream MCP client, applies an
optional tool allowlist and request constraints, and sanitizes tool catalogs
and results. It is still a development spike, not a production-ready security
boundary; process isolation and access controls remain external
responsibilities.

## Build and use

- Go 1.27.5 or newer, Git, Make, and a working C toolchain for the race detector. Go's `GOTOOLCHAIN=auto` can download the minimum Go toolchain; dependencies come from the configured Go module proxy.
- `make setup` enables the versioned pre-commit hook in this repository only. It runs `make check` against the working tree; no global configuration is changed.
- `make check` checks formatting, tests, and `go vet`. `make verify` additionally runs the race detector, CGO-free cross-compilation, and `go mod verify`.
- `go run ./testdata/mcp-server` starts a **deliberately unprotected** synthetic MCP stdio server. Use only synthetic inputs; stdout is protocol traffic, stderr is separate. Tools: `echo`, `fail`, `large`, and `wait`.

Run `mcp-guard --help` for the CLI contract. From the repository root, the
equivalent source commands are:

```sh
go run ./cmd/mcp-guard --check-config examples/github-actions-read-only.yaml
go run ./cmd/mcp-guard --config policy.yaml -- ./mcp-server --stdio
```

`--check-config` validates the policy and compatible runtime limits without
starting an upstream process. `--` separates the executable and its arguments;
they are passed directly without a shell. Only selected host environment
variables are passed to the child. Upstream stderr is discarded and diagnostics
do not include local paths or raw upstream errors.

Without `--config`, every discovered tool is eligible, so this mode is not
read-only and has no business allowlist. With an explicit policy, `tools.allow`
is an allowlist; an absent or empty list denies every tool. Catalogs and
responses are still bounded and sanitized in either mode.


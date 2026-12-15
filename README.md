# Douve

Douve is the product name for a planned MCP guard. Its future CLI remains `mcp-guard`. This repository currently contains only the development foundation and a synthetic technical spike: **there is no guard, policy enforcement, or production-ready binary**.

## Get started

- Go 1.27.5 or newer, Git, Make, and a working C toolchain for the race detector. Go's `GOTOOLCHAIN=auto` can download the minimum Go toolchain; dependencies come from the configured Go module proxy.
- `make setup` enables the versioned pre-commit hook in this repository only. It runs `make check` against the working tree; no global configuration is changed.
- `make check` checks formatting, tests, and `go vet`. `make verify` additionally runs the race detector, CGO-free cross-compilation, and `go mod verify`.
- `go run ./testdata/mcp-server` starts a **deliberately unprotected** synthetic MCP stdio server. Use only synthetic inputs; stdout is protocol traffic, stderr is separate. Tools: `echo`, `fail`, `large`, and `wait`.



## Intended CLI, not implemented

The future binary is expected to accept `mcp-guard -- <server> [args...]`, `--config PATH`, `--check-config PATH`, `--version`, and `--help`. An explicit policy is required for a restricted production profile; the planned unconfigured mode must not be described as read-only. Do not expose or use an unfinished proxy as a security control.

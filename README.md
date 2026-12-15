# Douve

Douve is an MCP tool proxy with the `douve` CLI. It connects one
host-configured upstream command or Streamable HTTP endpoint to one downstream
MCP client over stdio by default, or an optional local Streamable HTTP endpoint.
It applies an optional tool allowlist and request constraints, and sanitizes
tool catalogs and results. Process isolation and access controls remain
external responsibilities.

## Build and use

For standalone archives, checksum verification, Homebrew installation and
security updates, see the [distribution guide](docs/distribution.md).

- Go 1.27.5 or newer, Git, Make, and a working C toolchain for the race detector. Go's `GOTOOLCHAIN=auto` can download the minimum Go toolchain; dependencies come from the configured Go module proxy.
- `make setup` enables the versioned pre-commit hook in this repository only. It runs `make check` against the working tree; no global configuration is changed.
- `make check` checks formatting, tests, and `go vet`. `make verify` additionally runs the race detector, CGO-free cross-compilation, and `go mod verify`.
- `go run ./testdata/mcp-server` starts a **deliberately unprotected** synthetic MCP stdio server. Use only synthetic inputs; stdout is protocol traffic, stderr is separate. Tools: `echo`, `fail`, `large`, and `wait`.

From the repository root, build the CLI and validate an example policy:

```sh
go build -trimpath -o bin/douve ./cmd/douve
./bin/douve --help
./bin/douve --version
./bin/douve check examples/github-actions-read-only.yaml
./bin/douve check --help
```

`douve check FILE` requires exactly one explicit policy path and validates the
policy and compatible runtime limits without starting an upstream process or
searching for configuration. Prefix a file name beginning with `-` with `./`.
To try the proxy, build the synthetic server and configure an MCP client to
launch the following command; use synthetic data only:

```sh
go build -trimpath -o bin/synthetic-server ./testdata/mcp-server
./bin/douve --config examples/github-actions-read-only.yaml -- ./bin/synthetic-server
```

The example policy does not allow the synthetic server's tools. To experiment
with those tools, choose a suitable synthetic policy or omit `--config` as
described below. `--` separates the executable and its arguments; they are
passed directly without a shell. Only selected host environment variables are
passed to the child. Upstream stderr is discarded and diagnostics do not
include local paths or raw upstream errors.

Tool-error results pass through the same bounded sanitizer as successful
results, preserving useful diagnostics only when the complete result can be
processed safely. Unsupported content or a sanitization failure yields a
generic error. Detection remains best-effort, including for error messages.
When enabled, audit output records fixed decision codes and per-session
counts, never arguments or result content. The final `stopped` event contains
counts of allowed and denied decisions, filtered responses, failures and call
timeouts. A filtered response is not a claim that a secret was detected;
counts may include multiple decisions or failures for one call. The final
snapshot is best-effort during concurrent shutdown.

Without `--config`, every discovered tool is eligible, so this mode is not
read-only and has no business allowlist. With an explicit policy, `tools.allow`
is an allowlist; an absent or empty list denies every tool. Catalogs and
responses are still bounded and sanitized in either mode.

Optional policy controls can project result fields, mask selected values and
pseudonymize selected identifiers. See the [privacy guide](docs/privacy.md)
and the fictitious [example policy](examples/privacy.yaml); pseudonymization
requires a dedicated host-supplied key, including for `douve check`. These
controls are not anonymization or complete personal-data detection.

Alternatively, an upstream can use Streamable HTTP. Authentication is optional;
when needed, the host supplies a Bearer token in the explicitly named environment
variable, never in the URL or command line:

```sh
./bin/douve --config examples/github-actions-read-only.yaml --auth-env MCP_TOKEN --url https://mcp.example.com/mcp
```

See [upstream HTTP](docs/upstream-http.md) for supported responses, restrictions,
and security limitations. Use only a synthetic local server for development.

For an MCP client that needs HTTP instead of stdio, the host may provide a
separate high-entropy Bearer token in `DOUVE_HTTP_TOKEN` and start one local
session with:

```sh
./bin/douve --listen 127.0.0.1:8080 --listen-auth-env DOUVE_HTTP_TOKEN -- ./bin/synthetic-server
```

The client uses `http://127.0.0.1:8080/mcp` and sends that token in its
Authorization header. No listener is started by default. See
[local HTTP](docs/local-http.md) for credential requirements, supported protocol
behavior, lifecycle, and security limitations.


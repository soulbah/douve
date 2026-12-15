# Douve

Douve is an MCP tool proxy for the `douve` CLI. It sits between an MCP client
and one upstream server, helping you restrict available tools and filter
responses before they reach the client.

For example, a policy can expose only a lookup tool while the response filter
replaces a recognized sensitive field:

```text
Upstream result:  {"status":"ready","password":"example-only"}
Client receives:  {"status":"ready","password":"[REDACTED]"}
```

This illustrates one supported field pattern, not a guarantee that every
secret or personal value will be detected. Tool outputs remain untrusted.
Douve is not a sandbox, an access-control boundary, or a prompt-injection
defense. Use separate host, network and identity controls.

## Install

From a trusted checkout, use an authenticated GitHub CLI account. For a private
repository, that account also needs access to its releases:

```sh
./install.sh
douve --version
douve --help
```

The installer supports macOS ARM64 and Linux AMD64/ARM64. It needs GitHub CLI,
Python 3.11 or newer and a published release. It verifies the downloaded
archive against its release checksum before replacing the binary; the checksum
does not independently prove provenance. See the [distribution guide](docs/distribution.md)
for an explicit version, a custom installation prefix and offline builds.
Before a release is available, build from a trusted checkout instead:

```sh
go build -trimpath -o bin/douve ./cmd/douve
export PATH="$PWD/bin:$PATH"
./bin/douve --version
```

## Try a policy

This example uses only the deliberately unprotected synthetic server included
in the repository. Never connect that server to real data or infrastructure.
Build it with Go 1.27.5 or newer:

```sh
go build -o bin/synthetic-server ./testdata/mcp-server
cat > policy.yaml <<'YAML'
version: 1
tools:
  allow: [echo]
YAML
douve check policy.yaml
```

Configure an MCP client to launch the following command and arguments,
substituting absolute paths for the placeholders:

```json
{
  "command": "/absolute/path/to/douve",
  "args": [
    "--config", "/absolute/path/to/policy.yaml",
    "--", "/absolute/path/to/synthetic-server"
  ]
}
```

The client can discover and call the synthetic `echo` tool, but not the
fixture's other tools. `douve check` validates the policy without starting
the upstream. For a real upstream, replace the fixture command with the
server's executable and configure only the tools and environment it needs.
The host remains responsible for its credentials and permissions.

Without `--config`, all discovered tools are eligible: this is **not** a
read-only mode. With an explicit policy, an absent or empty `tools.allow`
denies all tools. Filtering is best-effort, and unsupported or unsafe results
may be rejected rather than forwarded.

## Explore

- [Example policies](examples/README.md): synthetic allowlists and constraints.
- [Privacy controls](docs/privacy.md): field projection, masking and pseudonyms.
- [Upstream HTTP](docs/upstream-http.md) and [local HTTP](docs/local-http.md):
  optional HTTP transports and their restrictions.
- [Distribution and updates](docs/distribution.md): releases, installation,
  builds and security updates.

Douve has no selected license for its own code. Dependency notices do not
grant rights to it; review distribution permissions before publishing.

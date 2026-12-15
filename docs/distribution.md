# Distribution and updates

Douve runs as a standalone binary on macOS ARM64 and Linux AMD64/ARM64.
The host provides the upstream MCP server and its credentials separately.
External isolation and access controls remain necessary.

## Build archives

Use Go 1.27.5, Python 3 and the checked-in `go.mod` and `go.sum`. From a
reviewed checkout, with a clean output directory outside the repository:

```sh
python3 scripts/package.py --version 1.2.3 --output /tmp/douve-1.2.3
```

The script requires that exact Go version, verifies downloaded modules, and
builds with CGO disabled, trimmed paths and Git metadata disabled. It creates
three `douve_1.2.3_<os>_<arch>.tar.gz` files and `SHA256SUMS`, refusing to
overwrite existing output. Archives contain the binary, documentation, one
example policy, and license and notice files for Go and the linked modules.
Douve's own code has no selected license; these notices do not grant rights to it.
Review all applicable dependency terms and distribution permissions before
publishing. The script does not publish artifacts or create a release.

To check reproducibility, build the same checkout and toolchain into two
different empty directories, then compare their contents with `diff -r`.
Builds depend on the Go toolchain and module contents; reproducibility is not
a guarantee of authenticity or equivalent results across toolchain versions.
Go, Python, the module proxy, source tree, and environment must be trusted.
On macOS the binary uses system libraries and frameworks; it has no bundled
native library dependency.

## Install

Obtain an archive and `SHA256SUMS` through a trusted channel. Authenticate the
checksum file independently; a checksum downloaded from the same untrusted
location alone does not establish provenance.

```sh
cd /path/to/downloads
shasum -a 256 -c SHA256SUMS
tar -xzf douve_1.2.3_darwin_arm64.tar.gz
./douve --version
./douve --help
./douve check examples/github-actions-read-only.yaml
```

For Linux choose the matching `linux_amd64` or `linux_arm64` archive and use
`sha256sum -c SHA256SUMS`. The checksum file lists all three archives; either
download all three, or verify the matching entry separately. Install the
binary into a directory on your `PATH` using your normal host procedure, and
retain the accompanying notices.

To generate a Homebrew formula from the exact archives and their SHA256 hashes:

Create a local Homebrew tap with `brew tap-new local/douve`, then generate
`Formula/douve.rb` in that tap using the command below. Replace the example
URL with the trusted location hosting those exact files.

```sh
python3 scripts/homebrew-formula.py --version 1.2.3 \
  --archives /tmp/douve-1.2.3 \
  --base-url https://example.com/douve/1.2.3 \
  --output "$(brew --repository local/douve)/Formula/douve.rb"
brew install local/douve/douve
brew test local/douve/douve
```

For local testing the generator accepts a `file:///absolute/path` base URL;
support for local URLs depends on the Homebrew version. Homebrew installs the
binary and dependency notices. The formula must be regenerated for each
version and reviewed before use; no tap or release is published by this
repository. Recent Homebrew versions do not install formulae directly by path.

## Security updates

Review changes to the Go toolchain and each direct and transitive dependency,
their API and licenses, release advisories and vulnerability findings before
upgrading. Pin approved versions in `go.mod` and `go.sum`, update the pinned
toolchain in the packaging script and CI together, then run `make verify`,
targeted fuzzing and the pinned vulnerability scanner:

```sh
GOTOOLCHAIN=go1.27.5 go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

Rebuild and compare archives, inspect their contents and notices, and execute
the binary on each available target. Compile success alone does not demonstrate
runtime behavior. Distribute new archives and authenticated checksums only
after the required review and authorization.

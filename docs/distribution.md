# Distribution and updates

Douve runs as a standalone binary on macOS ARM64 and Linux AMD64/ARM64.

## Install

```sh
curl -fsSL https://soulbah.github.io/douve/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

The installer requires `curl`, standard POSIX tools including `tar` and `gzip`, either `sha256sum` or `shasum`, and network access to GitHub.

To inspect the script or specify a version and prefix:

```sh
curl -fsSLo install.sh https://soulbah.github.io/douve/install.sh
less install.sh
sh install.sh --version v2026.1215.1 --prefix "$HOME/.local"
```

The installer checks `SHA256SUMS`, installs `bin/douve` atomically under the prefix, and keeps the selected archive with its documentation and notices in `share/douve`. It requires no authentication or sudo. The release checksum detects corruption but does not independently authenticate the script or archive.

## Build from source

Build from a checkout with Go 1.27.5 or later:

```sh
go build -trimpath -o bin/douve ./cmd/douve
export PATH="$PWD/bin:$PATH"
```

## Build archives

Use Go 1.27.5, Python 3 and the checked-in `go.mod` and `go.sum`. From a reviewed checkout, with a clean output directory outside the repository:

```sh
python3 scripts/package.py --version 2026.1215.1 --output /tmp/douve-release
```

The script requires that exact Go version, verifies downloaded modules, and builds with CGO disabled, trimmed paths and Git metadata disabled. It creates three archives, `install.sh` and `SHA256SUMS`, refusing to overwrite existing output. Archives contain the binary, documentation, example policies, and license and notice files for Douve, Go and linked modules. Douve is distributed under the [MIT License](../LICENSE); review the dependency terms separately.

To check reproducibility, build the same checkout and toolchain into two different empty directories, then compare their contents with `diff -r`. Reproducibility does not establish authenticity.

## Release workflow

Use Conventional Commits for user-facing features (`feat`), fixes (`fix`) and explicit breaking changes (`!` or a `BREAKING CHANGE` footer). Other commits do not normally cause a release. Semantic-release's commit analyzer and notes generator determine whether to release and generate English notes; the calendar version is calculated separately in UTC. When no previous tag exists, notes list features and breaking changes; later notes also include fixes. For example, the first two releases on 2026-12-15 are `v2026.1215.1` and `v2026.1215.2`; the first on 2027-01-05 is `v2027.105.1`. Preview with a full local history and tags:

```sh
npm ci
node scripts/preview-release.mjs dev
```

CI checks pull requests and pushes to `dev` and `main`. Contributions are squash-merged to `dev`; promote the same content with a pull request from this repository's `dev` branch to `main`, merged with a merge commit (not squash):

```sh
gh pr create --base main --head dev
```

The `promotion` check rejects other PR sources to `main`. Configure GitHub branch rules or rulesets for **both** `dev` and `main` to require pull requests and the `verify` and `promotion` checks, prohibit direct pushes, and restrict bypasses. Do not require branches to be up to date before merging: the previous promotion merge commit exists only on `main`. GitHub merge-method availability is repository-wide, so reviewers must select squash for contributions and a merge commit for promotions; these branch checks do not enforce merge method. Verify rules and repository plan support before relying on them.

Only a successful `main` push workflow can publish, using the same checked revision. Releases are serialized; reruns resume an incomplete draft, and published releases are not recreated. A later main push includes unreleased commits if an older workflow is superseded. No version commit or automatic back-merge is created. Tags and GitHub Releases are created only by that job. If an older run created a tag or draft but did not publish it, rerun that workflow first, then rerun the latest main workflow.

## Security updates

Review changes to the Go toolchain and each direct and transitive dependency, their API and licenses, release advisories and vulnerability findings before upgrading. Pin approved versions in `go.mod` and `go.sum`, update the pinned toolchain in the packaging script and CI together, then run `make verify`, targeted fuzzing and the pinned vulnerability scanner:

```sh
GOTOOLCHAIN=go1.27.5 go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

Rebuild and compare archives, inspect their contents and notices, and execute the binary on each available target. Compile success alone does not demonstrate runtime behavior. Distribute new archives and authenticated checksums only after the required review and authorization.

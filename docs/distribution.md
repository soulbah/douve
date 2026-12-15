# Distribution and updates

Douve runs as a standalone binary on macOS ARM64 and Linux AMD64/ARM64.
The host provides the upstream MCP server and its credentials separately.
External isolation and access controls remain necessary.

## Install

Installation requires an authenticated GitHub CLI (`gh`), Python 3.11 or newer,
and network access to GitHub. For a private repository, the GitHub account
also needs repository read access.
Obtain `install.sh` from a trusted checkout; do not pipe an unreviewed download
to a shell. The installer uses the latest published release by default:

```sh
./install.sh
./install.sh --version v2026.1215.1 --prefix "$HOME/.local"
```

The installer checks `SHA256SUMS`, installs `bin/douve` atomically under the
prefix, and keeps the selected archive with its documentation and notices in
`share/douve`. It does not invoke sudo. Ensure the prefix's `bin` is on `PATH`.
The checksums and archives come from the same GitHub release: this detects
accidental corruption but does not independently authenticate their origin.
Verify provenance and checksums through a trusted channel when required.

## Build archives

Use Go 1.27.5, Python 3 and the checked-in `go.mod` and `go.sum`. From a
reviewed checkout, with a clean output directory outside the repository:

```sh
python3 scripts/package.py --version 2026.1215.1 --output /tmp/douve-release
```

The script requires that exact Go version, verifies downloaded modules, and
builds with CGO disabled, trimmed paths and Git metadata disabled. It creates
three archives and `SHA256SUMS`, refusing to overwrite existing output. Archives
contain the binary, documentation, example policies, and license and notice
files for Go and linked modules. Douve's own code has no selected license;
these notices do not grant rights to it. Review all applicable dependency terms
and distribution permissions before publishing.

Archives include only an explicit list of documentation and examples. CI also
rejects tracked planning and private instruction files, but runs after a push;
review the complete history before making any repository public.

To check reproducibility, build the same checkout and toolchain into two
different empty directories, then compare their contents with `diff -r`.
Reproducibility does not establish authenticity. Go, Python, the module proxy,
source tree, and environment must be trusted.

## Release workflow

Use Conventional Commits for user-facing features (`feat`), fixes (`fix`) and
explicit breaking changes (`!` or a `BREAKING CHANGE` footer). Other commits
do not normally cause a release. Semantic-release's commit analyzer and notes
generator determine whether to release and generate English notes; the
calendar version is calculated separately in UTC. For example, the first two
releases on 2026-12-15 are `v2026.1215.1` and `v2026.1215.2`; the first on
2027-01-05 is `v2027.105.1`. Preview with a full local history and tags:

```sh
npm ci
node scripts/preview-release.mjs dev
```

CI checks pull requests and pushes to `dev` and `main`. Contributions are
squash-merged to `dev`; promote the same content with a pull request from this
repository's `dev` branch to `main`, merged with a merge commit (not squash):

```sh
gh pr create --base main --head dev
```

The `promotion` check rejects other PR sources to `main`. Configure GitHub
branch rules or rulesets for **both** `dev` and `main` to require pull requests
and the `verify` and `promotion` checks, prohibit direct pushes, and restrict
bypasses. Do not require branches to be up to date before merging: the previous
promotion merge commit exists only on `main`. GitHub merge-method availability
is repository-wide, so reviewers must select squash for contributions and a
merge commit for promotions; these branch checks do not enforce merge method.
Verify rules and repository plan support before relying on them.

Only a successful `main` push workflow can publish, using the same checked
revision. Releases are serialized; reruns resume an incomplete draft, and
published releases are not recreated. A later main push includes unreleased
commits if an older workflow is superseded. No version commit or automatic
back-merge is created. Tags and GitHub Releases are created only by that job.
If an older run created a tag or draft but did not publish it, rerun that
workflow first, then rerun the latest main workflow.
Before the first release, review the entire initial history and distribution
rights; the initial notes include all releasable commits in that history.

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

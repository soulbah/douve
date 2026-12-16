# Distribution and updates

Douve runs as a standalone binary on macOS ARM64, Linux AMD64/ARM64, and Windows AMD64/ARM64.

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

### Windows

In PowerShell, download and inspect the installer before running it:

```powershell
Invoke-WebRequest https://soulbah.github.io/douve/install.ps1 -OutFile install.ps1
Get-Content .\install.ps1
.\install.ps1
```

The installer selects the native Windows AMD64 or ARM64 archive, verifies its SHA-256 checksum, and installs `douve.exe` under `%LOCALAPPDATA%\Programs\Douve` without administrator privileges. Add that directory to your user PATH to run `douve` by name. It does not change PATH automatically. To choose another release or destination, use `.\install.ps1 -Version v2026.1215.1 -InstallDir "$HOME\tools\douve"`. The selected release must contain a Windows archive; releases published before Windows support do not. Checksums are downloaded from the same release as the archive and do not independently authenticate either the installer or archive.

Windows command transport starts executable files directly, without invoking a shell or interpreting `.cmd` or `.bat` scripts. On shutdown it closes standard input, then terminates the Windows Job Object and its remaining processes after the grace period.

## Build from source

Build from a checkout with Go 1.27.5 or later:

```sh
go build -trimpath -o bin/douve ./cmd/douve
export PATH="$PWD/bin:$PATH"
```

## Build archives

Use Go 1.27.5, GoReleaser v2.20.6 and the checked-in `go.mod` and `go.sum`. From a reviewed checkout, the following builds a local snapshot without publishing. `--clean` removes the checkout's `dist` directory first:

```sh
export DOUVE_NOTICES="$(mktemp -d)"
export DOUVE_SNAPSHOT_VERSION=2026.1215.1
go mod verify
go run ./tools/release notices "$DOUVE_NOTICES"
goreleaser release --snapshot --clean --skip=publish
cp install.sh dist/install.sh
cp install.ps1 dist/install.ps1
```

The notice collector requires that exact Go version. GoReleaser builds with CGO disabled, trimmed paths and Git metadata disabled. It creates three Unix tarballs, two Windows ZIP archives and `SHA256SUMS`; the commands above copy the installers alongside them. Archives contain the binary, documentation, example policies, and license and notice files for Douve, Go and linked modules. Douve is distributed under the [MIT License](../LICENSE); review the dependency terms separately.

To check reproducibility, build the same checkout and toolchain twice and compare the resulting archives and `SHA256SUMS`. Reproducibility does not establish authenticity.

## Release workflow

Use Conventional Commits for user-facing features (`feat`), fixes (`fix`) and explicit breaking changes (`!` or a `BREAKING CHANGE` footer). Other commits do not normally cause a release. The release tool generates English notes and calculates the calendar version in UTC. When no previous tag exists, notes list features and breaking changes; later notes also include fixes. For example, the first two releases on 2026-12-15 are `v2026.1215.1` and `v2026.1215.2`; the first on 2027-01-05 is `v2027.105.1`. Preview with a full local history and tags:

```sh
go run ./tools/release preview
```

CI checks pull requests and pushes to `main`; see [CONTRIBUTING.md](../CONTRIBUTING.md) for the contribution process. Documentation-only changes, including the README diagram, run lightweight checks including archive documentation links. Installer-only changes test the affected platforms; code, workflow and unknown changes run the full suite, including native macOS ARM64 and Windows AMD64 and ARM64. Mixed changes run every applicable check. Protect `main` with pull requests, the `verify` check and both Windows checks, prohibit direct pushes, and restrict bypasses. A failed change classification fails `verify`; skipped platform checks retain their required names. Verify rules and repository plan support before relying on them.

Only a successful `main` push workflow can publish, using the same checked revision. Release planning runs even for documentation-only changes; a pending release or draft resumption requires the full suite. Pages deploys when an installer or the CI workflow changes, after the applicable checks. Releases are serialized; reruns resume an incomplete draft, and published releases are not recreated. Future releases are immutable: assets are attached to a draft before publication and cannot be changed afterwards. A later main push includes unreleased commits if an older workflow is superseded. No version commit or automatic back-merge is created. Tags and GitHub Releases are created only by that job. If an older run created a tag or draft but did not publish it, rerun that workflow first, then rerun the latest main workflow.

Future releases include GitHub provenance attestations for their archives. After downloading an archive from an attested release, verify it with `gh attestation verify ARCHIVE --repo soulbah/douve`. The first release predates these attestations.

## Security updates

Review changes to the Go toolchain and each direct and transitive dependency, their API and licenses, release advisories and vulnerability findings before upgrading. Pin approved versions in `go.mod` and `go.sum`, update the pinned toolchain in the notice collector and CI together, then run `make verify`, targeted fuzzing and the pinned vulnerability scanner:

```sh
GOTOOLCHAIN=go1.27.5 go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

Rebuild and compare archives, inspect their contents and notices, and execute the binary on each available target. Compile success alone does not demonstrate runtime behavior. Distribute new archives and authenticated checksums only after the required review and authorization.

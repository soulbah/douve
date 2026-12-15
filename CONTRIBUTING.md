# Contributing

Start a short-lived branch from `main` using `type/description`, such as `feat/windows-support` or `fix/process-cleanup`, and keep each pull request focused. Before opening a pull request, run:

```sh
make check
make verify
```

Open the pull request against `main` and use a descriptive Conventional Commit title, such as `fix(proxy): reject invalid responses`. CI must pass before review and merge. Squash-merge the pull request using that title as the commit subject; features, fixes, and explicit breaking changes can produce a release.

Use synthetic examples and fixtures. Do not include real credentials, internal data, or sensitive environment details. See [distribution and releases](docs/distribution.md) for release previews and packaging.

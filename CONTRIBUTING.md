# Contributing

Start a short-lived branch from `main` using `type/description`, such as `feat/windows-support` or `fix/process-cleanup`, and keep each pull request focused. Before opening a pull request, run:

```sh
make check
make verify
```

Use `type(scope): subject` for every commit and pull request title, such as `fix(proxy): reject invalid responses`. Open the pull request against `main`. CI must pass before review and merge. Squash-merge using that title as the commit subject; features and fixes can produce a release. CI checks the PR title and commit subjects, then checks the resulting subject on `main` before release planning. Update automated dependency PR titles and commits to match before merging.

Use synthetic examples and fixtures. Do not include real credentials, internal data, or sensitive environment details. See [distribution and releases](docs/distribution.md) for release previews and packaging.

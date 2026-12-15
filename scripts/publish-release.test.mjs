import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

test('a failed draft is resumed once and a published release is not recreated', () => {
  const dir = mkdtempSync(join(tmpdir(), 'douve-release-test-'));
  const script = resolve('scripts/publish-release.mjs');
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH}`, STATE: join(dir, 'state'),
    TRACE: join(dir, 'trace'), GITHUB_REPOSITORY: 'example/example',
    GIT_AUTHOR_NAME: 'Example', GIT_AUTHOR_EMAIL: 'example@example.invalid',
    GIT_COMMITTER_NAME: 'Example', GIT_COMMITTER_EMAIL: 'example@example.invalid' };
  const git = (...args) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args],
    { cwd: dir, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git('init', '-b', 'main');
    git('commit', '--allow-empty', '-m', 'chore: initialize');
    git('checkout', '-b', 'dev');
    git('commit', '--allow-empty', '-m', 'feat(cli): add feature');
    git('checkout', 'main');
    git('merge', '--no-ff', 'dev', '-m', 'Merge promotion');
    env.GITHUB_SHA = git('rev-parse', 'HEAD');
    writeFileSync(join(dir, 'gh'), `#!/bin/sh
set -eu
if [ "$1" = api ] && [ "$2" = --include ]; then
  case "$3" in
    */commits/main) printf 'HTTP/2.0 200 OK\\r\\n\\r\\n{"sha":"%s"}' "$GITHUB_SHA" ;;
    */releases/tags/*)
      if [ -f "$STATE" ]; then printf 'HTTP/2.0 200 OK\\r\\n\\r\\n'; cat "$STATE"
      else printf 'HTTP/2.0 404 Not Found\\r\\n\\r\\n{}'; exit 1; fi ;;
    *) exit 2 ;;
  esac
elif [ "$1" = api ] && [ "$2" = --method ]; then
  for arg in "$@"; do case "$arg" in ref=refs/tags/*) tag=\${arg#ref=refs/tags/} ;; esac; done
  git tag "$tag" "$GITHUB_SHA"
  echo tag >> "$TRACE"
elif [ "$1" = release ]; then
  echo "$2" >> "$TRACE"
  case "$2" in
    create|upload)
      found=false
      for arg in "$@"; do case "$arg" in */install.sh) [ -f "$arg" ] && found=true ;; esac; done
      [ "$found" = true ] || exit 3 ;;
  esac
  case "$2" in
    create) printf '{"draft":true,"prerelease":false}' > "$STATE"; exit 1 ;;
    edit) for arg in "$@"; do if [ "$arg" = --draft=false ]; then printf '{"draft":false,"prerelease":false}' > "$STATE"; fi; done ;;
  esac
else exit 2
fi
`);
    writeFileSync(join(dir, 'python3'), `#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
 case "$1" in --output) shift; output=$1 ;; --version) shift; version=$1 ;; esac
 shift
done
mkdir -p "$output"
for target in darwin_arm64 linux_amd64 linux_arm64; do touch "$output/douve_\${version}_\${target}.tar.gz"; done
touch "$output/SHA256SUMS" "$output/install.sh"
`);
    chmodSync(join(dir, 'gh'), 0o755);
    chmodSync(join(dir, 'python3'), 0o755);
    const invoke = () => spawnSync(process.execPath, [script], { cwd: dir, env, encoding: 'utf8' });
    assert.notEqual(invoke().status, 0);
    assert.equal(invoke().status, 0);
    assert.equal(invoke().status, 0);
    assert.deepEqual(readFileSync(env.TRACE, 'utf8').trim().split('\n'),
      ['tag', 'create', 'upload', 'edit', 'edit']);
    assert.equal(JSON.parse(readFileSync(env.STATE)).draft, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

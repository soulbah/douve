import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { nextTag, parseTag, planRelease, promotionHistory } from './release.mjs';

test('CalVer uses UTC and increments only within a day', () => {
  assert.equal(nextTag(new Date('2026-12-15T23:59:00Z')), 'v2026.1215.1');
  assert.equal(nextTag(new Date('2026-12-15T23:59:00Z'), 'v2026.1215.1'), 'v2026.1215.2');
  assert.equal(nextTag(new Date('2027-01-05T00:00:00Z'), 'v2026.1231.9'), 'v2027.105.1');
  assert.throws(() => nextTag(new Date('2026-12-14T00:00:00Z'), 'v2026.1215.1'));
  assert.throws(() => parseTag('v2027.229.1'));
  assert.throws(() => parseTag('v2027.0105.1'));
});

test('successive merge promotions only include new dev commits', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'douve-promotion-test-'));
  const original = process.cwd();
  const env = { ...process.env, GIT_AUTHOR_NAME: 'Example', GIT_AUTHOR_EMAIL: 'example@example.invalid',
    GIT_COMMITTER_NAME: 'Example', GIT_COMMITTER_EMAIL: 'example@example.invalid' };
  const git = (...args) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args],
    { cwd: dir, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git('init', '-b', 'main');
    git('commit', '--allow-empty', '-m', 'chore: initialize');
    git('checkout', '-b', 'dev');
    git('commit', '--allow-empty', '-m', 'feat(cli): first feature');
    git('checkout', 'main');
    git('merge', '--no-ff', 'dev', '-m', 'Merge promotion');
    const first = git('rev-parse', 'HEAD');
    git('tag', 'v2026.1215.1');
    git('checkout', 'dev');
    git('commit', '--allow-empty', '-m', 'fix(cli): second fix');
    git('checkout', 'main');
    git('merge', '--no-ff', 'dev', '-m', 'Merge promotion');
    const second = git('rev-parse', 'HEAD');
    git('diff', '--exit-code', 'dev', 'main');
    process.chdir(dir);
    const options = { date: new Date('2026-12-15T00:00:00Z'),
      repositoryUrl: 'https://github.com/example/example' };
    const firstPlan = await planRelease({ ...options, head: first, commits: promotionHistory(undefined, first) });
    const secondPlan = await planRelease({ ...options, head: second, lastTag: 'v2026.1215.1',
      commits: promotionHistory('v2026.1215.1', second) });
    assert.match(firstPlan.notes, /first feature/);
    assert.match(secondPlan.notes, /second fix/);
    assert.doesNotMatch(secondPlan.notes, /first feature|Merge promotion/);
    assert.equal(secondPlan.tag, 'v2026.1215.2');
  } finally {
    process.chdir(original);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('semantic-release plugins detect changes and include breaking notes', async () => {
  const options = { head: 'a'.repeat(40), date: new Date('2026-12-15T00:00:00Z'),
    repositoryUrl: 'https://github.com/example/example' };
  assert.equal(await planRelease({ ...options, commits: [{ hash: 'b'.repeat(40), message: 'docs: clarify usage' }] }), null);
  assert.equal((await planRelease({ ...options, commits: [
    { hash: 'b'.repeat(40), message: 'feat(cli): add option' },
  ] })).type, 'minor');
  assert.equal((await planRelease({ ...options, commits: [
    { hash: 'b'.repeat(40), message: 'fix(cli): handle failure' },
  ] })).type, 'patch');
  const plan = await planRelease({ ...options, commits: [
    { hash: 'b'.repeat(40), message: 'feat(api)!: remove old API\n\nBREAKING CHANGE: clients must migrate' },
    { hash: 'c'.repeat(40), message: 'fix(cli): handle failure' },
  ], lastTag: 'v2026.1214.1' });
  assert.equal(plan.tag, 'v2026.1215.1');
  assert.equal(plan.type, 'major');
  assert.match(plan.notes, /BREAKING CHANGES/);
  assert.match(plan.notes, /clients must migrate/);
  assert.match(plan.notes, /handle failure/);
});

test('initial feature release omits historical fixes but keeps breaking fixes', async () => {
  const options = { head: 'a'.repeat(40), date: new Date('2026-12-15T00:00:00Z'),
    repositoryUrl: 'https://github.com/example/example' };
  const commits = [
    { hash: 'b'.repeat(40), message: 'feat(cli): add option' },
    { hash: 'c'.repeat(40), message: 'fix(cli): address earlier bug' },
    { hash: 'd'.repeat(40), message: 'fix(api): change interface\n\nBREAKING CHANGE: clients must migrate' },
    { hash: 'e'.repeat(40), message: 'fix(cli)!: remove legacy flag' },
  ];
  const first = await planRelease({ ...options, commits });
  assert.match(first.notes, /add option/);
  assert.doesNotMatch(first.notes, /address earlier bug/);
  assert.match(first.notes, /clients must migrate/);
  assert.match(first.notes, /remove legacy flag/);
  const subsequent = await planRelease({ ...options, commits, lastTag: 'v2026.1214.1' });
  assert.match(subsequent.notes, /address earlier bug/);
  const fixesOnly = await planRelease({ ...options, commits: [commits[1]] });
  assert.match(fixesOnly.notes, /address earlier bug/);
});

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { git, promotionHistory, parseTag, planRelease } from './release.mjs';

function run(command, args) {
  const result = spawnSync(command, args, { stdio: 'ignore' });
  if (result.error || result.status !== 0) throw new Error(`${command} failed during release`);
}

function api(path, allowMissing = false) {
  const result = spawnSync('gh', ['api', '--include', path], { encoding: 'utf8' });
  if (result.error) throw result.error;
  const response = result.stdout || '';
  const match = /^HTTP\/[\d.]+ (\d+)[^\r\n]*\r?\n/.exec(response);
  if (!match) throw new Error('GitHub API response has no HTTP status');
  if (match[1] === '404' && allowMissing) return null;
  if (result.status !== 0 || !match[1].startsWith('2')) throw new Error(`GitHub API returned ${match[1]}`);
  const split = /\r?\n\r?\n/.exec(response);
  if (!split) throw new Error('GitHub API response has no body');
  try {
    return JSON.parse(response.slice(split.index + split[0].length));
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error('Invalid GitHub API response');
  }
}

async function main() {
  const repo = process.env.GITHUB_REPOSITORY;
  const head = process.env.GITHUB_SHA;
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo || '') || !/^[a-f0-9]{40}$/.test(head || '')) {
    throw new Error('Invalid GitHub repository or revision');
  }
  if (git('rev-parse', 'HEAD') !== head) throw new Error('Checkout does not match verified revision');
  const current = api(`repos/${repo}/commits/main`);
  const tags = git('tag', '--list', 'v[0-9]*').split('\n').filter(Boolean).map(tag => {
    const parsed = parseTag(tag);
    const sha = git('rev-list', '-n', '1', tag);
    run('git', ['merge-base', '--is-ancestor', sha, head]);
    return { tag, sha, ...parsed };
  }).sort((a, b) => a.date.localeCompare(b.date) || a.revision - b.revision);
  for (let i = 1; i < tags.length; i++) {
    if (tags[i].sha === tags[i - 1].sha) throw new Error('Multiple release tags point to the same commit');
    run('git', ['merge-base', '--is-ancestor', tags[i - 1].sha, tags[i].sha]);
  }
  const latest = tags.at(-1);
  const resuming = latest?.sha === head;
  if (current.sha !== head && !resuming) {
    console.log('Main has moved; a later workflow will handle this revision.');
    return;
  }
  const previous = resuming ? tags.at(-2) : latest;
  if (previous) {
    const release = api(`repos/${repo}/releases/tags/${previous.tag}`);
    if (release.draft || release.prerelease) throw new Error('Previous release is not published');
  }
  const existing = resuming ? api(`repos/${repo}/releases/tags/${latest.tag}`, true) : null;
  if (existing && !existing.draft && !existing.prerelease) {
    console.log(`${latest.tag} is already published.`);
    return;
  }
  if (existing?.prerelease) throw new Error('Cannot resume a prerelease');
  const plan = await planRelease({
    commits: promotionHistory(previous?.tag, head),
    lastTag: previous?.tag,
    head,
    date: new Date(),
    repositoryUrl: `https://github.com/${repo}`,
    resumeTag: resuming ? latest.tag : undefined,
  });
  if (!plan) {
    if (resuming) throw new Error('Unpublished tag has no releasable commits');
    console.log('No releasable commits.');
    return;
  }
  const temp = mkdtempSync(join(tmpdir(), 'douve-release-'));
  try {
    const output = join(temp, 'archives');
    const notes = join(temp, 'notes.md');
    writeFileSync(notes, plan.notes);
    run('python3', ['scripts/package.py', '--version', plan.tag.slice(1), '--output', output]);
    const assets = ['darwin_arm64', 'linux_amd64', 'linux_arm64'].map(
      target => join(output, `douve_${plan.tag.slice(1)}_${target}.tar.gz`)
    );
    assets.push(join(output, 'install.sh'), join(output, 'SHA256SUMS'));
    if (!resuming) {
      if (api(`repos/${repo}/commits/main`).sha !== head) throw new Error('Main moved before tag creation');
      run('gh', ['api', '--method', 'POST', `repos/${repo}/git/refs`, '-f', `ref=refs/tags/${plan.tag}`, '-f', `sha=${head}`]);
    }
    if (existing) {
      run('gh', ['release', 'upload', plan.tag, ...assets, '--clobber', '--repo', repo]);
      run('gh', ['release', 'edit', plan.tag, '--notes-file', notes, '--repo', repo]);
    } else {
      run('gh', ['release', 'create', plan.tag, ...assets, '--draft', '--verify-tag',
        '--title', plan.tag, '--notes-file', notes, '--repo', repo]);
    }
    run('gh', ['release', 'edit', plan.tag, '--draft=false', '--latest', '--repo', repo]);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});

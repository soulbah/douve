import { execFileSync } from 'node:child_process';
import { analyzeCommits } from '@semantic-release/commit-analyzer';
import { generateNotes } from '@semantic-release/release-notes-generator';

const config = {
  preset: 'conventionalcommits',
  presetConfig: { types: [
    { type: 'feat', section: 'Features' },
    { type: 'fix', section: 'Bug Fixes' },
  ] },
  releaseRules: [
    { breaking: true, release: 'major' },
    { type: 'feat', release: 'minor' },
    { type: 'fix', release: 'patch' },
    { type: 'perf', release: false },
    { revert: true, release: false },
  ],
};
const logger = { log() {} };

export function parseTag(tag) {
  const match = /^v([1-9]\d{3})\.(1[0-2]|[1-9])(0[1-9]|[12]\d|3[01])\.([1-9]\d*)$/.exec(tag);
  if (!match) throw new Error(`Invalid release tag: ${tag}`);
  const [, year, month, day, revision] = match;
  const date = new Date(Date.UTC(+year, +month - 1, +day));
  if (date.getUTCFullYear() !== +year || date.getUTCMonth() !== +month - 1 || date.getUTCDate() !== +day) {
    throw new Error(`Invalid release date: ${tag}`);
  }
  if (!Number.isSafeInteger(+revision)) throw new Error(`Invalid revision: ${tag}`);
  return { date: date.toISOString().slice(0, 10), revision: +revision };
}

export function nextTag(now, previous) {
  const date = now.toISOString().slice(0, 10);
  const last = previous && parseTag(previous);
  if (last && last.date > date) throw new Error('Latest release is in the future');
  const revision = last && last.date === date ? last.revision + 1 : 1;
  if (!Number.isSafeInteger(revision)) throw new Error('Revision overflow');
  return `v${now.getUTCFullYear()}.${now.getUTCMonth() + 1}${String(now.getUTCDate()).padStart(2, '0')}.${revision}`;
}

export async function planRelease({ commits, lastTag, head, date, repositoryUrl, resumeTag }) {
  const type = await analyzeCommits(config, { commits, cwd: process.cwd(), logger });
  if (!type) return null;
  const tag = resumeTag || nextTag(date, lastTag);
  if (resumeTag) parseTag(resumeTag);
  // Historical fixes describe unreleased development, not changes from a prior release.
  const initialFeature = !lastTag && commits.some(({ message }) => /^feat(?:\([^)]+\))?!?:/.test(message));
  const noteCommits = initialFeature
    ? commits.filter(({ message }) => !/^fix(?:\([^)]+\))?:/.test(message) ||
      /^BREAKING[ -]CHANGE:/m.test(message))
    : commits;
  const notes = await generateNotes(config, {
    commits: noteCommits, cwd: process.cwd(), logger,
    lastRelease: lastTag ? { gitTag: lastTag } : {},
    nextRelease: { gitTag: tag, gitHead: head, version: tag.slice(1) },
    options: { repositoryUrl },
  });
  return { tag, type, notes };
}

export function git(...args) {
  return execFileSync('git', args, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }).trim();
}

export function history(base, head) {
  const lines = git('rev-list', '--first-parent', '--parents', base ? `${base}..${head}` : head)
    .split('\n').filter(Boolean);
  const hashes = [];
  const seen = new Set();
  for (const line of lines) {
    const [sha, first, ...others] = line.split(' ');
    const candidates = others.length
      ? others.flatMap(parent => git('rev-list', '--no-merges', `${first}..${parent}`).split('\n').filter(Boolean))
      : [sha];
    for (const candidate of candidates) {
      if (!seen.has(candidate)) {
        seen.add(candidate);
        hashes.push(candidate);
      }
    }
  }
  return hashes.map(hash => ({ hash, message: git('show', '-s', '--format=%B', hash) }));
}

export function promotionHistory(base, head) {
  const parents = git('rev-list', '--parents', '-n', '1', head).split(' ');
  if (parents.length !== 3) throw new Error('Main must be a merge commit from dev');
  const devHead = parents[2];
  const common = base ? git('merge-base', base, devHead) : undefined;
  return history(common, devHead);
}

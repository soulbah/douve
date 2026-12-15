import { git, history, parseTag, planRelease } from './release.mjs';

try {
  const head = git('rev-parse', '--verify', `${process.argv[2] || 'HEAD'}^{commit}`);
  const tags = git('tag', '--merged', head, '--list', 'v[0-9]*').split('\n').filter(Boolean)
    .map(tag => ({ tag, ...parseTag(tag) }))
    .sort((a, b) => a.date.localeCompare(b.date) || a.revision - b.revision);
  const lastTag = tags.at(-1)?.tag;
  const common = lastTag ? git('merge-base', lastTag, head) : undefined;
  const plan = await planRelease({
    commits: history(common, head), lastTag, head, date: new Date(),
    repositoryUrl: 'https://github.com/soulbah/douve',
  });
  console.log(plan ? plan.notes : 'No releasable commits.');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}

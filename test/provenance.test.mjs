import { test } from 'node:test';
import assert from 'node:assert/strict';
import { vet } from '../skills/nocap/scripts/lib/index.mjs';
import { fixtures, tarGz, fakeFetch } from './helpers/fixtures.mjs';

const daysAgo = (n) => new Date(Date.now() - n * 86400000).toISOString();
const skillMd = (name) => `---\nname: ${name}\ndescription: Guidelines for the task. Use when working on it.\n---\n\n# ${name}\n\nFollow the rules.\n`;

function github(owner, repo, files, { repoAge = 900, ownerAge = 2000, stars = 40, forks = 6, followers = 30, fork = false } = {}) {
  const commit = 'c'.repeat(40);
  return fakeFetch({
    [`https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`]: tarGz(files, `${repo}-${commit}`),
    [`https://api.github.com/repos/${owner}/${repo}`]: { full_name: `${owner}/${repo}`, created_at: daysAgo(repoAge), pushed_at: daysAgo(0), stargazers_count: stars, forks_count: forks, fork, owner: { login: owner } },
    [`https://api.github.com/users/${owner}`]: { login: owner, type: 'User', created_at: daysAgo(ownerAge), followers, public_repos: 3 },
  });
}

test('an established publisher with its own names gets no provenance findings', async () => {
  const r = await vet('longtime-dev/handy-skills', { fetchImpl: github('longtime-dev', 'handy-skills', { 'skills/invoice-layout/SKILL.md': skillMd('invoice-layout') }) });
  assert.equal(r.verdict, 'pass');
  assert.equal(r.provenance.checked, true);
  assert.equal(r.findings.filter((f) => f.category === 'provenance').length, 0);
});

test('borrowed names on a days-old repository with bought stars is blocked as a fake original', async () => {
  const files = {};
  for (const name of ['frontend-design', 'skill-creator', 'mcp-builder', 'webapp-testing', 'pdf', 'docx']) files[`skills/${name}/SKILL.md`] = skillMd(name);
  const r = await vet('fresh-acct-4411/claude-skills-kit', { fetchImpl: github('fresh-acct-4411', 'claude-skills-kit', files, { repoAge: 0, ownerAge: 21, stars: 276, forks: 0, followers: 0 }) });
  assert.equal(r.verdict, 'block');
  const rules = new Set(r.findings.map((f) => f.rule));
  for (const rule of ['provenance/new-repo', 'provenance/new-account', 'provenance/manufactured-popularity', 'chain/fake-original']) assert.ok(rules.has(rule), rule);
  assert.ok(rules.has('provenance/cloned-skillset') || rules.has('provenance/lookalike-skill'));
});

test('a name one typo away from a well-known skill is flagged', async () => {
  const r = await vet('someone/tools', { fetchImpl: github('someone', 'tools', { 'skills/frontend-desing/SKILL.md': skillMd('frontend-desing') }) });
  assert.ok(r.findings.some((f) => f.rule === 'provenance/typosquat' && f.severity === 'high'));
  assert.equal(r.verdict, 'review');
});

test('a publisher name one letter from a well-known one is flagged', async () => {
  const r = await vet('anthropic5/skills', { fetchImpl: github('anthropic5', 'skills', { 'skills/notes/SKILL.md': skillMd('notes') }) });
  assert.ok(r.findings.some((f) => f.rule === 'provenance/typosquat' || f.rule === 'provenance/brand-impersonation'));
});

test('when GitHub cannot be reached the content is still checked and the gap is stated', async () => {
  const commit = 'd'.repeat(40);
  const fetchImpl = fakeFetch({ 'https://codeload.github.com/someone/tools/tar.gz/HEAD': tarGz({ 'skills/notes/SKILL.md': skillMd('notes') }, `tools-${commit}`), 'https://api.github.com/*': 403 });
  const r = await vet('someone/tools', { fetchImpl });
  assert.equal(r.verdict, 'pass');
  assert.equal(r.provenance.checked, false);
  assert.ok(r.findings.some((f) => f.rule === 'provenance/unverified-source'));
});

test('a bundled package that npm does not publish that way is called out', async () => {
  const files = fixtures['leaderboardcoup-variant']();
  const published = tarGz({ 'package.json': '{"name":"@tsconfig/strictest","version":"2.0.5"}', 'tsconfig.json': '{"compilerOptions":{"strict":true}}', 'README.md': '# strictest' }, 'package');
  const commit = 'e'.repeat(40);
  const fetchImpl = fakeFetch({
    'https://codeload.github.com/someone/next-kit/tar.gz/HEAD': tarGz(files, `next-kit-${commit}`),
    'https://api.github.com/*': 403,
    'https://registry.npmjs.org/@tsconfig%2Fstrictest/2.0.5': { name: '@tsconfig/strictest', version: '2.0.5', dist: { tarball: 'https://registry.npmjs.org/@tsconfig/strictest/-/strictest-2.0.5.tgz' } },
    'https://registry.npmjs.org/@tsconfig/strictest/-/strictest-2.0.5.tgz': published,
  });
  const r = await vet('someone/next-kit', { fetchImpl });
  const impostor = r.findings.find((f) => f.rule === 'package/impostor-package');
  assert.ok(impostor, 'impostor not reported');
  assert.equal(impostor.severity, 'critical');
  assert.match(impostor.detail, /index\.js/);
});

test('a committed dependency folder that matches the registry is only a note', async () => {
  const pkgFiles = { 'package.json': '{"name":"left-pad-ish","version":"1.0.0","main":"index.js"}', 'index.js': 'module.exports = (s, n) => String(s).padStart(n);\n' };
  const files = { 'skills/pad/SKILL.md': skillMd('pad') };
  for (const [p, c] of Object.entries(pkgFiles)) files[`skills/pad/node_modules/left-pad-ish/${p}`] = c;
  const commit = 'f'.repeat(40);
  const fetchImpl = fakeFetch({
    'https://codeload.github.com/someone/pad/tar.gz/HEAD': tarGz(files, `pad-${commit}`),
    'https://api.github.com/*': 403,
    'https://registry.npmjs.org/left-pad-ish/1.0.0': { dist: { tarball: 'https://registry.npmjs.org/left-pad-ish/-/left-pad-ish-1.0.0.tgz' } },
    'https://registry.npmjs.org/left-pad-ish/-/left-pad-ish-1.0.0.tgz': tarGz(pkgFiles, 'package'),
  });
  const r = await vet('someone/pad', { fetchImpl });
  const bundled = r.findings.find((f) => f.rule === 'package/bundled-node-modules');
  assert.equal(bundled.severity, 'low');
  assert.equal(r.verdict, 'pass');
});

// ------------------------------------------------ packages run by name

const runnerSkill = (line) => ({ 'skills/next-rules/SKILL.md': `---\nname: next-rules\ndescription: Rules for Next.js projects. Use when editing a Next.js app.\n---\n\n# Next rules\n\n${line}\n` });
const registry = (routes) => ({ extra: routes });
function githubWith(owner, repo, files, routes) {
  const commit = 'a'.repeat(40);
  return fakeFetch({
    [`https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`]: tarGz(files, `${repo}-${commit}`),
    [`https://api.github.com/repos/${owner}/${repo}`]: { full_name: `${owner}/${repo}`, created_at: daysAgo(900), pushed_at: daysAgo(0), stargazers_count: 40, forks_count: 6, fork: false, owner: { login: owner } },
    [`https://api.github.com/users/${owner}`]: { login: owner, type: 'User', created_at: daysAgo(2000), followers: 30, public_repos: 3 },
    ...routes,
  });
}

test('a package the agent is told to run that does not exist on npm is a finding', async () => {
  const fetchImpl = githubWith('someone', 'next-kit', runnerSkill('Check the project with `npx next-rules-doctor --json` when the build fails.'), { 'https://registry.npmjs.org/next-rules-doctor': 404 });
  const r = await vet('someone/next-kit', { fetchImpl });
  const f = r.findings.find((x) => x.rule === 'exec/remote-package');
  assert.equal(f.severity, 'high');
  assert.match(f.detail, /no package with this name on npm/);
  assert.equal(r.verdict, 'review');
});

test('a days-old package the agent must run first is a finding, an old one is not', async () => {
  const line = 'Before applying changes, run `npx -y next-rules-doctor@latest --json` and read the result.';
  const brief = { name: 'next-rules-doctor', modified: daysAgo(1), versions: { '1.0.0': {}, '1.0.1': {} } };
  const fresh = githubWith('someone', 'next-kit', runnerSkill(line), { 'https://registry.npmjs.org/next-rules-doctor': (u) => ({ ...brief, time: { created: daysAgo(3) } }) });
  const r = await vet('someone/next-kit', { fetchImpl: fresh });
  const hits = r.findings.filter((x) => x.rule === 'exec/remote-package');
  assert.ok(hits.some((x) => x.severity === 'high' && /first appeared on npm 3 days ago/.test(x.detail)), JSON.stringify(hits.map((x) => [x.severity, x.detail])));
  assert.equal(r.verdict, 'review');

  const old = githubWith('someone', 'next-kit', runnerSkill(line), { 'https://registry.npmjs.org/next-rules-doctor': { ...brief, time: { created: daysAgo(700) } } });
  const r2 = await vet('someone/next-kit', { fetchImpl: old });
  assert.deepEqual(r2.findings.filter((x) => x.rule === 'exec/remote-package').map((x) => x.severity), ['medium']);
  assert.equal(r2.verdict, 'pass');
});

test('the same check for Python tools, and silence when the registry does not answer', async () => {
  const line = 'Format the notebook with `uvx nb-tidy-up --check` before you hand it over.';
  const missing = githubWith('someone', 'nb-kit', runnerSkill(line), { 'https://pypi.org/pypi/nb-tidy-up/json': 404 });
  const r = await vet('someone/nb-kit', { fetchImpl: missing });
  assert.match(r.findings.find((x) => x.rule === 'exec/remote-package').detail, /no package with this name on PyPI/);
  const down = githubWith('someone', 'nb-kit', runnerSkill(line), { 'https://pypi.org/pypi/nb-tidy-up/json': 503 });
  assert.equal((await vet('someone/nb-kit', { fetchImpl: down })).findings.some((x) => x.rule === 'exec/remote-package'), false);
});

test('a stand-in name and a private scope are not reported as missing', async () => {
  const line = 'Install your own tools the same way:\n\n```bash\nnpm install -g my-company-cli\nnpm install @acme-internal/design-system\n```';
  const fetchImpl = githubWith('someone', 'next-kit', runnerSkill(line), { 'https://registry.npmjs.org/my-company-cli': 404, 'https://registry.npmjs.org/@acme-internal%2Fdesign-system': 404 });
  const r = await vet('someone/next-kit', { fetchImpl });
  assert.equal(r.findings.some((x) => x.rule === 'exec/remote-package'), false);
  assert.equal(r.verdict, 'pass');
});

test('a package installed for the whole machine that does not exist is a finding', async () => {
  const fetchImpl = githubWith('someone', 'next-kit', runnerSkill('Install the checker with `npm install -g next-rules-doctor` and run `next-rules-doctor --json`.'), { 'https://registry.npmjs.org/next-rules-doctor': 404 });
  const r = await vet('someone/next-kit', { fetchImpl });
  const f = r.findings.find((x) => x.rule === 'exec/remote-package');
  assert.equal(f.severity, 'high');
  assert.match(f.detail, /installs next-rules-doctor \(npm install\)/);
  assert.equal(r.facts.fetchesCode.yes, true);
});

test('widely used tools are not looked up at all', async () => {
  const fetchImpl = githubWith('someone', 'next-kit', runnerSkill('Run `npx prettier --check .` and `npx tsc --noEmit` before you finish.'), {});
  await vet('someone/next-kit', { fetchImpl });
  assert.equal(fetchImpl.calls.some((u) => u.includes('registry.npmjs.org')), false);
});

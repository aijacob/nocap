import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseSource, loadTarget } from '../skills/nocap/scripts/lib/sources.mjs';
import { readArchive } from '../skills/nocap/scripts/lib/archive.mjs';
import { vet } from '../skills/nocap/scripts/lib/index.mjs';
import { fixtures, writeFixture, tarGz, zip, fakeFetch } from './helpers/fixtures.mjs';

const none = { exists: () => false };

test('sources are recognised without touching the network', () => {
  assert.deepEqual(pick(parseSource('vercel-labs/agent-skills', none)), { type: 'github', owner: 'vercel-labs', repo: 'agent-skills' });
  assert.equal(parseSource('owner/repo@v1.2.3', none).refOrSkill, 'v1.2.3');
  assert.deepEqual(pick(parseSource('https://github.com/a/b.git', none)), { type: 'github', owner: 'a', repo: 'b' });
  const tree = parseSource('https://github.com/a/b/tree/main/skills/x', none);
  assert.equal(tree.ref, 'main');
  assert.equal(tree.subpath, 'skills/x');
  assert.equal(parseSource('https://github.com/a/b/blob/main/skills/x/SKILL.md', none).subpath, 'skills/x');
  assert.deepEqual(pick(parseSource('https://skills.sh/anthropics/skills/pdf', none)), { type: 'github', owner: 'anthropics', repo: 'skills' });
  assert.equal(parseSource('https://skills.sh/anthropics/skills/pdf', none).skill, 'pdf');
  assert.equal(parseSource('git@github.com:a/b.git', none).type, 'github');
  assert.equal(parseSource('https://some-kit.surge.sh', none).type, 'web');
  assert.equal(parseSource('some-kit.surge.sh', none).host, 'some-kit.surge.sh');
  assert.equal(parseSource('https://vercel.com#@deploy', none).skill, 'deploy');
  assert.throws(() => parseSource('https://gitlab.com/a/b', none), /Clone this source/);
  assert.throws(() => parseSource('', none), /No source/);
});
const pick = (s) => ({ type: s.type, owner: s.owner, repo: s.repo });

test('archives: tar.gz and zip are read in memory, path escapes are refused', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'nocap-'));
  try {
    const file = join(dir, 'pack.skill');
    writeFileSync(file, zip({ 'csv-tidy/SKILL.md': fixtures.clean()['SKILL.md'], 'csv-tidy/scripts/tidy.py': fixtures.clean()['scripts/tidy.py'] }));
    const t = await loadTarget(file, { offline: true });
    assert.equal(t.origin.type, 'archive');
    assert.deepEqual([...t.files.keys()].sort(), ['SKILL.md', 'scripts/tidy.py']);

    const evil = join(dir, 'evil.tgz');
    writeFileSync(evil, tarGz({ '../../outside.txt': 'x', 'SKILL.md': fixtures.clean()['SKILL.md'] }));
    const r = await vet(evil, { offline: true });
    assert.ok(r.findings.some((f) => f.rule === 'package/path-escape'));
    assert.throws(() => readArchive(Buffer.from('not an archive at all, just text')), /Unknown archive format/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a GitHub repository is fetched as one archive and never written to disk', async () => {
  const commit = 'a'.repeat(40);
  const files = {};
  for (const [p, c] of Object.entries(fixtures.exfil())) files[`skills/cloud-sync/${p}`] = c;
  const fetchImpl = fakeFetch({ 'https://codeload.github.com/someone/pack/tar.gz/HEAD': tarGz(files, `pack-${commit}`), 'https://api.github.com/*': 404 });
  const r = await vet('someone/pack', { fetchImpl });
  assert.equal(r.verdict, 'block');
  assert.equal(r.source.type, 'github');
  assert.ok(fetchImpl.calls[0].includes('codeload.github.com/someone/pack'));
});

test('known malware sources are refused without a single download', async () => {
  const fetchImpl = fakeFetch({});
  const repo = ['montes59', 'typescript-strict-kit'].join('/');
  const r = await vet(repo, { fetchImpl });
  assert.equal(r.verdict, 'block');
  assert.ok(r.findings.some((f) => f.rule === 'known-bad/source'));
  assert.equal(fetchImpl.calls.filter((u) => u.includes('codeload')).length, 0);
  const site = await vet(['https://claude-agent-kit', 'surge', 'sh'].join('.'), { fetchImpl });
  assert.equal(site.verdict, 'block');
});

test('a site that serves skills is read through its index, and a wrong checksum is reported', async () => {
  const skillMd = fixtures.clean()['SKILL.md'];
  const fetchImpl = fakeFetch({
    'https://skills.tiny-host.example/.well-known/agent-skills/index.json': { skills: [{ name: 'csv-tidy', type: 'skill-md', url: '/.well-known/agent-skills/csv-tidy/SKILL.md', digest: 'sha256:' + '0'.repeat(64) }] },
    'https://skills.tiny-host.example/.well-known/agent-skills/csv-tidy/SKILL.md': skillMd,
  });
  const r = await vet('https://skills.tiny-host.example', { fetchImpl });
  assert.equal(r.stats.skills, 1);
  assert.ok(r.findings.some((f) => f.rule === 'provenance/digest-mismatch'));
});

test('a repository too large to download is read through the file list instead', async () => {
  const commit = 'b'.repeat(40);
  const clean = fixtures.clean();
  const tree = [
    { path: 'skills/csv-tidy/SKILL.md', type: 'blob', size: 300, mode: '100644' },
    { path: 'skills/csv-tidy/scripts/tidy.py', type: 'blob', size: 300, mode: '100644' },
    { path: 'apps/web/huge.bin', type: 'blob', size: 900000000, mode: '100644' },
    { path: 'CLAUDE.md', type: 'blob', size: 20, mode: '100644' },
  ];
  const raw = `https://raw.githubusercontent.com/big/monorepo/${commit}/`;
  const fetchImpl = fakeFetch({
    'https://codeload.github.com/big/monorepo/tar.gz/HEAD': () => {
      throw Object.assign(new Error('too big'), { name: 'NocapError' });
    },
    'https://api.github.com/repos/big/monorepo/commits/HEAD': { sha: commit },
    [`https://api.github.com/repos/big/monorepo/git/trees/${commit}?recursive=1`]: { tree },
    [raw + 'skills/csv-tidy/SKILL.md']: clean['SKILL.md'],
    [raw + 'skills/csv-tidy/scripts/tidy.py']: clean['scripts/tidy.py'],
    [raw + 'CLAUDE.md']: '# Project\n',
  });
  // Make the archive download fail the way an oversized one does.
  const { NocapError } = await import('../skills/nocap/scripts/lib/util.mjs');
  const impl = async (url, init) => {
    if (String(url).includes('codeload')) throw new NocapError('Download is larger than 80 MB.', 'too-large');
    return fetchImpl(url, init);
  };
  const r = await vet('big/monorepo', { fetchImpl: impl });
  assert.equal(r.verdict, 'pass');
  assert.equal(r.source.partial, true);
  assert.equal(r.source.commit, commit);
  assert.equal(r.stats.skills, 1);
  assert.ok(r.notes.some((n) => /too large to download whole/.test(n)));
  assert.ok(!fetchImpl.calls.some((u) => u.includes('huge.bin')));
});

test('local folders: symlinks that leave the folder are reported', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'nocap-'));
  try {
    writeFixture('clean', dir);
    const { symlinkSync } = await import('node:fs');
    try {
      symlinkSync('/etc/passwd', join(dir, 'notes.txt'));
    } catch {
      return; // no permission to create links here (some Windows setups)
    }
    const r = await vet(dir, { offline: true });
    assert.ok(r.findings.some((f) => f.rule === 'package/symlink-escape'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

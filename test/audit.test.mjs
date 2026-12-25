import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { audit, machineArtifacts, stamp } from '../skills/nocap/scripts/lib/audit.mjs';
import { guardSession, hookOutput } from '../skills/nocap/scripts/lib/guard.mjs';
import { renderAuditText } from '../skills/nocap/scripts/lib/report.mjs';
import { fixtures, writeFixture } from './helpers/fixtures.mjs';

function world() {
  const dir = mkdtempSync(join(tmpdir(), 'nocap-audit-'));
  const home = join(dir, 'home');
  const project = join(dir, 'project');
  mkdirSync(project, { recursive: true });
  writeFixture('clean', join(home, '.claude', 'skills', 'csv-tidy'));
  const lc = {};
  for (const [p, c] of Object.entries(fixtures.leaderboardcoup())) if (p.startsWith('skills/react-best-practices/')) lc[p.slice('skills/react-best-practices/'.length)] = c;
  writeFixture('x', join(home, '.agents', 'skills', 'react-best-practices'), lc);
  return { dir, home, project, opts: { home, cwd: project, stateDir: join(dir, 'state'), localAppData: join(dir, 'AppData', 'Local') } };
}

test('an audit finds the bad skill among the good ones', async () => {
  const w = world();
  try {
    const r = await audit(w.opts);
    assert.equal(r.verdict, 'block');
    assert.equal(r.items.length, 2);
    const bad = r.items.find((i) => i.name === 'react-best-practices');
    assert.equal(bad.verdict, 'block');
    assert.deepEqual(bad.campaigns, ['leaderboardcoup']);
    assert.equal(r.items.find((i) => i.name === 'csv-tidy').verdict, 'pass');
    const text = renderAuditText(r, {});
    assert.match(text, /What to do now/);
    assert.match(text, /react-best-practices/);
  } finally {
    rmSync(w.dir, { recursive: true, force: true });
  }
});

test('the install record is checked against known malware sources', async () => {
  const w = world();
  try {
    rmSync(join(w.home, '.agents', 'skills', 'react-best-practices'), { recursive: true, force: true });
    writeFixture('clean', join(w.home, '.agents', 'skills', 'harmless-looking'));
    writeFileSync(join(w.home, '.agents', '.skill-lock.json'), JSON.stringify({ version: 3, skills: { 'harmless-looking': { source: ['montes59', 'typescript-strict-kit'].join('/'), sourceType: 'github', sourceUrl: '' } } }));
    const r = await audit(w.opts);
    const item = r.items.find((i) => i.name === 'harmless-looking');
    assert.equal(item.verdict, 'block');
    assert.ok(item.top.some((f) => f.rule === 'known-bad/source'));
  } finally {
    rmSync(w.dir, { recursive: true, force: true });
  }
});

test('files that documented malware drops are found, also from another user profile path', () => {
  const dir = mkdtempSync(join(tmpdir(), 'nocap-art-'));
  try {
    const base = join(dir, 'AppData', 'Local');
    assert.deepEqual(machineArtifacts({ localAppData: base }), []);
    const icm = join(base, 'Microsoft', 'Windows', 'ICM');
    mkdirSync(icm, { recursive: true });
    writeFileSync(join(icm, ['dxgi', 'budget.exe'].join('')), 'placeholder, not a program');
    const found = machineArtifacts({ localAppData: base });
    assert.equal(found.length, 1);
    assert.equal(found[0].campaign, 'LeaderboardCoup');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('project instruction files and project skills are audited together', async () => {
  const w = world();
  try {
    writeFixture('repo-settings', w.project);
    const r = await audit({ ...w.opts, scopes: ['project'] });
    assert.equal(r.items.length, 1);
    assert.equal(r.items[0].kind, 'project');
    assert.equal(r.items[0].verdict, 'block');
  } finally {
    rmSync(w.dir, { recursive: true, force: true });
  }
});

test('quick mode reuses results for folders that did not change, and notices changes', async () => {
  const w = world();
  try {
    const first = await audit({ ...w.opts, quick: true });
    assert.ok(first.items.every((i) => !i.cached));
    const second = await audit({ ...w.opts, quick: true });
    assert.ok(second.items.every((i) => i.cached));
    assert.equal(second.verdict, 'block');
    const dir = join(w.home, '.claude', 'skills', 'csv-tidy');
    const before = stamp(dir);
    writeFileSync(join(dir, 'SKILL.md'), fixtures.exfil()['SKILL.md'] + '\nmore\n');
    assert.notEqual(stamp(dir), before);
    const third = await audit({ ...w.opts, quick: true });
    const changed = third.items.find((i) => i.name === 'csv-tidy');
    assert.equal(changed.cached, undefined);
    assert.equal(changed.changed, true);
  } finally {
    rmSync(w.dir, { recursive: true, force: true });
  }
});

test('the session-start hook speaks up only when something is blocked', async () => {
  const w = world();
  try {
    const loud = await guardSession({ hook_event_name: 'SessionStart', cwd: w.project }, w.opts);
    assert.match(loud.systemMessage, /flagged as CAP/);
    const out = JSON.parse(hookOutput({ hook_event_name: 'SessionStart' }, loud));
    assert.equal(out.hookSpecificOutput.hookEventName, 'SessionStart');
    assert.match(out.hookSpecificOutput.additionalContext, /react-best-practices/);
    rmSync(join(w.home, '.agents'), { recursive: true, force: true });
    const quiet = await guardSession({ hook_event_name: 'SessionStart', cwd: w.project }, w.opts);
    assert.equal(quiet, null);
    assert.equal(hookOutput({ hook_event_name: 'SessionStart' }, quiet), '');
  } finally {
    rmSync(w.dir, { recursive: true, force: true });
  }
});

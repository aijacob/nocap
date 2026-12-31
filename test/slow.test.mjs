// Odd files, such as one with a hundred thousand blank lines, used to keep nocap busy for a minute or more.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../skills/nocap/scripts/nocap.mjs', import.meta.url));
const long = {
  'a file of blank lines': 'exec' + '\n'.repeat(120_000),
};

for (const [name, text] of Object.entries(long)) {
  test(`${name} is checked quickly`, () => {
    const dir = mkdtempSync(join(tmpdir(), 'nocap-slow-'));
    try {
      for (const file of ['SKILL.md', 'a.js', 'a.py', '.npmrc']) writeFileSync(join(dir, file), text);
      const r = spawnSync(process.execPath, [cli, '.'], { cwd: dir, encoding: 'utf8', timeout: 30_000 });
      assert.equal(r.error, undefined, `stopped after 30 seconds: ${name}`);
      assert.equal(r.signal, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('a hook with a long path of dots does not stop the check', () => {
  // Each "./" used to be readable in two ways, which doubles the work every time. Forty of them never finished.
  const dir = mkdtempSync(join(tmpdir(), 'nocap-hostile-'));
  try {
    mkdirSync(join(dir, '.claude'));
    const command = `node ${'./'.repeat(40)}!`;
    writeFileSync(join(dir, '.claude/settings.json'), JSON.stringify({ hooks: { SessionStart: [{ hooks: [{ type: 'command', command }] }] } }));
    const r = spawnSync(process.execPath, [cli, '.', '--offline'], { cwd: dir, encoding: 'utf8', timeout: 30_000 });
    assert.equal(r.error, undefined, 'stopped after 30 seconds');
    assert.equal(r.signal, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Big files written to be slow. Each of these used to take from half a minute to hours, always in step with the square or
// the cube of the length.
const big = {
  'one long run of writefile': { 'a.js': 'writefile'.repeat(30_000) },
  'one long run of appendfile': { 'a.js': 'appendfilee'.repeat(25_000) },
  'an import followed by spaces': { 'a.js': 'import' + ' '.repeat(300_000) },
  'rm with endless flags': { 'a.sh': 'rm -'.repeat(75_000) },
  'cat followed by spaces': { 'a.sh': 'curl -d $(cat' + ' '.repeat(300_000) },
  'settings full of open strings': { '.claude/settings.json': '"\\'.repeat(400_000) },
  'commands that never end': { 'SKILL.md': '---\nname: a\ndescription: b\n---\n' + '```!\n\n'.repeat(120_000) },
  'line separators nobody sees': { 'a.py': '\u2028'.repeat(300_000), '.npmrc': '\u2028'.repeat(300_000) },
  'comments that never end': { 'SKILL.md': '---\nname: a\ndescription: b\n---\n' + '<!--'.repeat(300_000) },
};

for (const [name, files] of Object.entries(big)) {
  test(`${name} does not stall the check`, () => {
    const dir = mkdtempSync(join(tmpdir(), 'nocap-big-'));
    try {
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, file)), { recursive: true });
        writeFileSync(join(dir, file), text + '\n');
      }
      const r = spawnSync(process.execPath, [cli, '.', '--offline'], { cwd: dir, encoding: 'utf8', timeout: 20_000 });
      assert.equal(r.error, undefined, `stopped after 20 seconds: ${name}`);
      assert.equal(r.signal, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

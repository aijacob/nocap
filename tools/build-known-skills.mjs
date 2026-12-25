#!/usr/bin/env node
// Rebuilds skills/nocap/data/known-skills.json: the list of well-known skill
// publishers that nocap compares names against.
//
// A publisher qualifies when the skills.sh all-time leaderboard marks it
// official with at least 100,000 installs, or shows at least 500,000 installs.
// Skill names are then read from the repositories themselves, not from the
// leaderboard. Run: node tools/build-known-skills.mjs
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { loadTarget, httpGet } from '../skills/nocap/scripts/lib/sources.mjs';
import { parseFrontmatter } from '../skills/nocap/scripts/lib/skillfile.mjs';
import { decodeText } from '../skills/nocap/scripts/lib/util.mjs';

const OUT = fileURLToPath(new URL('../skills/nocap/data/known-skills.json', import.meta.url));
const SIDE = /(^|\/)(tests?|__tests__|fixtures?|examples?|samples?|evals?|templates?|node_modules|\.github|docs?)(\/|$)/i;
const MIN_OFFICIAL = 100_000;
const MIN_ANY = 500_000;

// Names so common that sharing one says nothing about the publisher.
const GENERIC = ['skills', 'agent-skills', 'claude-skills', 'my-skills', 'code-review', 'commit', 'debugging', 'testing', 'docs', 'documentation', 'security-review', 'frontend', 'backend', 'refactor', 'review', 'planning', 'git', 'deploy', 'setup'];

async function leaderboard() {
  const res = await httpGet('https://skills.sh/', { headers: { 'user-agent': 'Mozilla/5.0 (nocap index builder)' }, maxBytes: 12 * 1024 * 1024 });
  if (!res.ok) throw new Error(`skills.sh answered ${res.status}`);
  const html = res.buf.toString('utf8');
  const re = /\{\\"source\\":\\"([^"\\]+)\\",\\"skillId\\":\\"([^"\\]+)\\",\\"name\\":\\"([^"\\]+)\\",\\"installs\\":(\d+)(?:,\\"weeklyInstalls\\":\[[\d,]*\])?(?:,\\"isOfficial\\":(true|false))?/g;
  const sources = new Map();
  for (const m of html.matchAll(re)) {
    const s = sources.get(m[1]) || { repo: m[1], installs: 0, official: false, names: new Set() };
    s.installs += Number(m[4]);
    s.official = s.official || m[5] === 'true';
    s.names.add(m[3]);
    sources.set(m[1], s);
  }
  return [...sources.values()];
}

const sources = (await leaderboard()).filter((s) => /^[\w.-]+\/[\w.-]+$/.test(s.repo) && ((s.official && s.installs >= MIN_OFFICIAL) || s.installs >= MIN_ANY));
sources.sort((a, b) => b.installs - a.installs);
console.error(`${sources.length} publishers qualify`);

const repos = [];
for (const s of sources) {
  const names = new Set();
  let from = 'repository';
  try {
    const target = await loadTarget(s.repo, {});
    for (const [path, file] of target.files) {
      if (!/(^|\/)SKILL\.md$/i.test(path) || !file.data || SIDE.test(path)) continue;
      const dir = path.split('/').slice(0, -1);
      const declared = String(parseFrontmatter(decodeText(file.data)).data.name || '').trim();
      const name = (/^[\w.@-]{1,80}$/.test(declared) ? declared : dir.pop() || '').toLowerCase();
      if (name) names.add(name);
    }
  } catch (err) {
    console.error(`  ${s.repo}: ${err.message}`);
  }
  if (!names.size) {
    // Too large to download here: fall back to the names the leaderboard lists.
    from = 'leaderboard';
    for (const n of s.names) names.add(n.toLowerCase());
  }
  repos.push({ repo: s.repo, official: s.official, from, skills: [...names].sort() });
  console.error(`  ${s.repo}: ${names.size} skills (${from})`);
}

// A name used by three or more of these publishers is generic too.
const uses = new Map();
for (const r of repos) for (const n of r.skills) uses.set(n, (uses.get(n) || 0) + 1);
const generic = [...new Set([...GENERIC, ...[...uses].filter(([, n]) => n >= 3).map(([name]) => name)])].sort();

const out = {
  schema: 1,
  updated: new Date().toISOString().slice(0, 10),
  note: 'Well-known skill publishers. Built by tools/build-known-skills.mjs from the skills.sh all-time leaderboard, with skill names read from each repository.',
  criteria: `marked official on skills.sh with at least ${MIN_OFFICIAL.toLocaleString('en-US')} installs, or at least ${MIN_ANY.toLocaleString('en-US')} installs`,
  repos,
  generic,
};
writeFileSync(OUT, JSON.stringify(out, null, 2) + '\n');
console.error(`wrote ${OUT}: ${repos.length} publishers, ${repos.reduce((n, r) => n + r.skills.length, 0)} skill names`);

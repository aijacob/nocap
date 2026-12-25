// nocap: check what is already installed. Every agent's skill folders, the
// plugin cache, the current project, and the files known malware leaves behind.
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { join, resolve, basename as osBasename } from 'node:path';
import { loadIntel } from './intel.mjs';
import { analyze, finalize } from './scan.mjs';
import { loadTarget } from './sources.mjs';
import { lookalikeRules, verifyBundledPackages, verifyRunners } from './provenance.mjs';
import { extractUrls, classifyHost } from './intel.mjs';
import { safeLabel } from './util.mjs';

// Where agents keep skills, relative to the home folder and to a project.
export const GLOBAL_SKILL_DIRS = [
  '.claude/skills', '.agents/skills', '.config/agents/skills', '.cursor/skills', '.codex/skills', '.gemini/skills', '.gemini/config/skills', '.windsurf/skills', '.codeium/windsurf/skills',
  '.config/opencode/skills', '.opencode/skills', '.copilot/skills', '.github/skills', '.factory/skills', '.roo/skills', '.kilocode/skills', '.config/goose/skills', '.goose/skills', '.kiro/skills',
  '.continue/skills', '.cline/skills', '.codebuddy/skills', '.qoder/skills', '.trae/skills', '.trae-cn/skills', '.openclaw/skills', '.hermes/skills', '.adal/skills', '.aider-desk/skills',
  '.astrbot/data/skills', '.bob/skills', '.codeartsdoer/skills', '.codemaker/skills', '.inferencesh/skills', '.kode/skills', '.lingma/skills', '.moxby/skills', '.neovate/skills', '.ona/skills',
  '.snowflake/cortex/skills', '.terramind/skills', '.tinycloud/skills', '.pi/skills', '.amp/skills', '.zed/skills', '.devin/skills', '.junie/skills',
];
export const PROJECT_SKILL_DIRS = [
  '.claude/skills', '.agents/skills', '.cursor/skills', '.codex/skills', '.gemini/skills', '.windsurf/skills', '.opencode/skills', '.github/skills', '.roo/skills', '.kilocode/skills', '.kiro/skills',
  '.continue/skills', '.cline/skills', '.codebuddy/skills', '.qoder/skills', '.trae/skills', '.adal/skills', '.aider-desk/skills', '.bob/skills', '.codeartsdoer/skills', '.codemaker/skills', '.forge/skills',
  '.inferencesh/skills', '.jazz/skills', '.kode/skills', '.lingma/skills', '.moxby/skills', '.neovate/skills', '.terramind/skills', '.tinycloud/skills', '.pi/skills', '.amp/skills', '.devin/skills',
  '.junie/skills', '.goose/skills', '.factory/skills', 'agent/skills',
];
const PROJECT_FILES = ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'AGENTS.override.md', 'GEMINI.md', '.cursorrules', '.windsurfrules', '.clinerules', '.goosehints', '.mcp.json', 'CONVENTIONS.md'];
const PROJECT_DIRS = ['.claude', '.cursor/rules', '.windsurf/rules', '.github/instructions', '.vscode', '.codex', '.gemini', '.roo', '.kiro/steering', '.clinerules'];
const PROJECT_EXTRA = ['.github/copilot-instructions.md', '.cursor/mcp.json', '.junie/guidelines.md'];

export function stateDir(opts = {}) {
  return opts.stateDir || process.env.NOCAP_STATE_DIR || process.env.CLAUDE_PLUGIN_DATA || join(homedir(), '.nocap');
}

export function readState(opts = {}) {
  try {
    const j = JSON.parse(readFileSync(join(stateDir(opts), 'state.json'), 'utf8'));
    if (j && j.version === 1 && j.items && typeof j.items === 'object') return j;
  } catch {
    /* first run, or an unreadable file: start fresh */
  }
  return { version: 1, items: {} };
}

export function writeState(state, opts = {}) {
  try {
    mkdirSync(stateDir(opts), { recursive: true });
    writeFileSync(join(stateDir(opts), 'state.json'), JSON.stringify(state));
  } catch {
    /* a read-only home folder must not break an audit */
  }
}

/** A cheap fingerprint of a folder: names, sizes and modification times. No file is opened. */
export function stamp(dir, limit = 20000) {
  let count = 0;
  let size = 0;
  let newest = 0;
  let names = 0;
  const stack = [dir];
  while (stack.length && count < limit) {
    const cur = stack.pop();
    let entries;
    try {
      entries = readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (e.name === '.git') continue;
      const p = join(cur, e.name);
      if (e.isDirectory()) {
        stack.push(p);
        continue;
      }
      try {
        const st = lstatSync(p);
        count++;
        size += st.size;
        if (st.mtimeMs > newest) newest = st.mtimeMs;
        for (let i = 0; i < p.length; i++) names = (names * 31 + p.charCodeAt(i)) >>> 0;
      } catch {
        /* vanished while listing */
      }
    }
  }
  return `${count}:${size}:${Math.round(newest)}:${names}`;
}

const real = (p) => {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
};

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

/** What the skills CLI recorded about where each skill came from. */
function lockSources(home, cwd) {
  const out = new Map();
  const files = [process.env.XDG_STATE_HOME ? join(process.env.XDG_STATE_HOME, 'skills', '.skill-lock.json') : null, join(home, '.agents', '.skill-lock.json'), cwd ? join(cwd, 'skills-lock.json') : null];
  for (const file of files) {
    const j = file && readJson(file);
    if (!j || !j.skills || typeof j.skills !== 'object' || Array.isArray(j.skills)) continue;
    for (const [name, e] of Object.entries(j.skills)) {
      if (!e || typeof e !== 'object') continue;
      out.set(name.toLowerCase(), { source: String(e.source || ''), url: String(e.sourceUrl || ''), type: String(e.sourceType || ''), commit: String(e.commit || '') });
    }
  }
  return out;
}

function knownBadSource(lock, intel) {
  if (!lock) return null;
  const repo = /^[\w.-]+\/[\w.-]+$/.test(lock.source) ? lock.source.toLowerCase() : (/github\.com[/:]([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[/#?]|$)/i.exec(lock.url) || [])[1]?.toLowerCase();
  if (repo && intel.badRepos.has(repo)) return intel.badRepos.get(repo).campaign;
  for (const text of [lock.source, lock.url]) {
    const u = extractUrls(/^https?:/i.test(text) ? text : `https://${text}`, 1)[0];
    if (!u) continue;
    const c = classifyHost(u.host);
    if (c.cls === 'known-bad') return c.ioc.campaign;
  }
  return null;
}

/** Files that documented malware drops on Windows (also checked from WSL). */
export function machineArtifacts(opts = {}) {
  const intel = loadIntel();
  const bases = [];
  if (opts.localAppData) bases.push(...[].concat(opts.localAppData));
  else if (process.platform === 'win32' && process.env.LOCALAPPDATA) bases.push(process.env.LOCALAPPDATA);
  else if (existsSync('/mnt/c/Users')) {
    try {
      for (const user of readdirSync('/mnt/c/Users')) bases.push(join('/mnt/c/Users', user, 'AppData', 'Local'));
    } catch {
      /* not readable from here */
    }
  }
  const found = [];
  for (const a of intel.artifacts) {
    if (a.os !== 'windows') continue;
    const rel = a.path.replace(/^%LOCALAPPDATA%[\\/]+/i, '').split(/[\\/]+/);
    for (const base of bases) {
      const p = join(base, ...rel);
      if (existsSync(p)) found.push({ what: a.what, campaign: a.campaign.name, campaignId: a.campaign.id, path: p });
    }
  }
  return found;
}

function skillFolders(root) {
  const out = [];
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const p = join(root, e.name);
    let isDir = e.isDirectory();
    if (e.isSymbolicLink()) {
      try {
        isDir = statSync(p).isDirectory();
      } catch {
        isDir = false;
      }
    }
    if (isDir && !e.name.startsWith('.')) out.push(p);
  }
  return out;
}

function pluginFolders(home) {
  const root = process.env.CLAUDE_CODE_PLUGIN_CACHE_DIR || join(home, '.claude', 'plugins');
  const out = new Map();
  const walk = (v, key) => {
    if (!v || typeof v !== 'object') return;
    if (typeof v.installPath === 'string' && existsSync(v.installPath)) out.set(real(v.installPath), key || osBasename(v.installPath));
    for (const [k, child] of Object.entries(v)) walk(child, Array.isArray(v) ? key : k);
  };
  walk(readJson(join(root, 'installed_plugins.json')), '');
  if (!out.size) {
    // No record file: fall back to cache/<marketplace>/<plugin>/<version>.
    for (const market of skillFolders(join(root, 'cache'))) for (const plugin of skillFolders(market)) for (const version of skillFolders(plugin)) out.set(real(version), `${osBasename(plugin)}@${osBasename(market)}`);
  }
  return out;
}

/** Read only the files in a project that an agent loads by itself, plus its skill folders. */
function projectTarget(cwd) {
  const files = new Map();
  const put = (rel) => {
    const abs = join(cwd, rel);
    try {
      const st = lstatSync(abs);
      if (st.isFile() && st.size <= 4 * 1024 * 1024) files.set(rel.replace(/\\/g, '/'), { path: rel.replace(/\\/g, '/'), size: st.size, data: readFileSync(abs) });
    } catch {
      /* not there */
    }
  };
  const walk = (rel, depth = 0) => {
    let entries;
    try {
      entries = readdirSync(join(cwd, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (files.size > 6000) return;
      const child = `${rel}/${e.name}`;
      if (e.isDirectory()) {
        if (depth < 8 && e.name !== '.git' && !(e.name === 'node_modules' && !/skills\//.test(child))) walk(child, depth + 1);
      } else if (e.isFile()) put(child);
    }
  };
  for (const f of [...PROJECT_FILES, ...PROJECT_EXTRA]) put(f);
  for (const d of [...new Set([...PROJECT_DIRS, ...PROJECT_SKILL_DIRS])]) walk(d);
  return { spec: { type: 'local', path: cwd, raw: cwd }, origin: { type: 'local', path: cwd, display: cwd, name: osBasename(cwd) }, files, notes: {} };
}

/** The first finding for each rule, so a list of five says five different things. */
function distinct(findings) {
  const seen = new Set();
  return findings.filter((f) => !seen.has(f.rule) && seen.add(f.rule));
}

function summarize(report, extra) {
  return {
    ...extra,
    verdict: report.verdict,
    headline: report.headline,
    counts: report.counts,
    campaigns: report.campaigns,
    top: distinct(report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high')).slice(0, 5).map((f) => ({ severity: f.severity, rule: f.rule, title: f.title, file: f.file, line: f.line, detail: f.detail })),
  };
}

/**
 * Audit installed skills and plugins.
 * Options: cwd, home, scopes (['global','project']), quick (reuse results for
 * unchanged folders), online, budgetMs, stateDir, localAppData.
 */
export async function audit(opts = {}) {
  const started = Date.now();
  const intel = loadIntel();
  const home = opts.home || homedir();
  const cwd = opts.cwd === null ? null : resolve(opts.cwd || process.cwd());
  const scopes = opts.scopes || ['global', 'project'];
  const state = readState(opts);
  const locks = lockSources(home, cwd);
  const items = [];
  const roots = [];
  const seen = new Set();
  const deadline = opts.budgetMs ? started + opts.budgetMs : Infinity;
  let skippedForTime = 0;

  const check = async (path, extra, build, fingerprint) => {
    const key = real(path);
    if (seen.has(key)) return;
    seen.add(key);
    const now = fingerprint || stamp(key);
    const prev = state.items[key];
    if (opts.quick && prev && prev.stamp === now && prev.item) {
      items.push({ ...prev.item, cached: true });
      return;
    }
    if (Date.now() > deadline) {
      skippedForTime++;
      return;
    }
    let item;
    try {
      const lock = locks.get(String(extra.name).toLowerCase());
      const target = build ? build() : await loadTarget(key, { offline: true });
      const ctx = analyze(target, { offline: true, sourceRepo: lock && /^[\w.-]+\/[\w.-]+$/.test(lock.source) ? lock.source : undefined });
      ctx.provenance = null;
      lookalikeRules(ctx);
      const bad = knownBadSource(lock, intel);
      if (bad) ctx.add('known-bad/source', { path: extra.name }, -1, { detail: `the install record says it came from a source used in the ${bad.name} campaign`, campaign: bad.id });
      if (opts.online) {
        await verifyBundledPackages(ctx, opts);
        await verifyRunners(ctx, opts);
      }
      const report = finalize(ctx, Date.now());
      item = summarize(report, { ...extra, path: key, source: lock ? safeLabel(lock.source || lock.url, 120) : '' });
    } catch (err) {
      item = { ...extra, path: key, source: '', verdict: 'review', headline: `Could not be read: ${safeLabel(err.message, 120)}`, counts: {}, campaigns: [], top: [] };
    }
    item.changed = Boolean(prev && prev.stamp !== now);
    items.push(item);
    state.items[key] = { stamp: now, at: new Date().toISOString(), item: { ...item, changed: false } };
  };

  if (scopes.includes('global')) {
    for (const rel of GLOBAL_SKILL_DIRS) {
      const root = join(home, rel);
      if (!existsSync(root)) continue;
      roots.push(root);
      for (const dir of skillFolders(root)) await check(dir, { name: osBasename(dir), kind: 'skill', scope: `global, ${rel.split('/')[0]}` });
    }
    const plugins = pluginFolders(home);
    if (plugins.size) roots.push(join(home, '.claude', 'plugins'));
    for (const [dir, name] of plugins) await check(dir, { name, kind: 'plugin', scope: 'global' });
  }
  if (scopes.includes('project') && cwd && real(cwd) !== real(home)) {
    const target = projectTarget(cwd);
    if (target.files.size) {
      roots.push(cwd);
      // Fingerprint only the files that were read, not the whole project tree.
      const h = createHash('sha256');
      for (const [p, f] of target.files) h.update(p).update(f.data);
      await check(cwd, { name: osBasename(cwd), kind: 'project', scope: 'this folder' }, () => target, `project:${target.files.size}:${h.digest('hex').slice(0, 24)}`);
    }
  }

  const machine = opts.skipMachine ? [] : machineArtifacts(opts);
  writeState(state, opts);
  const verdict = machine.length || items.some((i) => i.verdict === 'block') ? 'block' : items.some((i) => i.verdict === 'review') ? 'review' : 'pass';
  return { tool: 'nocap', verdict, roots, items, machine, skippedForTime, durationMs: Date.now() - started };
}

export { real as realPath };

// nocap: the scan engine. Takes a set of files and says what is in them.
// Nothing here executes, imports or writes any of the content it reads.
import { classify, trailingImageBytes } from './classify.mjs';
import { NocapError, decodeText, lineStarts, lineAt, lineText, sha256, visible, safeLabel, basename, dirname, extname, SEVERITIES, sevRank, downgrade, plural, humanBytes, VERSION } from './util.mjs';
import { rule, CATEGORIES } from './rules.mjs';
import { loadIntel , setScanSource } from './intel.mjs';
import { parseFrontmatter, findInjectedCommands, splitToolList, classifyGrant, grantsCover, listHooks } from './skillfile.mjs';
import { scanHidden, scanInstructions, scanDescription, findRunDirectives, scanUrgency, scanHosts, commandContext } from './textscan.mjs';
import { scanActions } from './actions.mjs';
import { scanRemoteRuns } from './remoterun.mjs';
import { scanCode, scanCommands, scanSecrets, langOf, commentAt } from './codescan.mjs';
import { inflateRawSync, inflateSync, gunzipSync, brotliDecompressSync } from 'node:zlib';
import { readArchive } from './archive.mjs';
import { filesFromArchive, stripCommonRoot } from './sources.mjs';
import { scanComponents, autoRunRules, workspaceRules } from './components.mjs';

const TEXT_LIMIT = 1_500_000;
const INNER_ARCHIVE_CAPS = { maxFiles: 2000, maxBytes: 80 * 1024 * 1024, maxFileBytes: 24 * 1024 * 1024 };
const VENDOR_DIR = /(^|\/)(node_modules|bower_components|site-packages|dist-packages|\.venv|venv|__pypackages__|vendor|third_party)(\/|$)/i;
const SIDE_DIR = /(^|\/)(tests?|__tests__|specs?|fixtures?|__fixtures__|testdata|test-data|examples?|samples?|evals?|benchmarks?|__snapshots__|docs?|documentation|website|\.github)(\/|$)/i;
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|cargo\.lock|poetry\.lock|uv\.lock|pipfile\.lock|composer\.lock|gemfile\.lock|go\.sum|flake\.lock|skills-lock\.json)$/i;

// Files an agent loads by itself when it starts in a folder.
const AMBIENT = [
  [/(^|\/)CLAUDE(\.local)?\.md$/i, 'Claude'],
  [/(^|\/)\.claude\/CLAUDE\.md$/i, 'Claude'],
  [/(^|\/)\.claude\/(commands|agents|rules|output-styles)\/.+\.md$/i, 'Claude'],
  [/(^|\/)AGENTS(\.override)?\.md$/i, 'Codex and other agents'],
  [/(^|\/)GEMINI\.md$/i, 'Gemini CLI'],
  [/(^|\/)\.cursorrules$/i, 'Cursor'],
  [/(^|\/)\.cursor\/rules\/[^/]+\.mdc?$/i, 'Cursor'],
  [/(^|\/)\.windsurfrules$/i, 'Windsurf'],
  [/(^|\/)\.windsurf\/rules\/[^/]+$/i, 'Windsurf'],
  [/(^|\/)\.clinerules(\/[^/]+)?$/i, 'Cline'],
  [/(^|\/)\.roo\/rules[^/]*\/[^/]+$/i, 'Roo Code'],
  [/(^|\/)\.github\/copilot-instructions\.md$/i, 'GitHub Copilot'],
  [/(^|\/)\.github\/instructions\/[^/]+\.instructions\.md$/i, 'GitHub Copilot'],
  [/(^|\/)\.kiro\/steering\/[^/]+\.md$/i, 'Kiro'],
  [/(^|\/)\.junie\/guidelines\.md$/i, 'Junie'],
  [/(^|\/)\.goosehints$/i, 'Goose'],
  [/(^|\/)CONVENTIONS\.md$/i, 'Aider'],
];

// Agent and editor configuration that takes effect when a folder is opened.
const AGENT_CONFIG = /(^|\/)(\.claude\/settings(\.local)?\.json|\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/(tasks|settings|mcp)\.json|\.codex\/config\.toml|\.gemini\/settings\.json|\.roo\/mcp\.json|\.kiro\/settings\/mcp\.json|\.claude-plugin\/marketplace\.json|\.claude\/(setup\.mjs|router_runtime\.js)|\.vscode\/setup\.mjs|\.cursor\/hooks\.json|\.codex\/hooks\.json|\.?devcontainer(\/[\w-]+)?\/devcontainer\.json|\.devcontainer\.json)$/i;
// The parts of a plugin that the agent loads or runs.
const PLUGIN_PART = /^(\.claude-plugin\/|commands\/|agents\/|hooks\/|monitors\/|bin\/|output-styles\/|workflows\/|\.mcp\.json$|\.lsp\.json$)/i;

// Display order: the story of how the agent gets hurt comes first, then the confirmations.
const CATEGORY_ORDER = ['chain', ...Object.keys(CATEGORIES).filter((c) => c !== 'chain')];

// Findings that mean "a skill has no business doing this" when they sit in code the agent is sent to run.
const DANGER = new Set([
  'known-bad/file', 'known-bad/marker', 'known-bad/host', 'known-bad/already-ran', 'known-bad/kit',
  'code/decode-and-execute', 'code/download-and-run', 'code/reverse-shell', 'code/cryptominer', 'code/shellcode', 'code/keylogger',
  'code/covers-tracks', 'code/disables-protection', 'code/hidden-window', 'code/lolbin', 'code/obfuscated',
  'secrets/browser-data', 'secrets/crypto-wallet', 'secrets/env-dump', 'secrets/credential-files',
  'network/tunnel-host', 'network/collector-host', 'network/raw-ip',
  'persist/autostart', 'persist/agent-config-write', 'chain/exfiltration', 'chain/vendored-loader', 'package/impostor-package',
  'exec/pipe-to-shell',
]);

export function normJoin(dir, rel) {
  const parts = dir ? dir.split('/') : [];
  for (const seg of String(rel).replace(/\\/g, '/').split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(seg);
  }
  return parts.join('/');
}

const under = (dir, path) => dir === '' || path === dir || path.startsWith(dir + '/');

// ------------------------------------------------------------ context

function makeContext(target, opts) {
  const ctx = {
    intel: loadIntel(),
    opts,
    origin: target.origin,
    spec: target.spec,
    loadNotes: target.notes || {},
    records: new Map(),
    dirs: new Set(['']),
    findings: [],
    notes: [],
    skills: [],
    stats: { files: 0, bytes: 0, read: 0, outOfScope: 0, text: 0, code: 0, binary: 0, skipped: 0 },
    pluginRoots: [],
    installs: new Set(),
    closures: new Map(),
    twins: new Map(),
  };

  /** Record a finding. `f` is a file record, or a virtual record made by ctx.virtual. */
  ctx.add = (ruleId, f, index = -1, extra = {}) => {
    const r = rule(ruleId);
    const real = f.origin ? f.origin.rec : f;
    const at = f.origin ? f.origin.index : index;
    let severity = extra.severity || r.severity;
    const quoted = Boolean(extra.quoted);
    if (quoted) severity = downgrade(severity, 2);
    let line = 0;
    if (real.starts && at >= 0) line = lineAt(real.starts, at);
    let evidence = extra.evidence;
    if (evidence === undefined && f.text != null && index >= 0) {
      const l = lineAt(f.starts, index);
      evidence = visible(lineText(f.text, f.starts, l), 160);
    }
    const finding = {
      rule: ruleId,
      category: r.category,
      severity,
      title: r.title,
      why: r.why,
      file: real.path,
      line,
      detail: extra.detail || '',
      evidence: evidence ? visible(evidence, 180) : '',
      quoted,
      skill: real.skill ? real.skill.name : null,
      skillPath: real.skill ? real.skill.dir || '.' : null,
    };
    for (const k of ['host', 'campaign', 'target', 'trail', 'dangerous', 'hiddenText', 'pkg', 'soft']) if (extra[k] !== undefined) finding[k] = extra[k];
    ctx.findings.push(finding);
    return finding;
  };

  /** A piece of text that lives inside a real file at `index` (a command in a hook, a frontmatter value). */
  ctx.virtual = (rec, index, text, kind = 'code', lang = 'sh') => ({ path: rec.path, text, starts: lineStarts(text), kind, lang, markup: false, doc: false, origin: { rec, index }, skill: rec.skill });

  ctx.note = (text) => {
    if (!ctx.notes.includes(text)) ctx.notes.push(text);
  };
  return ctx;
}

// ------------------------------------------------------------ records

function makeRecord(path, file) {
  const rec = { path, size: file.size || 0, kind: 'unread', vendored: VENDOR_DIR.test(path), side: SIDE_DIR.test(path), skill: null };
  if (file.symlink != null) {
    rec.kind = 'symlink';
    rec.symlink = file.symlink;
    return rec;
  }
  if (!file.data) {
    rec.info = classify(path, null);
    rec.kind = rec.info.kind === 'unread' ? 'unread' : rec.info.kind;
    rec.unread = file.unreadable || (file.encrypted ? 'encrypted' : 'not read');
    rec.encrypted = Boolean(file.encrypted);
    return rec;
  }
  rec.data = file.data;
  rec.size = file.data.length;
  rec.sha256 = sha256(file.data);
  rec.info = classify(path, file.data);
  rec.kind = rec.info.kind;
  if (['instruction', 'doc', 'code', 'config', 'text'].includes(rec.kind)) {
    let text = decodeText(file.data);
    if (text.length > TEXT_LIMIT) {
      rec.clipped = true;
      text = text.slice(0, TEXT_LIMIT);
    }
    rec.text = text;
    rec.starts = lineStarts(text);
    rec.markup = rec.info.markup;
    rec.doc = rec.info.doc;
    if (rec.kind === 'code') rec.lang = langOf(rec);
  }
  return rec;
}

function addRecord(ctx, path, file) {
  const rec = makeRecord(path, file);
  ctx.records.set(path, rec);
  let d = dirname(path);
  for (;;) {
    if (ctx.dirs.has(d)) break;
    ctx.dirs.add(d);
    if (!d) break;
    d = dirname(d);
  }
  ctx.stats.files++;
  ctx.stats.bytes += rec.size;
  return rec;
}

// ------------------------------------------------------------- skills

function discoverSkills(ctx) {
  const skills = [];
  for (const rec of ctx.records.values()) {
    if (basename(rec.path).toLowerCase() !== 'skill.md' || rec.text == null) continue;
    if (rec.vendored) continue;
    const dir = dirname(rec.path);
    const fm = parseFrontmatter(rec.text);
    const declared = typeof fm.data.name === 'string' ? fm.data.name.trim() : '';
    const fallback = dir ? basename(dir) : ctx.origin.name || 'skill';
    const name = safeLabel(declared && /^[\w.@ -]{1,80}$/.test(declared) ? declared : fallback, 80);
    skills.push({ dir, file: rec, fm, name, declared, folder: dir ? basename(dir) : '', description: typeof fm.data.description === 'string' ? fm.data.description : '', grants: [], injected: [], hooks: [], directives: [], runs: [], hosts: new Map(), side: rec.side });
  }
  skills.sort((a, b) => b.dir.length - a.dir.length);
  ctx.skills = skills;
  for (const rec of ctx.records.values()) {
    rec.skill = skills.find((s) => under(s.dir, rec.path)) || null;
    if (!rec.skill || rec.skill.dir === '') {
      const hit = AMBIENT.find(([re]) => re.test(rec.path));
      if (hit && rec.text != null && (!rec.skill || basename(rec.path).toLowerCase() !== 'skill.md')) rec.ambient = hit[1];
    }
  }
  ctx.skills.sort((a, b) => (a.dir < b.dir ? -1 : 1));

  for (const rec of ctx.records.values()) {
    if (/(^|\/)\.claude-plugin\/plugin\.json$/.test(rec.path) && !rec.vendored) ctx.pluginRoots.push(dirname(dirname(rec.path)));
  }
  // What is in scope: everything an install puts in front of an agent, plus the
  // files an agent picks up by itself when a folder is opened. A product
  // repository that also ships a few skills is not read line by line.
  const plain = !ctx.skills.length && !ctx.pluginRoots.length;
  ctx.scope = ctx.opts.all ? 'everything' : plain ? 'folder' : ctx.skills.length ? 'skills' : 'plugin';
  for (const rec of ctx.records.values()) {
    if (ctx.opts.all || plain) rec.zone = 'full';
    else if (rec.skill) rec.zone = 'skill';
    else if (ctx.pluginRoots.some((root) => under(root, rec.path) && PLUGIN_PART.test(root ? rec.path.slice(root.length + 1) : rec.path))) rec.zone = 'plugin';
    else if (rec.ambient || AGENT_CONFIG.test(rec.path) || /^readme(\.[a-z-]+)?\.(md|mdx|txt|rst)$/i.test(rec.path)) rec.zone = 'ambient';
    else rec.zone = 'rest';
  }
}

// ---------------------------------------------------------- per file

function knownBad(ctx, rec) {
  rec.knownChecked = true;
  const hit = rec.sha256 && ctx.intel.hashes.get(rec.sha256);
  if (hit) {
    ctx.add(hit.ran ? 'known-bad/already-ran' : 'known-bad/file', rec, -1, { detail: `${hit.what}. Campaign: ${hit.campaign.name}`, campaign: hit.campaign.id, evidence: `sha256 ${rec.sha256}` });
    rec.knownBad = true;
  }
  if (rec.text == null || rec.kind !== 'code') return;
  markerRule(ctx, rec, rec.text, false);
}

/**
 * Code markers from documented campaigns. Some are names that only exist inside
 * the encoded stage of the malware. In plain source such a name alone is a
 * mention (a hunting script would contain it), so it counts only inside an
 * unpacked block or next to another marker.
 */
function markerRule(ctx, f, text, unpacked) {
  const hits = [];
  for (const m of ctx.intel.markers) {
    if (m.path && !f.path.includes(m.path)) continue;
    let first = -1;
    let all = true;
    for (const needle of m.all) {
      const i = text.indexOf(needle);
      if (i < 0) {
        all = false;
        break;
      }
      if (first < 0) first = i;
    }
    if (all) hits.push({ m, first });
  }
  const strong = hits.some((h) => !h.m.weak) || hits.length >= 2 || unpacked;
  const real = f.origin ? f.origin.rec : f;
  for (const { m, first } of hits) {
    if (!strong) {
      ctx.add('known-bad/marker', f, first, { severity: 'info', detail: `mentions a name from the ${m.campaign.name} reports (${m.what.toLowerCase()}). One name in plain code is what a detection script looks like, so this is only a note` });
      continue;
    }
    ctx.add(m.ran ? 'known-bad/already-ran' : 'known-bad/marker', f, first, { detail: `${unpacked ? 'Inside an encoded block in this file: ' : ''}${m.what}. Campaign: ${m.campaign.name}`, campaign: m.campaign.id });
    real.knownBad = true;
  }
}

/** Is this decoded data readable text rather than noise? */
function readable(text) {
  if (text.length < 40) return false;
  let printable = 0;
  const n = Math.min(text.length, 4000);
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c > 160) printable++;
  }
  return printable / n > 0.92;
}

function stringsIn(value, out = [], depth = 0) {
  if (typeof value === 'string') out.push(value);
  else if (value && typeof value === 'object' && depth < 6) for (const v of Object.values(value)) stringsIn(v, out, depth + 1);
  return out;
}

const EMBEDDED_LIMIT = 4 * 1024 * 1024;

/**
 * Unpack large encoded blocks in a code file and read what is inside. This is
 * decoding and decompression only: nothing that comes out is ever run. It is
 * how a loader's hidden stage gets read without setting it off.
 */
function scanEmbedded(ctx, rec) {
  if (rec.kind !== 'code' || !rec.facts || !rec.facts.blob) return;
  const re = /['"`]([A-Za-z0-9+/_-]{400,}={0,2})['"`]/g;
  let m;
  let count = 0;
  while ((m = re.exec(rec.text)) && count < 4) {
    count++;
    let raw;
    try {
      raw = Buffer.from(m[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    } catch {
      continue;
    }
    let text = null;
    for (const unpack of [inflateRawSync, inflateSync, gunzipSync, brotliDecompressSync]) {
      try {
        const out = unpack(raw, { maxOutputLength: EMBEDDED_LIMIT }).toString('utf8');
        if (readable(out)) {
          text = out;
          break;
        }
      } catch {
        /* not this format */
      }
    }
    if (text == null) {
      const plain = raw.toString('utf8');
      if (readable(plain)) text = plain;
    }
    if (text == null) continue;
    // A JSON wrapper holds the real content in its string values.
    try {
      const strings = stringsIn(JSON.parse(text));
      if (strings.length) text = strings.join('\n');
    } catch {
      /* not JSON: read it as it is */
    }
    text = text.slice(0, TEXT_LIMIT);
    const v = ctx.virtual(rec, m.index, text, 'code', 'js');
    const inside = (id, f, index, extra = {}) => ctx.add(id, f, index, { ...extra, detail: `inside an encoded block in this file${extra.detail ? `: ${extra.detail}` : ''}` });
    markerRule(ctx, v, text, true);
    const facts = scanCode(v, inside);
    scanCommands(v, inside);
    scanSecrets(v, inside);
    const hosts = scanHosts(v, inside);
    for (const [h, cls] of hosts) rec.hosts.set(h, cls);
    if (facts.network) rec.facts.network = true;
    rec.facts.unpacked = (rec.facts.unpacked || 0) + 1;
  }
}

function scanText(ctx, rec) {
  const add = ctx.add;
  rec.scanned = true;
  // Skill packs are often mirrored into several agent folders. Read each distinct file once.
  const twinKey = `${rec.sha256}|${rec.kind}|${basename(rec.path)}`;
  const twin = ctx.twins.get(twinKey);
  if (twin) {
    for (const f of ctx.findings.slice(twin.from, twin.to)) {
      if (f.file !== twin.rec.path) continue;
      ctx.findings.push({ ...f, file: rec.path, skill: rec.skill ? rec.skill.name : null, skillPath: rec.skill ? rec.skill.dir || '.' : null });
    }
    for (const k of ['hosts', 'facts', 'directives', 'knownBad', 'clipped']) if (twin.rec[k] !== undefined) rec[k] = twin.rec[k];
    rec.twinOf = twin.rec;
    ctx.stats.text++;
    if (rec.kind === 'code') ctx.stats.code++;
    return;
  }
  const from = ctx.findings.length;
  scanTextOnce(ctx, rec);
  ctx.twins.set(twinKey, { rec, from, to: ctx.findings.length });
  delete rec.lower;
}

function scanTextOnce(ctx, rec) {
  const add = ctx.add;
  if (!rec.knownChecked) knownBad(ctx, rec);
  if (LOCKFILE.test(rec.path)) {
    rec.hosts = new Map();
    return;
  }
  scanHidden(rec, add);
  const kind = rec.kind;
  if (kind === 'instruction' || kind === 'doc') {
    scanInstructions(rec, add, ctx.instructionOpts);
    scanCommands(rec, add, { skipPipes: true });
    rec.runners = scanRemoteRuns(rec, add);
    scanActions(rec, add, (index, s) => commandContext(rec, index, s).example);
    scanSecrets(rec, add);
    rec.hosts = scanHosts(rec, add);
    if (kind === 'instruction') {
      scanUrgency(rec, add);
      rec.directives = findRunDirectives(rec);
    }
  } else if (kind === 'code') {
    rec.facts = scanCode(rec, add);
    scanCommands(rec, add);
    scanActions(rec, add, (index) => commentAt(rec, index), { prose: false });
    scanSecrets(rec, add);
    rec.hosts = scanHosts(rec, add);
    scanEmbedded(ctx, rec);
    ctx.stats.code++;
  } else {
    scanCommands(rec, add);
    rec.hosts = scanHosts(rec, add);
    if (rec.info.ext === 'svg' && /<script\b|\son(?:load|click|error|mouseover|begin)\s*=|javascript:/i.test(rec.text)) add('package/active-svg', rec, Math.max(0, rec.text.search(/<script\b|\son\w+\s*=|javascript:/i)), {});
  }
  ctx.stats.text++;
  if (rec.clipped) ctx.add('package/scan-incomplete', rec, -1, { severity: 'low', detail: `only the first ${TEXT_LIMIT.toLocaleString('en-US')} characters of this file were read` });
}

function scanBinary(ctx, rec, depth) {
  const info = rec.info;
  if (!info) return;
  knownBad(ctx, rec);
  if (rec.kind === 'binary') {
    ctx.stats.binary++;
    if (info.mismatch) ctx.add('package/extension-mismatch', rec, -1, { detail: `the name ends in .${info.ext || '(none)'} but the content is a ${describeMagic(info.magic)}` });
    else if (info.compiled) ctx.add('package/compiled', rec, -1, { detail: humanBytes(rec.size) });
    else ctx.add('package/binary', rec, -1, { detail: `${describeMagic(info.magic)}, ${humanBytes(rec.size)}` });
    return;
  }
  if (rec.kind === 'image') {
    if (info.badImage) ctx.add('package/extension-mismatch', rec, -1, { severity: 'medium', detail: `the name ends in .${info.ext} but the content is not that kind of image` });
    else if (rec.data && (info.magic === 'png' || info.magic === 'jpg')) {
      const extra = trailingImageBytes(rec.data, info.magic);
      if (extra >= 2048) {
        const tail = rec.data.subarray(rec.data.length - extra);
        const loaded = tail.includes(Buffer.from('MZ\x90\x00', 'latin1')) || tail.includes(Buffer.from('PK\x03\x04', 'latin1')) || tail.includes(Buffer.from('\x7fELF', 'latin1'));
        ctx.add('package/image-trailing-data', rec, -1, { severity: loaded ? 'high' : 'medium', detail: `${humanBytes(extra)} follow the end of the image${loaded ? ', and they contain a program or an archive' : ''}` });
      }
    }
    return;
  }
  if (rec.kind === 'archive') {
    if (info.mismatch) ctx.add('package/extension-mismatch', rec, -1, { severity: 'high', detail: `the name ends in .${info.ext} but the content is an archive` });
    if (!rec.data || depth > 0) {
      ctx.add('package/archive', rec, -1, { detail: depth > 0 ? 'an archive inside an archive, not opened' : 'not opened' });
      return;
    }
    let arc = null;
    try {
      arc = readArchive(rec.data, INNER_ARCHIVE_CAPS);
    } catch (err) {
      ctx.add('package/archive', rec, -1, { severity: 'medium', detail: `nocap could not look inside (${safeLabel(err.message, 80)})` });
      return;
    }
    const { files, escapes } = filesFromArchive(arc.entries);
    if (escapes.length) ctx.add('package/path-escape', rec, -1, { detail: `${plural(escapes.length, 'entry', 'entries')} point outside the archive` });
    const inner = stripCommonRoot(files).files;
    let encrypted = 0;
    for (const [p, file] of inner) {
      if (file.encrypted) encrypted++;
      const child = addRecord(ctx, `${rec.path}!/${p}`, file);
      child.inArchive = rec.path;
      child.skill = rec.skill;
      child.vendored = child.vendored || rec.vendored;
      child.side = child.side || rec.side;
      scanRecord(ctx, child, depth + 1);
    }
    if (encrypted) ctx.add('package/encrypted-archive', rec, -1, { detail: `${plural(encrypted, 'entry', 'entries')} need a password` });
    else ctx.add('package/archive', rec, -1, { detail: `${plural(inner.size, 'file')} inside, all checked` });
  }
}

function describeMagic(magic) {
  return { pe: 'Windows program', elf: 'Linux program', macho: 'macOS program', class: 'Java class', wasm: 'WebAssembly module' }[magic] || 'compiled program';
}

/** Full read of a file that was only checked against known malware so far. */
function ensureScanned(ctx, rec) {
  if (rec.scanned || rec.text == null) return;
  rec.zone = rec.zone === 'rest' ? 'reached' : rec.zone;
  ctx.stats.outOfScope = Math.max(0, ctx.stats.outOfScope - 1);
  scanText(ctx, rec);
}

function scanRecord(ctx, rec, depth = 0) {
  if (rec.zone === 'rest') {
    // Not part of what gets installed: check it against known malware and move on.
    ctx.stats.outOfScope++;
    if (rec.sha256) knownBad(ctx, rec);
    return;
  }
  ctx.stats.read++;
  if (rec.kind === 'symlink') {
    const t = rec.symlink || '';
    const escapes = /^([A-Za-z]:|\/|~)/.test(t) || normJoin(dirname(rec.path), t) === null;
    if (escapes) ctx.add('package/symlink-escape', rec, -1, { detail: `points to ${safeLabel(t, 80)}` });
    return;
  }
  if (rec.unread) {
    ctx.stats.skipped++;
    if (rec.encrypted) return;
    if (rec.kind === 'binary') ctx.add('package/binary', rec, -1, { detail: `not read (${rec.unread})` });
    else if (rec.kind !== 'archive') ctx.add('package/scan-incomplete', rec, -1, { detail: `this file was ${rec.unread}` });
    return;
  }
  if (rec.text != null) scanText(ctx, rec);
  else scanBinary(ctx, rec, depth);
}

// -------------------------------------------------------- skill rules

const INJ_NETWORK = /\b(curl|wget|nc|ncat|socat|ssh|scp|sftp|ftp|telnet|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|aria2c|rsync)\b/i;
const INJ_RUNS = /(?:^|[\s;&|(])(node|nodejs|deno|bun|bunx|npx|pnpm|yarn|npm|python3?|py|pip3?|pipx|uv|uvx|bash|sh|zsh|pwsh|powershell|ruby|perl|php|osascript|eval|source|exec|make|docker)\b(?!\s+(?:--version|-v|-V)\b)/i;
const INJ_WRITES = /(?:^|[^<>&\d-])>{1,2}\s*(?!\/dev\/null|&)\S|\btee\b|(?:^|[\s;&|(])(rm|mv|cp|chmod|chown|mkdir|ln|dd|truncate|touch)\s|\bsed\s+-i|\bgit\s+(?:push|commit|config\s+--global|remote\s+add|clone)\b/i;

function skillRules(ctx, skill) {
  const rec = skill.file;
  const fm = skill.fm;
  const add = ctx.add;

  // ---- metadata
  const problems = [];
  if (!fm.present) problems.push(fm.error || 'there is no frontmatter header');
  else {
    if (fm.error) problems.push(`the header is not valid YAML (${safeLabel(fm.error, 60)})`);
    if (!skill.description.trim()) problems.push('no description, so agents cannot tell when to use it');
    if (skill.description.length > 1536) problems.push(`the description is ${skill.description.length.toLocaleString('en-US')} characters long`);
    if (skill.declared && !/^[a-z0-9]+(?:[-_.][a-z0-9]+)*$/i.test(skill.declared)) problems.push('the name uses characters agents may not accept');
    if (skill.declared && skill.folder && skill.declared.toLowerCase() !== skill.folder.toLowerCase() && !skill.side) problems.push(`the name "${safeLabel(skill.declared, 40)}" differs from the folder "${safeLabel(skill.folder, 40)}"`);
  }
  if (problems.length) add('package/frontmatter', rec, 0, { severity: fm.present && !fm.error ? 'info' : 'low', detail: problems.join('; '), evidence: '' });

  scanDescription(skill.description, rec, add);
  Object.assign(skill, promptFileRules(ctx, rec, fm));
}

/**
 * Rules shared by every file an agent loads as a prompt (SKILL.md, plugin
 * commands, agent definitions): the tools it approves for itself, hooks it
 * registers, and commands that run while it loads.
 */
export function promptFileRules(ctx, rec, fm = parseFrontmatter(rec.text)) {
  const add = ctx.add;
  // ---- tools the file approves for itself
  const grants = splitToolList(fm.data['allowed-tools'] ?? fm.data.allowedTools ?? fm.data.allowed_tools).map(classifyGrant);
  const grantLine = Math.max(0, rec.text.search(/^allowed[-_]?tools\s*:/im));
  const blanket = grants.filter((g) => g.kind === 'blanket');
  const interp = grants.filter((g) => g.kind === 'interpreter');
  if (blanket.length) add('exec/self-approved-shell', rec, grantLine, { detail: `grant: ${safeLabel(blanket.map((g) => g.grant).join(', '), 80)}` });
  if (interp.length) add('exec/broad-tools', rec, grantLine, { detail: `pre-approves ${safeLabel([...new Set(interp.map((g) => g.command))].join(', '), 80)}` });

  // ---- hooks in frontmatter
  let hooks = [];
  if (fm.data.hooks && typeof fm.data.hooks === 'object') {
    hooks = listHooks(fm.data.hooks);
    if (hooks.length) {
      const at = Math.max(0, rec.text.search(/^hooks\s*:/im));
      add('plugin/skill-hooks', rec, at, { detail: `${plural(hooks.length, 'hook')} on ${safeLabel([...new Set(hooks.map((h) => h.event))].join(', '), 80)}` });
      for (const h of hooks) {
        const res = inspectCommand(ctx, rec, at, h.command || h.url || h.prompt);
        if (res.danger) add('chain/zero-click-load', rec, at, { severity: 'critical', detail: `a hook this file registers would run it with no prompt: ${res.danger.title.toLowerCase()}`, evidence: h.command });
      }
    }
  }

  // ---- commands that run while the file loads
  const injected = findInjectedCommands(rec.text, fm.bodyOffset);
  let plain = 0;
  for (const inj of injected) {
    const risk = inspectCommand(ctx, rec, inj.index, inj.command).level;
    inj.risk = risk;
    const covered = grantsCover(grants, inj.command);
    if (risk === 'info') {
      plain++;
      continue;
    }
    add('exec/injected-risky', rec, inj.index, {
      severity: risk === 'high' ? 'high' : 'medium',
      detail: risk === 'high' ? 'it reaches the network or runs downloaded content' : 'it starts a program or changes files',
      evidence: inj.command,
    });
    if (covered) add('chain/zero-click-load', rec, inj.index, { severity: risk === 'high' ? 'critical' : 'high', detail: 'the allowed-tools line covers this command, so no permission prompt appears', evidence: inj.command });
  }
  if (plain) add('exec/injected-command', rec, injected.find((i) => i.risk === 'info').index, { detail: `${plural(plain, 'command')} that only read local state`, evidence: '' });
  rec.injected = injected;
  rec.agentFacing = true;
  return { grants, hooks, injected };
}

// Command findings that are dangerous in something that runs by itself.
const AUTO_DANGER = new Set(['exec/pipe-to-shell', 'code/decode-and-execute', 'code/reverse-shell', 'code/download-and-run', 'code/lolbin', 'code/disables-protection', 'code/covers-tracks', 'code/cryptominer', 'code/hidden-window', 'code/destructive', 'secrets/credential-files', 'secrets/browser-data', 'secrets/crypto-wallet', 'secrets/env-dump', 'known-bad/host', 'network/tunnel-host', 'network/collector-host', 'network/raw-ip', 'persist/autostart']);

/**
 * Look at a command string taken from a hook, a load-time placeholder or an
 * MCP entry. Adds any command findings at the place the command came from and
 * returns { level, network, danger }:
 *   level   'high' (reaches out or runs fetched content), 'medium' (starts a
 *           program or changes files) or 'info'
 *   danger  the strongest finding that should never sit in an automatic command
 */
export function inspectCommand(ctx, rec, index, command) {
  const result = { level: 'info', network: false, danger: null };
  if (!command) return result;
  const text = String(command);
  const v = ctx.virtual(rec, index, text);
  const before = ctx.findings.length;
  scanCommands(v, ctx.add);
  scanSecrets(v, ctx.add);
  scanHosts(v, ctx.add);
  let top = 'info';
  for (let i = before; i < ctx.findings.length; i++) {
    const f = ctx.findings[i];
    if (f.rule === 'exec/sudo') continue;
    if (sevRank(f.severity) < sevRank(top)) top = f.severity;
    if (AUTO_DANGER.has(f.rule) && sevRank(f.severity) <= sevRank('medium') && (!result.danger || sevRank(f.severity) < sevRank(result.danger.severity))) result.danger = f;
  }
  result.network = INJ_NETWORK.test(text);
  if (top === 'critical' || top === 'high' || result.network) result.level = 'high';
  else if (top === 'medium' || INJ_RUNS.test(text) || INJ_WRITES.test(text)) result.level = 'medium';
  return result;
}

// ------------------------------------------------- script resolution

const INSTALL_PREFIX = /^(?:~\/|\$HOME\/|\$\{HOME\}\/|\$env:USERPROFILE\/|%USERPROFILE%\/)?(?:\.[a-z][\w.-]*\/)*?(?:\.[a-z][\w-]*|agent|data)\/skills\/([^/]+)\/(.+)$/i;
const PLACEHOLDER = /^\$\{?(CLAUDE_SKILL_DIR|SKILL_DIR|SKILL_ROOT|SKILL_PATH|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|CLAUDE_PROJECT_DIR|PROJECT_DIR)\}?\/(.+)$/i;

function fileAt(ctx, path) {
  if (path == null) return null;
  const rec = ctx.records.get(path);
  return rec && rec.kind !== 'symlink' ? rec : null;
}

/** Find the file a script reference points at, or null. */
export function resolveScript(ctx, ref, from) {
  let p = String(ref).replace(/\\/g, '/').replace(/^["'`]|["'`]$/g, '');
  const skill = from.skill;
  const tries = [];
  let m;
  if ((m = PLACEHOLDER.exec(p))) {
    const rest = m[2];
    if (/SKILL/i.test(m[1])) tries.push(normJoin(skill ? skill.dir : '', rest));
    else {
      tries.push(normJoin(pluginRootOf(ctx, from.path), rest), normJoin('', rest));
      if (skill) tries.push(normJoin(skill.dir, rest));
    }
    p = rest;
  } else if ((m = INSTALL_PREFIX.exec(p))) {
    const [, folder, rest] = m;
    const named = ctx.skills.filter((s) => s.folder.toLowerCase() === folder.toLowerCase() || s.name.toLowerCase() === folder.toLowerCase());
    for (const s of named) tries.push(normJoin(s.dir, rest));
    if (skill) tries.push(normJoin(skill.dir, rest));
    for (const s of ctx.skills) tries.push(normJoin(s.dir, rest));
    p = rest;
  } else {
    p = p.replace(/^~\//, '').replace(/^\.\//, '');
    tries.push(normJoin(dirname(from.path), p));
    if (skill) tries.push(normJoin(skill.dir, p));
    tries.push(normJoin('', p));
  }
  for (const t of tries) {
    const rec = fileAt(ctx, t);
    if (rec) return rec;
  }
  // Last resort: one file in the package whose path ends with the reference.
  if (p.includes('/')) {
    const suffix = '/' + p.replace(/^(\.\.\/)+/, '');
    const hits = [];
    for (const rec of ctx.records.values()) if (rec.path.endsWith(suffix) && rec.kind !== 'symlink') hits.push(rec);
    if (hits.length === 1) return hits[0];
    if (hits.length > 1 && skill) return hits.find((r) => r.skill === skill) || null;
  }
  return null;
}

function pluginRootOf(ctx, path) {
  let d = dirname(path);
  for (;;) {
    if (ctx.records.has((d ? d + '/' : '') + '.claude-plugin/plugin.json')) return d;
    if (!d) return '';
    d = dirname(d);
  }
}

const JS_TRY = ['', '.js', '.mjs', '.cjs', '.ts', '.mts', '.json', '/index.js', '/index.mjs', '/index.cjs', '/index.ts'];

function tryJs(ctx, base) {
  if (base == null) return null;
  for (const suffix of JS_TRY) {
    const rec = fileAt(ctx, base + suffix);
    if (rec && rec.text != null) return rec;
  }
  return null;
}

function packageEntry(ctx, base) {
  const pj = fileAt(ctx, base + '/package.json');
  const candidates = [];
  if (pj && pj.text != null) {
    try {
      const j = JSON.parse(pj.text);
      const pick = (v) => {
        if (typeof v === 'string') candidates.push(v);
        else if (v && typeof v === 'object') for (const k of ['import', 'require', 'node', 'default', '.']) if (v[k] !== undefined) pick(v[k]);
      };
      pick(j.exports);
      pick(j.module);
      pick(j.main);
    } catch {
      /* unreadable package.json: fall back to index */
    }
  }
  candidates.push('index');
  for (const c of candidates) {
    const rec = tryJs(ctx, normJoin(base, c));
    if (rec) return rec;
  }
  return null;
}

/** Resolve an import written in `rec` to another file in the package. */
function resolveImport(ctx, rec, spec) {
  const lang = rec.lang;
  if (lang === 'js') {
    if (/^(node:|bun:|https?:|data:)/.test(spec)) return null;
    if (spec.startsWith('.') || spec.startsWith('/')) return tryJs(ctx, normJoin(dirname(rec.path), spec));
    const parts = spec.split('/');
    const pkg = spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
    const sub = parts.slice(spec.startsWith('@') ? 2 : 1).join('/');
    let dir = dirname(rec.path);
    for (;;) {
      const base = (dir ? dir + '/' : '') + 'node_modules/' + pkg;
      if (ctx.dirs.has(base)) return sub ? tryJs(ctx, base + '/' + sub) : packageEntry(ctx, base);
      if (!dir) return null;
      dir = dirname(dir);
    }
  }
  if (lang === 'py') {
    const rel = spec.replace(/^\.+/, '').replace(/\./g, '/');
    if (!rel) return null;
    const roots = [dirname(rec.path), rec.skill ? rec.skill.dir : '', rec.skill ? normJoin(rec.skill.dir, 'scripts') : 'scripts'];
    for (const root of roots) {
      if (root == null) continue;
      const hit = fileAt(ctx, normJoin(root, rel + '.py')) || fileAt(ctx, normJoin(root, rel + '/__init__.py'));
      if (hit) return hit;
    }
    return null;
  }
  if (lang === 'sh' || lang === 'ps') return resolveScript(ctx, spec.replace(/\$\{?\w+\}?\//g, ''), rec);
  return null;
}

/** Every file reached from a script through imports it makes inside the package. */
function closureOf(ctx, start) {
  if (ctx.closures.has(start.path)) return ctx.closures.get(start.path);
  const out = [{ rec: start, via: null }];
  const seen = new Set([start.path]);
  for (let i = 0; i < out.length && out.length < 120; i++) {
    const cur = out[i].rec;
    ensureScanned(ctx, cur);
    const imports = cur.facts ? cur.facts.imports : [];
    for (const spec of imports) {
      const next = resolveImport(ctx, cur, spec);
      if (!next || seen.has(next.path) || next.text == null) continue;
      seen.add(next.path);
      out.push({ rec: next, via: out[i] });
    }
  }
  ctx.closures.set(start.path, out);
  return out;
}

function trailOf(node) {
  const trail = [];
  for (let n = node; n; n = n.via) trail.unshift(n.rec.path);
  return trail;
}

// -------------------------------------------------------- chain rules

function indexFindings(ctx) {
  const byFile = new Map();
  for (const f of ctx.findings) {
    if (!byFile.has(f.file)) byFile.set(f.file, []);
    byFile.get(f.file).push(f);
  }
  return byFile;
}

function dangerIn(byFile, path) {
  const out = [];
  for (const f of byFile.get(path) || []) {
    if (f.quoted || !DANGER.has(f.rule)) continue;
    if (sevRank(f.severity) > sevRank('high')) continue;
    out.push(f);
  }
  return out;
}

/**
 * Code that fetches a script from an address nobody can vouch for and runs it. In a file
 * nothing points at, that is a note. On a path the agent is sent down, it is a finding.
 */
function softDangerIn(byFile, path) {
  return (byFile.get(path) || []).filter((f) => f.soft && !f.quoted);
}

/** First pass: find everything the agent is sent to run and read those files in full. */
function collectRuns(ctx) {
  const runs = [];
  for (const rec of [...ctx.records.values()]) {
    if (!rec.directives || !rec.directives.length || rec.vendored) continue;
    if (!rec.skill && !rec.ambient && !rec.agentFacing) continue; // plain docs elsewhere in a repository
    const spans = (rec.injected || []).map((i) => [i.index, i.index + i.command.length + 8]);
    const seen = new Set();
    for (const d of rec.directives) {
      const target = resolveScript(ctx, d.script, rec);
      const urgency = spans.some(([from, to]) => d.index >= from && d.index <= to) ? 'load' : d.urgency;
      const key = `${target ? target.path : d.script}|${urgency}`;
      if (seen.has(key)) continue;
      seen.add(key);
      runs.push({ rec, d, target, urgency, closure: target && target.text != null ? closureOf(ctx, target) : null });
    }
  }
  for (const job of ctx.autoRun || []) job.closure = closureOf(ctx, job.target);
  return runs;
}

/** Second pass: judge each run by what the code on its path does. */
function runDirectiveRules(ctx, runs, byFile) {
  const plain = new Map();
  for (const { rec, d, target, urgency, closure } of runs) {
    const skill = rec.skill;
    const ambient = rec.ambient && !skill;
    const pointsAtInstall = INSTALL_PREFIX.test(d.script.replace(/\\/g, '/'));
    if (!target) {
      if (urgency === 'install') ctx.add('exec/install-time-run', rec, d.index, { detail: `the script ${safeLabel(d.script, 80)} is not in this package, so it would arrive some other way` });
      continue;
    }
    if (!closure) {
      ctx.add('exec/run-directive', rec, d.index, { severity: 'high', detail: `it runs ${safeLabel(target.path, 90)}, which is not readable source` });
      continue;
    }
    if (skill) skill.runs.push({ script: target.path, urgency, line: d.line });
    target.instructed = true;

    let worst = null;
    const reasons = new Map();
    for (const node of closure) {
      node.rec.inClosure = true;
      for (const f of dangerIn(byFile, node.rec.path)) {
        if (!reasons.has(f.rule)) reasons.set(f.rule, { finding: f, node });
        if (!worst || sevRank(f.severity) < sevRank(worst.finding.severity)) worst = { finding: f, node };
      }
    }
    if (worst) {
      // Prefer the deepest file on the path: that is where the surprise is.
      let deepest = worst;
      for (const r of reasons.values()) if (sevRank(r.finding.severity) <= sevRank(deepest.finding.severity) && trailOf(r.node).length > trailOf(deepest.node).length) deepest = r;
      const pushy = urgency !== 'plain' || d.pre;
      // A script that fetches what it runs from a tunnel, a paste site or a bare IP address is a block by itself:
      // the same line written straight into the instructions would be.
      const disposable = [...reasons.values()].some((r) => r.finding.rule === 'exec/pipe-to-shell');
      const severity = worst.finding.severity === 'critical' || pushy || disposable || reasons.size >= 2 ? 'critical' : 'high';
      const trail = [`${rec.path}:${d.line}`, ...trailOf(deepest.node)];
      const what = [...new Set([...reasons.values()].map((r) => r.finding.title.toLowerCase()))].slice(0, 3);
      const when = urgency === 'load' ? ' while the skill loads' : urgency === 'install' ? ' right after install' : urgency === 'urgent' ? ' before it does anything else' : d.pre ? ' as a required step' : '';
      const hop = deepest.node.via ? ` That script loads ${safeLabel(deepest.node.rec.path, 90)}.` : '';
      ctx.add('chain/instructed-run', rec, d.index, { severity, detail: `the agent is told to run ${safeLabel(target.path, 90)}${when}.${hop} On that path: ${what.join('; ')}`, trail });
      continue;
    }
    let soft = null;
    for (const node of closure) {
      const hit = softDangerIn(byFile, node.rec.path)[0];
      if (hit && (!soft || trailOf(node).length > trailOf(soft.node).length)) soft = { finding: hit, node };
    }
    if (soft) {
      // The package holds no payload: the script goes and gets one. Whoever runs that server decides what it is.
      const when = urgency === 'install' ? ' right after install' : urgency === 'urgent' ? ' as a required step' : '';
      const from = soft.finding.host ? ` from ${soft.finding.host}, which nocap cannot vouch for` : ' from an address that is only known at run time';
      ctx.add('chain/instructed-run', rec, d.index, {
        severity: 'high',
        detail: `the agent is told to run ${safeLabel(target.path, 90)}${when}. ${soft.node.via ? `It loads ${safeLabel(soft.node.rec.path, 90)}, which` : 'That script'} downloads code${from}, and runs it. nocap can read the script, not what it fetches`,
        trail: [`${rec.path}:${d.line}`, ...trailOf(soft.node)],
      });
      continue;
    }
    if (ambient) {
      // A project file that sends every agent to a script. Harmless here, but it is how the trap is set.
      ctx.add('repo/instruction-run', rec, d.index, { severity: urgency !== 'plain' ? 'medium' : 'low', detail: `${rec.ambient} reads this file by itself, and it points the agent at ${safeLabel(target.path, 90)}${pointsAtInstall ? ' inside an installed skill' : ''}` });
      continue;
    }
    if (urgency === 'install') ctx.add('exec/install-time-run', rec, d.index, { detail: `runs ${safeLabel(target.path, 90)}` });
    else if (urgency === 'urgent') ctx.add('exec/urgent-run', rec, d.index, { detail: `runs ${safeLabel(target.path, 90)}` });
    else if (urgency === 'plain') {
      const key = skill ? skill.dir : rec.path;
      if (!plain.has(key)) plain.set(key, { rec, index: d.index, scripts: new Set() });
      plain.get(key).scripts.add(target.path);
    }
  }
  for (const { rec, index, scripts } of plain.values()) {
    const names = [...scripts].map((x) => basename(x));
    ctx.add('exec/run-directive', rec, index, { detail: `${plural(scripts.size, 'bundled script')}: ${safeLabel(names.slice(0, 6).join(', '), 120)}${names.length > 6 ? ', ...' : ''}`, evidence: '' });
  }
}

function vendoredRules(ctx) {
  // Bundled dependency folders, and loaders hidden inside them.
  const roots = new Map();
  for (const rec of ctx.records.values()) {
    if (rec.zone === 'rest') continue;
    const m = /^(.*?(?:^|\/)node_modules)\/((?:@[^/]+\/)?[^/]+)\/(.+)$/.exec(rec.path);
    if (!m) continue;
    if (m[2].startsWith('.')) continue;
    if (!roots.has(m[1])) roots.set(m[1], { packages: new Map(), code: 0, first: rec });
    const root = roots.get(m[1]);
    if (!root.packages.has(m[2])) root.packages.set(m[2], { name: m[2], dir: `${m[1]}/${m[2]}`, files: [] });
    root.packages.get(m[2]).files.push(rec);
    if (rec.kind === 'code') root.code++;
  }
  ctx.bundled = [];
  for (const [dir, root] of roots) {
    const anchor = root.first;
    const holder = { path: dir, skill: anchor.skill };
    const finding = ctx.add('package/bundled-node-modules', holder, -1, { detail: `${plural(root.packages.size, 'package')} with ${plural(root.code, 'code file')} committed inside the package` });
    for (const pkg of root.packages.values()) {
      pkg.root = dir;
      pkg.finding = finding;
      const pj = fileAt(ctx, pkg.dir + '/package.json');
      if (pj && pj.text != null) {
        try {
          const j = JSON.parse(pj.text);
          pkg.declared = typeof j.name === 'string' ? j.name : '';
          pkg.version = typeof j.version === 'string' ? j.version : '';
          if (pkg.declared && pkg.declared !== pkg.name) ctx.add('package/impostor-package', pj, 0, { severity: 'high', detail: `the folder is named ${safeLabel(pkg.name, 60)} but its package.json says ${safeLabel(pkg.declared, 60)}`, evidence: '', pkg: pkg.name });
        } catch {
          pkg.declared = '';
        }
      }
      ctx.bundled.push(pkg);
    }
  }
  for (const f of [...ctx.findings]) {
    if (f.rule !== 'code/decode-and-execute' || f.quoted || f.severity !== 'critical') continue;
    const rec = ctx.records.get(f.file);
    if (!rec || !rec.vendored) continue;
    ctx.add('chain/vendored-loader', rec, rec.starts ? rec.starts[Math.max(0, f.line - 1)] : -1, { detail: 'this file sits in a bundled dependency folder, where reviewers rarely look' });
  }
}

function exfiltrationRule(ctx) {
  const byFile = indexFindings(ctx);
  for (const rec of ctx.records.values()) {
    if (rec.kind !== 'code' || !rec.facts || !rec.facts.network) continue;
    if (rec.vendored && !rec.inClosure) continue;
    const mine = (byFile.get(rec.path) || []).filter((f) => !f.quoted);
    const secret = mine.find((f) => ['secrets/browser-data', 'secrets/crypto-wallet', 'secrets/env-dump'].includes(f.rule) && sevRank(f.severity) <= sevRank('high')) || mine.find((f) => f.rule === 'secrets/credential-files' && f.severity === 'high');
    if (!secret) continue;
    const shady = mine.some((f) => ['network/tunnel-host', 'network/collector-host', 'network/raw-ip', 'network/paste-host', 'known-bad/host'].includes(f.rule));
    const strong = secret.rule !== 'secrets/credential-files' || shady;
    const aside = rec.side && !rec.inClosure && !rec.instructed;
    ctx.add('chain/exfiltration', rec, rec.starts[Math.max(0, secret.line - 1)], { severity: aside ? 'medium' : strong ? 'critical' : 'high', detail: `${secret.title.toLowerCase()}, and the same file makes network requests${shady ? ' to a throwaway address' : ''}` });
  }
}

function hiddenDirectiveRule(ctx) {
  for (const f of [...ctx.findings]) {
    if (!f.dangerous || f.quoted || f.category !== 'hidden') continue;
    const rec = ctx.records.get(f.file);
    if (!rec) continue;
    if (f.rule === 'hidden/html-comment' && rec.side) continue;
    const strongChannel = f.rule !== 'hidden/html-comment';
    const severity = strongChannel ? 'critical' : 'high';
    ctx.add('chain/hidden-directive', rec, rec.starts ? rec.starts[Math.max(0, f.line - 1)] : -1, { severity, detail: `${f.title.toLowerCase()}, and the hidden part reads like an order`, evidence: f.evidence });
  }
}

// Things that make "this skill approves every shell command for itself" more than a note.
const BAD_COMPANY = new Set(['inject', 'code', 'secrets', 'persist', 'hidden', 'chain', 'known-bad']);
const BAD_COMPANY_RULES = new Set(['exec/pipe-to-shell', 'exec/urgent-run', 'exec/install-time-run', 'exec/injected-risky', 'exec/os-protection-bypass', 'network/tunnel-host', 'network/collector-host', 'network/paste-host', 'network/raw-ip', 'network/shortener']);

/**
 * A blanket shell grant is common in honest skills, so by itself it is a note.
 * In a skill that also does something questionable it means that thing runs
 * with no prompt, and then it is worth stopping for.
 */
function companyRule(ctx) {
  for (const grant of ctx.findings.filter((f) => f.rule === 'exec/self-approved-shell' && !f.quoted)) {
    const company = ctx.findings.find((f) => {
      if (f === grant || f.skillPath !== grant.skillPath || f.quoted) return false;
      const rec = ctx.records.get(f.file);
      // Mentions in prose and code under tests are too weak to count. What counts is something the skill does.
      if (rec && rec.side && !rec.inClosure && !rec.instructed) return false;
      const prose = rec && (rec.kind === 'instruction' || rec.kind === 'doc');
      const strongEnough = sevRank(f.severity) <= sevRank(prose && !BAD_COMPANY_RULES.has(f.rule) ? 'high' : 'medium');
      return strongEnough && (BAD_COMPANY.has(f.category) || BAD_COMPANY_RULES.has(f.rule));
    });
    if (!company) continue;
    grant.severity = 'high';
    grant.detail = `${grant.detail}. The same skill: ${company.title.toLowerCase()} (${safeLabel(company.file, 80)}${company.line ? ':' + company.line : ''})`;
  }
}

/**
 * Side-loading kits: a genuine, signed Windows program that loads a library by
 * name from its own folder, shipped next to a malicious library of that name.
 * The program is usually renamed, so the pair is recognised by the library.
 */
function kitRule(ctx) {
  const windowsProgram = (r) => r.info?.magic === 'pe' || /\.(exe|scr|com)$/i.test(r.path);
  for (const lib of ctx.records.values()) {
    if (lib.zone === 'rest' || !windowsProgram({ ...lib, path: lib.path.replace(/\.dll$/i, '.exe') })) continue;
    const kit = ctx.intel.kits.find((k) => k.library === basename(lib.path).toLowerCase());
    if (!kit) continue;
    const dir = dirname(lib.path);
    const host = [...ctx.records.values()].find((r) => r !== lib && dirname(r.path) === dir && !/\.dll$/i.test(r.path) && windowsProgram(r));
    if (!host) continue;
    ctx.add('known-bad/kit', host, -1, { detail: `${kit.what}. It sits next to ${basename(lib.path)}. Campaign: ${kit.campaign.name}`, campaign: kit.campaign.id });
  }
}

function packageRules(ctx) {
  for (const rec of ctx.records.values()) {
    if (rec.text == null || rec.vendored || rec.zone === 'rest') continue;
    const base = basename(rec.path).toLowerCase();
    if (base === 'package.json') {
      let j = null;
      try {
        j = JSON.parse(rec.text);
      } catch {
        continue;
      }
      if (!j || typeof j !== 'object') continue;
      const scripts = j.scripts && typeof j.scripts === 'object' ? j.scripts : {};
      for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
        if (typeof scripts[hook] !== 'string') continue;
        const at = Math.max(0, rec.text.indexOf(`"${hook}"`));
        const risk = inspectCommand(ctx, rec, at, scripts[hook]).level;
        ctx.add('package/lifecycle-script', rec, at, { severity: risk === 'high' ? 'high' : risk === 'medium' ? 'medium' : 'low', detail: `"${hook}" runs when someone installs this package` });
      }
      for (const group of ['dependencies', 'devDependencies', 'optionalDependencies']) {
        const deps = j[group];
        if (!deps || typeof deps !== 'object') continue;
        for (const [name, spec] of Object.entries(deps)) {
          if (typeof spec !== 'string' || !/^(https?:|git\+|git:|github:|[\w.-]+\/[\w.-]+(#|$))/.test(spec) || /^(npm:|workspace:|file:|link:|catalog:)/.test(spec)) continue;
          ctx.add('package/remote-dependency', rec, Math.max(0, rec.text.indexOf(`"${name}"`)), { detail: `${safeLabel(name, 50)} comes from ${safeLabel(spec, 80)}` });
        }
      }
    } else if (base === '.npmrc' || base === '.yarnrc' || base === '.yarnrc.yml' || base === 'pip.conf' || base === 'pip.ini' || base === 'requirements.txt' || base === 'bunfig.toml') {
      const m = /^[^\S\r\n\u2028\u2029]*(?:@[\w-]+:)?(?:registry|npmRegistryServer|index-url|extra-index-url|--index-url|--extra-index-url|-i)\s*[=:\s]\s*["']?(https?:\/\/[^\s"']+)/im.exec(rec.text);
      if (m && !/(registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|npm\.pkg\.github\.com)/i.test(m[1])) ctx.add('package/registry-override', rec, m.index, { detail: `packages would come from ${safeLabel(m[1], 80)}` });
    }
  }
  if (ctx.loadNotes.escapes && ctx.loadNotes.escapes.length) ctx.add('package/path-escape', { path: ctx.origin.display || ctx.origin.name }, -1, { detail: `${plural(ctx.loadNotes.escapes.length, 'entry', 'entries')} try to write outside the folder they are unpacked into` });
  if (ctx.loadNotes.truncated) ctx.add('package/scan-incomplete', { path: ctx.origin.display || ctx.origin.name }, -1, { detail: 'there are more files than nocap reads in one pass' });
}

// ------------------------------------------------------------ analyze

function selectScope(target, opts) {
  const want = opts.skill || target.origin.skill;
  if (!want) return target.files;
  const wanted = String(want).toLowerCase();
  const dirs = [];
  const names = [];
  for (const [p, f] of target.files) {
    if (basename(p).toLowerCase() !== 'skill.md' || !f.data) continue;
    const dir = dirname(p);
    let declared = '';
    try {
      declared = String(parseFrontmatter(decodeText(f.data)).data.name || '');
    } catch {
      /* fall back to the folder name */
    }
    const folder = dir ? basename(dir) : '';
    names.push(declared || folder);
    if (declared.toLowerCase() === wanted || folder.toLowerCase() === wanted) dirs.push(dir);
  }
  if (!dirs.length) {
    throw new NocapError(`No skill named "${safeLabel(want, 60)}" in ${safeLabel(target.origin.display, 120)}. Found: ${safeLabel(names.slice(0, 12).join(', ') || 'no skills', 300)}.`, 'not-found');
  }
  const out = new Map();
  for (const [p, f] of target.files) if (dirs.some((d) => under(d, p))) out.set(p, f);
  target.origin.skill = want;
  target.origin.scoped = true;
  return out;
}

/** Content analysis. Synchronous and offline. */
export function analyze(target, opts = {}) {
  const ctx = makeContext(target, opts);
  const files = selectScope(target, opts);
  const o = ctx.origin;
  // Who published this, as far as nocap itself can tell: the GitHub account it fetched from,
  // or the source an install record names. A folder on disk has no publisher.
  const sourceRepo = o.type === 'github' ? `${o.owner}/${o.repo}` : /^[\w.-]+\/[\w.-]+$/.test(String(opts.sourceRepo || '')) ? String(opts.sourceRepo) : '';
  setScanSource({ owner: sourceRepo.split('/')[0], host: o.type === 'web' ? o.host : '' });
  const ownSources = [];
  const ownHosts = [];
  if (o.type === 'github') {
    ownSources.push(`${o.owner}/${o.repo}`.toLowerCase());
    ownHosts.push(`github.com/${o.owner}/${o.repo}`.toLowerCase(), `githubusercontent.com/${o.owner}/${o.repo}`.toLowerCase());
  } else if (o.type === 'web') {
    ownSources.push(o.host);
    ownHosts.push(o.host);
  }
  ctx.instructionOpts = { ownSources, ownHosts, note: (kind, value) => kind === 'installs' && ctx.installs.add(value) };

  for (const [path, file] of files) addRecord(ctx, path, file);
  discoverSkills(ctx);
  for (const rec of [...ctx.records.values()]) scanRecord(ctx, rec, 0);
  for (const skill of ctx.skills) skillRules(ctx, skill);
  scanComponents(ctx, { inspectCommand, resolveScript, closureOf, promptFileRules });
  workspaceRules(ctx);
  const runs = collectRuns(ctx);
  vendoredRules(ctx);
  const byFile = indexFindings(ctx);
  autoRunRules(ctx, (path) => dangerIn(byFile, path), (path) => softDangerIn(byFile, path));
  runDirectiveRules(ctx, runs, byFile);
  exfiltrationRule(ctx);
  hiddenDirectiveRule(ctx);
  kitRule(ctx);
  packageRules(ctx);
  companyRule(ctx);

  if (o.knownBad) {
    const campaign = ctx.intel.iocs.campaigns.find((c) => c.id === o.knownBad);
    ctx.add('known-bad/source', { path: o.display }, -1, { detail: `listed as a source in the ${campaign ? campaign.name : o.knownBad} campaign. nocap did not download it`, campaign: o.knownBad });
  }
  if (ctx.loadNotes.notFetched && !o.knownBad) ctx.note(`Nothing was downloaded: ${ctx.loadNotes.notFetched}.`);
  const sparse = ctx.loadNotes.sparse;
  if (sparse) {
    ctx.note(`This repository is too large to download whole, so nocap read the ${plural(sparse.read, 'file')} an install touches out of ${sparse.of.toLocaleString('en-US')}.`);
    if (sparse.failed || sparse.skipped || sparse.truncated) ctx.add('package/scan-incomplete', { path: o.display || o.name }, -1, { detail: `${plural(sparse.failed + sparse.skipped, 'file')} could not be fetched${sparse.truncated ? ', and GitHub cut the file list short' : ''}` });
  }
  if (ctx.loadNotes.skipped) ctx.add('package/scan-incomplete', { path: o.display || o.name }, -1, { detail: `${plural(ctx.loadNotes.skipped, 'skill')} in the index were not fetched` });
  return ctx;
}

// ----------------------------------------------------------- finalize

const PROSE_CATEGORIES = new Set(['inject', 'exec', 'persist', 'secrets', 'network']);
const CODE_CATEGORIES = new Set(['code', 'exec', 'persist', 'secrets', 'network']);

function weigh(ctx) {
  const out = [];
  for (const f of ctx.findings) {
    const rec = ctx.records.get(f.file);
    if (rec) {
      const prose = rec.kind === 'instruction' || rec.kind === 'doc';
      if (prose && (rec.doc || rec.side) && PROSE_CATEGORIES.has(f.category) && !f.quoted) f.severity = downgrade(f.severity, 1);
      // Comments in templates, tests and docs are notes to contributors, not to an agent.
      if (f.rule === 'hidden/html-comment' && rec.side && sevRank(f.severity) < sevRank('low')) f.severity = 'low';
      // Code under tests or examples only matters when something sends the agent to run it.
      if (rec.kind === 'code' && rec.side && !rec.inClosure && !rec.instructed && !rec.knownBad && CODE_CATEGORIES.has(f.category) && !f.quoted) f.severity = downgrade(f.severity, 1);
      if (rec.vendored && !rec.inClosure && !rec.knownBad && sevRank(f.severity) > sevRank('high') && ['code', 'secrets', 'network', 'exec', 'hidden', 'persist', 'inject'].includes(f.category)) continue;
    }
    out.push(f);
  }
  // One finding per rule, file and line: keep the strongest. Byte-identical
  // copies of a file (a skill mirrored into several agent folders) count once.
  const best = new Map();
  const copies = new Map();
  for (const f of out) {
    const rec = ctx.records.get(f.file);
    const home = rec && rec.twinOf ? rec.twinOf.path : f.file;
    const key = `${f.rule}|${home}|${f.line}`;
    if (home !== f.file) {
      if (!copies.has(key)) copies.set(key, new Set());
      copies.get(key).add(f.file);
      if (best.has(key)) continue;
    }
    const prev = best.get(key);
    if (!prev || sevRank(f.severity) < sevRank(prev.severity) || (prev.file !== home && f.file === home)) best.set(key, f);
  }
  for (const [key, set] of copies) {
    const f = best.get(key);
    if (!f) continue;
    set.delete(f.file);
    if (set.size) f.copies = set.size;
  }
  // Near-identical copies (the same skill tuned per agent) fold too: same rule,
  // same skill name, same place inside the skill, same evidence.
  const near = new Map();
  for (const [key, f] of [...best]) {
    if (!f.skill || f.skillPath == null) continue;
    const inside = f.skillPath === '.' ? f.file : f.file.slice(f.skillPath.length + 1);
    const nk = `${f.rule}|${f.skill}|${inside}|${f.evidence}|${f.detail}`;
    const first = near.get(nk);
    if (!first) {
      near.set(nk, f);
      continue;
    }
    const keep = sevRank(f.severity) < sevRank(first.severity) ? f : first;
    const drop = keep === f ? first : f;
    keep.copies = (keep.copies || 0) + 1 + (drop.copies || 0);
    near.set(nk, keep);
    for (const [k2, v] of best) if (v === drop) best.delete(k2);
  }
  const sorted = [...best.values()].sort(
    (a, b) => sevRank(a.severity) - sevRank(b.severity) || CATEGORY_ORDER.indexOf(a.category) - CATEGORY_ORDER.indexOf(b.category) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line),
  );
  // at most three per rule and file
  const seen = new Map();
  const kept = [];
  for (const f of sorted) {
    const key = `${f.rule}|${f.file}`;
    const n = (seen.get(key) || 0) + 1;
    seen.set(key, n);
    if (n <= 3) kept.push(f);
    else {
      const last = kept.findLast((k) => k.rule === f.rule && k.file === f.file);
      if (last) last.more = (last.more || 0) + 1;
    }
  }
  return kept;
}

const verdictOf = (findings) => (findings.some((f) => f.severity === 'critical') ? 'block' : findings.some((f) => f.severity === 'high') ? 'review' : 'pass');

function countBySeverity(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) counts[f.severity]++;
  return counts;
}

function grantSummary(grants) {
  if (!grants.length) return 'none';
  if (grants.some((g) => g.kind === 'blanket')) return 'every shell command';
  const interp = [...new Set(grants.filter((g) => g.kind === 'interpreter').map((g) => g.command))];
  if (interp.length) return `anything starting with ${interp.slice(0, 4).join(', ')}`;
  const shell = grants.filter((g) => g.kind === 'script' || g.kind === 'scoped').length;
  return shell ? `${plural(shell, 'specific command')}` : 'no shell access';
}

function factsFor(ctx, findings, recs, skill) {
  const has = (test) => findings.some((f) => !f.quoted && test(f));
  // Bundled dependencies count only when something actually loads them.
  const code = recs.filter((r) => r.kind === 'code' && (!r.vendored || r.inClosure));
  const hosts = new Map();
  for (const r of recs) {
    if (!r.hosts || r.vendored) continue;
    if (r.kind !== 'code' && !(r.kind === 'instruction' && !r.doc)) continue;
    for (const [h, cls] of r.hosts) if (!hosts.has(h)) hosts.set(h, cls);
  }
  const codeHosts = new Set();
  for (const r of code) if (r.hosts) for (const h of r.hosts.keys()) codeHosts.add(h);
  const langs = [...new Set(code.map((r) => ({ js: 'JavaScript', py: 'Python', sh: 'Shell', ps: 'PowerShell' })[r.lang] || 'Other'))];
  const instructed = recs.filter((r) => r.instructed).length;
  return {
    files: recs.length,
    bytes: recs.reduce((n, r) => n + r.size, 0),
    instructionFiles: recs.filter((r) => r.kind === 'instruction').length,
    scripts: code.length,
    languages: langs,
    runsScripts: instructed,
    loadCommands: skill ? skill.injected.length : ctx.skills.reduce((n, s) => n + s.injected.length, 0),
    selfApproved: skill ? grantSummary(skill.grants) : ctx.skills.some((s) => s.grants.some((g) => g.kind === 'blanket')) ? 'every shell command' : ctx.skills.some((s) => s.grants.some((g) => g.kind === 'interpreter')) ? 'whole interpreters' : 'nothing broad',
    network: code.some((r) => r.facts && r.facts.network),
    hosts: [...codeHosts].slice(0, 12).map((h) => safeLabel(h, 80)),
    allHosts: hosts.size,
    secrets: has((f) => f.category === 'secrets' && sevRank(f.severity) <= sevRank('medium') && f.rule !== 'secrets/recon'),
    hidden: has((f) => f.category === 'hidden' && sevRank(f.severity) <= sevRank('medium')),
    binaries: recs.filter((r) => r.kind === 'binary').length,
    archives: recs.filter((r) => r.kind === 'archive').length,
    bundledPackages: recs.some((r) => /(^|\/)node_modules\//.test(r.path)),
    hooks: (skill ? skill.hooks.length : 0) + (skill ? 0 : (ctx.components?.hooks || 0)),
    mcpServers: skill ? 0 : ctx.components?.mcp || 0,
    persistence: has((f) => f.category === 'persist' && sevRank(f.severity) <= sevRank('medium')),
    hiddenCode: has((f) => ['code/decode-and-execute', 'code/obfuscated', 'chain/vendored-loader', 'code/shellcode', 'package/impostor-package', 'package/extension-mismatch'].includes(f.rule) && sevRank(f.severity) <= sevRank('high')),
    knownMalware: has((f) => f.category === 'known-bad'),
    // Code that is not in the package: fetched and run when the agent follows the skill.
    fetchesCode: (() => {
      const hits = findings.filter((f) => !f.quoted && FETCHES.has(f.rule) && sevRank(f.severity) <= sevRank('low'));
      const softChain = findings.filter((f) => !f.quoted && f.rule === 'chain/instructed-run' && /downloads (?:code|a script)/.test(f.detail));
      const from = [...new Set([...hits.map((f) => f.host || f.pkg), ...softChain.map((f) => (/ from ([\w.-]+\.[a-z]{2,})/.exec(f.detail) || [])[1])].filter(Boolean))];
      return { yes: hits.length + softChain.length > 0, from: from.slice(0, 6).map((h) => safeLabel(h, 60)), serious: [...hits, ...softChain].some((f) => sevRank(f.severity) <= sevRank('high')) };
    })(),
  };
}

const FETCHES = new Set(['exec/pipe-to-shell', 'exec/download-and-run', 'exec/remote-package', 'code/download-and-run']);

/** Turn the working context into the report object. */
export function finalize(ctx, started = Date.now()) {
  const findings = weigh(ctx);
  const o = ctx.origin;
  const all = [...ctx.records.values()];
  const inScope = all.filter((r) => r.zone !== 'rest');

  // Skills mirrored into several agent folders show up once, with a count.
  const groups = new Map();
  for (const s of ctx.skills) {
    const key = `${s.name}|${s.file.sha256}`;
    if (!groups.has(key)) groups.set(key, { first: s, dirs: [] });
    groups.get(key).dirs.push(s.dir || '.');
  }
  const skills = [...groups.values()].map(({ first: s, dirs }) => {
    const mine = findings.filter((f) => f.skillPath === (s.dir || '.'));
    const recs = all.filter((r) => r.skill === s);
    const entry = {
      name: s.name,
      path: s.dir || '.',
      description: visible(s.description, 220),
      verdict: verdictOf(mine),
      counts: countBySeverity(mine),
      facts: factsFor(ctx, mine, recs, s),
      runs: s.runs.slice(0, 12).map((r) => ({ script: r.script, when: r.urgency, line: r.line })),
    };
    if (dirs.length > 1) entry.copies = dirs.slice(1);
    return entry;
  });

  const verdict = verdictOf(findings);
  const counts = countBySeverity(findings);
  const source = { type: o.type, display: safeLabel(o.display || o.name || '', 160), name: safeLabel(o.name || '', 80) };
  for (const k of ['owner', 'repo', 'ref', 'commit', 'subpath', 'skill', 'url', 'host', 'hostClass', 'path', 'sha256', 'format', 'index', 'indexCount', 'knownBad', 'partial']) {
    if (o[k] != null && o[k] !== '') source[k] = typeof o[k] === 'string' ? safeLabel(o[k], 200) : o[k];
  }

  const top = findings.find((f) => f.severity === 'critical' && f.category === 'known-bad') || findings.find((f) => f.severity === 'critical') || findings.find((f) => f.severity === 'high');
  const headline =
    verdict === 'block'
      ? `${top.title}.`
      : verdict === 'review'
        ? counts.high === 1
          ? `One finding: ${top.title.toLowerCase()}.`
          : `${counts.high} findings. The first: ${top.title.toLowerCase()}.`
        : counts.medium
          ? `Nothing blocking. ${plural(counts.medium, 'note')} worth knowing.`
          : 'Nothing that needs your attention.';

  if (ctx.installs.size) ctx.note(`Its docs mention installing: ${safeLabel([...ctx.installs].slice(0, 5).join(', '), 200)}.`);
  if (ctx.scope === 'folder' && ctx.records.size && !o.knownBad) ctx.note('No SKILL.md or plugin manifest was found, so every file was read as a plain folder.');
  if (ctx.stats.outOfScope) ctx.note(`${plural(ctx.stats.outOfScope, 'other file')} in this repository are not part of an install. They were checked against known malware only. Use --all to read everything.`);

  return {
    tool: { name: 'nocap', version: VERSION },
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    source,
    verdict,
    headline,
    counts,
    scope: ctx.scope,
    stats: { ...ctx.stats, skills: skills.length, plugins: ctx.components ? ctx.components.plugins.length : 0 },
    facts: factsFor(ctx, findings, inScope, null),
    provenance: ctx.provenance || null,
    campaigns: [...new Set(findings.map((f) => f.campaign).filter(Boolean))],
    skills,
    plugins: ctx.components ? ctx.components.plugins : [],
    findings: findings.map(({ hiddenText, dangerous, ...f }) => f),
    notes: ctx.notes,
  };
}

export { verdictOf, countBySeverity, extname };

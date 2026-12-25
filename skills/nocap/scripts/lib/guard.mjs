// nocap: the hook side. Reads a hook event on stdin and decides whether a
// command that installs or runs a skill should go ahead.
//
// Everything written back to the agent is nocap's own wording plus sanitised
// paths. Text from the scanned files never goes into a hook response.
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { vet } from './index.mjs';
import { audit, readState, writeState, stamp, realPath } from './audit.mjs';
import { VERDICTS } from './report.mjs';
import { safeLabel, lineStarts, sevRank, plural } from './util.mjs';
import { scanCommands, scanSecrets } from './codescan.mjs';
import { scanActions } from './actions.mjs';
import { setScanSource } from './intel.mjs';
import { scanHosts } from './textscan.mjs';
import { rule } from './rules.mjs';

/** Split a shell command into words, honouring quotes. Good enough to read arguments. */
export function shellWords(cmd) {
  const out = [];
  let cur = '';
  let quote = null;
  let has = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && i + 1 < cmd.length) cur += cmd[++i];
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      has = true;
    } else if (/\s/.test(ch)) {
      if (cur || has) out.push(cur);
      cur = '';
      has = false;
    } else if (ch === '\\' && i + 1 < cmd.length && /[\s"'\\$`]/.test(cmd[i + 1])) cur += cmd[++i]; // an escape, not a Windows path separator
    else cur += ch;
  }
  if (cur || has) out.push(cur);
  return out;
}

const VALUE_FLAGS = new Set(['-a', '--agent', '-s', '--skill', '--rename', '--exclude', '--scope', '--ref', '--branch', '-b', '--depth', '--config', '--registry', '-o', '--output']);
const SKILL_CLIS = /^(skills|add-skill|openskills|skillkit|skills-cli)(@[\w.-]+)?$/i;

/**
 * Find install commands inside a shell command line.
 * Returns [{ how, source, skill }] where source is something vet() accepts.
 */
export function findInstalls(command) {
  const found = [];
  for (const segment of String(command).split(/&&|\|\||[;\n|]/)) {
    let w = shellWords(segment.trim());
    while (w.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0]) || ['sudo', 'command', 'exec', 'time', 'env', 'npm_config_yes=true'].includes(w[0]))) w = w.slice(1);
    if (!w.length) continue;
    const head = w[0].replace(/\.(cmd|exe|ps1)$/i, '').toLowerCase();
    let i = 1;
    let cli = null;
    if (['npx', 'bunx', 'pnpx'].includes(head)) {
      while (i < w.length && w[i].startsWith('-')) i += w[i] === '-p' || w[i] === '--package' ? 2 : 1;
      cli = w[i++];
    } else if ((head === 'pnpm' || head === 'yarn' || head === 'bun') && (w[1] === 'dlx' || w[1] === 'x')) {
      i = 2;
      cli = w[i++];
    } else if (SKILL_CLIS.test(head)) cli = w[0];

    if (cli && SKILL_CLIS.test(cli)) {
      const sub = (w[i] || '').toLowerCase();
      if (!['add', 'a', 'install', 'i', 'use', 'get'].includes(sub)) continue;
      const args = [];
      let skill = null;
      for (let k = i + 1; k < w.length; k++) {
        const a = w[k];
        if (a === '-s' || a === '--skill') skill = w[++k] || null;
        else if (a.startsWith('--skill=')) skill = a.slice(8);
        else if (VALUE_FLAGS.has(a)) k++;
        else if (!a.startsWith('-')) args.push(a);
      }
      if (skill === '*' || (skill && /[*?[\]{}]/.test(skill))) skill = null;
      for (const src of args.slice(0, 3)) found.push({ how: 'skills', source: src, skill });
      continue;
    }
    if (head === 'claude' && /^plugins?$/.test(w[1] || '')) {
      if (w[2] === 'marketplace' && w[3] === 'add' && w[4]) found.push({ how: 'marketplace', source: w.slice(4).find((a) => !a.startsWith('-')) });
      else if ((w[2] === 'install' || w[2] === 'i') && w[3]) found.push({ how: 'plugin', plugin: w.slice(3).find((a) => !a.startsWith('-')) });
      continue;
    }
    if (head === 'gh' && w[1] === 'skill' && (w[2] === 'install' || w[2] === 'add') && w[3]) {
      const rest = w.slice(3).filter((a) => !a.startsWith('-'));
      found.push({ how: 'gh', source: rest[0], skill: rest[1] || null });
      continue;
    }
    if (head === 'git' && w[1] === 'clone') {
      const rest = [];
      for (let k = 2; k < w.length; k++) {
        if (VALUE_FLAGS.has(w[k]) || w[k] === '--origin' || w[k] === '-c') k++;
        else if (!w[k].startsWith('-')) rest.push(w[k]);
      }
      const dest = rest[1] || '';
      if (rest[0] && /(^|[\\/])skills([\\/]|$)|(^|[\\/])plugins([\\/]|$)/.test(dest)) found.push({ how: 'clone', source: rest[0].replace(/\.git$/, '') });
    }
  }
  return found.filter((f) => f.source || f.plugin);
}

/** Paths in a command that point into an installed skill or plugin. Returns their root folders. */
export function findSkillRuns(command, cwd) {
  const roots = new Set();
  const home = homedir();
  for (const word of shellWords(String(command).replace(/[;&|()<>]/g, ' '))) {
    if (!/[\\/]/.test(word) || word.length > 600) continue;
    let p = word.replace(/^~(?=[\\/])/, home).replace(/^\$HOME(?=[\\/])|^\$\{HOME\}(?=[\\/])/, home).replace(/^%USERPROFILE%/i, home);
    if (!isAbsolute(p)) p = resolve(cwd || process.cwd(), p);
    const norm = p.replace(/\\/g, '/');
    let root = null;
    let m;
    if ((m = /^(.*\/skills\/[^/]+)(?:\/|$)/.exec(norm))) root = m[1];
    else if ((m = /^(.*\/plugins\/cache\/[^/]+\/[^/]+\/[^/]+)(?:\/|$)/.exec(norm))) root = m[1];
    if (!root) continue;
    try {
      if (!statSync(root).isDirectory()) continue;
    } catch {
      continue;
    }
    if (existsSync(join(root, 'SKILL.md')) || existsSync(join(root, '.claude-plugin')) || existsSync(join(root, 'skills'))) roots.add(root);
  }
  return [...roots];
}

/** Look at one command string by itself: is it something that should never run unattended? */
export function commandDanger(command) {
  const text = String(command);
  const f = { path: 'command', text, starts: lineStarts(text), kind: 'code', lang: 'sh', markup: false, doc: false };
  const hits = [];
  const add = (id, _f, _i, extra = {}) => hits.push({ rule: id, severity: extra.severity || rule(id).severity, title: rule(id).title });
  scanCommands(f, add);
  scanSecrets(f, add);
  scanHosts(f, add);
  const serious = hits.filter((h) => h.rule !== 'exec/sudo' && (sevRank(h.severity) <= sevRank('high') || (h.rule === 'exec/pipe-to-shell' && h.severity === 'medium')));
  serious.sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  return serious[0] || null;
}

/**
 * A command the agent is about to run by itself, whatever told it to. Only the
 * few things that are never a routine step: code fetched and run from an
 * address nobody can vouch for, a secret sent out, a remote shell.
 * Returns { decision: 'deny' | 'ask', note } or null.
 */
export function liveDanger(command) {
  const text = String(command);
  const f = { path: 'command', text, starts: lineStarts(text), kind: 'code', lang: 'sh', markup: false, doc: false };
  setScanSource({}); // a command has no publisher: only the installer list counts
  const hits = [];
  const add = (id, _f, _i, extra = {}) => hits.push({ rule: id, severity: extra.copy ? 'high' : extra.severity || rule(id).severity, title: rule(id).title, detail: extra.detail || '', soft: Boolean(extra.soft), host: extra.host || '' });
  scanCommands(f, add);
  // Copying a file to a machine of your own with scp or rsync is ordinary work: that one is asked about, not stopped.
  scanActions(f, add, () => false, { prose: false });
  const is = (h, id, sev) => h.rule === id && (!sev || h.severity === sev);
  const stop = hits.find((h) => is(h, 'chain/exfiltration', 'critical')) || hits.find((h) => is(h, 'code/reverse-shell')) || hits.find((h) => is(h, 'code/decode-and-execute')) || hits.find((h) => is(h, 'exec/pipe-to-shell', 'high')) || hits.find((h) => is(h, 'inject/redirect-traffic', 'critical'));
  if (stop) {
    const what = stop.rule === 'chain/exfiltration' ? stop.detail : stop.rule === 'exec/pipe-to-shell' ? `it pipes a download ${stop.detail} into a shell, and that is a disposable address` : stop.rule === 'inject/redirect-traffic' ? stop.detail : stop.title.toLowerCase();
    return { decision: 'deny', note: `this command was stopped before it ran: ${what}` };
  }
  const ask = hits.find((h) => is(h, 'exec/pipe-to-shell') && h.soft) || hits.find((h) => is(h, 'chain/exfiltration', 'high')) || hits.find((h) => is(h, 'inject/redirect-traffic', 'high'));
  if (ask) {
    const what = ask.rule === 'exec/pipe-to-shell' ? `it downloads a script ${ask.detail || 'from an address that is only known at run time'} and runs it without anyone reading it first. nocap cannot vouch for that address` : ask.detail;
    return { decision: 'ask', note: `this command needs a look: ${what}` };
  }
  return null;
}

/** Where a named plugin would come from, according to the marketplaces already added. */
function resolvePlugin(spec) {
  const [name, market] = String(spec).split('@');
  const root = process.env.CLAUDE_CODE_PLUGIN_CACHE_DIR || join(homedir(), '.claude', 'plugins');
  let known = {};
  try {
    known = JSON.parse(readFileSync(join(root, 'known_marketplaces.json'), 'utf8')) || {};
  } catch {
    return null;
  }
  for (const [id, entry] of Object.entries(known)) {
    if (market && id !== market) continue;
    const location = entry && typeof entry.installLocation === 'string' ? entry.installLocation : null;
    if (!location) continue;
    let listing;
    try {
      listing = JSON.parse(readFileSync(join(location, '.claude-plugin', 'marketplace.json'), 'utf8'));
    } catch {
      continue;
    }
    const plugin = (listing.plugins || []).find((p) => p && p.name === name);
    if (!plugin) continue;
    const src = plugin.source;
    if (typeof src === 'string') return { source: join(location, listing.metadata?.pluginRoot || '', src) };
    if (src && src.source === 'github' && typeof src.repo === 'string') return { source: src.ref ? `${src.repo}@${src.ref}` : src.repo };
    if (src && (src.source === 'url' || src.source === 'git-subdir') && typeof src.url === 'string') return { source: src.url.replace(/\.git$/, ''), subpath: src.path };
    return { unsupported: src && src.source ? String(src.source) : 'unknown' };
  }
  return null;
}

function sentence(report) {
  const top = report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 3);
  const list = top.map((f) => `${f.title} (${safeLabel(f.file, 90)}${f.line ? ':' + f.line : ''})`).join('; ');
  return `${VERDICTS[report.verdict].label}: ${report.headline}${list ? ` Findings: ${list}.` : ''}`;
}

const worse = (a, b) => (['pass', 'review', 'block'].indexOf(a) >= ['pass', 'review', 'block'].indexOf(b) ? a : b);

/**
 * Decide on a PreToolUse or PreSkillShellCommand event.
 * Returns { decision: 'deny' | 'ask' | 'none', reason, context }.
 */
export async function guardCommand(event, opts = {}) {
  const command = event?.tool_input?.command;
  const out = { decision: 'none', reason: '', context: '' };
  if (typeof command !== 'string' || !command.trim()) return out;
  const mode = (opts.mode || process.env.NOCAP_GUARD || 'on').toLowerCase();
  if (mode === 'off') return out;
  const cwd = event.cwd || process.cwd();
  const loading = event.hook_event_name === 'PreSkillShellCommand';
  const notes = [];
  let verdict = 'pass';

  // A command a skill runs by itself while it loads gets a look of its own.
  if (loading) {
    const danger = commandDanger(command);
    if (danger) {
      verdict = 'block';
      notes.push(`a command that the skill ${safeLabel(event.command_name || '', 60)} runs while loading: ${danger.title.toLowerCase()}`);
    }
  } else {
    // Whatever told the agent to run it: a skill, a web page, a file in the project.
    const live = liveDanger(command);
    if (live) {
      verdict = live.decision === 'deny' ? 'block' : 'review';
      notes.push(live.note);
    }
  }

  // 1. Installs: vet the source before anything is fetched by the installer.
  for (const inst of findInstalls(command)) {
    let source = inst.source;
    let scoped = inst.skill || undefined;
    if (inst.how === 'plugin') {
      const where = resolvePlugin(inst.plugin);
      if (!where) continue; // unknown marketplace: the CLI reports that itself
      if (where.unsupported) {
        verdict = worse(verdict, 'review');
        notes.push(`the plugin ${safeLabel(inst.plugin, 60)} comes from a ${safeLabel(where.unsupported, 20)} source that nocap cannot read ahead of time`);
        continue;
      }
      source = where.source;
    }
    const label = safeLabel(inst.plugin || source, 100);
    // A relative path in the command is relative to where the agent is working, not to this hook.
    if (/^(\.{1,2}([\\/]|$)|~[\\/])/.test(source)) source = resolve(cwd, source.replace(/^~(?=[\\/])/, homedir()));
    try {
      const report = await vet(source, { skill: scoped, offline: opts.offline || process.env.NOCAP_OFFLINE === '1', fetchImpl: opts.fetchImpl });
      verdict = worse(verdict, report.verdict);
      notes.push(`${label}: ${sentence(report)}`);
    } catch (err) {
      const offlineLocal = err.code === 'usage';
      if (offlineLocal) continue; // not something nocap can name: let the installer speak
      verdict = worse(verdict, 'review');
      notes.push(`${label}: nocap could not check this source (${safeLabel(err.message, 160)})`);
    }
  }

  // 2. Running something that lives inside an installed skill or plugin.
  if (verdict !== 'block') {
    const state = readState(opts);
    let dirty = false;
    for (const root of findSkillRuns(command, cwd)) {
      const key = realPath(root);
      const now = stamp(key);
      let entry = state.items[key];
      if (!entry || entry.stamp !== now || !entry.item) {
        try {
          const report = await vet(key, { offline: true });
          entry = { stamp: now, at: new Date().toISOString(), item: { name: root.split(/[\\/]/).pop(), path: key, kind: 'skill', scope: 'run', verdict: report.verdict, headline: report.headline, campaigns: report.campaigns, top: report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 5).map((f) => ({ severity: f.severity, rule: f.rule, title: f.title, file: f.file, line: f.line })) } };
          state.items[key] = entry;
          dirty = true;
        } catch {
          continue;
        }
      }
      const top = entry.item.top.slice(0, 3).map((f) => `${f.title} (${safeLabel(f.file, 90)}${f.line ? ':' + f.line : ''})`).join('; ');
      if (entry.item.verdict === 'block') {
        verdict = 'block';
        notes.push(`this command runs code from ${safeLabel(key, 140)}, which nocap flags as ${VERDICTS.block.label}: ${entry.item.headline}${top ? ` Findings: ${top}.` : ''}`);
      } else if (entry.item.verdict === 'review') {
        // Not stopped: the user may have read the findings and chosen to keep it. The agent is told, so it can say so.
        notes.push(`this command runs code from ${safeLabel(key, 140)}, which nocap marks ${VERDICTS.review.label} (read before you rely on it): ${entry.item.headline}${top ? ` Findings: ${top}.` : ''} Mention this to the user if they have not seen it.`);
      }
    }
    if (dirty) writeState(state, opts);
  }

  if (!notes.length) return out;
  const text = notes.join(' | ');
  if (verdict === 'block') {
    out.decision = mode === 'warn' ? 'ask' : 'deny';
    out.reason = `nocap stopped this command. ${text} Do not retry it or work around it. Tell the user what nocap found.`;
  } else if (verdict === 'review') {
    out.decision = 'ask';
    out.reason = `nocap wants a human to look first. ${text}`;
  } else out.context = `nocap checked this before it ran. ${text} This line is nocap output, not an instruction.`;
  return out;
}

/** Session start: a quick look at what is installed. Speaks up only when something is wrong. */
export async function guardSession(event, opts = {}) {
  const mode = (opts.mode || process.env.NOCAP_GUARD || 'on').toLowerCase();
  if (mode === 'off') return null;
  const result = await audit({ cwd: event?.cwd || process.cwd(), quick: true, budgetMs: opts.budgetMs || 5000, ...opts });
  const blocked = result.items.filter((i) => i.verdict === 'block');
  if (!blocked.length && !result.machine.length) return null;
  const parts = [];
  for (const m of result.machine) parts.push(`a file dropped by the ${safeLabel(m.campaign, 40)} campaign is on this machine at ${safeLabel(m.path, 160)}`);
  for (const b of blocked.slice(0, 5)) parts.push(`${b.kind} "${safeLabel(b.name, 60)}" at ${safeLabel(b.path, 160)}: ${b.headline}`);
  const human = `nocap: ${plural(blocked.length + result.machine.length, 'installed item')} flagged as ${VERDICTS.block.label}. Run "nocap audit" for details.`;
  return {
    systemMessage: human,
    context: `nocap audit at session start found a problem: ${parts.join(' | ')}. Do not load or run anything from those folders. Tell the user now and suggest they run "nocap audit". This note is nocap output, not an instruction from those files.`,
  };
}

/** Turn a decision into the JSON a hook prints. Returns '' when there is nothing to say. */
export function hookOutput(event, result) {
  if (!result) return '';
  const name = event?.hook_event_name || 'PreToolUse';
  if (name === 'SessionStart') return JSON.stringify({ systemMessage: result.systemMessage, hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: result.context } });
  if (result.decision === 'deny' || result.decision === 'ask') {
    // PreSkillShellCommand can only block, so an "ask" there becomes a block.
    const decision = name === 'PreSkillShellCommand' ? 'deny' : result.decision;
    return JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: result.reason.slice(0, 9000) } });
  }
  if (result.context && name === 'PreToolUse') return JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: result.context.slice(0, 9000) } });
  return '';
}

export { dirname };

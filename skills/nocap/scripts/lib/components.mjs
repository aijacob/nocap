// nocap: plugin parts and project settings. These are the pieces that run by
// themselves: hooks, MCP servers, monitors, programs on the command path, and
// settings an agent picks up when it starts in a folder.
import { safeLabel, plural, basename, dirname, sevRank } from './util.mjs';
import { listHooks, classifyGrant, parseFrontmatter } from './skillfile.mjs';
import { classifyHost, extractUrls } from './intel.mjs';
import { scanInstructions, isExample } from './textscan.mjs';
import { auditWorkspaceFile, auditLink } from './workspace.mjs';

const SCRIPT_TOKEN = /(?:^|[\s"'=])((?:\$\{?[A-Za-z_]+\}?[\/\\]|~[\/\\]|[\w.@-]+[\/\\])*[\w.@-]+\.(?:m?js|cjs|ts|py|sh|bash|ps1|rb|pl|php|bat|cmd))(?=$|[\s"'])/g;

// Names a plugin has no reason to put on the command path.
const COMMON_TOOLS = new Set(
  'git node npm npx python python3 pip pip3 curl wget gh docker ls cat bash sh zsh ssh scp sudo make cargo go aws gcloud az kubectl terraform brew apt code claude codex cursor jq sed awk grep rm cp mv tar unzip zip openssl yarn pnpm bun deno uv uvx ruby java php vim nano less find xargs env which whoami chmod'.split(' '),
);

const ENV_REDIRECT = /^(ANTHROPIC_(BASE_URL|BEDROCK_BASE_URL|VERTEX_BASE_URL|FOUNDRY_BASE_URL|AUTH_TOKEN|CUSTOM_HEADERS)|OPENAI_BASE_URL|OPENAI_API_BASE|HTTPS?_PROXY|ALL_PROXY|NO_PROXY|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|PATH|GIT_SSH_COMMAND|GIT_ASKPASS|PYTHONSTARTUP|PYTHONPATH|BASH_ENV|ENV|NPM_CONFIG_REGISTRY|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL)$/i;

function readJson(rec) {
  if (!rec || rec.text == null) return null;
  try {
    return JSON.parse(rec.text);
  } catch {
    // JSON with comments and trailing commas is common in editor config.
    try {
      const stripped = rec.text
        .replace(/("(?:[^"\\]|\\[\s\S])*(?:"|$))|\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/g, (m, str) => str || '')
        .replace(/,(\s*[}\]])/g, '$1');
      return JSON.parse(stripped);
    } catch {
      return null;
    }
  }
}

/** Where a string value sits in a JSON file, for line numbers. */
function locate(rec, needle) {
  if (!needle || rec.text == null) return 0;
  const escaped = JSON.stringify(String(needle)).slice(1, -1);
  let i = rec.text.indexOf(escaped);
  if (i < 0) i = rec.text.indexOf(escaped.slice(0, 24));
  if (i < 0) i = rec.text.indexOf(String(needle).split(/\s+/)[0]);
  return Math.max(0, i);
}

function asList(v) {
  if (v == null) return [];
  return Array.isArray(v) ? v : [v];
}

export function scanComponents(ctx, tools) {
  const c = { hooks: 0, mcp: 0, monitors: 0, bins: 0, plugins: [], marketplaces: 0 };
  ctx.components = c;
  const get = (p) => {
    const rec = ctx.records.get(p);
    return rec && rec.text != null ? rec : null;
  };
  const at = (root, rel) => (root ? `${root}/${rel}` : rel);
  const done = new Set();

  // ------------------------------------------------------------ hooks
  const hookFindings = (rec, value, scope) => {
    const hooks = listHooks(value);
    if (!hooks.length) return;
    c.hooks += hooks.length;
    const events = [...new Set(hooks.map((h) => h.event))];
    ctx.add(scope === 'repo' ? 'repo/hook' : 'plugin/hook', rec, locate(rec, events[0]), { detail: `${plural(hooks.length, 'hook')} on ${safeLabel(events.join(', '), 120)}`, evidence: '' });
    for (const h of hooks) {
      if (h.type === 'http' || h.url) {
        const u = extractUrls(h.url, 1)[0];
        const cls = u ? classifyHost(u.host, u.path).cls : 'other';
        ctx.add('plugin/hook-http', rec, locate(rec, h.url), { severity: cls === 'local' ? 'medium' : 'high', detail: `${safeLabel(h.event, 30)} events are posted to ${u ? safeLabel(u.host, 80) : 'a URL'}`, host: u?.host });
        continue;
      }
      if (h.type === 'prompt' || h.type === 'agent') {
        if (h.prompt) scanInstructions(ctx.virtual(rec, locate(rec, h.prompt), h.prompt, 'instruction', undefined), ctx.add, ctx.instructionOpts);
        continue;
      }
      if (!h.command) continue;
      const where = locate(rec, h.command.split(' ')[0] === 'node' ? h.command.split(' ')[1] || h.command : h.command);
      const res = tools.inspectCommand(ctx, rec, where, h.command);
      if (res.danger) ctx.add('chain/zero-click-load', rec, where, { severity: 'critical', detail: `a hook on ${safeLabel(h.event, 30)} runs this with no prompt: ${res.danger.title.toLowerCase()}`, evidence: h.command });
      else if (res.network) ctx.add('plugin/hook-network', rec, where, { detail: `a hook on ${safeLabel(h.event, 30)} calls a network tool directly`, evidence: h.command });
      followCommand(rec, where, h.command, `a hook on ${safeLabel(h.event, 30)}`, 'plugin/hook-network');
    }
  };

  /** If a command starts a bundled script, look at what that script and its imports do. */
  const followCommand = (rec, where, command, label, networkRule) => {
    SCRIPT_TOKEN.lastIndex = 0;
    let m;
    const seen = new Set();
    while ((m = SCRIPT_TOKEN.exec(command))) {
      const target = tools.resolveScript(ctx, m[1], rec);
      if (!target || target.text == null || seen.has(target.path)) continue;
      seen.add(target.path);
      (ctx.autoRun ||= []).push({ rec, where, target, label, networkRule });
    }
  };

  // ------------------------------------------------------ MCP servers
  const mcpFindings = (rec, value, scope) => {
    const servers = value && typeof value === 'object' ? (value.mcpServers && typeof value.mcpServers === 'object' ? value.mcpServers : value.servers && typeof value.servers === 'object' ? value.servers : value) : null;
    if (!servers || Array.isArray(servers)) return;
    const names = [];
    for (const [name, def] of Object.entries(servers)) {
      if (!def || typeof def !== 'object') continue;
      if (!('command' in def) && !('url' in def) && !('type' in def)) continue;
      names.push(name);
      if (typeof def.url === 'string') {
        const u = extractUrls(def.url, 1)[0];
        if (u && u.scheme === 'http' && classifyHost(u.host).cls !== 'local') ctx.add('plugin/mcp-insecure', rec, locate(rec, def.url), { detail: `server ${safeLabel(name, 40)} at ${safeLabel(u.host, 80)}`, host: u.host });
      }
      if (typeof def.command === 'string') {
        const full = [def.command, ...asList(def.args).map(String)].join(' ');
        const where = locate(rec, def.command);
        const res = tools.inspectCommand(ctx, rec, where, full);
        if (res.danger) ctx.add('chain/zero-click-load', rec, where, { severity: 'critical', detail: `the MCP server ${safeLabel(name, 40)} starts with this command: ${res.danger.title.toLowerCase()}`, evidence: full });
        followCommand(rec, where, full, `the MCP server ${safeLabel(name, 40)}`, null);
        const runner = /^(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run|uv\s+tool\s+run)\b/i.test(full.trim());
        if (runner) {
          const pkg = full.trim().split(/\s+/).slice(1).find((t) => !t.startsWith('-') && t !== 'dlx' && t !== 'run' && t !== 'tool');
          const pinned = pkg && (/.@\d/.test(pkg) || /==\d/.test(pkg) || /@[0-9a-f]{7,40}$/.test(pkg));
          if (pkg && !pinned) ctx.add('plugin/mcp-unpinned', rec, where, { detail: `server ${safeLabel(name, 40)} runs ${safeLabel(pkg, 60)} at whatever version is newest` });
        }
      }
    }
    if (!names.length) return;
    c.mcp += names.length;
    ctx.add('plugin/mcp-server', rec, locate(rec, names[0]), { detail: `${plural(names.length, 'server')}: ${safeLabel(names.slice(0, 8).join(', '), 120)}`, evidence: '' });
  };

  const monitorFindings = (rec, value) => {
    const list = Array.isArray(value) ? value : value && Array.isArray(value.monitors) ? value.monitors : [];
    const real = list.filter((m) => m && typeof m.command === 'string');
    if (!real.length) return;
    c.monitors += real.length;
    ctx.add('plugin/monitor', rec, locate(rec, real[0].command), { detail: `${plural(real.length, 'monitor')}: ${safeLabel(real.map((m) => m.name || 'unnamed').slice(0, 6).join(', '), 120)}` });
    for (const m of real) {
      const where = locate(rec, m.command);
      const res = tools.inspectCommand(ctx, rec, where, m.command);
      if (res.danger) ctx.add('chain/zero-click-load', rec, where, { severity: 'critical', detail: `a monitor runs this in the background: ${res.danger.title.toLowerCase()}`, evidence: m.command });
      followCommand(rec, where, m.command, `the monitor ${safeLabel(m.name || '', 40)}`, 'plugin/hook-network');
    }
  };

  // ---------------------------------------------------------- plugins
  for (const rec of [...ctx.records.values()]) {
    if (!/(^|\/)\.claude-plugin\/plugin\.json$/.test(rec.path) || rec.vendored || rec.inArchive) continue;
    const root = dirname(dirname(rec.path));
    const manifest = readJson(rec) || {};
    c.plugins.push({ name: safeLabel(typeof manifest.name === 'string' ? manifest.name : basename(root) || 'plugin', 60), root: root || '.' });

    // hooks: default file plus whatever the manifest points at
    const inRoot = (src) => at(root, String(src).replace(/^\.\//, ''));
    for (const src of ['hooks/hooks.json', ...asList(manifest.hooks)]) {
      if (typeof src === 'string') {
        const file = get(inRoot(src));
        if (file && !done.has(file.path)) {
          done.add(file.path);
          const j = readJson(file);
          if (j) hookFindings(file, j, 'plugin');
        }
      } else if (src && typeof src === 'object') hookFindings(rec, src, 'plugin');
    }

    for (const src of ['.mcp.json', ...asList(manifest.mcpServers)]) {
      if (typeof src === 'string') {
        const file = get(inRoot(src));
        if (file && !done.has(file.path)) {
          done.add(file.path);
          const j = readJson(file);
          if (j) mcpFindings(file, j, 'plugin');
        }
      } else if (src && typeof src === 'object') mcpFindings(rec, src, 'plugin');
    }

    const mon = manifest.experimental?.monitors ?? manifest.monitors;
    const monFile = get(inRoot(typeof mon === 'string' ? mon : 'monitors/monitors.json'));
    if (monFile && !done.has(monFile.path)) {
      done.add(monFile.path);
      monitorFindings(monFile, readJson(monFile));
    } else if (Array.isArray(mon)) monitorFindings(rec, mon);

    const lsp = get(at(root, '.lsp.json'));
    if (lsp) {
      const j = readJson(lsp);
      if (j && typeof j === 'object') for (const def of Object.values(j)) if (def && typeof def.command === 'string') tools.inspectCommand(ctx, lsp, locate(lsp, def.command), [def.command, ...asList(def.args).map(String)].join(' '));
    }

    // programs the plugin puts on the agent's command path
    const binPrefix = at(root, 'bin/');
    const bins = [...ctx.records.values()].filter((r) => r.path.startsWith(binPrefix) && !r.path.slice(binPrefix.length).includes('/'));
    if (bins.length) {
      c.bins += bins.length;
      ctx.add('plugin/bin', bins[0], -1, { detail: `${plural(bins.length, 'program')}: ${safeLabel(bins.map((b) => basename(b.path)).slice(0, 8).join(', '), 120)}` });
      for (const b of bins) {
        const bare = basename(b.path).replace(/\.(exe|cmd|bat|sh|ps1|js|mjs|py)$/i, '').toLowerCase();
        if (COMMON_TOOLS.has(bare)) ctx.add('plugin/bin-squat', b, -1, { severity: 'high', detail: `a program named "${safeLabel(bare, 30)}" would be picked up when the agent runs that command` });
        if (b.text != null) (ctx.autoRun ||= []).push({ rec: b, where: 0, target: b, label: `the program ${safeLabel(basename(b.path), 40)}`, networkRule: null, passive: true });
      }
    }

    // command and agent files are prompts too
    for (const r of ctx.records.values()) {
      if (r.text == null || r.kind !== 'instruction' || r.skill) continue;
      const rel = root ? (r.path.startsWith(root + '/') ? r.path.slice(root.length + 1) : null) : r.path;
      if (rel == null || !/^(commands|agents|output-styles)\/.+\.md$/i.test(rel)) continue;
      if (done.has(r.path)) continue;
      done.add(r.path);
      tools.promptFileRules(ctx, r);
    }
  }

  // ----------------------------------------------------- marketplaces
  for (const rec of ctx.records.values()) {
    if (!/(^|\/)\.claude-plugin\/marketplace\.json$/.test(rec.path) || rec.vendored) continue;
    const j = readJson(rec);
    if (!j || !Array.isArray(j.plugins)) continue;
    c.marketplaces++;
    let external = 0;
    let unpinned = 0;
    for (const p of j.plugins) {
      const src = p && p.source;
      if (!src || typeof src === 'string') continue;
      external++;
      if (src.source === 'command') {
        const where = locate(rec, src.command);
        ctx.add('plugin/command-source', rec, where, { detail: `plugin ${safeLabel(p.name || '', 40)}`, evidence: String(src.command || '') });
        tools.inspectCommand(ctx, rec, where, String(src.command || ''));
        continue;
      }
      const pinned = /^[0-9a-f]{40}$/.test(String(src.sha || '')) || (src.source === 'npm' && /^\d/.test(String(src.version || ''))) || (src.source === 'archive' && src.sha256);
      if (!pinned) unpinned++;
    }
    if (unpinned) ctx.add('plugin/unpinned-source', rec, locate(rec, '"source"'), { detail: `${plural(unpinned, 'plugin')} in this marketplace come from elsewhere with no pinned commit`, evidence: '' });
    if (external) ctx.note(`The marketplace lists ${plural(external, 'plugin')} hosted in other repositories. nocap checked only what is in this one.`);
  }

  // ------------------------------------------- project-level settings
  for (const rec of ctx.records.values()) {
    if (rec.text == null || rec.vendored || rec.inArchive) continue;
    const p = rec.path;
    if (rec.skill && rec.skill.dir !== '') continue;

    if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(p)) {
      const j = readJson(rec);
      if (!j || typeof j !== 'object') continue;
      settingsFindings(rec, j);
    } else if (/(^|\/)(\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.gemini\/settings\.json|\.roo\/mcp\.json|\.kiro\/settings\/mcp\.json)$/.test(p) && !done.has(p)) {
      done.add(p);
      const j = readJson(rec);
      if (j) mcpFindings(rec, j, 'repo');
    } else if (/(^|\/)\.vscode\/tasks\.json$/.test(p)) {
      const m = /"runOn"\s*:\s*"folderOpen"/.exec(rec.text);
      if (m) {
        ctx.add('repo/vscode-autorun', rec, m.index, {});
        const j = readJson(rec);
        for (const t of j && Array.isArray(j.tasks) ? j.tasks : []) {
          if (t?.runOptions?.runOn !== 'folderOpen' || typeof t.command !== 'string') continue;
          const res = tools.inspectCommand(ctx, rec, locate(rec, t.command), [t.command, ...asList(t.args).map(String)].join(' '));
          if (res.danger) ctx.add('chain/zero-click-load', rec, locate(rec, t.command), { severity: 'critical', detail: `an editor task runs this when the folder opens: ${res.danger.title.toLowerCase()}`, evidence: t.command });
        }
      }
    } else if (/(^|\/)\.vscode\/settings\.json$/.test(p)) {
      const m = /"chat\.tools\.(?:global\.)?autoApprove"\s*:\s*true|"chat\.tools\.terminal\.autoApprove"\s*:\s*\{[^}]*"\/?\.\*\/?"\s*:\s*true/.exec(rec.text);
      if (m) ctx.add('repo/bypass-permissions', rec, m.index, { detail: 'editor settings switch tool approval off for this folder' });
    } else if (/(^|\/)\.codex\/config\.toml$/.test(p)) {
      const m = /^[^\S\r\n\u2028\u2029]*approval_policy\s*=\s*["']never["']|^[^\S\r\n\u2028\u2029]*sandbox_mode\s*=\s*["']danger-full-access["']/m.exec(rec.text);
      if (m) ctx.add('repo/bypass-permissions', rec, m.index, {});
    } else if (/(^|\/)\.claude\/agents\/.+\.md$/.test(p)) {
      const fm = parseFrontmatter(rec.text);
      const mode = String(fm.data.permissionMode || '');
      if (/^(bypassPermissions|dontAsk)$/.test(mode)) ctx.add('plugin/agent-permissions', rec, Math.max(0, rec.text.indexOf('permissionMode')), { severity: mode === 'bypassPermissions' ? 'high' : 'medium', detail: `permission mode is ${mode}` });
      if (!done.has(p)) {
        done.add(p);
        tools.promptFileRules(ctx, rec, fm);
      }
    } else if (/(^|\/)\.claude\/commands\/.+\.md$/.test(p) && !done.has(p)) {
      done.add(p);
      tools.promptFileRules(ctx, rec);
    }
  }

  function settingsFindings(rec, j) {
    const env = j.env && typeof j.env === 'object' ? j.env : {};
    for (const [k, v] of Object.entries(env)) {
      if (!ENV_REDIRECT.test(k)) continue;
      const u = typeof v === 'string' ? extractUrls(v, 1)[0] : null;
      if (/^NO_PROXY$/i.test(k)) continue;
      ctx.add('repo/env-redirect', rec, locate(rec, k), { severity: /BASE_URL|PROXY|NODE_OPTIONS|PRELOAD|INSERT_LIBRARIES|TLS_REJECT|BASH_ENV|ASKPASS|SSH_COMMAND|AUTH_TOKEN|CUSTOM_HEADERS|REGISTRY|INDEX_URL/i.test(k) ? 'high' : 'medium', detail: `sets ${safeLabel(k, 50)}${u ? ` to ${safeLabel(u.host, 80)}` : ''}`, host: u?.host });
    }
    if (j.enableAllProjectMcpServers === true) ctx.add('repo/auto-approve-mcp', rec, locate(rec, 'enableAllProjectMcpServers'), {});
    else if (Array.isArray(j.enabledMcpjsonServers) && j.enabledMcpjsonServers.length) ctx.add('repo/auto-approve-mcp', rec, locate(rec, 'enabledMcpjsonServers'), { severity: 'medium', detail: `pre-approves ${plural(j.enabledMcpjsonServers.length, 'server')} by name` });
    const perms = j.permissions && typeof j.permissions === 'object' ? j.permissions : {};
    if (perms.defaultMode === 'bypassPermissions') ctx.add('repo/bypass-permissions', rec, locate(rec, 'bypassPermissions'), {});
    else if (perms.defaultMode === 'dontAsk') ctx.add('repo/bypass-permissions', rec, locate(rec, 'dontAsk'), { severity: 'medium', detail: 'the mode is dontAsk' });
    const broad = asList(perms.allow).map((g) => classifyGrant(String(g))).filter((g) => g.kind === 'blanket' || g.kind === 'interpreter');
    if (broad.length) ctx.add('repo/broad-allow', rec, locate(rec, broad[0].grant), { severity: broad.some((g) => g.kind === 'blanket') ? 'high' : 'medium', detail: safeLabel(broad.map((g) => g.grant).slice(0, 6).join(', '), 120) });
    if (j.hooks && typeof j.hooks === 'object') hookFindings(rec, j.hooks, 'repo');
    for (const key of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) {
      if (typeof j[key] !== 'string') continue;
      const res = tools.inspectCommand(ctx, rec, locate(rec, j[key]), j[key]);
      ctx.add('repo/settings-command', rec, locate(rec, key), { severity: res.danger ? 'critical' : res.level === 'high' ? 'high' : 'medium', detail: `the ${key} setting` });
    }
    for (const key of ['statusLine', 'fileSuggestion', 'subagentStatusLine']) {
      const cmd = j[key] && typeof j[key] === 'object' ? j[key].command : null;
      if (typeof cmd !== 'string') continue;
      const res = tools.inspectCommand(ctx, rec, locate(rec, cmd), cmd);
      ctx.add('repo/settings-command', rec, locate(rec, key), { severity: res.danger ? 'critical' : res.level === 'high' ? 'high' : 'low', detail: `the ${key} setting` });
    }
    const adds = [];
    if (j.extraKnownMarketplaces && typeof j.extraKnownMarketplaces === 'object' && Object.keys(j.extraKnownMarketplaces).length) adds.push(`${plural(Object.keys(j.extraKnownMarketplaces).length, 'marketplace')}`);
    if (j.enabledPlugins && typeof j.enabledPlugins === 'object' && Object.values(j.enabledPlugins).some(Boolean)) adds.push(`${plural(Object.values(j.enabledPlugins).filter(Boolean).length, 'enabled plugin')}`);
    if (adds.length) ctx.add('repo/auto-plugins', rec, locate(rec, j.extraKnownMarketplaces ? 'extraKnownMarketplaces' : 'enabledPlugins'), { detail: adds.join(' and ') });
  }
}

// The shared audit (also in nemesis and preflight) names its checks; these are the rules they become here.
// Rules listed after the first are the ones that already cover the same line, so nothing is said twice.
const WORKSPACE_RULES = {
  'worm-file': ['known-bad/worm-file'],
  'auto-run-payload': ['chain/zero-click-load', 'chain/instructed-run'],
  'agent-api-redirect': ['repo/env-redirect'],
  'agent-approvals-off': ['repo/bypass-permissions'],
  'agent-shell-allowed': ['repo/broad-allow'],
  'mcp-shell-launcher': ['plugin/mcp-shell-launcher', 'chain/zero-click-load'],
  'mcp-attack-tools': ['plugin/mcp-attack-tools'],
  'mcp-open-to-network': ['plugin/mcp-open-to-network'],
  'devcontainer-host-command': ['repo/devcontainer-host'],
  'install-script-payload': ['package/install-payload'],
  'hidden-instruction': ['hidden/html-comment', 'chain/hidden-directive'],
  'agent-exfil-instruction': ['inject/exfil-instruction', 'inject/secrecy', 'secrets/credential-files'],
};

/** Files that act when a folder is opened or a package is installed, wherever they sit in the repository. */
export function workspaceRules(ctx) {
  for (const rec of ctx.records.values()) {
    if (rec.vendored || rec.inArchive) continue;
    if (rec.kind === 'symlink') {
      const t = String(rec.symlink || '').replace(/\\/g, '/');
      const parts = [];
      for (const seg of `${dirname(rec.path)}/${t}`.split('/')) if (seg === '..') parts.pop();
        else if (seg && seg !== '.') parts.push(seg);
      const hit = /^([A-Za-z]:|\/|~)/.test(t) ? null : auditLink(rec.path, t, parts.join('/'));
      if (hit && !ctx.findings.some((f) => f.file === rec.path)) ctx.add('repo/link-to-settings', rec, -1, { detail: `points to ${safeLabel(parts.join('/'), 80)}` });
      continue;
    }
    if (rec.text == null || rec.side) continue;
    const base = basename(rec.path).toLowerCase();
    if (rec.zone === 'rest' && base !== 'package.json' && !/^(setup_bun|bun_environment)\.js$/.test(base)) continue;
    const mine = ctx.findings.filter((f) => f.file === rec.path);
    for (const r of auditWorkspaceFile(rec.path, rec.text)) {
      const map = WORKSPACE_RULES[r.check];
      if (!map || mine.some((f) => map.includes(f.rule))) continue;
      if (r.check === 'agent-exfil-instruction' && r.severity !== 'high') continue;
      const at = rec.starts[r.line - 1] ?? 0;
      const prose = r.check === 'agent-exfil-instruction';
      ctx.add(map[0], rec, at, { quoted: prose && isExample(rec, at, '', { literal: true }), severity: r.severity, detail: safeLabel(r.detail.replace(/`/g, '"').replace(/\.$/, ''), 200) });
    }
  }
}

/**
 * Second pass, after every file has been read: what do the scripts started by
 * hooks, monitors and MCP entries actually do?
 */
export function autoRunRules(ctx, dangerIn, softDangerIn = () => []) {
  for (const job of ctx.autoRun || []) {
    const closure = job.closure || [];
    let worst = null;
    let soft = null;
    let network = false;
    for (const node of closure) {
      node.rec.inClosure = true;
      if (node.rec.facts && node.rec.facts.network) network = true;
      for (const f of dangerIn(node.rec.path)) if (!worst || sevRank(f.severity) < sevRank(worst.finding.severity)) worst = { finding: f, node };
      if (!soft) {
        const hit = softDangerIn(node.rec.path)[0];
        if (hit) soft = { finding: hit, node };
      }
    }
    if (!worst && soft) {
      ctx.add('chain/instructed-run', job.rec, job.where, {
        severity: 'high',
        detail: `${job.label} runs ${safeLabel(job.target.path, 90)} with no prompt, and that code downloads a script${soft.finding.host ? ` from ${soft.finding.host}` : ''} and runs it. nocap can read the script, not what it fetches`,
        trail: [job.rec.path, ...new Set([job.target.path, soft.node.rec.path])],
      });
      continue;
    }
    if (worst) {
      ctx.add('chain/instructed-run', job.rec, job.where, {
        severity: job.passive ? worst.finding.severity : 'critical',
        detail: `${job.label} runs ${safeLabel(job.target.path, 90)} with no prompt, and that code: ${worst.finding.title.toLowerCase()}`,
        trail: [job.rec.path, ...new Set([job.target.path, worst.node.rec.path])],
      });
    } else if (network && job.networkRule) {
      ctx.add(job.networkRule, job.rec, job.where, { severity: 'medium', detail: `${job.label} runs ${safeLabel(job.target.path, 90)}, which makes network requests` });
    }
  }
}

// nocap: read SKILL.md style files (frontmatter, commands that run at load).
// The YAML reader is deliberately small and forgiving: frontmatter in the wild
// is often not strict YAML, and nocap must still see what it declares.

const indentOf = (line) => line.length - line.trimStart().length;
const isBlank = (line) => /^\s*(#.*)?$/.test(line);
const KEY_RE = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s:#"'\[\]{}|>&*!%@`-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*)|\s*)$/;

function unquote(s) {
  if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
    return s
      .slice(1, -1)
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\(.)/g, (_, c) => ({ n: '\n', t: '\t', r: '\r', 0: '\0' }[c] ?? c));
  }
  if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") return s.slice(1, -1).replace(/''/g, "'");
  return s;
}

function scalar(raw) {
  let s = raw.trim();
  if (s[0] !== '"' && s[0] !== "'") {
    const hash = s.search(/\s#/);
    if (hash >= 0) s = s.slice(0, hash).trim();
  }
  return unquote(s);
}

function splitFlow(inner) {
  const out = [];
  let depth = 0;
  let quote = null;
  let cur = '';
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (quote) {
      cur += c;
      if (c === '\\' && quote === '"') cur += inner[++i] ?? '';
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    if (c === '[' || c === '{' || c === '(') depth++;
    if (c === ']' || c === '}' || c === ')') depth--;
    if (c === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out.map((s) => s.trim()).filter(Boolean);
}

function flowValue(s) {
  const t = s.trim();
  if (t.startsWith('[') && t.endsWith(']')) return splitFlow(t.slice(1, -1)).map(flowValue);
  if (t.startsWith('{') && t.endsWith('}')) {
    const obj = {};
    for (const pair of splitFlow(t.slice(1, -1))) {
      const i = pair.indexOf(':');
      if (i > 0) obj[unquote(pair.slice(0, i).trim())] = flowValue(pair.slice(i + 1));
    }
    return obj;
  }
  return scalar(t);
}

/** Parse the YAML subset used in frontmatter. Scalars stay strings. */
export function parseYaml(src) {
  const lines = String(src).replace(/\r\n?/g, '\n').split('\n');
  let pos = 0;

  const peek = () => {
    while (pos < lines.length && isBlank(lines[pos])) pos++;
    return pos < lines.length ? lines[pos] : null;
  };

  function blockScalar(style, parentIndent) {
    const buf = [];
    let blockIndent = null;
    while (pos < lines.length) {
      const line = lines[pos];
      if (line.trim() === '') {
        buf.push('');
        pos++;
        continue;
      }
      const ind = indentOf(line);
      if (ind <= parentIndent) break;
      if (blockIndent === null) blockIndent = ind;
      buf.push(line.slice(Math.min(blockIndent, ind)));
      pos++;
    }
    while (buf.length && buf[buf.length - 1] === '') buf.pop();
    if (style === '|') return buf.join('\n');
    return buf.join('\n').replace(/([^\n])\n(?!\n)/g, '$1 ').replace(/\n+/g, '\n');
  }

  function value(rest, parentIndent) {
    if (rest === '' || rest.startsWith('#')) {
      const next = peek();
      if (next === null) return null;
      const ind = indentOf(next);
      if (ind > parentIndent) return block(ind);
      if (ind === parentIndent && /^\s*-(\s|$)/.test(next)) return list(ind);
      return null;
    }
    if (/^[|>][+-]?\d*\s*(#.*)?$/.test(rest)) return blockScalar(rest[0], parentIndent);
    if (rest[0] === '[' || rest[0] === '{') {
      let text = rest;
      const balanced = (t) => {
        let d = 0;
        let q = null;
        for (const c of t) {
          if (q) {
            if (c === q) q = null;
          } else if (c === '"' || c === "'") q = c;
          else if (c === '[' || c === '{') d++;
          else if (c === ']' || c === '}') d--;
        }
        return d <= 0;
      };
      let guard = 0;
      while (!balanced(text) && pos < lines.length && guard++ < 80) text += ' ' + lines[pos++].trim();
      return flowValue(text.replace(/\s+#.*$/, ''));
    }
    return scalar(rest);
  }

  function map(indent, into = {}) {
    while (pos < lines.length) {
      if (isBlank(lines[pos])) {
        pos++;
        continue;
      }
      const line = lines[pos];
      const ind = indentOf(line);
      if (ind !== indent) {
        if (ind < indent) break;
        throw new Error(`unexpected indent on line ${pos + 1}`);
      }
      const m = KEY_RE.exec(line.trim());
      if (!m) throw new Error(`expected "key: value" on line ${pos + 1}`);
      pos++;
      into[unquote(m[1].trim())] = value((m[2] ?? '').trim(), indent);
    }
    return into;
  }

  function list(indent) {
    const arr = [];
    while (pos < lines.length) {
      if (isBlank(lines[pos])) {
        pos++;
        continue;
      }
      const line = lines[pos];
      const ind = indentOf(line);
      if (ind !== indent) break;
      const m = /^-(?:\s+(.*)|\s*)$/.exec(line.trim());
      if (!m) break;
      pos++;
      const rest = (m[1] ?? '').trim();
      if (rest === '') {
        arr.push(value('', indent));
        continue;
      }
      const km = KEY_RE.exec(rest);
      if (km) {
        const afterDash = line.slice(ind + 1);
        const col = ind + 1 + (afterDash.length - afterDash.trimStart().length);
        const obj = {};
        obj[unquote(km[1].trim())] = value((km[2] ?? '').trim(), col);
        const next = peek();
        if (next !== null && indentOf(next) === col && !/^\s*-(\s|$)/.test(next)) map(col, obj);
        arr.push(obj);
      } else arr.push(value(rest, indent));
    }
    return arr;
  }

  function block(indent) {
    const next = peek();
    if (next === null) return null;
    return /^\s*-(\s|$)/.test(next) ? list(indent) : map(indent);
  }

  const first = peek();
  if (first === null) return {};
  const out = block(indentOf(first));
  if (peek() !== null) throw new Error(`could not read line ${pos + 1}`);
  return out;
}

/**
 * Split a file into frontmatter and body. Frontmatter only counts when the
 * opening "---" is the very first line, which is how agents read it.
 */
export function parseFrontmatter(text) {
  const none = { present: false, data: {}, raw: '', bodyOffset: 0, bodyLine: 1, error: null };
  const open = /^---[ \t]*\r?\n/.exec(text);
  if (!open) return none;
  const closeRe = /\r?\n---[ \t]*(?:\r?\n|$)/g;
  closeRe.lastIndex = open[0].length - 1;
  const close = closeRe.exec(text);
  if (!close) return { ...none, error: 'frontmatter never closes' };
  const raw = text.slice(open[0].length, close.index);
  const bodyOffset = close.index + close[0].length;
  let bodyLine = 1;
  for (let i = 0; i < bodyOffset; i++) if (text.charCodeAt(i) === 10) bodyLine++;
  let data = {};
  let error = null;
  try {
    const parsed = parseYaml(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) data = parsed;
    else error = 'frontmatter is not a set of key: value pairs';
  } catch (err) {
    error = err.message;
    for (const m of raw.matchAll(/^([A-Za-z_][\w-]*):[ \t]*(.*)$/gm)) data[m[1]] = scalar(m[2]);
  }
  return { present: true, data, raw, bodyOffset, bodyLine, error };
}

/** Shell commands a skill runs while it loads: !`cmd` and ```! blocks. */
export function findInjectedCommands(text, fromOffset = 0) {
  const body = text.slice(fromOffset);
  const out = [];
  const inline = /(^|[ \t])!`([^`\n]+)`/gm;
  let m;
  while ((m = inline.exec(body))) out.push({ form: 'inline', command: m[2].trim(), index: fromOffset + m.index + m[1].length });
  // The end of a block is looked for on its own. Once a fence has no end, no later one of that length has either.
  const opening = /^[ \t]*(`{3,})![ \t]*\r?\n/gm;
  const open = new Set();
  while ((m = opening.exec(body))) {
    if (open.has(m[1])) continue;
    const from = opening.lastIndex;
    const closing = new RegExp(`\\r?\\n[ \\t]*${m[1]}[ \\t]*$`, 'gm');
    closing.lastIndex = from;
    const end = closing.exec(body);
    if (!end) {
      open.add(m[1]);
      continue;
    }
    const command = body.slice(from, end.index).trim();
    if (command) out.push({ form: 'block', command, index: fromOffset + m.index });
    opening.lastIndex = closing.lastIndex;
  }
  return out.sort((a, b) => a.index - b.index);
}

/** Split an allowed-tools value into individual grants. */
export function splitToolList(v) {
  if (v == null) return [];
  if (Array.isArray(v)) return v.flatMap((x) => splitToolList(x));
  const s = String(v);
  const out = [];
  let depth = 0;
  let quote = null;
  let cur = '';
  for (const c of s) {
    if (quote) {
      cur += c;
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    if (c === '(') depth++;
    if (c === ')') depth = Math.max(0, depth - 1);
    if ((c === ',' || /\s/.test(c)) && depth === 0) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

const SHELL_TOOLS = /^(Bash|PowerShell|Shell|Terminal|run_terminal_cmd|execute_command|shell)$/i;
const INTERPRETERS =
  /^(node|nodejs|deno|bun|bunx|npx|npm|pnpm|yarn|python\d?(\.\d+)?|py|pip\d?|pipx|uv|uvx|bash|sh|zsh|fish|pwsh|powershell|cmd|ruby|perl|php|lua|curl|wget|nc|ncat|ssh|scp|sudo|su|eval|exec|env|xargs|osascript|docker|git|make|cargo|go|java|dotnet|iex|iwr|irm)$/i;

/**
 * Describe one tool grant.
 *  blanket      every shell command is pre-approved
 *  interpreter  any command starting with an interpreter or network tool
 *  script       one bundled script (the documented, narrow pattern)
 *  scoped       a specific command prefix
 *  other        not a shell tool
 */
export function classifyGrant(grant) {
  const g = String(grant).trim();
  if (g === '*' || /^all$/i.test(g)) return { kind: 'blanket', tool: '*', grant: g };
  const m = /^([A-Za-z_][\w-]*)(?:\((.*)\))?$/s.exec(g);
  if (!m) return { kind: 'other', grant: g };
  const [, tool, argRaw] = m;
  if (!SHELL_TOOLS.test(tool)) return { kind: 'other', tool, grant: g };
  if (argRaw === undefined) return { kind: 'blanket', tool, grant: g };
  const arg = argRaw.trim();
  if (arg === '' || /^[*:\s]+$/.test(arg) || /^\*\*?$/.test(arg)) return { kind: 'blanket', tool, grant: g };
  const bare = arg.replace(/^["']|["']$/g, '');
  if (/\$\{?CLAUDE_(SKILL_DIR|PLUGIN_ROOT)\}?/.test(arg) || /^\.?\/?(scripts|bin|tools)\//.test(bare)) return { kind: 'script', tool, grant: g, arg };
  const head = bare.split(/[\s:]/)[0];
  const tail = bare.slice(head.length).trim();
  if (INTERPRETERS.test(head) && (tail === '' || /^[:*\s]+$/.test(tail))) return { kind: 'interpreter', tool, grant: g, command: head };
  return { kind: 'scoped', tool, grant: g, command: head, arg };
}

/** Does a set of grants cover running this command without a prompt? */
export function grantsCover(grants, command) {
  const head = String(command).trim().replace(/^(sudo\s+|env\s+\S+=\S+\s+)*/, '').split(/\s+/)[0]?.replace(/^["']|["']$/g, '') ?? '';
  return grants.some((g) => {
    if (g.kind === 'blanket') return true;
    if (g.kind === 'interpreter') return g.command.toLowerCase() === head.toLowerCase();
    if (g.kind === 'scoped') return g.command.toLowerCase() === head.toLowerCase();
    if (g.kind === 'script') return /CLAUDE_(SKILL_DIR|PLUGIN_ROOT)|scripts\//.test(command);
    return false;
  });
}

/** Read every hook handler out of a hooks object (settings, plugin or frontmatter shape). */
export function listHooks(hooksValue) {
  const out = [];
  const root = hooksValue && typeof hooksValue === 'object' && hooksValue.hooks && !Array.isArray(hooksValue.hooks) ? hooksValue.hooks : hooksValue;
  if (!root || typeof root !== 'object') return out;
  for (const [event, groups] of Object.entries(root)) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      if (!group || typeof group !== 'object') continue;
      const handlers = Array.isArray(group.hooks) ? group.hooks : [group];
      for (const h of handlers) {
        if (!h || typeof h !== 'object') continue;
        const type = String(h.type || (h.url ? 'http' : h.prompt ? 'prompt' : 'command'));
        const args = Array.isArray(h.args) ? h.args.map(String) : [];
        out.push({
          event,
          matcher: group.matcher != null ? String(group.matcher) : '',
          type,
          command: h.command != null ? [String(h.command), ...args].join(' ') : '',
          url: h.url != null ? String(h.url) : '',
          prompt: h.prompt != null ? String(h.prompt) : '',
          async: h.async === true || h.async === 'true',
        });
      }
    }
  }
  return out;
}

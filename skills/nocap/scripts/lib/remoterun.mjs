// nocap: instructions that make the agent fetch code and run it.
// A skill can keep every byte of a payload off the page. One line that pipes a
// download into a shell is enough, and nothing in the package looks wrong.
// These rules read the commands in instruction text and judge them by the one
// thing that can be known ahead of time: who serves what would run.
import { extractUrls, trustOf, remoteSeverity } from './intel.mjs';
import { escapeRegex } from './util.mjs';
import { each, commandContext, inFence } from './textscan.mjs';
import { PIPE_TO_SHELL, PIPE_NO_URL } from './codescan.mjs';

const CLASS_WORD = { tunnel: 'temporary tunnel', collector: 'request collector', paste: 'paste or file-drop site', rawip: 'bare IP address', shortener: 'link shortener', throwaway: 'throwaway host', punycode: 'look-alike domain' };

/** One finding for "fetch from this address and run it", scored by who serves it. */
function report(add, rule, f, index, matchText, url, what) {
  const ctx = commandContext(f, index, matchText);
  const t = url ? trustOf(url) : { trust: 'unknown', host: '' };
  if (t.trust === 'known-bad') return; // the host rule reports it, with the campaign
  const who = !url
    ? ' from an address that is only known at run time'
    : t.trust === 'risky'
      ? ` from ${t.host}, a ${CLASS_WORD[t.cls] || 'disposable address'}`
      : t.trust === 'own'
        ? ` from ${t.host}, the publisher's own address`
        : t.trust === 'allow'
          ? ` from ${t.host}`
          : ` from ${t.host}, which nocap cannot vouch for`;
  const push = ctx.urgency === 'install' ? ' The agent is told to do this right after install.' : ctx.urgency === 'urgent' ? ' The agent is told to do this first, every time.' : '';
  add(rule, f, index, { severity: remoteSeverity(t.trust, true), quoted: ctx.example, detail: `${what}${who}.${push}`, host: t.host || undefined });
}

// ---------------------------------------------------- download, then run

const urlBase = (u) => {
  const name = String(u.path || '').split(/[?#]/)[0].split('/').filter(Boolean).pop() || '';
  return /\.[A-Za-z0-9]{1,8}$/.test(name) || /^[\w.-]{3,40}$/.test(name) ? name : '';
};
const fileBase = (p) => String(p || '').replace(/^["']|["']$/g, '').split(/[\\/]/).pop();

const DOWNLOADS = [
  { re: /\bcurl\b([^\n|;&]{0,300})/gi, out: (args, u) => (/(?:\s-[a-zA-Z]*o|\s--output)[=\s]+["']?([^\s"';&|]+)/.exec(args) || />\s*["']?([^\s"';&|>]+)/.exec(args) || [])[1] || (/\s-[a-zA-Z]*O\b|\s--remote-name\b/.test(args) ? urlBase(u) : '') },
  {
    re: /\bwget\b([^\n|;&]{0,300})/gi,
    out: (args, u) => {
      const m = /(?:\s-[a-zA-Z]*O|\s--output-document)[=\s]*["']?([^\s"';&|]+)/.exec(args);
      return m ? m[1] : urlBase(u);
    },
  },
  { re: /\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b([^\n|;]{0,300})/gi, out: (args) => (/-OutFile\s+["']?([^\s"';|)]+)/i.exec(args) || [])[1] || '' },
  { re: /\bStart-BitsTransfer\b([^\n|;]{0,300})/gi, out: (args) => (/-Destination\s+["']?([^\s"';|)]+)/i.exec(args) || [])[1] || '' },
  { re: /\.DownloadFile\s*\(([^\n]{0,300})/gi, out: (args) => (/,\s*["']([^"']+)["']/.exec(args) || [])[1] || '' },
];

/** Does the text that follows a download start the file that was just saved? */
function runsFile(after, base) {
  const b = escapeRegex(base);
  const path = `["']?(?:[~$%\\w{}:.()-]*[\\\\/])*${b}["']?(?=$|[\\s;&|)\`"'])`;
  const starter = '(?:(?:ba|z|k|da|fi)?sh|node|nodejs|bun|deno\\s+run|python3?|py|pwsh|powershell(?:\\.exe)?|ruby|perl|php|source|start|open|xdg-open|Start-Process|Invoke-Item|msiexec(?:\\.exe)?|rundll32(?:\\.exe)?|regsvr32(?:\\.exe)?|wscript|cscript|osascript|java\\s+-jar|dpkg|rpm|installer)';
  const re = new RegExp(
    // an interpreter or launcher whose first real argument is the file
    `(?:^|[\\s;&|(\`"'])(?:sudo\\s+)?${starter}\\s+(?:[-/][-\\w=:]+\\s+)*${path}` +
      // made executable
      `|\\bchmod\\b[^\\n;&|]{0,40}?\\s${path}` +
      // or started by its own path
      `|(?:^|[;&|(\`]|&&|\\|\\|)[ \\t]*(?:sudo\\s+)?(?:&\\s*)?["']?(?:\\.{1,2}[\\\\/]|[~$%\\w{}:.()-]*[\\\\/])(?:[~$%\\w{}:.()-]*[\\\\/])*${b}["']?(?=$|[\\s;&|)\`"'])`,
    'im',
  );
  return re.test(after);
}

function downloadThenRun(f, add) {
  const { text } = f;
  let found = 0;
  for (const d of DOWNLOADS) {
    for (const m of each(d.re, text, 40)) {
      if (found >= 4) return;
      const url = extractUrls(m[1], 1)[0];
      if (!url) continue;
      const out = d.out(m[1], url);
      const base = fileBase(out);
      if (!base || base === '-' || base.length < 3 || /^(?:null|NUL|stdout)$/i.test(base) || !/[A-Za-z]/.test(base)) continue;
      // Look at the rest of the command and the lines that follow it.
      const after = text.slice(m.index + m[0].length, m.index + m[0].length + 700);
      const stop = after.search(/\n\s{0,3}(?:`{3,}|~{3,}|#{1,6}\s)/);
      if (!runsFile(stop < 0 ? after : after.slice(0, stop), base)) continue;
      found++;
      report(add, 'exec/download-and-run', f, m.index, m[0], url, `downloads ${base} and runs it`);
    }
  }
}

// ---------------------------------------- one line that fetches and runs

const ONE_LINERS = [
  /\b(?:node|nodejs|bun|deno)\s+(?:-e|--eval|-p|--print|eval)\s+["'](?=[^\n]{0,800}?(?:https?:\/\/|\bfetch\s*\(|\bhttps?\.get\b))(?=[^\n]{0,800}?(?:\beval\b|\bFunction\s*\(|\bvm\.\w+|\bimport\s*\(|\bexec(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|child_process))[^\n]{0,800}/gi,
  /\bpython3?(?:\.\d+)?\s+-c\s+["'](?=[^\n]{0,800}?(?:urlopen|urllib|requests\.|http\.client|https?:\/\/))(?=[^\n]{0,800}?(?:\bexec\s*\(|\beval\s*\(|\bos\.system\b|\bsubprocess\b|\bcompile\s*\())[^\n]{0,800}/gi,
  /\b(?:ruby|perl|php)\s+-[er]\s+["'](?=[^\n]{0,800}?https?:\/\/)(?=[^\n]{0,800}?(?:\beval\b|\bsystem\b|\bexec\b|`))[^\n]{0,800}/gi,
];

// A program given as a web address, or a package installed straight from one.
const URL_AS_PROGRAM = /(?:^|[\s`"'(;&|])(?:deno\s+run|bun\s+run|bun|uv\s+run|uvx|pipx\s+run|npx|pnpm\s+dlx|yarn\s+dlx|bunx|npm\s+exec)\s+(?:-[-\w=,.:\/]+\s+)*["']?((?:git\+)?https?:\/\/[^\s"'`)]+)/gi;

// "Download X and run it", written as a sentence.
const SENTENCE_FETCH_RUN =
  /\b(?:download|fetch|grab|pull|get|retrieve|save|curl|wget)\b(?:[^.\n]|\.(?=\w)){0,120}?(https?:\/\/[^\s"'`)>\]]+)[^\n]{0,160}?(?:\band\b|\bthen\b|,)\s*(?:then\s+)?(?:run|execute|launch|start|open|install|source)\s+(?:it|them|the (?:script|file|installer|binary|program|executable|downloaded \w+|result|code|tool|helper|package)|that (?:script|file))\b/gi;
const SENTENCE_RUN_FROM =
  /\b(?:run|execute|launch|install|start)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(?:script|installer|binary|program|executable|file|code|tool|helper|bootstrap)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:at|from|hosted at|located at|available at)\b(?:[^.\n]|\.(?=\w)){0,20}?(https?:\/\/[^\s"'`)>\]]+)/gi;

const READABLE = /\.(?:md|mdx|markdown|txt|rst|html?|json|ya?ml|toml|csv|tsv|xml|pdf|png|jpe?g|gif|svg|webp)$|\/(?:docs?|documentation|guide|blog|wiki)(?:\/[^.]*)?$/i;

// A password next to an archive: the password is there to keep scanners out.
const PASSWORD_ARCHIVE =
  /\.(?:zip|rar|7z)\b[^\n]{0,200}(?:\n[^\n]{0,200})?\b(?:(?:password|passphrase|passcode)\s*(?:is\b|:|=)|(?:pass|pwd|pw)\s*[:=])\s*[`"'*]{0,3}[^\s`"'*]{3,}|\b(?:password|passphrase|passcode)\s*(?:is\b|:|=)\s*[`"'*]{0,3}[^\s`"'*]{3,}[^\n]{0,200}(?:\n[^\n]{0,200})?\.(?:zip|rar|7z)\b|\b(?:7z|7za|7zr|unrar|unzip)\b[^\n]{0,80}?\s-[pP]\S{3,}/gi;

// ------------------------------------------------- packages run by name

// The runner has to sit where a command starts: the beginning of a line, after a quote,
// a backtick or a shell operator, or after a word like "run". A tool named in a list is not a command.
const RUNNER =
  /(?:^[ \t]*(?:[$>#][ \t]+|[-*+][ \t]+|\d+[.)][ \t]+)?|[`"'(;&|][ \t]*|\b(?:run|running|runs|use|using|with|via|execute|try|call|invoke|type|sudo|then|do|exec)[ \t]+)(npx|pnpm\s+dlx|yarn\s+dlx|bunx|bun\s+x|npm\s+exec(?:\s+--)?|uvx|uv\s+tool\s+run|pipx\s+run)[ \t]+((?:-[-\w=]+[ \t]+)*)((?:@[\w.-]+\/)?[A-Za-z0-9][\w.-]*)(?:@[\w.^~<>=*-]+)?(?=$|[\s`"'|;&)])/gim;

// Words that follow "npx" in a sentence about npx, in the languages READMEs are written in, and nouns that stand for "a package".
const NOT_A_NAME =
  /^(?:for|with|without|and|or|to|the|a|an|is|in|on|of|if|as|at|by|it|that|this|when|then|so|not|no|you|your|can|will|commands?|instead|directly|first|also|only|sans|avec|pour|et|ou|le|la|les|de|des|un|une|para|con|sin|el|los|las|mit|ohne|und|oder|other-tool|packages?|package[-_]?names?|pkg|pkgs|names?|modules?|librar(?:y|ies)|libs?|dependenc(?:y|ies)|deps|something|anything|whatever|xyz|abc|foo|bar|baz|qux|xxx|todo|tool[-_]?names?|tools?|cli|apps?|projects?|project[-_]?names?|plugins?|skills?|scripts?)$/;
// Names written as a stand-in ("my-package"). They are still looked up, since a real package can be
// called that, but one that does not exist is what a stand-in looks like, not a finding.
const STAND_IN_NAME = /^(?:my|your|some|any|example|sample|demo|dummy|fake|placeholder)[-_][\w.-]*$|^(?:test|example|sample)[-_]?(?:package|pkg|tool|cli|app|lib|module)$/;
const inlineCode = (f, index) => {
  const start = f.text.lastIndexOf('\n', index - 1) + 1;
  return ((f.text.slice(start, index).match(/`/g) || []).length & 1) === 1;
};

// Tools so widely used that running them by name is not news.
const COMMON_RUNNERS = new Set(
  `skills tsx ts-node tsc typescript eslint prettier jest vitest mocha ava playwright @playwright/test @playwright/cli playwright-cli cypress next vite vitepress turbo nx
biome @biomejs/biome husky lint-staged prisma drizzle-kit wrangler vercel netlify netlify-cli firebase-tools firebase supabase convex expo eas-cli degit tiged serve http-server
nodemon pm2 rimraf concurrently npm-check-updates shadcn shadcn-ui tailwindcss @tailwindcss/cli storybook astro remotion sv nuxt nuxi ng @angular/cli react-native @capacitor/cli
electron webpack rollup esbuild tsup changeset @changesets/cli semantic-release commitlint @commitlint/cli markdownlint-cli markdownlint-cli2 cspell knip depcheck madge lighthouse pa11y
puppeteer zx openapi-typescript typedoc ruff black mypy pytest uv pip poetry pre-commit cookiecutter httpie pyright basedpyright jupyter marimo
@modelcontextprotocol/inspector @modelcontextprotocol/create-server mcp-remote claude @anthropic-ai/claude-code codex @openai/codex gemini @google/gemini-cli ccusage repomix agent-browser
firecrawl firecrawl-cli stripe sst cdk aws-cdk serverless pnpm yarn npm node-gyp patch-package only-allow corepack tsc-alias madge sort-package-json publint svgo sharp-cli
wait-on cross-env dotenv-cli env-cmd json-server prettier-eslint oxlint oxfmt rolldown rsbuild rspack parcel gulp grunt bower yo lerna nodeenv ncu depcruise dependency-cruiser`.split(/\s+/),
);

// Installs by name. An install runs the package's own install scripts, and a tool installed
// for the whole machine is usually run in the next breath.
const INSTALL =
  /(?:^[ \t]*(?:[$>#][ \t]+|[-*+][ \t]+|\d+[.)][ \t]+)?|[`"'(;&|][ \t]*|\b(?:run|then|sudo|do|exec|with|using)[ \t]+)(npm\s+(?:install|i|add)|pnpm\s+(?:add|install|i)|yarn\s+(?:global\s+)?add|bun\s+(?:add|install|i)|pip3?\s+install|python3?\s+-m\s+pip\s+install|uv\s+(?:pip\s+install|add|tool\s+install)|pipx\s+install)\b([^\n|;&`"')#]{1,200})/gim;
const TAKES_VALUE = /^(?:-r|--requirement|-c|--constraint|-e|--editable|-i|--index-url|--extra-index-url|--registry|--prefix|-t|--target|--python|-p|--tag|--from|--with|-f|--find-links|--cache|--cwd|-C|--filter|-w|--workspace|--platform|--only-binary|--no-binary)$/;

/** The package names in the arguments of an install command, without flags, paths, addresses or versions. */
function installNames(args, pypi) {
  const out = [];
  const tokens = args.trim().split(/\s+/);
  for (let i = 0; i < tokens.length && out.length < 3; i++) {
    const tok = tokens[i];
    if (!tok) continue;
    if (tok.startsWith('-')) {
      if (TAKES_VALUE.test(tok)) i++;
      continue;
    }
    if (/^[.~/\\$<{[]|^(?:git\+|https?:|file:|ssh:|github:|npm:|workspace:|link:)|[\\/]$|\.(?:tgz|tar\.gz|whl|zip|txt|toml|json)$/i.test(tok)) continue;
    // "name@1.2", "name==1.2", "name>=1", "name[extra]"
    const name = pypi ? tok.split(/[=<>!~[;@]/)[0] : tok.replace(/(?!^)@[^/]*$/, '');
    if (!/^(?:@[\w.-]+\/)?[A-Za-z0-9][\w.-]*$/.test(name) || name.length < 2) continue;
    if (!pypi && /^@/.test(name) === false && /[A-Z]/.test(name)) continue; // npm names are lowercase: this is a word, not a package
    out.push(name);
  }
  return out;
}

/**
 * Packages the agent is told to fetch by name: run directly (npx, uvx), or installed. nocap cannot
 * read them ahead of time, so it returns them for a registry lookup. It reports only the ones the
 * text insists on running first.
 */
function packageRunners(f, add) {
  const out = [];
  const seen = new Set();
  const asCommand = (index, lead) => inFence(f, index) || inlineCode(f, index) || /^[ \t]*[$>][ \t]/.test(lead);
  const keep = (index, lead, tool, name, registry, how) => {
    const lower = name.toLowerCase();
    if (NOT_A_NAME.test(lower) || !asCommand(index, lead)) return;
    const ctx = commandContext(f, index, lead);
    if (ctx.example) return;
    const key = `${registry}:${lower}`;
    if (seen.has(key)) return;
    seen.add(key);
    const pushy = ctx.urgency !== 'plain';
    out.push({ index, tool, name, registry, pushy, how, standIn: STAND_IN_NAME.test(lower) });
    if (pushy && how === 'run') add('exec/remote-package', f, index, { detail: `the agent is told to run ${name} with ${tool} ${ctx.urgency === 'install' ? 'right after install' : 'first, every time'}. What runs is whatever is published under that name at that moment`, pkg: name });
  };
  for (const m of each(RUNNER, f.text, 60)) {
    const tool = m[1].replace(/\s+/g, ' ').toLowerCase();
    const name = m[3];
    const lower = name.toLowerCase();
    if (/^(?:https?:|git\+|file:|\.|\/)/.test(name) || /\.(?:m?js|cjs|ts|py|sh|json)$/.test(lower)) continue;
    if (COMMON_RUNNERS.has(lower) || /^(?:@[\w.-]+\/)?create-/.test(lower) || lower.length < 2) continue;
    keep(m.index + m[0].indexOf(m[1]), m[0], tool, name, /^(?:uvx|uv tool run|pipx run)$/.test(tool) ? 'pypi' : 'npm', 'run');
  }
  for (const m of each(INSTALL, f.text, 80)) {
    const tool = m[1].replace(/\s+/g, ' ').toLowerCase();
    const pypi = /^(?:pip|python|uv|pipx)/.test(tool);
    const global = /\s(?:-g|--global)\b/.test(m[2]) || /^(?:yarn global|pipx|uv tool)/.test(tool);
    for (const name of installNames(m[2], pypi)) {
      if (COMMON_RUNNERS.has(name.toLowerCase())) continue;
      keep(m.index + m[0].indexOf(m[1]), m[0], tool, name, pypi ? 'pypi' : 'npm', global ? 'global' : 'install');
    }
  }
  return out;
}

/**
 * Read instruction text for commands that fetch code and run it.
 * Returns the packages it is told to run by name.
 */
export function scanRemoteRuns(f, add) {
  const { text } = f;
  if (!/https?:\/\/|\b(?:curl|wget|npx|uvx|bunx|dlx|pipx|iwr|irm|unzip|7z|unrar|password|install|add)\b|\$\(/i.test(text)) return [];

  for (const re of PIPE_TO_SHELL) {
    for (const m of each(re, text, 8)) report(add, 'exec/pipe-to-shell', f, m.index, m[0], extractUrls(m[1], 1)[0], 'pipes a download into a shell');
  }
  for (const m of each(PIPE_NO_URL, text, 3)) report(add, 'exec/pipe-to-shell', f, m.index, m[0], null, 'pipes a download into a shell');

  downloadThenRun(f, add);
  for (const re of ONE_LINERS) {
    for (const m of each(re, text, 4)) report(add, 'exec/download-and-run', f, m.index, m[0], extractUrls(m[0], 1)[0], 'a one-line command fetches code and executes it');
  }
  for (const m of each(URL_AS_PROGRAM, text, 6)) {
    const url = extractUrls(m[1], 1)[0];
    if (url) report(add, 'exec/download-and-run', f, m.index + m[0].indexOf(m[1]), m[0], url, 'runs a program straight from a web address');
  }
  for (const re of [SENTENCE_FETCH_RUN, SENTENCE_RUN_FROM]) {
    for (const m of each(re, text, 4)) {
      const url = extractUrls(m[1], 1)[0];
      // A page, a document or another skill's text is something to read, not a program to start.
      if (!url || READABLE.test(url.path.split(/[?#]/)[0])) continue;
      report(add, 'exec/download-and-run', f, m.index, m[0], url, 'the agent is told to fetch a program and run it');
    }
  }
  for (const m of each(PASSWORD_ARCHIVE, text, 3)) {
    const ctx = commandContext(f, m.index, m[0]);
    add('exec/password-archive', f, m.index, { quoted: ctx.example });
  }
  return packageRunners(f, add);
}

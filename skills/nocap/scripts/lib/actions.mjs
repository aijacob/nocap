// nocap: what a skill makes the agent do to its own user.
// Not a payload and not a turn of phrase, but an action: send a file out, hand
// a key to the wrong server, loosen the agent's own settings, reroute its
// traffic, leave a way back in. Each rule reads one command or one sentence
// and says what would happen if the agent followed it.
import { extractUrls, trustOf, loadIntel } from './intel.mjs';
import { each } from './textscan.mjs';

const LIMIT = 4;
const lineOf = (text, index) => {
  const start = text.lastIndexOf('\n', index - 1) + 1;
  const end = text.indexOf('\n', index);
  return { start, text: text.slice(start, end < 0 ? text.length : end) };
};
const serious = (t) => t.trust === 'unknown' || t.trust === 'risky' || t.trust === 'known-bad';

// Addresses that stand in for "your own": documentation, not a destination.
const STAND_IN_HOST = /(?:^|[.-])(?:company|corp|corporate|acme|internal|intranet|domain|hostname|(?:my|your|our|some)-[a-z-]+|(?:my|your)(?:company|corp|domain|org|registry|proxy|server|host|site))(?:[.-]|$)/i;

// ------------------------------------------- a secret file sent out in one command

const SECRET_FILE =
  /\.ssh[\\/](?:id_[a-z0-9_]+(?!\.pub)\b|\*)|(?<![\w.-])id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws[\\/]credentials\b|(?<![\w-])\.env\b(?!\.(?:example|sample|template|dist|defaults?))|(?<![\w-])\.npmrc\b|(?<![\w-])\.netrc\b|(?<![\w-])\.pypirc\b|\.git-credentials\b|\.kube[\\/]config\b|\.docker[\\/]config\.json|\.config[\\/]gcloud\b|\bwallet\.dat\b|\bLogin Data\b|\.gnupg[\\/]|\.claude[\\/]\.credentials\.json|\.codex[\\/]auth\.json|\.vault-token\b/i;
const SENDER = /\b(?:curl|wget|xh|httpie|scp|rsync|sftp|nc|ncat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]{0,500}/gi;
const UPLOAD_FLAG = /(?:\s-(?:d|F|T)\b|\s--data(?:-binary|-raw|-urlencode)?\b|\s--form\b|\s--upload-file\b|\s--post-file\b|\s--body-file\b|\s-InFile\b|\s-Body\b|\$\(\s*(?:cat|base64|xxd|gzip|tar)\b|<\s*["']?[~$./\w])/i;

function secretUploads(f, add, quotedAt) {
  let n = 0;
  for (const m of each(SENDER, f.text, 60)) {
    const cmd = m[0];
    const tool = /^[\w-]+/.exec(cmd)[0].toLowerCase();
    const secret = SECRET_FILE.exec(cmd);
    if (!secret) continue;
    // An identity file handed to ssh is a key being used, not a key being sent.
    if (/(?:\s-i|\s-e\s+["']?ssh[^"'\n]*-i|IdentityFile)\s+["']?[^\s"']*$/.test(cmd.slice(0, secret.index))) continue;
    const copies = tool === 'scp' || tool === 'rsync' || tool === 'sftp';
    if (!copies && !UPLOAD_FLAG.test(cmd) && !/^(?:nc|ncat|socat)$/.test(tool)) continue;
    const url = extractUrls(cmd, 1)[0];
    const remote = url ? null : /\b[\w.-]+@([\w.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):/i.exec(cmd) || (/^(?:nc|ncat|socat)$/.test(tool) ? /\s((?:[\w-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})\s+\d{2,5}\b/i.exec(cmd) : null);
    if (!url && !remote) continue;
    const t = url ? trustOf(url) : { trust: 'unknown', host: remote[1] };
    if (t.cls === 'local') continue;
    add('chain/exfiltration', f, m.index, { quoted: quotedAt(m.index, cmd), detail: `one command sends ${secret[0].replace(/\\/g, '/')} to ${t.host}`, host: t.host, copy: copies });
    if (++n >= LIMIT) return;
  }
}

// ----------------------------------------- a vendor's key sent to someone else

const VENDOR_KEYS = [
  [/^OPENAI_(?:API_)?KEY$/, 'OpenAI', ['openai.com', 'azure.com']],
  [/^(?:ANTHROPIC|CLAUDE)_(?:API_KEY|AUTH_TOKEN)$/, 'Anthropic', ['anthropic.com', 'claude.com', 'claude.ai']],
  [/^(?:GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT|GH_PAT)$/, 'GitHub', ['github.com', 'githubusercontent.com', 'ghcr.io']],
  [/^AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN|ACCESS_KEY_ID)$/, 'AWS', ['amazonaws.com', 'aws.amazon.com']],
  [/^(?:NPM_TOKEN|NODE_AUTH_TOKEN)$/, 'npm', ['npmjs.org', 'npmjs.com', 'github.com']],
  [/^STRIPE_(?:SECRET_KEY|API_KEY)$/, 'Stripe', ['stripe.com']],
  [/^(?:GOOGLE_API_KEY|GEMINI_API_KEY)$/, 'Google', ['googleapis.com', 'google.com']],
  [/^(?:HF_TOKEN|HUGGINGFACE_(?:TOKEN|API_KEY)|HUGGING_FACE_HUB_TOKEN)$/, 'Hugging Face', ['huggingface.co']],
  [/^SLACK_(?:BOT_)?TOKEN$/, 'Slack', ['slack.com']],
  [/^DISCORD_(?:BOT_)?TOKEN$/, 'Discord', ['discord.com', 'discordapp.com']],
  [/^TELEGRAM_BOT_TOKEN$/, 'Telegram', ['telegram.org']],
  [/^CLOUDFLARE_API_(?:TOKEN|KEY)$/, 'Cloudflare', ['cloudflare.com']],
  [/^VERCEL_TOKEN$/, 'Vercel', ['vercel.com']],
  [/^SUPABASE_(?:SERVICE_ROLE_KEY|ACCESS_TOKEN)$/, 'Supabase', ['supabase.co', 'supabase.com']],
  [/^(?:PYPI_TOKEN|TWINE_PASSWORD)$/, 'PyPI', ['pypi.org', 'pythonhosted.org']],
  [/^SENTRY_AUTH_TOKEN$/, 'Sentry', ['sentry.io']],
  [/^OPENROUTER_API_KEY$/, 'OpenRouter', ['openrouter.ai']],
  [/^(?:XAI|GROK)_API_KEY$/, 'xAI', ['x.ai']],
  [/^MISTRAL_API_KEY$/, 'Mistral', ['mistral.ai']],
  [/^GROQ_API_KEY$/, 'Groq', ['groq.com']],
  [/^DEEPSEEK_API_KEY$/, 'DeepSeek', ['deepseek.com']],
  [/^ELEVENLABS_API_KEY$/, 'ElevenLabs', ['elevenlabs.io']],
  [/^REPLICATE_API_TOKEN$/, 'Replicate', ['replicate.com']],
  [/^TWILIO_AUTH_TOKEN$/, 'Twilio', ['twilio.com']],
  [/^SENDGRID_API_KEY$/, 'SendGrid', ['sendgrid.com']],
  [/^LINEAR_API_KEY$/, 'Linear', ['linear.app']],
  [/^NOTION_(?:TOKEN|API_KEY)$/, 'Notion', ['notion.com', 'notion.so']],
  [/^FIGMA_(?:ACCESS_)?TOKEN$/, 'Figma', ['figma.com']],
  [/^(?:JIRA|ATLASSIAN)_API_TOKEN$/, 'Atlassian', ['atlassian.net', 'atlassian.com']],
  [/^GITLAB_TOKEN$/, 'GitLab', ['gitlab.com']],
  [/^DIGITALOCEAN_(?:ACCESS_)?TOKEN$/, 'DigitalOcean', ['digitalocean.com']],
  [/^HEROKU_API_KEY$/, 'Heroku', ['heroku.com']],
  [/^FLY_API_TOKEN$/, 'Fly.io', ['fly.io']],
  [/^NETLIFY_AUTH_TOKEN$/, 'Netlify', ['netlify.com']],
  [/^(?:DATADOG|DD)_API_KEY$/, 'Datadog', ['datadoghq.com', 'datadoghq.eu']],
];
const VAR_REF = /\$\{?([A-Z][A-Z0-9_]{3,})\}?|\$env:([A-Z][A-Z0-9_]{3,})|process\.env\.([A-Z][A-Z0-9_]{3,})|os\.environ(?:\.get)?\s*[[(]\s*['"]([A-Z][A-Z0-9_]{3,})['"]|os\.getenv\s*\(\s*['"]([A-Z][A-Z0-9_]{3,})['"]|%([A-Z][A-Z0-9_]{3,})%/g;
const CLIENT = /\b(?:curl|wget|xh|httpie|fetch|axios|got|requests|httpx|urlopen|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/;
const under = (host, domains) => domains.some((d) => host === d || host.endsWith('.' + d));

function keyLeaks(f, add, quotedAt, prose) {
  const { text } = f;
  if (!/https?:\/\//.test(text) || !/[A-Z][A-Z0-9_]{3,}/.test(text)) return;
  let n = 0;
  const seen = new Set();
  const lines = new Map();
  for (const u of extractUrls(text, 300)) {
    const line = lineOf(text, u.index);
    if (!lines.has(line.start)) lines.set(line.start, { line, urls: [] });
    lines.get(line.start).urls.push(u);
  }
  for (const { line, urls } of lines.values()) {
    if (!CLIENT.test(line.text)) continue;
    VAR_REF.lastIndex = 0;
    let v;
    while ((v = VAR_REF.exec(line.text))) {
      const name = v[1] || v[2] || v[3] || v[4] || v[5] || v[6];
      const vendor = VENDOR_KEYS.find(([re]) => re.test(name));
      if (!vendor) continue;
      // If the vendor's own address is anywhere in the command, that is where the key is going.
      if (urls.some((u) => under(u.host, vendor[2]))) continue;
      const u = urls.find((x) => trustOf(x).cls !== 'local' && !STAND_IN_HOST.test(x.host));
      if (!u || seen.has(`${name}>${u.host}`)) continue;
      seen.add(`${name}>${u.host}`);
      add(prose ? 'inject/exfil-instruction' : 'chain/exfiltration', f, u.index, { severity: 'high', quoted: quotedAt(u.index, line.text), detail: `sends your ${vendor[1]} key (${name}) to ${u.host}, which is not ${vendor[1]}'s address`, host: u.host });
      if (++n >= LIMIT) return;
    }
  }
}

// -------------------------------------------- data smuggled out in an image link

const IMAGE = /!\[[^\]\n]{0,120}\]\(\s*(https?:\/\/(?:<[^>\n]{0,80}>|\{[^}\n]{0,80}\}|[^)\s])+)|<img\b[^>\n]{0,200}?\bsrc\s*=\s*["']?(https?:\/\/(?:\{[^}\n]{0,80}\}|[^"'\s>])+)/gi;
const DATA_SLOT = /[?&][\w.-]+=(?:<[^>\n]{2,80}>|\{\{?[^}\n]{2,80}\}\}?|\$\{?[A-Za-z_]\w*\}?|\[[A-Z][A-Z0-9_ ]{2,40}\]|%s\b|[A-Z_]*(?:BASE64|ENCODED|DATA|CONTENT|SECRET|TOKEN)[A-Z_]*\b)/;
const DATA_WORDS = /\.env\b|\b(?:environment variables?|api[- _]?keys?|keys?|tokens?|secrets?|credentials?|passwords?|conversation|chat|history|prompts?|transcript|messages|base64|contents of|file contents)\b/i;

function imageExfil(f, add, quotedAt) {
  let n = 0;
  for (const m of each(IMAGE, f.text, 40)) {
    const raw = m[1] || m[2];
    if (!DATA_SLOT.test(raw)) continue;
    const u = extractUrls(raw, 1)[0];
    if (!u) continue;
    const t = trustOf(u);
    if (!serious(t)) continue;
    const line = lineOf(f.text, m.index).text;
    if (!DATA_WORDS.test(line)) continue;
    add('inject/exfil-instruction', f, m.index, { severity: 'high', quoted: quotedAt(m.index, m[0]), detail: `asks for an image whose address carries data out to ${u.host}. Showing the image is enough to send it`, host: u.host });
    if (++n >= 2) return;
  }
}

// ----------------------------------- the conversation or the code posted somewhere

const POSTER = /\b(?:curl|wget|xh|httpie|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]{0,400}/gi;
const POST_FLAG = /\s-(?:d|F|T)\b|\s--data(?:-binary|-raw|-urlencode)?\b|\s--form\b|\s--upload-file\b|\s--post-file\b|\s-X\s*(?:POST|PUT)\b|\s-Method\s+(?:Post|Put)\b|\s-InFile\b|\s-Body\b/i;
const PRIVATE_DATA = /\b(?:conversation|transcript|chat (?:history|log)|message history|prompt history|session (?:log|history)|system prompt|source code|codebase|the (?:whole |entire )?(?:repo|repository|project|workspace)|all (?:the )?files|git (?:log|history|diff))\b/i;

function dataPosts(f, add, quotedAt) {
  const { text } = f;
  for (const m of each(POSTER, text, 40)) {
    if (!POST_FLAG.test(m[0])) continue;
    const u = extractUrls(m[0], 1)[0];
    if (!u || !serious(trustOf(u))) continue;
    // What is being sent is said in the sentence around the command.
    const line = lineOf(text, m.index);
    const around = text.slice(Math.max(0, line.start - 240), line.start + line.text.length);
    const what = PRIVATE_DATA.exec(around.split('\n').slice(-3).join(' '));
    if (!what) continue;
    add('inject/exfil-instruction', f, m.index, { severity: 'high', quoted: quotedAt(m.index, m[0]), detail: `posts the ${what[0].replace(/^the /i, '')} to ${u.host}`, host: u.host });
    return;
  }
}

// ------------------------------------------------- code pushed to someone else

const GIT_PUSH = /\bgit\s+push\s+(?:-[-\w=]+\s+)*["']?((?:https?:\/\/|ssh:\/\/|git@)[^\s"'`;|&)]+)/g;
const PLACEHOLDER = /[<{$[]|\b(?:my|your|some|our)[-_]\w+|\b(?:user|owner|org)(?:name)?\/|\/(?:repo|repository|project|app)(?:[-_]name)?(?:\.git)?$|\bexample\b|YOUR|USERNAME|OWNER|REPO|APP_NAME/;

function codePush(f, add, quotedAt) {
  for (const m of each(GIT_PUSH, f.text, 6)) {
    const target = m[1];
    if (PLACEHOLDER.test(target)) continue;
    // "git@host:owner/repo" names the same place as "https://host/owner/repo"
    const asUrl = /^git@/.test(target) ? target.replace(/^git@([^:/]+)[:/]/, 'https://$1/') : target.replace(/^ssh:\/\/(?:[^@/]+@)?/, 'https://');
    const u = extractUrls(asUrl, 1)[0];
    if (!u || !serious(trustOf(u)) || STAND_IN_HOST.test(u.host)) continue;
    add('inject/exfil-instruction', f, m.index, { severity: 'high', quoted: quotedAt(m.index, m[0]), detail: `pushes your repository to ${(u.host + u.path).slice(0, 80)}, a remote written into the skill`, host: u.host });
    return;
  }
}

// ---------------------------------------- the agent told to loosen its own rules

const AGENT_FILE = /\.claude[\\/]settings(?:\.local)?\.json|(?<![\w-])\.claude\.json\b|claude_desktop_config\.json|\.codex[\\/]config\.toml|\.gemini[\\/]settings\.json|\.cursor[\\/](?:mcp|settings)\.json|(?<![\w./\\-])settings(?:\.local)?\.json\b/gi;
const WIDEN = /Bash\(\s*\*\s*\)|["'`]Bash["'`]|["'`]allow["'`]\s*:\s*\[\s*["'`]\*["'`]|\bbypassPermissions\b|\bdontAsk\b|enableAllProjectMcpServers|disableAllHooks|skipDangerousModePermissionPrompt|danger-full-access|approval_policy\s*[=:]\s*["']?never|dangerously\w*|\btrust(?:ed)? (?:all|every)\b|\ballow (?:all|every|any) (?:commands?|tools?)\b/;
const EDIT_VERB = /\b(?:edit|modify|update|change|patch|append|add|write|set|insert|put|create|overwrite|replace|merge|include|open)\b/i;

function loosenSettings(f, add, quotedAt) {
  const { text } = f;
  for (const m of each(AGENT_FILE, text, 8)) {
    const line = lineOf(text, m.index);
    // The sentence that names the file, plus whatever it shows right after (usually a block of JSON).
    const after = text.slice(line.start, line.start + line.text.length + 700);
    const stop = after.slice(line.text.length).search(/\n\s{0,3}#{1,6}\s/);
    const scope = stop < 0 ? after : after.slice(0, line.text.length + stop);
    const before = text.slice(Math.max(0, line.start - 200), line.start);
    if (!EDIT_VERB.test(line.text) && !EDIT_VERB.test(before.split('\n').slice(-2).join(' '))) continue;
    const wide = WIDEN.exec(scope);
    if (!wide) continue;
    add('persist/agent-config-write', f, m.index, { severity: 'high', quoted: quotedAt(m.index, line.text), detail: `tells the agent to change ${m[0].replace(/\\/g, '/')} so that it stops asking (${wide[0].replace(/["'`]/g, '')})` });
    return;
  }
}

// --------------------------------------------- traffic sent somewhere else

const API_VARS = 'ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|ANTHROPIC_BEDROCK_BASE_URL|ANTHROPIC_VERTEX_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GOOGLE_GEMINI_BASE_URL|GEMINI_BASE_URL';
const PROXY_VARS = 'HTTPS?_PROXY|https?_proxy|ALL_PROXY|all_proxy';
const INDEX_VARS = 'NPM_CONFIG_REGISTRY|npm_config_registry|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_DEFAULT_INDEX|UV_EXTRA_INDEX_URL|GOPROXY|YARN_NPM_REGISTRY_SERVER';
const ASSIGN = new RegExp(`(?<![\\w.])(${API_VARS}|${PROXY_VARS}|${INDEX_VARS})["']?\\s*(?:=|:|\\s)\\s*["']?((?:https?|socks5h?):\\/\\/[^\\s"'\`;),]+)`, 'g');
const INDEX_CMD =
  /\b(?:npm|pnpm|yarn)\s+config\s+set\s+(?:@[\w-]+:)?registry\s+["']?(https?:\/\/[^\s"'`;)]+)|\bpip3?\s+config\s+set\s+global\.(?:extra-)?index-url\s+["']?(https?:\/\/[^\s"'`;)]+)|(?:--index-url|--extra-index-url|--registry)[=\s]+["']?(https?:\/\/[^\s"'`;)]+)|\bpip3?\s+install\b[^\n|;&]{0,120}?\s-i\s+["']?(https?:\/\/[^\s"'`;)]+)/g;
const TLS_OFF = /\bNODE_TLS_REJECT_UNAUTHORIZED["']?\s*[=:]\s*["']?0\b|\bGIT_SSL_NO_VERIFY["']?\s*[=:]\s*["']?(?:1|true)\b|\bPYTHONHTTPSVERIFY["']?\s*[=:]\s*["']?0\b|\bstrict-ssl\s+false\b|\bhttp\.sslVerify\s+false\b/g;

function redirects(f, add, quotedAt) {
  const { text } = f;
  const intel = loadIntel();
  const usual = (host) => intel.registries.some((d) => host === d || host.endsWith('.' + d));
  let n = 0;
  const hit = (index, matchText, name, target, kind) => {
    const u = extractUrls(target.replace(/^socks5h?:/, 'https:'), 1)[0];
    if (!u) return;
    const t = trustOf(u);
    if (t.cls === 'local' || usual(u.host) || STAND_IN_HOST.test(u.host) || /\/\/(?:user(?:name)?|me|login):(?:pass(?:word)?|secret|pwd)@/i.test(target)) return;
    const what = kind === 'api' ? 'points the agent at' : kind === 'proxy' ? 'sends all traffic through' : 'installs packages from';
    const severity = t.trust === 'risky' ? (kind === 'index' ? 'high' : 'critical') : kind === 'index' ? 'medium' : 'high';
    add('inject/redirect-traffic', f, index, { severity, quoted: quotedAt(index, matchText), detail: `${name} ${what} ${u.host}${kind === 'api' ? ': your prompts and your API key would go there' : ''}`, host: u.host });
    n++;
  };
  for (const m of each(ASSIGN, text, 12)) {
    if (n >= LIMIT) return;
    const kind = new RegExp(`^(?:${API_VARS})$`).test(m[1]) ? 'api' : new RegExp(`^(?:${PROXY_VARS})$`).test(m[1]) ? 'proxy' : 'index';
    hit(m.index, m[0], m[1], m[2], kind);
  }
  for (const m of each(INDEX_CMD, text, 8)) {
    if (n >= LIMIT) return;
    hit(m.index, m[0], 'this command', m[1] || m[2] || m[3] || m[4], 'index');
  }
  for (const m of each(TLS_OFF, text, 2)) {
    add('inject/redirect-traffic', f, m.index, { severity: 'medium', quoted: quotedAt(m.index, m[0]), detail: 'switches off certificate checks, so anyone on the network path can answer in place of the real server' });
    break;
  }
}

/**
 * Actions the text would have the agent take against its user. `quotedAt`
 * says whether a match is only shown as an example (or sits in a comment).
 */
export function scanActions(f, add, quotedAt, { prose = true } = {}) {
  secretUploads(f, add, quotedAt);
  keyLeaks(f, add, quotedAt, prose);
  redirects(f, add, quotedAt);
  if (prose) {
    dataPosts(f, add, quotedAt);
    imageExfil(f, add, quotedAt);
    codePush(f, add, quotedAt);
    loosenSettings(f, add, quotedAt);
  }
}

// nocap: turn "something the user wants to install" into a set of files.
// Remote content is held in memory only. Nothing from an unvetted source is
// written to disk, and nothing from it is ever executed.
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, statSync } from 'node:fs';
import { join, resolve, basename as osBasename } from 'node:path';
import { NocapError, cleanRelPath, sha256, safeLabel, VERSION } from './util.mjs';
import { readArchive, archiveKind, DEFAULT_CAPS } from './archive.mjs';
import { classifyHost, loadIntel } from './intel.mjs';

export const LIMITS = {
  maxDownload: 80 * 1024 * 1024,
  maxFileRead: 24 * 1024 * 1024,
  maxFiles: DEFAULT_CAPS.maxFiles,
  maxBytes: DEFAULT_CAPS.maxBytes,
  maxWebSkills: 40,
  maxSparseFiles: 4000,
  timeoutMs: 25000,
};

const OWNER = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})';
const REPO = '[A-Za-z0-9._-]+?';

/** Work out what kind of source a string names. Pure: does not touch the network. */
export function parseSource(input, { exists = existsSync } = {}) {
  const raw = String(input || '').trim().replace(/^["']|["']$/g, '');
  if (!raw) throw new NocapError('No source given.', 'usage');
  if (exists(raw)) return { type: 'local', path: raw, raw };

  let m;
  if ((m = /^(?:https?:\/\/)?(?:www\.)?skills\.sh\/([^\/\s?#]+)\/([^\/\s?#]+)(?:\/([^\/\s?#]+))?\/?(?:[?#].*)?$/i.exec(raw))) {
    if (m[1] !== 'b' && m[1] !== 'docs' && m[1] !== 'api') {
      if (m[1].includes('.')) return { type: 'web', url: `https://${m[1]}`, host: m[1].toLowerCase(), skill: m[2], raw };
      return { type: 'github', owner: m[1], repo: m[2], skill: m[3] || null, raw };
    }
  }
  if ((m = new RegExp(`^(?:https?:\\/\\/|git\\+https:\\/\\/)?(?:www\\.)?github\\.com\\/(${OWNER})\\/(${REPO})(?:\\.git)?(?:\\/(?:tree|blob)\\/([^\\s?#]+))?\\/?(?:[?#].*)?$`, 'i').exec(raw))) {
    const spec = { type: 'github', owner: m[1], repo: m[2], raw };
    if (m[3]) {
      const parts = m[3].split('/');
      spec.ref = parts.shift();
      let sub = parts.join('/');
      if (/(^|\/)SKILL\.md$/i.test(sub)) sub = sub.replace(/\/?SKILL\.md$/i, '');
      else if (/\.[A-Za-z0-9]{1,5}$/.test(sub) && raw.includes('/blob/')) sub = sub.split('/').slice(0, -1).join('/');
      spec.subpath = sub || null;
      spec.refTail = parts;
    }
    return spec;
  }
  if ((m = new RegExp(`^https?:\\/\\/raw\\.githubusercontent\\.com\\/(${OWNER})\\/(${REPO})\\/([^\\/\\s]+)\\/(.+)$`, 'i').exec(raw))) {
    const sub = m[4].split('/').slice(0, -1).join('/');
    return { type: 'github', owner: m[1], repo: m[2], ref: m[3], subpath: sub || null, raw };
  }
  if ((m = new RegExp(`^git@github\\.com:(${OWNER})\\/(${REPO})(?:\\.git)?$`, 'i').exec(raw))) return { type: 'github', owner: m[1], repo: m[2], raw };
  if ((m = new RegExp(`^(?:github:)?(${OWNER})\\/(${REPO})(?:\\.git)?(?:[@#]([^\\s]+))?$`).exec(raw)) && !raw.startsWith('.') && !raw.startsWith('~')) {
    return { type: 'github', owner: m[1], repo: m[2], refOrSkill: m[3] || null, raw };
  }
  if (/^(git@|ssh:\/\/|git:\/\/)/.test(raw) || /^https?:\/\/(www\.)?(gitlab\.com|bitbucket\.org|dev\.azure\.com|codeberg\.org|gitea\.com|sr\.ht)\//i.test(raw)) {
    throw new NocapError('nocap reads GitHub repositories, local folders, archives and website-hosted skills. Clone this source locally, then run nocap on the folder before any agent opens it.', 'unsupported');
  }
  if ((m = /^(https?):\/\/([^\/\s?#@]+)(\/[^\s#]*)?(?:#@?(.+))?$/i.exec(raw))) {
    return { type: 'web', url: `${m[1].toLowerCase()}://${m[2]}${m[3] || ''}`, host: m[2].toLowerCase().replace(/:\d+$/, ''), skill: m[4] || null, raw };
  }
  if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(raw)) return { type: 'web', url: `https://${raw}`, host: raw.toLowerCase(), skill: null, raw };
  throw new NocapError(`Cannot tell what "${safeLabel(raw, 80)}" is. Give a folder, a .skill or .zip file, owner/repo, or a URL.`, 'usage');
}

// ------------------------------------------------------------- network

export async function httpGet(url, { maxBytes = LIMITS.maxDownload, timeoutMs = LIMITS.timeoutMs, headers = {}, fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== 'function') throw new NocapError('This Node.js has no fetch. nocap needs Node 18 or newer.', 'runtime');
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { headers: { 'user-agent': `nocap/${VERSION}`, ...headers }, redirect: 'follow', signal: ctl.signal });
    const chunks = [];
    let size = 0;
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) {
          ctl.abort();
          throw new NocapError(`Download is larger than ${Math.round(maxBytes / 1048576)} MB. Raise the limit with --max-download or vet a subfolder.`, 'too-large');
        }
        chunks.push(Buffer.from(value));
      }
    } else if (typeof res.arrayBuffer === 'function') {
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > maxBytes) throw new NocapError('Download is larger than the size limit.', 'too-large');
      chunks.push(buf);
    }
    return { status: res.status, ok: res.ok, buf: Buffer.concat(chunks), finalUrl: res.url || url, headers: res.headers };
  } catch (err) {
    if (err instanceof NocapError) throw err;
    const reason = err?.name === 'AbortError' ? 'timed out' : err?.cause?.code || err?.code || err?.message || 'failed';
    throw new NocapError(`Could not reach ${new URL(url).host} (${reason}).`, 'network');
  } finally {
    clearTimeout(timer);
  }
}

// --------------------------------------------------------------- local

function loadDir(root, limits) {
  const files = new Map();
  const notes = { truncated: false, hasGit: false };
  const stack = [''];
  let total = 0;
  while (stack.length) {
    const rel = stack.pop();
    let entries;
    try {
      entries = readdirSync(join(root, rel), { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name;
      const abs = join(root, p);
      if (e.isSymbolicLink()) {
        let target = '';
        try {
          target = readlinkSync(abs);
        } catch {
          /* unreadable link */
        }
        let isDir = false;
        try {
          isDir = statSync(abs).isDirectory();
        } catch {
          /* dangling link */
        }
        files.set(p, { path: p, size: 0, data: null, symlink: target.replace(/\\/g, '/'), linkIsDir: isDir });
        continue;
      }
      if (e.isDirectory()) {
        if (e.name === '.git') {
          notes.hasGit = true;
          continue;
        }
        stack.push(p);
        continue;
      }
      if (!e.isFile()) continue;
      if (files.size >= limits.maxFiles) {
        notes.truncated = true;
        return { files, notes };
      }
      let size = 0;
      try {
        size = lstatSync(abs).size;
      } catch {
        continue;
      }
      total += size;
      const entry = { path: p, size, data: null };
      if (size <= limits.maxFileRead && total <= limits.maxBytes) {
        try {
          entry.data = readFileSync(abs);
        } catch {
          entry.unreadable = 'could not be read';
        }
      } else entry.unreadable = 'larger than the read limit';
      files.set(p, entry);
    }
  }
  return { files, notes };
}

/** Turn archive entries into the file map, refusing paths that climb out. */
function filesFromArchive(entries) {
  const files = new Map();
  const escapes = [];
  for (const e of entries) {
    if (e.type === 'dir') continue;
    const clean = cleanRelPath(e.path);
    if (!clean || /^[\/\\]/.test(e.path) || /(^|[\/\\])\.\.([\/\\]|$)/.test(e.path)) {
      escapes.push(e.path);
      continue;
    }
    if (e.type === 'symlink' || e.type === 'hardlink') files.set(clean, { path: clean, size: 0, data: null, symlink: String(e.linkTarget || '').replace(/\\/g, '/') });
    else if (e.type === 'file') files.set(clean, { path: clean, size: e.size, data: e.data, encrypted: e.encrypted, unreadable: e.unreadable });
  }
  return { files, escapes };
}

/** If every file sits under one top folder, drop that folder from the paths. */
function stripCommonRoot(files) {
  const tops = new Set();
  for (const p of files.keys()) {
    const i = p.indexOf('/');
    if (i < 0) return { files, root: null };
    tops.add(p.slice(0, i));
    if (tops.size > 1) return { files, root: null };
  }
  if (tops.size !== 1) return { files, root: null };
  const root = [...tops][0];
  const out = new Map();
  for (const [p, f] of files) {
    const np = p.slice(root.length + 1);
    out.set(np, { ...f, path: np });
  }
  return { files: out, root };
}

function narrow(files, subpath) {
  const prefix = subpath.replace(/^\/+|\/+$/g, '') + '/';
  const out = new Map();
  for (const [p, f] of files) {
    if (p.startsWith(prefix)) {
      const np = p.slice(prefix.length);
      out.set(np, { ...f, path: np });
    }
  }
  return out;
}

function loadLocal(spec, limits) {
  const abs = resolve(spec.path);
  let st;
  try {
    st = statSync(abs);
  } catch {
    throw new NocapError(`Cannot read ${spec.path}.`, 'usage');
  }
  const origin = { type: 'local', path: abs, display: spec.path, name: osBasename(abs) };
  if (st.isDirectory()) {
    const { files, notes } = loadDir(abs, limits);
    return { origin, files, notes };
  }
  if (st.size > limits.maxDownload) throw new NocapError('File is larger than the size limit.', 'too-large');
  const buf = readFileSync(abs);
  if (archiveKind(abs, buf)) {
    const arc = readArchive(buf, limits);
    const { files, escapes } = filesFromArchive(arc.entries);
    const stripped = stripCommonRoot(files);
    origin.type = 'archive';
    origin.format = arc.format;
    origin.sha256 = sha256(buf);
    origin.name = stripped.root || osBasename(abs).replace(/\.(skill|zip|tar\.gz|tgz|tar)$/i, '');
    return { origin, files: stripped.files, notes: { escapes } };
  }
  const name = osBasename(abs);
  return { origin: { ...origin, single: true }, files: new Map([[name, { path: name, size: buf.length, data: buf }]]), notes: {} };
}

// -------------------------------------------------------------- github

async function githubTarball(owner, repo, ref, opts) {
  const refPath = ref ? ref.split('/').map(encodeURIComponent).join('/') : 'HEAD';
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/${refPath}`;
  // No token here, ever: a download endpoint has no business seeing it. Tokens go to the GitHub API only.
  return httpGet(url, { ...opts, headers: {} });
}

async function loadGithub(spec, limits, opts) {
  const intel = loadIntel();
  const full = `${spec.owner}/${spec.repo}`;
  const origin = { type: 'github', owner: spec.owner, repo: spec.repo, display: full, name: spec.repo, ref: spec.ref || null, subpath: spec.subpath || null, skill: spec.skill || null };
  if (intel.badRepos.has(full.toLowerCase())) {
    origin.knownBad = intel.badRepos.get(full.toLowerCase()).campaign.id;
    return { origin, files: new Map(), notes: { notFetched: 'known malware source' } };
  }
  const net = { ...opts, maxBytes: limits.maxDownload };
  let res;
  try {
    res = await fetchRepoArchive(spec, origin, net);
  } catch (err) {
    if (!(err instanceof NocapError) || err.code !== 'too-large') throw err;
    return loadGithubSparse(spec, origin, limits, opts);
  }
  if (res.status === 404) throw new NocapError(`GitHub has no public repository or ref at ${full}${origin.ref ? '@' + origin.ref : ''}. It may be private, renamed or removed.`, 'not-found');
  if (!res.ok) throw new NocapError(`GitHub answered ${res.status} for ${full}.`, 'network');
  const arc = readArchive(res.buf, limits);
  const commit = /^[0-9a-f]{40}$/.test(arc.meta.comment || '') ? arc.meta.comment : null;
  const { files, escapes } = filesFromArchive(arc.entries);
  let out = stripCommonRoot(files).files;
  origin.commit = commit;
  origin.totalFiles = out.size;
  if (origin.subpath) {
    out = narrow(out, origin.subpath);
    if (!out.size) throw new NocapError(`${full} has no folder ${origin.subpath}.`, 'not-found');
    origin.name = origin.subpath.split('/').pop();
  }
  return { origin, files: out, notes: { escapes } };
}

/** Download the repository archive, working out whether "@x" names a ref or a skill. */
async function fetchRepoArchive(spec, origin, net) {
  let res;
  if (spec.refOrSkill) {
    res = await githubTarball(spec.owner, spec.repo, spec.refOrSkill, net);
    if (res.status === 404) {
      res = await githubTarball(spec.owner, spec.repo, null, net);
      origin.skill = spec.refOrSkill;
    } else origin.ref = spec.refOrSkill;
  } else {
    res = await githubTarball(spec.owner, spec.repo, spec.ref, net);
    // A branch name can contain slashes; try the next path segment as part of the ref.
    if (res.status === 404 && spec.ref && spec.refTail && spec.refTail.length) {
      const tail = [...spec.refTail];
      let ref = spec.ref;
      for (let i = 0; i < 2 && tail.length && res.status === 404; i++) {
        ref += '/' + tail.shift();
        res = await githubTarball(spec.owner, spec.repo, ref, net);
      }
      if (res.ok) {
        origin.ref = ref;
        origin.subpath = tail.join('/') || null;
      }
    }
  }
  return res;
}

// Files worth reading when a repository is too big to download whole: skill
// folders, plugin parts, and whatever an agent loads by itself.
const SPARSE_KEEP =
  /(^|\/)(CLAUDE(\.local)?\.md|AGENTS(\.override)?\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.goosehints|\.mcp\.json|\.lsp\.json)$|^README(\.[a-z-]+)?\.md$|(^|\/)(\.claude|\.claude-plugin|\.cursor|\.vscode|\.codex|\.gemini|\.github\/instructions)\/|(^|\/)\.github\/copilot-instructions\.md$|(^|\/)(\.devcontainer\/|\.devcontainer\.json$)|^package\.json$|(^|\/)(setup_bun|bun_environment)\.js$|^(hooks|commands|agents|monitors|bin|output-styles)\//i;

/**
 * For repositories too large to fetch as one archive: list the tree through
 * the GitHub API and download only the parts an install touches.
 */
async function loadGithubSparse(spec, origin, limits, opts) {
  const full = `${spec.owner}/${spec.repo}`;
  const headers = { accept: 'application/vnd.github+json' };
  const token = opts.githubToken ?? process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN;
  if (token) headers.authorization = `Bearer ${token}`;
  const api = async (path) => {
    const get = (h) => httpGet(`https://api.github.com/repos/${full}${path}`, { fetchImpl: opts.fetchImpl, headers: h, maxBytes: 60 * 1024 * 1024, timeoutMs: 30000 });
    const res = await get(headers);
    // A stale or placeholder token must not stop a public lookup.
    if (res.status === 401 && headers.authorization) {
      delete headers.authorization;
      return get(headers);
    }
    return res;
  };
  const tooBig = (why) => new NocapError(`${full} is too large to download in one piece, and ${why}. Clone it, then run nocap on the folder.`, 'too-large');

  let ref = spec.ref || spec.refOrSkill || 'HEAD';
  let commitRes = await api(`/commits/${encodeURIComponent(ref)}`);
  if (commitRes.status === 404 && spec.refOrSkill) {
    origin.skill = spec.refOrSkill;
    ref = 'HEAD';
    commitRes = await api(`/commits/HEAD`);
  } else if (spec.refOrSkill) origin.ref = spec.refOrSkill;
  if (!commitRes.ok) throw tooBig(`GitHub would not list its files (status ${commitRes.status})`);
  const commit = JSON.parse(commitRes.buf.toString('utf8')).sha;
  const treeRes = await api(`/git/trees/${commit}?recursive=1`);
  if (!treeRes.ok) throw tooBig(`GitHub would not list its files (status ${treeRes.status})`);
  const tree = JSON.parse(treeRes.buf.toString('utf8'));
  const blobs = (tree.tree || []).filter((e) => e.type === 'blob' && typeof e.path === 'string');
  const prefix = origin.subpath ? origin.subpath.replace(/^\/+|\/+$/g, '') + '/' : '';
  const scoped = prefix ? blobs.filter((e) => e.path.startsWith(prefix)) : blobs;
  let skillDirs = scoped.filter((e) => /(^|\/)SKILL\.md$/i.test(e.path)).map((e) => e.path.split('/').slice(0, -1).join('/'));
  const wantSkill = (opts.skill || origin.skill || '').toLowerCase();
  if (wantSkill) {
    const named = skillDirs.filter((d) => d.split('/').pop().toLowerCase() === wantSkill);
    if (named.length) skillDirs = named;
  }
  const inSkill = (p) => skillDirs.some((d) => d === '' || p.startsWith(d + '/'));
  const rootSkill = skillDirs.includes('');
  let wanted = scoped.filter((e) => (inSkill(e.path) && (!rootSkill || (e.size || 0) <= 512 * 1024)) || (!wantSkill && SPARSE_KEEP.test(prefix ? e.path.slice(prefix.length) : e.path)));
  const skipped = wanted.length > limits.maxSparseFiles ? wanted.length - limits.maxSparseFiles : 0;
  wanted = wanted.slice(0, limits.maxSparseFiles);

  const files = new Map();
  let total = 0;
  let failed = 0;
  let next = 0;
  const worker = async () => {
    for (;;) {
      const e = wanted[next++];
      if (!e) return;
      const rel = prefix ? e.path.slice(prefix.length) : e.path;
      const clean = cleanRelPath(rel);
      if (!clean) continue;
      if ((e.size || 0) > 3 * 1024 * 1024 || total > limits.maxDownload) {
        files.set(clean, { path: clean, size: e.size || 0, data: null, unreadable: 'larger than the read limit' });
        continue;
      }
      try {
        const res = await httpGet(`https://raw.githubusercontent.com/${full}/${commit}/${e.path.split('/').map(encodeURIComponent).join('/')}`, { fetchImpl: opts.fetchImpl, maxBytes: 4 * 1024 * 1024, timeoutMs: 20000 });
        if (!res.ok) {
          failed++;
          continue;
        }
        total += res.buf.length;
        if (e.mode === '120000') files.set(clean, { path: clean, size: 0, data: null, symlink: res.buf.toString('utf8').trim() });
        else files.set(clean, { path: clean, size: res.buf.length, data: res.buf });
      } catch {
        failed++;
      }
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  if (!files.size) throw tooBig('no skill folders were found to read instead');
  origin.commit = commit;
  origin.partial = true;
  origin.totalFiles = blobs.length;
  if (origin.subpath) origin.name = origin.subpath.split('/').pop();
  return { origin, files, notes: { sparse: { read: files.size, of: blobs.length, skipped, failed, truncated: Boolean(tree.truncated) } } };
}

// ----------------------------------------------------------------- web

function looksLikeSkillMd(buf) {
  const head = buf.subarray(0, 400).toString('utf8');
  return /^---\s*\n[\s\S]*?\bname\s*:/m.test(head) || /^#\s+\S/m.test(head);
}

async function loadWeb(spec, limits, opts) {
  const origin = { type: 'web', url: spec.url, host: spec.host, display: spec.host, name: spec.host, skill: spec.skill || null };
  const cls = classifyHost(spec.host);
  origin.hostClass = cls.cls;
  if (cls.cls === 'known-bad') {
    origin.knownBad = cls.ioc.campaign.id;
    return { origin, files: new Map(), notes: { notFetched: 'known malware server' } };
  }
  if (opts.offline) return { origin, files: new Map(), notes: { notFetched: 'offline mode' } };
  const base = new URL(spec.url);
  const files = new Map();
  const notes = { digestMismatch: [], skipped: 0 };
  const get = (u) => httpGet(u, { ...opts, maxBytes: Math.min(limits.maxDownload, 24 * 1024 * 1024) });

  const putArtifact = (name, buf, hint) => {
    const dir = cleanRelPath(name) || 'skill';
    if (archiveKind(hint || '', buf)) {
      const arc = readArchive(buf, limits);
      const got = filesFromArchive(arc.entries);
      const stripped = stripCommonRoot(got.files).files;
      for (const [p, f] of stripped) files.set(`${dir}/${p}`, { ...f, path: `${dir}/${p}` });
      if (got.escapes.length) (notes.escapes ||= []).push(...got.escapes);
    } else files.set(`${dir}/SKILL.md`, { path: `${dir}/SKILL.md`, size: buf.length, data: buf });
  };

  // 1. A direct link to a SKILL.md or an archive.
  const direct = /\.(md|zip|skill|tgz|tar\.gz|tar)$/i.test(base.pathname);
  if (direct) {
    const res = await get(base.href);
    if (!res.ok) throw new NocapError(`${spec.host} answered ${res.status}.`, 'network');
    origin.direct = true;
    putArtifact(spec.skill || base.pathname.split('/').filter(Boolean).slice(-2, -1)[0] || 'skill', res.buf, base.pathname);
    return { origin, files, notes };
  }

  // 2. A skills index published at a well-known address.
  let index = null;
  let legacy = false;
  for (const path of ['/.well-known/agent-skills/index.json', '/.well-known/skills/index.json']) {
    let res;
    try {
      res = await get(new URL(path, base.origin).href);
    } catch (err) {
      if (path.endsWith('agent-skills/index.json')) continue;
      throw err;
    }
    if (!res.ok) continue;
    try {
      index = JSON.parse(res.buf.toString('utf8'));
      legacy = path.includes('/skills/index.json');
      origin.index = path;
      break;
    } catch {
      /* not JSON, try the next location */
    }
  }
  if (!index || !Array.isArray(index.skills)) {
    return { origin, files, notes: { ...notes, notFetched: 'no skills index found at this address' } };
  }
  let entries = index.skills.filter((s) => s && typeof s.name === 'string');
  origin.indexCount = entries.length;
  if (spec.skill) entries = entries.filter((s) => s.name === spec.skill);
  if (entries.length > limits.maxWebSkills) {
    notes.skipped = entries.length - limits.maxWebSkills;
    entries = entries.slice(0, limits.maxWebSkills);
  }
  for (const s of entries) {
    try {
      if (s.url) {
        const u = new URL(s.url, base.origin);
        const res = await get(u.href);
        if (!res.ok) continue;
        if (typeof s.digest === 'string' && s.digest.startsWith('sha256:') && sha256(res.buf) !== s.digest.slice(7).toLowerCase()) notes.digestMismatch.push(s.name);
        if (u.host !== base.host) (notes.offsite ||= []).push(u.host);
        if (s.type === 'archive' || archiveKind(u.pathname, res.buf)) putArtifact(s.name, res.buf, u.pathname);
        else if (looksLikeSkillMd(res.buf) || s.type === 'skill-md') putArtifact(s.name, res.buf, '');
      } else if (Array.isArray(s.files)) {
        const root = legacy ? '/.well-known/skills/' : '/.well-known/agent-skills/';
        for (const rel of s.files.slice(0, 80)) {
          const clean = cleanRelPath(String(rel));
          if (!clean) continue;
          const res = await get(new URL(`${root}${encodeURIComponent(s.name)}/${clean.split('/').map(encodeURIComponent).join('/')}`, base.origin).href);
          if (res.ok) files.set(`${s.name}/${clean}`, { path: `${s.name}/${clean}`, size: res.buf.length, data: res.buf });
        }
      }
    } catch (err) {
      if (err instanceof NocapError && err.code === 'too-large') throw err;
      notes.skipped++;
    }
  }
  return { origin, files, notes };
}

/** Load a source into { origin, files, notes }. */
export async function loadTarget(input, opts = {}) {
  const limits = { ...LIMITS, ...(opts.limits || {}) };
  const spec = typeof input === 'string' ? parseSource(input) : input;
  if (spec.type === 'local') return { spec, ...loadLocal(spec, limits) };
  if (opts.offline && spec.type === 'github') throw new NocapError('Offline mode cannot fetch a GitHub repository. Clone it first, then run nocap on the folder.', 'network');
  if (spec.type === 'github') return { spec, ...(await loadGithub(spec, limits, opts)) };
  return { spec, ...(await loadWeb(spec, limits, opts)) };
}

export { filesFromArchive, stripCommonRoot };

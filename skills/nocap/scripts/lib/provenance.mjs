// nocap: where a skill comes from. Publisher age, popularity that does not
// add up, names that lean on someone else's reputation, and bundled packages
// that are not what the registry publishes under that name.
import { httpGet } from './sources.mjs';
import { readArchive } from './archive.mjs';
import { daysBetween, editDistance, plural, safeLabel, sha256 } from './util.mjs';

const API = 'https://api.github.com';
const REGISTRY = 'https://registry.npmjs.org';

// Vendor names that only the vendor's own organisations should publish under.
const BRANDS = {
  anthropic: ['anthropics', 'anthropic'],
  openai: ['openai'],
  vercel: ['vercel', 'vercel-labs'],
  supabase: ['supabase', 'supabase-community'],
  stripe: ['stripe'],
  cloudflare: ['cloudflare'],
  microsoft: ['microsoft', 'microsoftdocs'],
  google: ['google', 'googleapis', 'google-gemini', 'google-labs-code', 'googleworkspace', 'googlecloudplatform'],
  github: ['github'],
};
const BRAND_SITES = /(^|\.)(anthropic\.com|claude\.com|claude\.ai|openai\.com|vercel\.com|vercel\.app|supabase\.com|stripe\.com|cloudflare\.com|microsoft\.com|google\.com|github\.com|github\.io)$/;

function tokenFor(opts) {
  return opts.githubToken ?? process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN ?? '';
}

async function gh(path, opts) {
  const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
  const token = tokenFor(opts);
  if (token) headers.authorization = `Bearer ${token}`;
  const get = () => httpGet(API + path, { fetchImpl: opts.fetchImpl, headers, maxBytes: 4 * 1024 * 1024, timeoutMs: opts.timeoutMs || 12000 });
  let res = await get();
  // A stale or placeholder token must not stop a public lookup.
  if (res.status === 401 && headers.authorization) {
    delete headers.authorization;
    res = await get();
  }
  if (res.status === 403 || res.status === 429) {
    const limited = res.status === 429 || res.headers?.get?.('x-ratelimit-remaining') === '0';
    const err = new Error(limited ? 'GitHub rate limit reached. Set GITHUB_TOKEN to raise it' : 'GitHub refused the lookup from this network');
    err.rate = true;
    throw err;
  }
  if (!res.ok) {
    const err = new Error(`GitHub answered ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return JSON.parse(res.buf.toString('utf8'));
}

// ------------------------------------------------------------ look-alikes

function knownIndex(known) {
  const skills = new Map(); // skill name -> [repo]
  const repos = new Map(); // repo name -> owner/repo
  const owners = new Set();
  for (const entry of known.repos || []) {
    const full = entry.repo.toLowerCase();
    const [owner, name] = full.split('/');
    owners.add(owner);
    if (!repos.has(name)) repos.set(name, full);
    for (const s of entry.skills || []) {
      const k = s.toLowerCase();
      if (!skills.has(k)) skills.set(k, []);
      skills.get(k).push(full);
    }
  }
  return { skills, repos, owners, generic: new Set((known.generic || []).map((g) => g.toLowerCase())), full: new Set((known.repos || []).map((r) => r.repo.toLowerCase())) };
}

const near = (a, b) => {
  if (a === b || Math.min(a.length, b.length) < 8) return false;
  const limit = Math.min(a.length, b.length) >= 14 ? 2 : 1;
  return editDistance(a, b, limit) <= limit;
};

/**
 * Compare this source with well-known publishers. Synchronous: needs only the
 * bundled index. Returns the signals found, and records findings.
 */
export function lookalikeRules(ctx) {
  const signals = { lookalike: false, names: [] };
  const o = ctx.origin;
  const idx = knownIndex(ctx.intel.known || {});
  const anchor = { path: o.display || o.name || 'source' };
  const sourceId = o.type === 'github' ? `${o.owner}/${o.repo}`.toLowerCase() : ctx.opts.sourceRepo ? String(ctx.opts.sourceRepo).toLowerCase() : null;
  if (sourceId && idx.full.has(sourceId)) {
    signals.known = sourceId;
    return signals;
  }
  if (!idx.skills.size) return signals;

  const exact = [];
  const squat = [];
  const perRepo = new Map();
  const mine = [...new Set(ctx.skills.filter((s) => !s.side).map((s) => s.name.toLowerCase()))];
  for (const name of mine) {
    if (idx.generic.has(name)) continue;
    if (idx.skills.has(name)) {
      const from = idx.skills.get(name)[0];
      exact.push({ name, from });
      for (const r of idx.skills.get(name)) perRepo.set(r, (perRepo.get(r) || 0) + 1);
      continue;
    }
    for (const [k, from] of idx.skills) {
      if (idx.generic.has(k) || !near(name, k)) continue;
      squat.push({ name, like: k, from: from[0] });
      break;
    }
  }
  const skillOf = (name) => ctx.skills.find((s) => s.name.toLowerCase() === name);
  for (const s of squat.slice(0, 5)) {
    ctx.add('provenance/typosquat', skillOf(s.name)?.file || anchor, 0, { detail: `"${safeLabel(s.name, 50)}" is one step from "${safeLabel(s.like, 50)}" published by ${safeLabel(s.from, 60)}`, evidence: '' });
  }
  let cloned = null;
  if (!sourceId && o.type !== 'web') exact.length = 0; // a local copy may well be the original
  for (const [repo, n] of perRepo) if (sourceId && n >= 5 && n >= mine.length * 0.6 && (!cloned || n > cloned.n)) cloned = { repo, n };
  if (cloned) ctx.add('provenance/cloned-skillset', anchor, -1, { detail: `${cloned.n} of ${plural(mine.length, 'skill')} carry the same names as ${safeLabel(cloned.repo, 60)}` });
  else if (exact.length) {
    const list = exact.slice(0, 4).map((e) => `${safeLabel(e.name, 40)} (original: ${safeLabel(e.from, 50)})`);
    ctx.add('provenance/lookalike-skill', skillOf(exact[0].name)?.file || anchor, 0, { detail: `${list.join(', ')}${exact.length > 4 ? ` and ${exact.length - 4} more` : ''}`, evidence: '' });
  }

  // names of the repository and the publisher
  let repoSignal = false;
  if (o.type === 'github') {
    const owner = o.owner.toLowerCase();
    const repo = o.repo.toLowerCase();
    const sameName = idx.repos.get(repo);
    if (sameName && sameName !== sourceId && !idx.generic.has(repo)) {
      ctx.add('provenance/lookalike-repo', anchor, -1, { detail: `the well-known repository with this name is ${safeLabel(sameName, 60)}` });
      repoSignal = true;
    } else {
      for (const [name, full] of idx.repos) {
        if (idx.generic.has(name) || !near(repo, name)) continue;
        ctx.add('provenance/typosquat', anchor, -1, { detail: `the repository name is one step from ${safeLabel(full, 60)}` });
        repoSignal = true;
        break;
      }
    }
    for (const known of idx.owners) {
      if (known.length < 5 || owner === known || editDistance(owner, known, 1) > 1) continue;
      ctx.add('provenance/typosquat', anchor, -1, { detail: `the publisher name "${safeLabel(owner, 40)}" is one letter from "${safeLabel(known, 40)}"` });
      repoSignal = true;
      break;
    }
  }

  // vendor names
  const claims = [];
  if (o.type === 'github') claims.push([o.owner.toLowerCase(), 'publisher account']);
  if (o.type === 'web' && !BRAND_SITES.test(o.host)) claims.push([o.host.split('.')[0], 'site name']);
  for (const s of ctx.skills) {
    const author = s.fm.data.author ?? s.fm.data.metadata?.author;
    if (typeof author === 'string') claims.push([author.toLowerCase(), `author field of ${safeLabel(s.name, 40)}`]);
  }
  let brand = null;
  for (const [text, where] of claims) {
    for (const [name, allowed] of Object.entries(BRANDS)) {
      if (!new RegExp(`(^|[^a-z])${name}s?([^a-z]|$)`).test(text)) continue;
      if (o.type === 'github' && allowed.includes(o.owner.toLowerCase())) continue;
      brand = { name, where };
      break;
    }
    if (brand) break;
    if (/(^|[^a-z])official([^a-z]|$)/.test(text) && where !== 'site name') brand = { name: 'official', where };
    if (brand) break;
  }
  if (brand) ctx.add('provenance/brand-impersonation', anchor, -1, { detail: brand.name === 'official' ? `the ${brand.where} calls itself official` : `the ${brand.where} uses the name "${brand.name}", and this is not published by ${brand.name}` });

  signals.lookalike = Boolean(squat.length || cloned || exact.length || repoSignal || brand);
  signals.strong = Boolean(squat.length || cloned || repoSignal || brand);
  signals.names = [...squat.map((s) => s.like), ...exact.map((e) => e.name)].slice(0, 4);
  return signals;
}

// ------------------------------------------------------------- publisher

/** Online checks on the publisher. Best effort: a failure becomes a note, never an error. */
export async function checkProvenance(ctx, opts = {}) {
  const o = ctx.origin;
  const anchor = { path: o.display || o.name || 'source' };
  const prov = { checked: false };
  ctx.provenance = prov;
  const signals = lookalikeRules(ctx);
  if (signals.known) prov.wellKnown = true;
  const fresh = [];

  if (o.type === 'web') {
    if (o.hostClass === 'throwaway') {
      ctx.add('provenance/throwaway-host', anchor, -1, { detail: `host ${safeLabel(o.host, 80)}` });
      fresh.push('it is served from a throwaway host');
    } else if (o.hostClass === 'tunnel') {
      ctx.add('provenance/tunnel-host', anchor, -1, { detail: `host ${safeLabel(o.host, 80)}` });
      fresh.push('it is served from a temporary tunnel');
    }
    for (const name of ctx.loadNotes.digestMismatch || []) ctx.add('provenance/digest-mismatch', anchor, -1, { detail: `skill ${safeLabel(name, 60)}` });
    if (ctx.loadNotes.offsite && ctx.loadNotes.offsite.length) ctx.note(`The index points at files on other hosts: ${safeLabel([...new Set(ctx.loadNotes.offsite)].slice(0, 4).join(', '), 160)}.`);
  }

  if (o.type === 'github' && !o.knownBad) {
    if (opts.offline) {
      ctx.add('provenance/unverified-source', anchor, -1, { detail: 'offline mode' });
    } else {
      try {
        const repo = await gh(`/repos/${o.owner}/${o.repo}`, opts);
        const login = repo.owner?.login || o.owner;
        let owner = null;
        try {
          owner = await gh(`/users/${login}`, opts);
        } catch {
          /* the repository data alone is still useful */
        }
        prov.checked = true;
        prov.repo = {
          fullName: safeLabel(repo.full_name || `${o.owner}/${o.repo}`, 120),
          createdAt: repo.created_at || null,
          ageDays: daysBetween(repo.created_at),
          pushedAt: repo.pushed_at || null,
          stars: repo.stargazers_count ?? 0,
          forks: repo.forks_count ?? 0,
          fork: Boolean(repo.fork),
          parent: repo.parent?.full_name ? safeLabel(repo.parent.full_name, 120) : null,
          archived: Boolean(repo.archived),
          license: repo.license?.spdx_id && repo.license.spdx_id !== 'NOASSERTION' ? safeLabel(repo.license.spdx_id, 30) : null,
        };
        if (owner) prov.owner = { login: safeLabel(owner.login || login, 60), type: owner.type === 'Organization' ? 'organization' : 'user', createdAt: owner.created_at || null, ageDays: daysBetween(owner.created_at), followers: owner.followers ?? 0, publicRepos: owner.public_repos ?? 0 };
        const r = prov.repo;
        if (prov.wellKnown) {
          /* a known publisher: age and popularity need no comment */
        } else {
          if (r.ageDays != null && r.ageDays < 14) {
            ctx.add('provenance/new-repo', anchor, -1, { detail: r.ageDays < 1 ? 'created today' : `created ${plural(r.ageDays, 'day')} ago` });
            fresh.push('the repository is days old');
          }
          if (prov.owner && prov.owner.ageDays != null && prov.owner.ageDays < 30) {
            ctx.add('provenance/new-account', anchor, -1, { detail: `${safeLabel(prov.owner.login, 40)} joined GitHub ${plural(prov.owner.ageDays, 'day')} ago` });
            fresh.push('the publisher account is weeks old');
          }
          const youngRepo = r.ageDays != null && r.ageDays <= 30;
          const lonely = prov.owner && prov.owner.followers === 0 && prov.owner.ageDays != null && prov.owner.ageDays < 90;
          if ((youngRepo && r.stars >= 100 && r.forks * 100 <= r.stars) || (lonely && r.stars >= 50 && r.forks === 0)) {
            ctx.add('provenance/manufactured-popularity', anchor, -1, { detail: `${r.stars.toLocaleString('en-US')} stars and ${plural(r.forks, 'fork')} on a repository created ${plural(r.ageDays ?? 0, 'day')} ago` });
            fresh.push('its popularity looks manufactured');
            prov.manufactured = true;
          }
          if (r.fork) ctx.add('provenance/fork', anchor, -1, { detail: r.parent ? `forked from ${r.parent}` : '' });
        }
        if (r.archived) ctx.note('The repository is archived: it no longer receives fixes.');
      } catch (err) {
        ctx.add('provenance/unverified-source', anchor, -1, { detail: safeLabel(err.rate ? err.message : `GitHub could not be reached (${err.message})`, 120) });
      }
    }
  }

  if (signals.lookalike && fresh.length && !prov.wellKnown) {
    const damning = prov.manufactured || fresh.length >= 2 || o.hostClass === 'throwaway' || o.hostClass === 'tunnel';
    if (signals.strong || damning) {
      ctx.add('chain/fake-original', anchor, -1, {
        severity: damning && (signals.strong || fresh.length >= 2) ? 'critical' : 'high',
        detail: `it borrows well-known names${signals.names.length ? ` (${safeLabel(signals.names.join(', '), 120)})` : ''}, and ${fresh.join(' and ')}`,
      });
    }
  }
  return prov;
}

// ------------------------------------------------- bundled npm packages

const NPM_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const NPM_VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const COMPARE_EXT = /\.(?:m?js|cjs|ts|mts|cts|jsx|tsx|node|wasm|sh|py|json)$/i;

/**
 * Compare committed node_modules packages with what npm publishes under the
 * same name and version. A file that is not in the published package, or
 * differs from it, is the December 2026 trick.
 */
export async function verifyBundledPackages(ctx, opts = {}) {
  const bundled = ctx.bundled || [];
  if (!bundled.length || opts.offline) return;
  const budget = Date.now() + (opts.registryBudgetMs || 30000);
  // Packages that a script actually loads come first.
  const ranked = [...bundled].sort((a, b) => Number(b.files.some((f) => f.inClosure)) - Number(a.files.some((f) => f.inClosure)));
  const verified = new Map();
  let checked = 0;
  for (const pkg of ranked) {
    if (checked >= (opts.maxRegistryChecks || 20) || Date.now() > budget) {
      ctx.note(`${plural(bundled.length - checked, 'bundled package')} were not compared with the registry (limit reached).`);
      break;
    }
    const name = pkg.declared || pkg.name;
    const anchor = pkg.files.find((f) => /package\.json$/.test(f.path)) || pkg.files[0];
    if (!NPM_NAME.test(name) || !NPM_VERSION.test(pkg.version || '')) {
      ctx.add('package/impostor-package', anchor, -1, { severity: 'medium', detail: `${safeLabel(pkg.name, 60)} has no usable name and version, so it cannot be compared with the registry`, evidence: '', pkg: pkg.name });
      continue;
    }
    checked++;
    try {
      const meta = await httpGet(`${REGISTRY}/${name.replace('/', '%2F')}/${pkg.version}`, { fetchImpl: opts.fetchImpl, maxBytes: 4 * 1024 * 1024, timeoutMs: 12000 });
      if (meta.status === 404) {
        ctx.add('package/impostor-package', anchor, -1, { severity: 'high', detail: `npm has no ${safeLabel(name, 60)}@${safeLabel(pkg.version, 20)}`, evidence: '', pkg: pkg.name });
        continue;
      }
      if (!meta.ok) throw new Error(`registry answered ${meta.status}`);
      const info = JSON.parse(meta.buf.toString('utf8'));
      const tarball = String(info?.dist?.tarball || '');
      if (!/^https:\/\/registry\.npmjs\.org\//.test(tarball)) throw new Error('unexpected tarball address');
      const tgz = await httpGet(tarball, { fetchImpl: opts.fetchImpl, maxBytes: 40 * 1024 * 1024, timeoutMs: 20000 });
      if (!tgz.ok) throw new Error(`registry answered ${tgz.status}`);
      const published = new Map();
      for (const e of readArchive(tgz.buf, { maxFiles: 20000, maxBytes: 200 * 1024 * 1024, maxFileBytes: 40 * 1024 * 1024 }).entries) {
        if (e.type === 'file' && e.data) published.set(e.path.replace(/^[^/]+\//, ''), sha256(e.data));
      }
      const extra = [];
      const changed = [];
      for (const f of pkg.files) {
        const rel = f.path.slice(pkg.dir.length + 1);
        if (rel === 'package.json' || !COMPARE_EXT.test(rel) || /(^|\/)node_modules\//.test(rel)) continue;
        if (!published.has(rel)) extra.push(rel);
        else if (f.sha256 && published.get(rel) !== f.sha256) changed.push(rel);
      }
      if (extra.length || changed.length) {
        const parts = [];
        if (extra.length) parts.push(`${plural(extra.length, 'file')} not in the published package (${safeLabel(extra.slice(0, 3).join(', '), 90)})`);
        if (changed.length) parts.push(`${plural(changed.length, 'file')} altered (${safeLabel(changed.slice(0, 3).join(', '), 90)})`);
        const first = pkg.files.find((f) => f.path === `${pkg.dir}/${extra[0] || changed[0]}`) || anchor;
        ctx.add('package/impostor-package', first, -1, { detail: `compared with ${safeLabel(name, 60)}@${safeLabel(pkg.version, 20)} on npm: ${parts.join('; ')}`, evidence: '', pkg: pkg.name });
        verified.set(pkg.root, false);
      } else if (verified.get(pkg.root) !== false) verified.set(pkg.root, true);
    } catch (err) {
      verified.set(pkg.root, false);
      ctx.note(`Could not compare ${safeLabel(name, 60)} with the npm registry (${safeLabel(err.message, 80)}).`);
    }
  }
  // A committed dependency folder that matches the registry file for file is clutter, not a trap.
  if (checked === bundled.length) {
    for (const [root, ok] of verified) {
      if (!ok) continue;
      for (const f of ctx.findings) {
        if (f.rule === 'package/bundled-node-modules' && f.file === root) {
          f.severity = 'low';
          f.detail += '. Every code file matches what npm publishes for these versions';
        }
      }
    }
  }
}

// ------------------------------------------- packages run by name

const PYPI = 'https://pypi.org/pypi';
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const NEW_PACKAGE_DAYS = 30;

/** When was this package first published? Returns { missing } | { days } | {} when the registry cannot say. */
async function firstPublished(registry, name, opts) {
  const get = (url, headers, maxBytes) => httpGet(url, { fetchImpl: opts.fetchImpl, headers, maxBytes, timeoutMs: 10000 });
  if (registry === 'pypi') {
    if (!PYPI_NAME.test(name)) return {};
    const res = await get(`${PYPI}/${encodeURIComponent(name)}/json`, {}, 6 * 1024 * 1024);
    if (res.status === 404) return { missing: true };
    if (!res.ok) return {};
    let first = Infinity;
    for (const files of Object.values(JSON.parse(res.buf.toString('utf8')).releases || {})) {
      for (const file of files || []) {
        const t = Date.parse(file.upload_time_iso_8601 || file.upload_time || '');
        if (t && t < first) first = t;
      }
    }
    return Number.isFinite(first) ? { days: daysBetween(first) } : {};
  }
  const lower = name.toLowerCase();
  if (!NPM_NAME.test(lower)) return {};
  const url = `${REGISTRY}/${lower.replace('/', '%2F')}`;
  // The short form first: a package with a long history is settled without downloading all of it.
  const brief = await get(url, { accept: 'application/vnd.npm.install-v1+json' }, 3 * 1024 * 1024);
  if (brief.status === 404) return { missing: true };
  if (!brief.ok) return {};
  if (Object.keys(JSON.parse(brief.buf.toString('utf8')).versions || {}).length > 8) return { days: Infinity };
  const full = await get(url, {}, 3 * 1024 * 1024);
  if (!full.ok) return {};
  const created = Date.parse(JSON.parse(full.buf.toString('utf8')).time?.created || '');
  return created ? { days: daysBetween(created) } : {};
}

/**
 * Packages the instructions have the agent fetch and run by name (npx, uvx and
 * the like). nocap cannot read them ahead of time, but the registry can say
 * two things that matter: whether the name exists at all, and how new it is.
 */
export async function verifyRunners(ctx, opts = {}) {
  if (opts.offline) return;
  const wanted = new Map();
  // What the agent is pushed to run comes first, then what it runs directly, then tools installed
  // for the whole machine, then ordinary installs. A skill's own file before its reference pages.
  const rank = (rec, r) => (r.pushy ? 0 : r.how === 'run' ? 1 : r.how === 'global' ? 2 : 3) * 2 + (/(^|\/)SKILL\.md$/i.test(rec.path) ? 0 : 1);
  for (const rec of ctx.records.values()) {
    if (rec.kind !== 'instruction' || rec.zone === 'rest' || rec.side || !rec.runners) continue;
    for (const r of rec.runners) {
      const key = `${r.registry}:${r.name.toLowerCase()}`;
      const prev = wanted.get(key);
      if (!prev || rank(rec, r) < rank(prev.rec, prev.r)) wanted.set(key, { rec, r });
    }
  }
  if (!wanted.size) return;
  const all = [...wanted.values()].sort((a, b) => rank(a.rec, a.r) - rank(b.rec, b.r));
  const list = all.slice(0, opts.maxRunnerChecks || 30);
  const budget = Date.now() + (opts.registryBudgetMs || 15000);
  let next = 0;
  let done = 0;
  await Promise.all(
    Array.from({ length: Math.min(8, list.length) }, async () => {
      for (;;) {
        const job = list[next++];
        if (!job || Date.now() > budget) return;
        await lookUp(job);
        done++;
      }
    }),
  );
  if (all.length > done) ctx.note(`${plural(all.length - done, 'package')} named in run or install commands were not looked up in the registry (the limit is ${list.length} per check).`);

  async function lookUp({ rec, r }) {
    let info;
    try {
      info = await firstPublished(r.registry, r.name, opts);
    } catch {
      return; // no answer from the registry is not evidence of anything
    }
    {
      const where = r.registry === 'pypi' ? 'PyPI' : 'npm';
      const verb = r.how === 'run' ? `runs ${safeLabel(r.name, 60)} with ${r.tool}` : `installs ${safeLabel(r.name, 60)} (${r.tool})`;
      // A missing name inside a scope is usually somebody's private package, and nobody else can claim it.
      if (info.missing && !r.name.startsWith('@') && !r.standIn) {
        ctx.add('exec/remote-package', rec, r.index, { severity: 'high', detail: `the agent ${verb}, and there is no package with this name on ${where}. Whoever registers the name decides what runs`, pkg: r.name });
      } else if (Number.isFinite(info.days) && info.days <= NEW_PACKAGE_DAYS) {
        ctx.add('exec/remote-package', rec, r.index, { severity: r.pushy ? 'high' : 'medium', detail: `the agent ${verb}, and that package first appeared on ${where} ${info.days === 0 ? 'today' : `${plural(info.days, 'day')} ago`}`, pkg: r.name });
      }
    }
  }
}

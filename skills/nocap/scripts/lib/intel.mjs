// nocap: threat intel data (known campaigns, host reputation, well-known skills).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { frag, refang, escapeRegex } from './util.mjs';

const dataDir = fileURLToPath(new URL('../../data/', import.meta.url));
const readJson = (name) => JSON.parse(readFileSync(dataDir + name, 'utf8'));

let cache = null;

export function loadIntel() {
  if (cache) return cache;
  const iocs = readJson('iocs.json');
  const hostsRaw = readJson('hosts.json');
  let known = { repos: [], generic: [] };
  try {
    known = readJson('known-skills.json');
  } catch {
    // The index is optional. Without it nocap skips look-alike checks.
  }

  const hashes = new Map();
  const badHosts = new Map();
  const badRepos = new Map();
  const markers = [];
  const artifacts = [];
  const kits = [];
  for (const c of iocs.campaigns) {
    for (const h of c.sha256 || []) hashes.set(h.hash, { campaign: c, what: h.what, ran: Boolean(h.ran) });
    for (const h of c.hosts || []) badHosts.set(refang(h.host).toLowerCase(), { campaign: c, role: h.role });
    for (const r of c.repos || []) badRepos.set(r.toLowerCase(), { campaign: c });
    for (const m of c.markers || []) {
      markers.push({
        campaign: c,
        id: m.id,
        what: m.what,
        ran: Boolean(m.ran),
        weak: Boolean(m.weak),
        path: m.path || null,
        all: (m.all || []).map((parts) => frag(parts)),
      });
    }
    for (const k of c.kits || []) kits.push({ campaign: c, what: k.what, library: frag(k.library).toLowerCase() });
    for (const a of c.artifacts || []) artifacts.push({ campaign: c, os: a.os, what: a.what, path: frag(a.path) });
  }

  const hostLists = {};
  for (const key of ['tunnel', 'collector', 'paste', 'throwaway', 'shortener', 'ipLookup', 'installer']) {
    hostLists[key] = (hostsRaw[key] || []).map((h) => refang(h).toLowerCase());
  }
  const collectorPaths = (hostsRaw.collectorPaths || []).map((h) => refang(h).toLowerCase());
  const installerExact = new Set((hostsRaw.installerExact || []).map((h) => refang(h).toLowerCase()));
  const installerPaths = (hostsRaw.installerPaths || []).map((h) => refang(h).toLowerCase());
  const registries = (hostsRaw.registries || []).map((h) => refang(h).toLowerCase());
  const installerOwners = new Set((hostsRaw.installerOwners || []).map((o) => String(o).toLowerCase()));
  // Publishers in the well-known index: nocap can say who they are, not that they are safe.
  const knownOwners = new Set((known.repos || []).map((r) => String(r.repo || '').split('/')[0].toLowerCase()).filter(Boolean));

  // One regex that finds any known-bad host mentioned as plain text.
  const badHostRe = badHosts.size
    ? new RegExp('(?<![A-Za-z0-9.-])(' + [...badHosts.keys()].map(escapeRegex).join('|') + ')(?![A-Za-z0-9-])', 'gi')
    : null;

  // Parent domains of the known-bad hosts, for a cheap literal pre-check.
  const badHostHints = [...new Set([...badHosts.keys()].map((h) => h.split('.').slice(-2).join('.')))];

  cache = { iocs, hashes, badHosts, badRepos, markers, artifacts, kits, hostLists, collectorPaths, installerExact, installerPaths, installerOwners, knownOwners, registries, badHostRe, badHostHints, known };
  return cache;
}

const suffixMatch = (host, list) => list.find((d) => host === d || host.endsWith('.' + d));

const PRIVATE_IP = /^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$|172\.(1[6-9]|2\d|3[01])\.)/;
// Addresses reserved for documentation, plus the public resolvers that show up in every network example.
const HARMLESS_IP = /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|255\.255\.255\.255$|(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9|93\.184\.216\.34|100\.100\.100\.200)$)/;

/**
 * Classify a host name. Returns { cls, match } where cls is one of:
 * known-bad, tunnel, collector, paste, throwaway, shortener, iplookup,
 * rawip, punycode, local, installer, other.
 */
export function classifyHost(hostRaw, pathRaw = '') {
  const intel = loadIntel();
  const host = String(hostRaw || '').toLowerCase().replace(/\.$/, '');
  if (!host) return { cls: 'other' };
  if (intel.badHosts.has(host)) return { cls: 'known-bad', match: host, ioc: intel.badHosts.get(host) };
  for (const [bad, ioc] of intel.badHosts) if (host.endsWith('.' + bad)) return { cls: 'known-bad', match: bad, ioc };
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host === '[::1]') return { cls: 'local' };
  // Names reserved for documentation and tests never resolve to a real server. The bare ".example"
  // ending is left out on purpose: it cannot resolve either, which makes it the one safe way to
  // write "some stranger's server" in a test or a sample, and it is scored like any stranger.
  if (/(^|\.)(example\.(com|org|net)|invalid|test)$/.test(host)) return { cls: 'local' };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return PRIVATE_IP.test(host) ? { cls: 'local' } : HARMLESS_IP.test(host) ? { cls: 'other' } : { cls: 'rawip', match: host };
  if (/^\[[0-9a-f:]+\]$/.test(host)) return { cls: 'rawip', match: host };
  const full = host + String(pathRaw || '').toLowerCase();
  for (const p of intel.collectorPaths) if (full.startsWith(p) || full.includes('.' + p)) return { cls: 'collector', match: p };
  let m;
  if ((m = suffixMatch(host, intel.hostLists.tunnel))) return { cls: 'tunnel', match: m };
  if ((m = suffixMatch(host, intel.hostLists.collector))) return { cls: 'collector', match: m };
  if ((m = suffixMatch(host, intel.hostLists.paste))) return { cls: 'paste', match: m };
  if ((m = suffixMatch(host, intel.hostLists.throwaway))) return { cls: 'throwaway', match: m };
  if ((m = suffixMatch(host, intel.hostLists.shortener))) return { cls: 'shortener', match: m };
  if ((m = suffixMatch(host, intel.hostLists.ipLookup))) return { cls: 'iplookup', match: m };
  if (host.split('.').some((label) => label.startsWith('xn--'))) return { cls: 'punycode', match: host };
  if ((m = suffixMatch(host, intel.hostLists.installer))) return { cls: 'installer', match: m };
  if (intel.installerExact.has(host)) return { cls: 'installer', match: host };
  for (const p of intel.installerPaths) if (full.startsWith(p)) return { cls: 'installer', match: p };
  return { cls: 'other' };
}

// ------------------------------------------- who is behind an address

let scanSource = { owner: '', host: '' };

/** Tell the classifier what is being scanned, so it can recognise the publisher's own addresses. */
export function setScanSource(source = {}) {
  scanSource = { owner: String(source.owner || '').toLowerCase(), host: String(source.host || '').toLowerCase() };
}

const RISKY_CLASSES = new Set(['tunnel', 'collector', 'paste', 'rawip', 'shortener', 'throwaway', 'punycode']);
const GITHUB_CONTENT = /^(?:raw\.githubusercontent\.com|github\.com|www\.github\.com|codeload\.github\.com|media\.githubusercontent\.com|objects\.githubusercontent\.com)$/;
const GITHUB_GIST = /^gist\.github(?:usercontent)?\.com$/;

/**
 * How far to trust code fetched from this address. Returns { trust, cls, host, owner }:
 *   known-bad  on a published malware list
 *   risky      a tunnel, paste site, bare IP, shortener or throwaway host
 *   allow      a household-name installer, or an address that can never reach a real server
 *   own        the publisher's own address, and the publisher is in the well-known index
 *   unknown    everything else: nocap cannot say who serves it
 */
export function trustOf(u) {
  const intel = loadIntel();
  const host = String(u.host || '').toLowerCase();
  const c = classifyHost(host, u.path);
  if (c.cls === 'known-bad') return { trust: 'known-bad', cls: c.cls, host };
  if (GITHUB_GIST.test(host)) return { trust: 'risky', cls: 'paste', host };
  if (RISKY_CLASSES.has(c.cls)) return { trust: 'risky', cls: c.cls, host };
  if (c.cls === 'local') return { trust: 'allow', cls: c.cls, host };
  if (GITHUB_CONTENT.test(host)) {
    // On GitHub the host says nothing. The account in the path is who serves it.
    const owner = (String(u.path || '').split('/')[1] || '').toLowerCase();
    if (!owner) return { trust: 'unknown', cls: 'other', host };
    if (intel.installerOwners.has(owner) || intel.knownOwners.has(owner)) return { trust: 'allow', cls: 'installer', host, owner };
    if (scanSource.owner && owner === scanSource.owner) return { trust: intel.knownOwners.has(owner) ? 'own' : 'unknown', cls: 'other', host, owner, same: true };
    return { trust: 'unknown', cls: 'other', host, owner };
  }
  if (c.cls === 'installer') return { trust: 'allow', cls: c.cls, host };
  if (scanSource.owner && intel.knownOwners.has(scanSource.owner)) {
    // stripe/ai fetching from cli.stripe.com: the main label of the domain is the publisher's own name.
    const labels = host.split('.');
    const main = labels.length >= 2 ? labels[labels.length - 2] : '';
    if (main && main === scanSource.owner) return { trust: 'own', cls: 'other', host };
  }
  if (scanSource.host && (host === scanSource.host || host.endsWith('.' + scanSource.host))) return { trust: 'unknown', cls: 'other', host, same: true };
  return { trust: 'unknown', cls: 'other', host };
}

/** Severity for "fetch code from this address and run it", by who serves it. */
export function remoteSeverity(trust, order = true) {
  if (trust === 'risky' || trust === 'known-bad') return order ? 'critical' : 'high';
  if (trust === 'allow' || trust === 'own') return 'low';
  return order ? 'high' : 'medium';
}

const URL_RE = /\b(https?|wss?|ftp):\/\/([^\s"'`<>()\[\]{}\\,;|^]+)/gi;

/** Extract URLs from text as { url, scheme, host, path, index }. */
export function extractUrls(text, limit = 400) {
  const out = [];
  URL_RE.lastIndex = 0;
  let m;
  while ((m = URL_RE.exec(text)) && out.length < limit) {
    let rest = m[2].replace(/[.,:!?*_~]+$/, '');
    const at = rest.indexOf('@');
    const slash = rest.search(/[\/?#]/);
    if (at >= 0 && (slash < 0 || at < slash)) rest = rest.slice(at + 1);
    const cut = rest.search(/[\/?#]/);
    let host = (cut < 0 ? rest : rest.slice(0, cut)).toLowerCase();
    const path = cut < 0 ? '' : rest.slice(cut);
    if (!host.startsWith('[')) host = host.replace(/:\d+$/, '');
    if (!host || /[^a-z0-9.\-[\]:_]/.test(host) || host.includes('..')) continue;
    if (/[${%]/.test(m[2].slice(0, host.length + 1))) continue;
    out.push({ url: `${m[1]}://${rest}`, scheme: m[1].toLowerCase(), host, path, index: m.index });
  }
  return out;
}

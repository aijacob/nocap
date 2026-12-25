// nocap: shared helpers. Zero dependencies, Node 18+.
import { createHash } from 'node:crypto';

export const VERSION = '1.0.0';

export class NocapError extends Error {
  constructor(message, code = 'error') {
    super(message);
    this.name = 'NocapError';
    this.code = code;
  }
}

export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const sevRank = (s) => SEVERITIES.indexOf(s);
export const maxSeverity = (a, b) => (sevRank(a) <= sevRank(b) ? a : b);

/** Lower a severity by n steps, never below "low". */
export function downgrade(sev, steps = 1) {
  const i = Math.min(sevRank(sev) + steps, SEVERITIES.indexOf('low'));
  return SEVERITIES[Math.max(i, sevRank(sev))];
}

// ---------------------------------------------------------------- text

/** True when a buffer is very unlikely to be human-readable text. */
export function looksBinary(buf) {
  if (!buf || buf.length === 0) return false;
  if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) return false;
  const n = Math.min(buf.length, 8192);
  let odd = 0;
  for (let i = 0; i < n; i++) {
    const c = buf[i];
    if (c === 0) return true;
    if (c < 7 || (c > 13 && c < 27) || (c > 27 && c < 32)) odd++;
  }
  return odd / n > 0.1;
}

/** Decode text, honouring UTF-8 and UTF-16 byte order marks. */
export function decodeText(buf) {
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return buf.subarray(3).toString('utf8');
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString('utf16le');
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2));
    if (swapped.length % 2 === 0) swapped.swap16();
    return swapped.toString('utf16le');
  }
  return buf.toString('utf8');
}

/** Offsets at which each line starts. */
export function lineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

/** 1-based line number for a character offset. */
export function lineAt(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function lineText(text, starts, line) {
  const from = starts[line - 1] ?? 0;
  const to = line < starts.length ? starts[line] - 1 : text.length;
  return text.slice(from, to).replace(/\r$/, '');
}

// Characters a reader cannot see: controls, zero-width, bidi, tags, fillers.
const INVISIBLE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB]|\uDB40[\uDC00-\uDDEF]/g;

/**
 * Make untrusted text safe to print: invisible characters become a visible
 * marker, whitespace collapses, and the result is clipped.
 */
export function visible(str, max = 140) {
  let hidden = 0;
  let out = String(str)
    .replace(INVISIBLE, () => {
      hidden++;
      return '\u0001';
    })
    .replace(/\u0001+/g, (run) => `[${run.length} hidden]`)
    .replace(/\s+/g, ' ')
    .trim();
  if (out.length > max) out = out.slice(0, max - 3).trimEnd() + '...';
  return out;
}

/** Strict label for output an agent reads: nothing but plain path characters. */
export function safeLabel(str, max = 96) {
  let out = String(str ?? '').replace(/[^A-Za-z0-9 ._\/@:+#=()[\],!-]/g, '?');
  if (out.length > max) out = out.slice(0, max - 3) + '...';
  return out;
}

export function clip(str, max) {
  const s = String(str);
  return s.length > max ? s.slice(0, max - 3) + '...' : s;
}

/** Edit distance with adjacent swaps counted as one edit. Gives up past `max`. */
export function editDistance(a, b, max = 3) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2 = null;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (prev2 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[b.length];
}

export function humanBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

export function daysBetween(a, b = Date.now()) {
  const t = typeof a === 'number' ? a : Date.parse(a);
  if (!Number.isFinite(t)) return null;
  return Math.floor((b - t) / 86400000);
}

/** Join fragments. Keeps literal signatures out of this source tree. */
export const frag = (...parts) => parts.flat().join('');

export const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Turn "a[.]b[.]c" back into "a.b.c". */
export const refang = (s) => s.replace(/\[\.\]/g, '.');

export function basename(p) {
  const i = p.lastIndexOf('/');
  return i < 0 ? p : p.slice(i + 1);
}

export function dirname(p) {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i);
}

export function extname(p) {
  const b = basename(p);
  const i = b.lastIndexOf('.');
  return i <= 0 ? '' : b.slice(i + 1).toLowerCase();
}

/** Normalise a relative path and refuse anything that climbs out. */
export function cleanRelPath(p) {
  const parts = [];
  for (const seg of String(p).replace(/\\/g, '/').split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') return null;
    parts.push(seg);
  }
  if (!parts.length) return null;
  if (/^[A-Za-z]:$/.test(parts[0])) return null;
  return parts.join('/');
}

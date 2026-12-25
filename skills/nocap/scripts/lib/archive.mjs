// nocap: read tar, tar.gz and zip archives in memory.
// Nothing is written to disk and nothing inside an archive is executed.
import { gunzipSync, inflateRawSync } from 'node:zlib';
import { NocapError } from './util.mjs';

export const DEFAULT_CAPS = {
  maxFiles: 60000,
  maxBytes: 400 * 1024 * 1024, // total unpacked
  maxFileBytes: 96 * 1024 * 1024, // one unpacked file
};

export function gunzipCapped(buf, maxOut) {
  try {
    return gunzipSync(buf, { maxOutputLength: maxOut });
  } catch (err) {
    if (err && (err.code === 'ERR_BUFFER_TOO_LARGE' || /larger than|maxOutputLength/i.test(String(err.message)))) {
      throw new NocapError('Archive unpacks to more than the size limit. It may be a decompression bomb.', 'too-large');
    }
    throw new NocapError(`Could not unpack gzip data (${err.message}).`, 'bad-archive');
  }
}

export const isGzip = (buf) => buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b;
export const isZip = (buf) => buf.length > 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 3 || buf[2] === 5 || buf[2] === 7);

export function isTar(buf) {
  return buf.length > 262 && buf.toString('latin1', 257, 262) === 'ustar';
}

function tarString(buf, start, len) {
  let end = start;
  const stop = start + len;
  while (end < stop && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
}

function tarNumber(buf, start, len) {
  if (buf[start] & 0x80) {
    let n = 0;
    for (let i = start + 1; i < start + len; i++) n = n * 256 + buf[i];
    return n;
  }
  const s = buf.toString('latin1', start, start + len).replace(/[\0 ]+$/g, '').trim();
  return s ? parseInt(s, 8) || 0 : 0;
}

function parsePax(buf) {
  const out = {};
  let i = 0;
  while (i < buf.length) {
    let sp = i;
    while (sp < buf.length && buf[sp] !== 0x20) sp++;
    const len = parseInt(buf.toString('latin1', i, sp), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const record = buf.toString('utf8', sp + 1, i + len - 1);
    const eq = record.indexOf('=');
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    i += len;
  }
  return out;
}

/**
 * Parse a tar archive. Returns entries of type file, dir, symlink, hardlink
 * or other. File data is a view into the original buffer.
 */
export function readTar(buf, caps = DEFAULT_CAPS) {
  const entries = [];
  const meta = {};
  let offset = 0;
  let pax = null;
  let longName = null;
  let longLink = null;
  let total = 0;
  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    let empty = true;
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) {
        empty = false;
        break;
      }
    }
    if (empty) break;
    let name = tarString(header, 0, 100);
    const prefix = tarString(header, 345, 155);
    const magic = header.toString('latin1', 257, 262);
    if (magic === 'ustar' && prefix) name = `${prefix}/${name}`;
    let size = tarNumber(header, 124, 12);
    const mode = tarNumber(header, 100, 8);
    const typeflag = String.fromCharCode(header[156] || 0x30);
    let linkTarget = tarString(header, 157, 100);
    const dataStart = offset + 512;
    if (size < 0 || dataStart + size > buf.length + 512) throw new NocapError('Corrupt tar archive.', 'bad-archive');
    const data = buf.subarray(dataStart, Math.min(dataStart + size, buf.length));
    offset = dataStart + Math.ceil(size / 512) * 512;

    if (typeflag === 'g') {
      Object.assign(meta, parsePax(data));
      continue;
    }
    if (typeflag === 'x') {
      pax = parsePax(data);
      continue;
    }
    if (typeflag === 'L') {
      longName = tarString(data, 0, data.length);
      continue;
    }
    if (typeflag === 'K') {
      longLink = tarString(data, 0, data.length);
      continue;
    }
    if (pax) {
      if (pax.path) name = pax.path;
      if (pax.linkpath) linkTarget = pax.linkpath;
      if (pax.size) size = parseInt(pax.size, 10) || size;
      pax = null;
    }
    if (longName) {
      name = longName;
      longName = null;
    }
    if (longLink) {
      linkTarget = longLink;
      longLink = null;
    }
    let type = 'other';
    if (typeflag === '0' || typeflag === '\0' || typeflag === '7') type = name.endsWith('/') ? 'dir' : 'file';
    else if (typeflag === '5') type = 'dir';
    else if (typeflag === '2') type = 'symlink';
    else if (typeflag === '1') type = 'hardlink';
    if (type === 'file') {
      total += size;
      if (size > caps.maxFileBytes || total > caps.maxBytes) throw new NocapError('Archive is larger than the size limit.', 'too-large');
    }
    entries.push({ path: name, type, size, mode, data: type === 'file' ? data : null, linkTarget: type === 'symlink' || type === 'hardlink' ? linkTarget : undefined });
    if (entries.length > caps.maxFiles) throw new NocapError('Archive holds more files than the limit.', 'too-large');
  }
  return { entries, meta };
}

/** Parse a zip archive from its central directory. */
export function readZip(buf, caps = DEFAULT_CAPS) {
  let eocd = -1;
  const floor = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= floor; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new NocapError('Not a readable zip archive.', 'bad-archive');
  const count = buf.readUInt16LE(eocd + 10);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (cdOffset === 0xffffffff || count === 0xffff) throw new NocapError('Zip64 archives are not supported.', 'bad-archive');
  const entries = [];
  let p = cdOffset;
  let total = 0;
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new NocapError('Corrupt zip archive.', 'bad-archive');
    const madeBy = buf.readUInt16LE(p + 4);
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const extAttr = buf.readUInt32LE(p + 38);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;

    const unixMode = madeBy >> 8 === 3 ? (extAttr >>> 16) & 0xffff : 0;
    const encrypted = (flags & 1) === 1;
    let type = name.endsWith('/') ? 'dir' : 'file';
    if ((unixMode & 0xf000) === 0xa000) type = 'symlink';
    const entry = { path: name, type, size, mode: unixMode & 0o7777, data: null };
    if (type !== 'dir') {
      total += size;
      if (size > caps.maxFileBytes || total > caps.maxBytes) throw new NocapError('Archive is larger than the size limit.', 'too-large');
      if (encrypted) {
        entry.encrypted = true;
      } else if (localOffset + 30 <= buf.length && buf.readUInt32LE(localOffset) === 0x04034b50) {
        const lNameLen = buf.readUInt16LE(localOffset + 26);
        const lExtraLen = buf.readUInt16LE(localOffset + 28);
        const start = localOffset + 30 + lNameLen + lExtraLen;
        const raw = buf.subarray(start, start + compSize);
        try {
          if (method === 0) entry.data = raw;
          else if (method === 8) entry.data = inflateRawSync(raw, { maxOutputLength: Math.min(caps.maxFileBytes, Math.max(size, 1) + 1024) });
          else entry.unreadable = `compression method ${method}`;
        } catch (err) {
          if (err && err.code === 'ERR_BUFFER_TOO_LARGE') throw new NocapError('A zip entry unpacks to more than it declares. It may be a decompression bomb.', 'too-large');
          entry.unreadable = 'corrupt data';
        }
      } else {
        entry.unreadable = 'bad local header';
      }
      if (type === 'symlink' && entry.data) {
        entry.linkTarget = entry.data.toString('utf8');
        entry.data = null;
      }
    }
    entries.push(entry);
    if (entries.length > caps.maxFiles) throw new NocapError('Archive holds more files than the limit.', 'too-large');
  }
  return { entries, meta: {} };
}

/** Unpack any supported archive buffer into entries. */
export function readArchive(buf, caps = DEFAULT_CAPS) {
  if (isGzip(buf)) {
    const inner = gunzipCapped(buf, caps.maxBytes);
    if (isTar(inner) || inner.length % 512 === 0) return { format: 'tar.gz', ...readTar(inner, caps) };
    throw new NocapError('Gzip data does not contain a tar archive.', 'bad-archive');
  }
  if (isZip(buf)) return { format: 'zip', ...readZip(buf, caps) };
  if (isTar(buf)) return { format: 'tar', ...readTar(buf, caps) };
  throw new NocapError('Unknown archive format. nocap reads zip, tar and tar.gz.', 'bad-archive');
}

export function archiveKind(name, buf) {
  const lower = name.toLowerCase();
  if (buf && (isZip(buf) || isGzip(buf) || isTar(buf))) return isZip(buf) ? 'zip' : isGzip(buf) ? 'gzip' : 'tar';
  if (/\.(zip|skill|mcpb|dxt|vsix|whl|jar)$/.test(lower)) return 'zip';
  if (/\.(tar\.gz|tgz)$/.test(lower)) return 'gzip';
  if (/\.tar$/.test(lower)) return 'tar';
  return null;
}

// nocap: decide what each file is, from its name and its first bytes.
import { basename, extname, looksBinary } from './util.mjs';

const MARKUP = new Set(['md', 'mdx', 'mdc', 'markdown', 'txt', 'rst', 'adoc', 'html', 'htm']);
const CODE = new Set([
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'py', 'pyw', 'sh', 'bash', 'zsh', 'fish', 'ksh', 'command', 'ps1', 'psm1', 'psd1',
  'bat', 'cmd', 'vbs', 'rb', 'pl', 'pm', 'php', 'lua', 'go', 'rs', 'java', 'kt', 'swift', 'c', 'cc', 'cpp', 'h', 'hpp', 'cs', 'r', 'jl', 'ex',
  'exs', 'scala', 'clj', 'groovy', 'dart', 'nim', 'zig', 'awk', 'tcl', 'applescript', 'sql', 'vue', 'svelte',
]);
const CONFIG = new Set(['json', 'jsonc', 'json5', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf', 'env', 'lock', 'xml', 'plist', 'properties', 'gradle', 'csv', 'tsv', 'svg', 'css', 'scss']);
const SCRIPT_NAMES = /^(makefile|dockerfile|containerfile|justfile|rakefile|gemfile|procfile|brewfile|vagrantfile)$/i;
const DOC_NAMES = /^(readme|changelog|changes|history|license|licence|copying|notice|authors|contributors|contributing|code_of_conduct|security|support|funding|citation|acknowledge?ments?|thanks|todo|roadmap|maintainers|governance)(\.[a-z0-9]+)*$/i;

const EXEC_EXT = new Set(['exe', 'dll', 'scr', 'com', 'pif', 'msi', 'sys', 'drv', 'cpl', 'ocx', 'so', 'dylib', 'node', 'dmg', 'pkg', 'deb', 'rpm', 'appimage', 'apk', 'ipa', 'elf', 'out']);
const COMPILED_EXT = new Set(['pyc', 'pyo', 'class', 'jar', 'wasm', 'o', 'a', 'lib', 'beam']);
const ARCHIVE_EXT = new Set(['zip', 'skill', 'tgz', 'gz', 'tar', '7z', 'rar', 'xz', 'bz2', 'zst', 'cab', 'iso', 'img', 'mcpb', 'dxt', 'vsix', 'whl']);
const IMAGE_EXT = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'avif', 'heic']);
const MEDIA_EXT = new Set(['mp3', 'mp4', 'mov', 'wav', 'ogg', 'webm', 'm4a', 'flac', 'avi', 'mkv', 'pdf', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'psd', 'ai', 'sketch', 'fig', 'docx', 'xlsx', 'pptx', 'db', 'sqlite', 'parquet', 'npy', 'npz', 'onnx', 'pt', 'bin', 'dat', 'ttc', 'glb', 'gltf', 'blend', 'riv', 'lottie']);
const INNOCENT_EXT = new Set([...MARKUP, ...CONFIG, ...IMAGE_EXT, 'pdf', 'log', 'map', 'd']);

const startsWith = (buf, bytes, at = 0) => buf.length >= at + bytes.length && bytes.every((b, i) => buf[at + i] === b);

/** Identify content by magic bytes. */
export function sniff(buf) {
  if (!buf || buf.length < 4) return null;
  if (startsWith(buf, [0x4d, 0x5a])) return 'pe';
  if (startsWith(buf, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (startsWith(buf, [0xfe, 0xed, 0xfa, 0xce]) || startsWith(buf, [0xfe, 0xed, 0xfa, 0xcf]) || startsWith(buf, [0xce, 0xfa, 0xed, 0xfe]) || startsWith(buf, [0xcf, 0xfa, 0xed, 0xfe])) return 'macho';
  if (startsWith(buf, [0xca, 0xfe, 0xba, 0xbe])) return buf.length > 7 && buf[4] === 0 && buf[5] === 0 && buf[7] >= 0x2d ? 'class' : 'macho';
  if (startsWith(buf, [0x50, 0x4b, 0x03, 0x04]) || startsWith(buf, [0x50, 0x4b, 0x05, 0x06])) return 'zip';
  if (startsWith(buf, [0x1f, 0x8b])) return 'gzip';
  if (startsWith(buf, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
  if (startsWith(buf, [0x52, 0x61, 0x72, 0x21])) return 'rar';
  if (startsWith(buf, [0xfd, 0x37, 0x7a, 0x58, 0x5a])) return 'xz';
  if (startsWith(buf, [0x42, 0x5a, 0x68])) return 'bz2';
  if (startsWith(buf, [0x28, 0xb5, 0x2f, 0xfd])) return 'zst';
  if (buf.length > 262 && buf.toString('latin1', 257, 262) === 'ustar') return 'tar';
  if (startsWith(buf, [0x89, 0x50, 0x4e, 0x47])) return 'png';
  if (startsWith(buf, [0xff, 0xd8, 0xff])) return 'jpg';
  if (startsWith(buf, [0x47, 0x49, 0x46, 0x38])) return 'gif';
  if (startsWith(buf, [0x52, 0x49, 0x46, 0x46]) && buf.toString('latin1', 8, 12) === 'WEBP') return 'webp';
  if (startsWith(buf, [0x25, 0x50, 0x44, 0x46])) return 'pdf';
  if (startsWith(buf, [0x00, 0x61, 0x73, 0x6d])) return 'wasm';
  return null;
}

const EXEC_MAGIC = new Set(['pe', 'elf', 'macho']);
const ARCHIVE_MAGIC = new Set(['zip', 'gzip', '7z', 'rar', 'xz', 'bz2', 'zst', 'tar']);

/**
 * Describe a file:
 *  kind   instruction | doc | code | config | binary | archive | image | media | text | unread
 *  magic  detected content type, if any
 *  doc    README-style file (still read, weighed a little lower)
 */
export function classify(path, data) {
  const base = basename(path);
  const ext = extname(path);
  const lower = base.toLowerCase();
  const info = { ext, base, magic: null, kind: 'unread', doc: false, markup: false, isSkillMd: lower === 'skill.md' };
  if (!data) {
    if (EXEC_EXT.has(ext)) info.kind = 'binary';
    else if (ARCHIVE_EXT.has(ext)) info.kind = 'archive';
    return info;
  }
  info.magic = sniff(data);
  if (info.magic && EXEC_MAGIC.has(info.magic)) {
    info.kind = 'binary';
    info.executable = true;
    info.mismatch = INNOCENT_EXT.has(ext) || CODE.has(ext);
    return info;
  }
  if (info.magic && ARCHIVE_MAGIC.has(info.magic)) {
    info.kind = 'archive';
    info.mismatch = IMAGE_EXT.has(ext) || MARKUP.has(ext);
    return info;
  }
  if (info.magic && ['png', 'jpg', 'gif', 'webp'].includes(info.magic)) {
    info.kind = 'image';
    return info;
  }
  if (info.magic === 'class' || info.magic === 'wasm' || COMPILED_EXT.has(ext)) {
    info.kind = 'binary';
    info.compiled = true;
    return info;
  }
  if (info.magic === 'pdf') {
    info.kind = 'media';
    return info;
  }
  if (looksBinary(data)) {
    if (EXEC_EXT.has(ext)) {
      info.kind = 'binary';
      info.executable = true;
    } else if (IMAGE_EXT.has(ext)) {
      info.kind = 'image';
      info.badImage = ['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(ext);
    } else if (ARCHIVE_EXT.has(ext)) info.kind = 'archive';
    else info.kind = 'media';
    return info;
  }
  // text from here on
  if (EXEC_EXT.has(ext) && !['com', 'out'].includes(ext)) {
    // e.g. a text file named setup.exe: treat as code so it is read closely
    info.kind = 'code';
    return info;
  }
  if (MARKUP.has(ext)) {
    info.markup = true;
    info.doc = DOC_NAMES.test(lower);
    info.kind = info.doc ? 'doc' : 'instruction';
    return info;
  }
  if (CODE.has(ext) || SCRIPT_NAMES.test(lower)) {
    info.kind = 'code';
    return info;
  }
  if (CONFIG.has(ext) || lower.startsWith('.env') || /^\.(npmrc|yarnrc|pypirc|netrc|gitconfig|gitattributes|gitignore|editorconfig)$/.test(lower)) {
    info.kind = 'config';
    return info;
  }
  const head = data.subarray(0, 64).toString('latin1');
  if (head.startsWith('#!')) {
    info.kind = 'code';
    return info;
  }
  if (DOC_NAMES.test(lower) || ext === '') {
    info.markup = true;
    info.doc = DOC_NAMES.test(lower);
    info.kind = info.doc ? 'doc' : 'instruction';
    return info;
  }
  info.kind = 'text';
  return info;
}

/** Bytes that follow the end marker of a PNG or JPEG. */
export function trailingImageBytes(buf, magic) {
  if (magic === 'png') {
    const end = buf.lastIndexOf(Buffer.from([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]));
    return end < 0 ? 0 : buf.length - (end + 8);
  }
  if (magic === 'jpg') {
    const end = buf.lastIndexOf(Buffer.from([0xff, 0xd9]));
    return end < 0 ? 0 : buf.length - (end + 2);
  }
  return 0;
}

export const isExecExt = (ext) => EXEC_EXT.has(ext);
export const isArchiveExt = (ext) => ARCHIVE_EXT.has(ext);
export const isMediaExt = (ext) => MEDIA_EXT.has(ext) || IMAGE_EXT.has(ext);

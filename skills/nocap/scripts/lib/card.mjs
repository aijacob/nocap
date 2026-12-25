// nocap: the skill facts card and the badge, as standalone SVG.
import { VERDICTS, factRows } from './report.mjs';
import { VERSION, plural, safeLabel } from './util.mjs';

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const TONE = { block: { main: '#FF5A4F', soft: '#3A1512', ink: '#FFD8D4' }, review: { main: '#FFB020', soft: '#3A2A08', ink: '#FFE9BF' }, pass: { main: '#3DDC84', soft: '#0E3220', ink: '#CFF7DF' } };
const FONT = "ui-sans-serif, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";
const MONO = "ui-monospace, 'SF Mono', 'Cascadia Mono', Menlo, Consolas, monospace";

const clipTo = (s, n) => (s.length > n ? s.slice(0, n - 1) + '\u2026' : s);

/**
 * The nocap mark: a struck-through ring, the "o" of "no". Returned as SVG
 * markup that fits a square of `size` at (x, y).
 */
export function mark(x, y, size, color = '#3DDC84') {
  const s = size / 64;
  return `<g transform="translate(${x} ${y}) scale(${s})" fill="none" stroke="${color}" stroke-width="9" stroke-linecap="round"><circle cx="32" cy="32" r="19"/><path d="M13 53L51 11"/></g>`;
}

/** A card that sums a report up. Width 720, height depends on the number of rows. */
export function renderCard(report, opts = {}) {
  const tone = TONE[report.verdict];
  const v = VERDICTS[report.verdict];
  const rows = factRows(report);
  const W = 720;
  const top = 148;
  const rowH = 34;
  const H = top + rows.length * rowH + 112;
  const name = clipTo(safeLabel(report.source.display, 120), 46);
  const sub = report.source.commit ? `commit ${String(report.source.commit).slice(0, 12)}` : report.source.type === 'web' ? 'website' : report.source.type === 'archive' ? 'archive' : report.source.type === 'local' ? 'local folder' : '';
  const date = (opts.date || report.scannedAt || '').slice(0, 10);
  const c = report.counts;
  const P = [];
  P.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="nocap skill facts for ${esc(name)}: ${esc(v.label)}">`);
  P.push(`<clipPath id="nocap-card"><rect width="${W}" height="${H}" rx="18"/></clipPath>`);
  P.push(`<g clip-path="url(#nocap-card)"><rect width="${W}" height="${H}" fill="#0E0F12"/><rect width="8" height="${H}" fill="${tone.main}"/></g>`);
  P.push(`<rect x="0.5" y="0.5" width="${W - 1}" height="${H - 1}" rx="17.5" fill="none" stroke="#2A2C33"/>`);
  P.push(mark(38, 34, 34, tone.main));
  P.push(`<text x="82" y="50" font-family="${FONT}" font-size="13" font-weight="700" letter-spacing="2.6" fill="#8B8F9A">SKILL FACTS</text>`);
  P.push(`<text x="82" y="68" font-family="${FONT}" font-size="12" fill="#5E626C">checked by nocap ${esc(VERSION)}${date ? ` on ${esc(date)}` : ''}</text>`);
  // verdict pill
  const pillW = 22 + v.label.length * 13.5 + 22;
  P.push(`<rect x="${W - 40 - pillW}" y="32" width="${pillW}" height="40" rx="20" fill="${tone.soft}" stroke="${tone.main}" stroke-width="1.5"/>`);
  P.push(`<text x="${W - 40 - pillW / 2}" y="58" text-anchor="middle" font-family="${FONT}" font-size="18" font-weight="800" letter-spacing="1.5" fill="${tone.main}">${esc(v.label)}</text>`);
  P.push(`<text x="40" y="112" font-family="${FONT}" font-size="26" font-weight="700" fill="#F4F1EA">${esc(name)}</text>`);
  if (sub) P.push(`<text x="${W - 40}" y="112" text-anchor="end" font-family="${MONO}" font-size="13" fill="#8B8F9A">${esc(sub)}</text>`);
  P.push(`<rect x="40" y="128" width="${W - 80}" height="3" fill="#F4F1EA"/>`);
  rows.forEach(([k, val, t], i) => {
    const y = top + i * rowH;
    const color = t === 'warn' ? tone.main === '#3DDC84' ? '#FFB020' : tone.main : t === 'ok' ? '#8B8F9A' : '#F4F1EA';
    P.push(`<text x="40" y="${y + 22}" font-family="${FONT}" font-size="15" fill="#C9CBD1">${esc(k)}</text>`);
    P.push(`<text x="${W - 40}" y="${y + 22}" text-anchor="end" font-family="${FONT}" font-size="15" font-weight="${t === 'ok' ? 400 : 600}" fill="${color}">${esc(clipTo(val, 52))}</text>`);
    P.push(`<rect x="40" y="${y + rowH - 1}" width="${W - 80}" height="1" fill="#24262C"/>`);
  });
  const fy = top + rows.length * rowH + 18;
  P.push(`<rect x="40" y="${fy - 12}" width="${W - 80}" height="3" fill="#F4F1EA"/>`);
  const cells = [
    [String(c.critical), 'critical', c.critical ? '#FF5A4F' : '#5E626C'],
    [String(c.high), 'high', c.high ? '#FFB020' : '#5E626C'],
    [String(c.medium), 'worth knowing', c.medium ? '#F4F1EA' : '#5E626C'],
    [String(report.stats.read), report.stats.read === 1 ? 'file read' : 'files read', '#F4F1EA'],
  ];
  cells.forEach(([n, label, color], i) => {
    const x = 40 + i * ((W - 80) / 4);
    P.push(`<text x="${x}" y="${fy + 34}" font-family="${FONT}" font-size="30" font-weight="800" fill="${color}">${esc(n)}</text>`);
    P.push(`<text x="${x}" y="${fy + 56}" font-family="${FONT}" font-size="12" letter-spacing="0.6" fill="#8B8F9A">${esc(label.toUpperCase())}</text>`);
  });
  P.push(`<text x="40" y="${H - 18}" font-family="${FONT}" font-size="11" fill="#5E626C">${esc(clipTo(`${v.word}. ${report.headline}`, 104))}</text>`);
  P.push('</svg>');
  return P.join('\n') + '\n';
}

/** A small flat badge: "nocap | NO CAP". */
export function renderBadge(report) {
  const tone = TONE[report.verdict];
  const label = 'nocap';
  const value = VERDICTS[report.verdict].label.toLowerCase();
  const lw = 52;
  const vw = 16 + value.length * 7.2;
  const W = Math.round(lw + vw);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="20" viewBox="0 0 ${W} 20" role="img" aria-label="nocap: ${esc(value)}"><title>nocap: ${esc(value)}</title><clipPath id="r"><rect width="${W}" height="20" rx="4"/></clipPath><g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#16181D"/><rect x="${lw}" width="${W - lw}" height="20" fill="${tone.main}"/></g><g font-family="Verdana, Geneva, DejaVu Sans, sans-serif" font-size="11" text-anchor="middle"><text x="${lw / 2}" y="14" fill="#F4F1EA">${label}</text><text x="${lw + (W - lw) / 2}" y="14" fill="#0E0F12" font-weight="bold">${esc(value)}</text></g></svg>\n`;
}

export { plural };

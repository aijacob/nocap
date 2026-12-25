#!/usr/bin/env node
// Regenerates skills/nocap/references/rules.md from the rule catalog.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { RULES, CATEGORIES } from '../skills/nocap/scripts/lib/rules.mjs';

const out = fileURLToPath(new URL('../skills/nocap/references/rules.md', import.meta.url));
const L = ['# nocap rules', '', `${Object.keys(RULES).length} rules in ${Object.keys(CATEGORIES).length} groups. Generated from \`scripts/lib/rules.mjs\` by \`tools/build-rules-doc.mjs\`. Do not edit by hand.`, ''];
L.push('Severity decides the verdict: any **critical** finding means `CAP` (block), any **high** finding means `SUS` (review), everything else is a note.', '');
L.push('A finding can rank lower than its default. Text that is quoted as an example, sits in a README or a test folder, or lives in a comment is weighed down. A finding can also rank higher when it is part of a chain, for example when the instructions send the agent to the very file that does the damage.', '');
L.push('## Contents', '');
for (const [cat, title] of Object.entries(CATEGORIES)) L.push(`- [${title}](#${title.toLowerCase().replace(/[^a-z0-9 ]/g, '').replace(/ /g, '-')})`);
L.push('');
for (const [cat, title] of Object.entries(CATEGORIES)) {
  L.push(`## ${title}`, '', '| Rule | Default | What it means | Why it matters |', '| :-- | :-- | :-- | :-- |');
  for (const r of Object.values(RULES).filter((x) => x.category === cat)) L.push(`| \`${r.id}\` | ${r.severity} | ${r.title} | ${r.why} |`);
  L.push('');
}
writeFileSync(out, L.join('\n'));
console.error(`wrote ${out}`);

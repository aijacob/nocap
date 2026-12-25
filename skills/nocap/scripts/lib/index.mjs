// nocap: public entry points.
import { loadTarget } from './sources.mjs';
import { analyze, finalize } from './scan.mjs';
import { checkProvenance, verifyBundledPackages, verifyRunners } from './provenance.mjs';

/**
 * Vet one source: a folder, an archive, owner/repo, or a URL.
 * Options: offline, skill, all, githubToken, fetchImpl, sourceRepo.
 */
export async function vet(input, opts = {}) {
  const started = Date.now();
  const target = await loadTarget(input, opts);
  const ctx = analyze(target, opts);
  await checkProvenance(ctx, opts);
  await verifyBundledPackages(ctx, opts);
  await verifyRunners(ctx, opts);
  return finalize(ctx, started);
}

export { loadTarget, analyze, finalize };
export { parseSource } from './sources.mjs';
export { RULES, CATEGORIES, rule } from './rules.mjs';
export { NocapError, VERSION } from './util.mjs';

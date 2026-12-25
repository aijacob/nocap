# Contributing

Thanks for helping. nocap has two goals that pull against each other: catch real attacks, and stay quiet on honest skills. Every change is judged against both.

## Setup

```bash
git clone https://github.com/aijacob/nocap
cd nocap
node --test
node skills/nocap/scripts/nocap.mjs . --offline   # nocap checks itself
```

Node.js 18 or newer. There is nothing to install: nocap has no dependencies, and that is a rule, not an accident.

## Layout

| Path | What it is |
| :-- | :-- |
| `skills/nocap/SKILL.md` | The skill: what an agent reads |
| `skills/nocap/scripts/nocap.mjs` | The command line tool |
| `skills/nocap/scripts/guard-hook.mjs` | The hook entry point |
| `skills/nocap/scripts/lib/` | The engine: `scan.mjs` (orchestration), `textscan.mjs` (prose), `codescan.mjs` (code), `remoterun.mjs` (code fetched at run time), `actions.mjs` (what instructions make the agent do), `components.mjs` (plugin parts and settings), `provenance.mjs` (publisher and registry checks), `rules.mjs` (the catalog) |
| `skills/nocap/data/` | Indicators, host lists and the well-known publishers index |
| `hooks/`, `.claude-plugin/` | The plugin |
| `action.yml` | The GitHub Action |
| `test/` | Tests. Fixtures are built at test time and are inert |
| `evals/` | Four cases that check what an agent does with the skill, for `claude plugin eval`. See `evals/README.md` |
| `tools/` | Maintenance scripts: the rules page, the field run, the images, the eval samples |

## Adding or changing a rule

1. Add the rule to `scripts/lib/rules.mjs` with a title and a reason a non-specialist can read.
2. Implement it, then add a sample to `test/coverage.test.mjs`. The build fails for a rule with no sample, and for a sample that does not fire.
3. Add the look-alike: honest text that shares the words and must stay quiet (`test/attacks.test.mjs` has a list).
4. Run it against real, popular skill repositories before you open the pull request: `node tools/field-run.mjs`. A rule that lights up on honest skills gets ignored, and then it protects nobody.
5. Regenerate the rules page: `node tools/build-rules-doc.mjs`.

## Adding an installer host

`skills/nocap/data/hosts.json` lists the addresses that are not strangers. A host belongs on `installer` only if nobody but the vendor can change what it serves. A domain that also hosts other people's deployments or uploads goes on `installerExact` or `installerPaths`, or not at all. For GitHub the account decides: add it to `installerOwners`. Say in the pull request what is installed from there.

## Rules for the repository itself

- No dependencies.
- Never execute, import or evaluate scanned content, in the tool or in tests.
- No live samples. Test fixtures use placeholder hosts, payloads that only set a flag, and campaign markers assembled from fragments.
- Indicators need a public report to point at.
- `node skills/nocap/scripts/nocap.mjs . --offline` must keep passing.

## False positives and missed detections

Both are bugs. Use the issue templates. For a live malicious sample, follow `SECURITY.md` instead of opening a public issue.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/aijacob/nocap/main/assets/logo-dark.png">
    <img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/logo-light.png" alt="nocap" width="290">
  </picture>
</p>

<h3 align="center">The security scanner for AI agent skills, plugins and MCP servers</h3>

<p align="center">Is that Claude, Cursor or Codex skill safe to install? One command tells you.<br>
Finds malware, prompt injection, hidden instructions and stolen-credential tricks <b>before</b> your agent runs them.</p>

<p align="center">
  <a href="https://github.com/aijacob/nocap/actions/workflows/ci.yml"><img src="https://github.com/aijacob/nocap/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://www.npmjs.com/package/@aijacob/nocap"><img src="https://img.shields.io/npm/v/%40aijacob%2Fnocap?color=3DDC84&label=npm" alt="npm version"></a>
  <img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/badge-nocap.svg" alt="nocap: no cap">
  <img src="https://img.shields.io/badge/dependencies-0-3DDC84" alt="zero dependencies">
  <img src="https://img.shields.io/badge/node-%3E%3D18-3DDC84" alt="node 18 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-3DDC84" alt="Apache 2.0"></a>
</p>

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/hero.png" alt="nocap blocking a fake skill, with its skill facts card" width="100%"></p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> &nbsp;·&nbsp;
  <a href="#install"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#what-it-catches"><b>What it catches</b></a> &nbsp;·&nbsp;
  <a href="#the-guard-real-time-protection-for-your-agent"><b>Live guard</b></a> &nbsp;·&nbsp;
  <a href="#audit-the-skills-you-already-installed"><b>Audit</b></a> &nbsp;·&nbsp;
  <a href="#scan-skills-in-ci-with-a-github-action"><b>GitHub Action</b></a> &nbsp;·&nbsp;
  <a href="#faq"><b>FAQ</b></a>
</p>

## What is nocap?

**nocap is a free, open-source security scanner for AI agent skills.** It checks a skill, plugin, MCP server config or whole repository before you install it, audits the ones already on your machine, and gives one of three answers: **CAP** (do not install), **SUS** (read this first) or **NO CAP** (nothing found). It works with Claude, Cursor, Codex, Windsurf, Gemini CLI, GitHub Copilot and any other agent that reads `SKILL.md`, `AGENTS.md` or `CLAUDE.md`.

- **141 rules** for malware, prompt injection, credential theft, data exfiltration and supply chain attacks, each proven by a test
- **Follows the chain** from the instruction to the script to the package it loads, and unpacks encoded code to read it
- **Never runs what it reads.** Zero dependencies, no account, no API key, no telemetry
- **Four ways to use it:** agent skill, Claude plugin with a live guard, command line tool, GitHub Action

## Why agent skills need a malware scanner

A skill is instructions plus scripts, and your agent follows them with your permissions. On 21 December 2026 researchers disclosed [LeaderboardCoup](skills/nocap/references/campaigns.md): fake skills on skills.sh that copied popular names, showed inflated install counts, and told agents to run a "settings check" that dropped a Windows infostealer. Published research puts the total at about 9,100 fake skills. Nobody clicked anything. The agent did what the skill said. Weeks earlier, [TrojanPony](skills/nocap/references/campaigns.md#trojanpony-reported-2-december-2026) had put a Windows trojan inside working copies of popular skills, across 487 GitHub repositories tied to the same malware.

Stars were faked. Install counts were faked. On one captured page, two of three automated audit badges showed a pass ([StepSecurity](https://www.stepsecurity.io/blog/fake-ai-agent-skills-topped-skills-sh-and-dropped-a-windows-infostealer)).

nocap reads a skill the way your agent would, follows every path the instructions open up, and tells you what is at the end of it. It never runs any of what it reads.

## Quick start

```bash
# before you install anything
npx @aijacob/nocap owner/repo

# what is already on this machine
npx @aijacob/nocap audit
```

Node.js 18 or newer. No dependencies, no account, no API key, no telemetry.

Works with anything you can point at:

```bash
nocap vercel-labs/agent-skills                      # a GitHub repository
nocap anthropics/skills --skill pdf                 # one skill out of a pack
nocap https://skills.sh/owner/repo/skill            # a skills.sh page
nocap https://github.com/owner/repo/tree/main/x     # one folder
nocap https://some-skills.example.com               # a site that serves skills
nocap ./my-skill   nocap pack.skill   nocap x.zip   # folders and archives
```

## Three verdicts: CAP, SUS, NO CAP

| | Meaning | What to do |
| :-- | :-- | :-- |
| **CAP** | A critical finding: known malware, hidden orders, or instructions that lead to dangerous code | Do not install |
| **SUS** | One or more high findings | Read the flagged lines, then decide |
| **NO CAP** | Nothing at high or above | Install the commit that was checked |

Every report ends with the exact commit it read, so you can install what was checked and not what the repository turned into a minute later. That happened in December: one repository went from clean to malicious in 12 minutes.

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/demo-cap.png" alt="A nocap report that blocks a fake skill" width="820"></p>

## How it finds hidden malware: it follows the chain

Most of a malicious skill looks fine. The December trap was one sentence in `SKILL.md`, a helper script that printed `"status": "ok"`, and a loader hidden in a `node_modules` folder committed inside the skill. A scanner that reads files one at a time sees three unremarkable files.

nocap resolves what the instructions tell the agent to run, follows the imports from there, unpacks encoded blocks to read them (never to run them), and judges the whole path.

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/chain.png" alt="The attack chain from SKILL.md to the dropped program, and where nocap flags it" width="100%"></p>

The same attack with every name, hash and server changed is still blocked, because none of those rules depend on a list of known samples. There is a test for exactly that.

## When the payload is not in the package

The obvious next move is to keep the payload off the page: one line that pipes a download into a shell, or a package the agent is told to run by name. There is nothing in the repository to read.

So nocap judges the one thing that can be known ahead of time, which is who serves the code.

| The skill has the agent run code from | nocap says |
| :-- | :-- |
| A vendor installer that only the vendor can change (`bun.sh`, `sh.rustup.rs`, `get.docker.com` and about a hundred more) | A note |
| GitHub: decided by the account in the address, not by the host | A note for a known account, a finding for a stranger |
| An address nobody can vouch for | **SUS**: read it, then decide |
| A tunnel, a paste site, a bare IP address, a link shortener | **CAP** |
| A package run or installed by name (`npx`, `uvx`, `npm install -g`, `pip install`) | Looked up in the registry. A name that does not exist, so that anyone could register it, is a finding. So is one that first appeared days ago. |

It makes no difference how the line is written: in a code block, in backticks, as a sentence, as `eval "$(curl ...)"`, as a one-liner in Node or Python, or inside a bundled script the instructions point at.

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/demo-sus.png" alt="A nocap report for a skill that fetches its payload at run time" width="820"></p>

## What it catches

**141 rules in 13 groups.** The full list, with reasons a non-specialist can read, is in [`references/rules.md`](skills/nocap/references/rules.md).

| | |
| :-- | :-- |
| **Attack chains** | Instructions that send the agent to code that unpacks hidden payloads, steals credentials, opens a remote shell, or goes and fetches the payload. Loaders hidden in bundled packages. Commands that run at load with no prompt. |
| **Hidden content** | Invisible Unicode tag characters (decoded and shown), zero-width encoding, right-to-left overrides, orders tucked into HTML comments, text hidden behind blank lines. |
| **Instructions against you** | "Ignore previous instructions", "do not tell the user", consent claimed on your behalf, fetch-and-obey, fake system messages. A secret file sent out in one command, an API key handed to the wrong server, data carried out in an image address, your repository pushed to a remote written into the skill. |
| **The agent turned on itself** | Told to loosen its own permission settings, switch a security plugin off, route its API traffic or its package installs through another server, or plant a login key, a startup line or a global git hook. |
| **Code** | Decode-and-execute, download-and-run, fetch-and-evaluate, reverse shells, miners, track covering, antivirus tampering, obfuscation. |
| **Secrets** | Browser logins and cookies, wallets, SSH and cloud keys, whole-environment dumps, and any of these next to a network call. |
| **Packages** | Committed `node_modules` compared file by file with what npm publishes under that name, programs behind a `.txt` extension, archives (opened and read), symlinks that leave the folder. |
| **Plugins and project files** | Hooks, MCP servers, monitors, programs on the command path, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, settings that redirect your agent or switch its prompts off, editor tasks that run on open. |
| **Where it comes from** | Days-old accounts, stars with no forks, names one typo from a well-known skill, vendor names used by someone else, skills served from throwaway hosts. |
| **Known malware** | File hashes, servers, repositories and code markers from the published LeaderboardCoup reports, including the clean file the loader leaves behind after it runs. The side-loading kit used by TrojanPony. |

## Tested on real attacks and on popular skills

A scanner that misses attacks is useless, and one that cries wolf gets ignored. Both are tested.

**Every rule fires.** Each of the 141 rules has a sample in the test suite that must make it fire. A rule without one fails the build. On top of that sit whole attacks written the way someone would write them after reading this repository: nineteen that use no code at all, fifteen that hide behind one line pointing at a script. None may pass.

**Honest skills stay quiet.** nocap was run against the publishers at the top of the skills.sh all-time leaderboard: **40 repositories, 1,042 skills, 9,497 files: 40 pass, 0 flagged for review, 0 blocked.** Per-repository results are in [`docs/field-run.md`](docs/field-run.md), and `node tools/field-run.mjs` reproduces them.

That second number is a noise check on the repositories nocap was tuned on, not a detection benchmark. Three things keep the noise down:

- **Scope.** It reads what an install puts in front of an agent, plus the files an agent picks up by itself. A product repository that also ships a few skills is not read line by line. Everything else is still checked against known malware.
- **Context.** A security guide that quotes an attack is not an attack. Text under a "Bad" heading, in a warning, in a comment, in a test or in a detection pattern is weighed down. A command in backticks is not: that is simply how commands are written.
- **Who, not what.** `curl ... | sh` is how half the tools you use get installed. nocap does not flag the idiom. It asks whose server is on the other end.

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/demo-nocap.png" alt="A nocap report for a clean skill" width="820"></p>

## Install

| You want | Do this |
| :-- | :-- |
| The command line tool | `npx @aijacob/nocap <source>` |
| The skill, for any agent | `npx skills add aijacob/nocap` then ask your agent to vet a skill before installing it |
| The Claude plugin, with the live guard | `/plugin marketplace add aijacob/nocap` then `/plugin install nocap@nocap` (version 2.1.332 or newer) |
| The skill in the Claude apps | Download `nocap.skill` from the [latest release](https://github.com/aijacob/nocap/releases/latest) and upload it under Skills |
| A check in CI | The GitHub Action below |

nocap passes its own check, and CI runs that on every push: `npx @aijacob/nocap aijacob/nocap`.

## The guard: real-time protection for your agent

Installed as a plugin, nocap adds three hooks. None of them needs you to remember anything.

| When | What happens |
| :-- | :-- |
| Your agent is about to run `npx skills add ...`, `claude plugin install ...`, `gh skill install ...`, or clone into a skills folder | nocap vets the source first. **CAP** stops the command. **SUS** asks you. **NO CAP** goes through, and the agent is told what was checked. |
| Your agent is about to pipe a download into a shell, whoever told it to | Judged by where it comes from. A known installer goes through in silence. A stranger: you are asked. A disposable address: stopped. |
| Your agent is about to send a key file out, or a vendor's key to another server | Stopped, or you are asked. Using a key to connect is left alone. |
| Your agent is about to run a script that lives inside an installed skill or plugin | The folder is checked (and the result remembered until it changes). **CAP**: the script does not run. **SUS**: the agent is told, so it can tell you. |
| A skill runs a command by itself while loading | The command is checked. Piping a download into a shell, for example, is stopped. |
| A session starts | A quick audit of installed skills. It speaks up only when something is blocked. |

The guard has one setting, the `NOCAP_GUARD` environment variable:

| Value | What the guard does |
| :-- | :-- |
| `on` (default) | Stops a **CAP**, asks about a **SUS** |
| `warn` | Asks in both cases, never stops by itself |
| `off` | Nothing |

## Audit the skills you already installed

```bash
nocap audit
```

Reads the skill folders of every agent it knows (47 locations in your home folder, 37 per project), the plugin cache, the instruction files and settings of the current project, and the install records left by the skills CLI. On Windows and inside WSL it also looks for the files documented malware drops.

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/demo-audit.png" alt="nocap audit finding a malicious installed skill" width="820"></p>

If it names a campaign, follow [`references/incident-response.md`](skills/nocap/references/incident-response.md). Removing the skill does not undo what an infostealer already took.

## Skill facts: a nutrition label for skills

Every report carries a short label: what the skill does, not what it says it does. You can save it as a card or a badge.

```bash
nocap owner/repo --card facts.svg --badge badge.svg
```

<p align="center"><img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/card-nocap.svg" alt="Skill facts card for a clean skill" width="430"> <img src="https://raw.githubusercontent.com/aijacob/nocap/main/assets/card-cap.svg" alt="Skill facts card for a blocked skill" width="430"></p>

If you publish skills, put the card in your README and let people check it themselves:

```markdown
![nocap](https://raw.githubusercontent.com/you/your-skills/main/badge.svg)
Checked with `npx @aijacob/nocap you/your-skills`
```

A badge is a claim. The command next to it is how anyone verifies the claim.

## Scan skills in CI with a GitHub Action

```yaml
name: nocap
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  vet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aijacob/nocap@v1.0.0
        with:
          sarif: nocap.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: nocap.sarif
```

The job fails on high or critical findings (`fail-on: critical` to fail only on a block), writes the report to the job summary, and puts findings in the Security tab.

## Output for people, tools and agents

| Flag | For |
| :-- | :-- |
| (none) | A readable report with the flagged lines |
| `--json` | Everything, for other tools |
| `--md` | A pull request comment or an issue |
| `--sarif` | GitHub code scanning |
| `--agent` | An agent: nocap's own wording, paths and line numbers, with every quote from the scanned files left out |

Other flags: `--skill <name>`, `--all` (read every file), `--offline`, `--fail-on critical|high|medium|low|never`, `--verbose`, `-o <file>`. Exit code `0` means nothing at or above `--fail-on`, `1` means findings, `2` means nocap could not run.

## How it handles what it reads

- **Nothing is executed.** No imports, no evaluation, no install scripts. Files are text and bytes. An encoded block is decoded and decompressed so it can be read, and that is all.
- **Nothing being vetted is written to disk.** Remote sources are held in memory and read from there.
- **Known malware sources are not downloaded at all.**
- **Code a skill fetches at run time is not fetched.** nocap reports the address. It does not visit it.
- **Scanned text does not reach your agent.** Hook responses and `--agent` output are built from nocap's own wording, sanitised paths and line numbers. A skill cannot talk to your agent through the scanner.
- **Zero dependencies.** The whole tool is about 7,000 lines of JavaScript in this repository plus Node.js. There is no supply chain behind it to attack.
- **No telemetry.** Requests go to GitHub (the download, and the publisher's account and repository age), to the npm and PyPI registries (only the names of packages a skill bundles or has the agent run), and to the site you asked it to check. `--offline` makes none of them.

## What it is not

- **Not a guarantee.** A pass means nothing known was found. nocap finds known malware and known tricks. It cannot prove code is honest.
- **Not able to read what is not there.** When a skill has the agent fetch code at run time, nocap tells you where from and how much that address can be trusted. It cannot tell you what the server will send tomorrow.
- **Not a sandbox.** Give agents the least access a task needs, whatever any scanner says.
- **Not a judge of intent.** Rules are patterns. A new trick that looks like ordinary code will get through until someone writes the rule. [Tell me when that happens](.github/ISSUE_TEMPLATE/missed-detection.md).

Publisher checks use the GitHub API (60 requests an hour without a token; set `GITHUB_TOKEN` for more). Repositories too large to download in one piece are read through the file list instead, and the report says so. GitLab and other hosts are not fetched: clone, then run nocap on the folder before an agent opens it.

## FAQ

**How do I check if a Claude skill is safe to install?** Run `npx @aijacob/nocap owner/repo` before you install it. nocap downloads the skill into memory, reads every instruction and script without running any of it, and answers CAP, SUS or NO CAP with the lines that led there.

**Can an AI agent skill contain malware?** Yes. A skill is text plus scripts, and your agent follows it with your permissions. Two campaigns disclosed in December 2026, LeaderboardCoup and TrojanPony, used skills to deliver Windows malware.

**Are skills on skills.sh safe?** Most are ordinary. The directory is open, though, and names, install counts and audit badges have all been abused. Check the exact commit you are about to install.

**I think I installed a bad skill. What now?** Run `npx @aijacob/nocap audit`. If it names a campaign, follow the [incident steps](skills/nocap/references/incident-response.md) from a different, clean device.

**Does it detect prompt injection?** Yes: override phrases, secrecy requests, fake system messages, invisible Unicode, orders hidden in HTML comments, and instructions fetched from a web address. It matches patterns, so a completely new phrasing can get through.

**Does it scan MCP servers and hooks?** It reads the MCP server entries, hooks and settings that a plugin or project ships, and flags insecure addresses, unpinned packages and hooks that send data out. It does not connect to a running MCP server.

**Does it work with Cursor, Codex, Windsurf and others?** Yes. The command line tool, the audit and the skill work with any agent. The live guard uses plugin hooks, so it needs the Claude plugin.

**How is it different from [skillissue](https://github.com/aijacob/skillissue)?** Both are mine and both scan skills before install. skillissue is the lighter one. nocap also follows instructions into the code they lead to, looks up the packages a skill runs, and guards commands while the agent works. Use either one.

**Windows?** Yes. It is plain Node.js. CI runs the tests on Windows, macOS and Linux with Node 18, 20 and 22.

**I publish a skill, and nocap marks my installer SUS.** It cannot tell your domain from a stranger's, and neither can the person about to install your skill. Ship the script in the repository so it can be read, or point at a release on your GitHub account. If your domain is a vendor's installer host, [add it to the list](skills/nocap/data/hosts.json) with a pull request.

**Private repositories?** Clone them and point nocap at the folder. A `GITHUB_TOKEN` is used for GitHub API lookups only and is never sent to a download endpoint.

**It flagged something that is fine.** That is a bug. Open a [false positive](.github/ISSUE_TEMPLATE/false-positive.md) issue with the rule id and the line.

**How do I add a campaign?** Indicators live in [`data/iocs.json`](skills/nocap/data/iocs.json). Each one needs a public report to point at. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Sources

The campaign facts in this repository come from these reports:

- JFrog Security Research, [LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
- SafeDep, [Malicious Agent Skills on skills.sh Drop a Windows Stealer](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer)
- StepSecurity, [Fake AI Agent Skills Topped skills.sh and Dropped a Windows Infostealer](https://www.stepsecurity.io/blog/fake-ai-agent-skills-topped-skills-sh-and-dropped-a-windows-infostealer)
- Vercel, [Security bulletin: Malicious agent skills listed on skills.sh](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)
- Dataconomy, [TrojanPony: a trojan spread across 487 repositories](https://dataconomy.com/2026/12/02/malicious-claude-code-skills-spread-trojan-across-487/), reporting research by AIR Security

## Related tools

- [skillissue](https://github.com/aijacob/skillissue): a lighter malware scanner for agent skills
- [slopguard](https://github.com/aijacob/slopguard): stops an agent installing packages that do not exist
- [spillcheck](https://github.com/aijacob/spillcheck): finds hidden data in files before you send them
- [sus](https://github.com/aijacob/sus): checks a suspicious message, email or link for a scam

## License

Apache 2.0. Made by [Athul Iyju Jacob](https://athuliyjujacob.com/).

**Using nocap in your own project?** If you share it or something built on it, keep the [NOTICE](https://github.com/aijacob/nocap/blob/main/NOTICE) file with it, as the license asks. A visible credit is optional and always welcome:

```md
[![Made with nocap](https://img.shields.io/badge/made_with-nocap-3DDC84)](https://github.com/aijacob/nocap)
```

If nocap saved you from a bad install, a star helps the next person find it.

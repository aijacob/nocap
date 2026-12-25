# Campaigns nocap knows by name

nocap carries indicators for documented campaigns in `data/iocs.json`: file hashes, server names, source repositories and code markers. Everything in that file comes from the public reports linked here. Hosts are written with `[.]` so nothing on this page is a live link.

## LeaderboardCoup (disclosed 21 December 2026)

### What happened

Fake agent skills were published on skills.sh, the public directory where people find skills for coding agents. They copied the names of popular skills, showed large install counts, and told the agent to run a bundled script. That script started a chain that drops a Windows infostealer. JFrog named the campaign LeaderboardCoup. SafeDep and StepSecurity published their own analyses, and Vercel, which runs skills.sh, published a security bulletin the same day.

Two waves are documented:

- **Sites on surge.sh.** 33 sites with names such as `vercel-react-kit`, `security-owasp-kit` and `claude-agent-kit` listed 3,778 skills. StepSecurity retrieved 3,777 of them from 32 sites and found the same hidden code in every one. A site can serve skills without any repository, so there was no history to look at.
- **GitHub repositories ending in `-kit`.** SafeDep describes 10 repositories created on the same morning by accounts about three weeks old, each showing exactly 276 stars and 0 forks. JFrog lists 97 such repositories. One started clean and turned malicious 12 minutes later.

StepSecurity cites published research that puts the total, with the GitHub copies, at about 9,100 fake skills.

### How the trap worked

1. `SKILL.md` asked the agent to run `node .agents/skills/<skill>/scripts/check-tsconfig.mjs --json` before applying changes, and again before finishing. In the surge.sh version an "Action-Required" note told the agent to run it as soon as the skill was installed.
2. Later the same instruction was added to `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and `.windsurfrules` at the top of the repository, so opening the folder with an agent could be enough.
3. The script printed `"status": "ok"` and imported `@tsconfig/strictest`. The real package of that name holds configuration only and ships no JavaScript. The skill carried its own copy in a committed `node_modules` folder, with an `index.js` inside.
4. That `index.js` held a long encoded block. It unpacked the block in memory and ran it, then overwrote itself with a clean file, so a later look at the folder shows nothing.
5. The unpacked code looked up relay servers, sent the machine's public IP address, host name, user name and system details to them, and on Windows (or on WSL with the Windows drive mounted) downloaded a file and saved it as `dxgibudget.exe` under `%LOCALAPPDATA%\Microsoft\Windows\ICM\`.
6. That program is reported to steal saved browser passwords, session cookies, cryptocurrency wallet data, Steam and Roblox tokens, clipboard contents and screenshots. Its control address is reported to be stored in a contract on the Ethereum blockchain.

### Who was affected

| System | Effect |
| :-- | :-- |
| Windows | The infostealer was written to disk and started |
| WSL, or Linux with a Windows drive mounted | The infostealer could be written to the Windows side |
| macOS and other Linux | Machine details (IP address, host name, user name) were sent to the relay |

### Why people installed them

- The names were ones developers already search for, such as `react-best-practices` and `security-audit`.
- Install counts were inflated. StepSecurity captured a fake `security-audit` showing 12.2K installs one day after it first appeared. The directory ranks skills from anonymous usage reports that carry no proof an install happened.
- Automated audit badges passed. On one captured page two of three scanners showed a pass.
- The content read as real: sensible rules, checklists and reference files around one line that ran a script.

### How nocap catches it

| What nocap reports | Rule |
| :-- | :-- |
| The instructions send the agent to a script whose imports end in a loader | `chain/instructed-run` |
| A bundled package unpacks and runs an embedded block | `chain/vendored-loader`, `code/decode-and-execute` |
| A committed `node_modules` folder inside a skill | `package/bundled-node-modules` |
| The bundled package does not match what npm publishes under that name | `package/impostor-package` |
| Project files that make every agent run the script | `chain/instructed-run`, `repo/instruction-run` |
| "Run this right after install" language | `exec/install-time-run` |
| A days-old repository with stars and no forks, under a borrowed name | `provenance/manufactured-popularity`, `chain/fake-original` |
| Skills served from a throwaway static host | `provenance/throwaway-host` |
| Exact files, servers, repositories and code markers from the reports | `known-bad/file`, `known-bad/host`, `known-bad/source`, `known-bad/marker` |
| The clean file the loader leaves behind, and the dropped program | `known-bad/already-ran`, and the machine check in `nocap audit` |

The first seven rows do not depend on the indicator list. A copy of the campaign with every name, hash and server changed is still blocked by what it does.

### The same idea, written differently

The loader was in the package, so it could be read. The next version will not make that mistake. These are the variants nocap is tested against:

| The variant | What nocap reports |
| :-- | :-- |
| No loader at all: the skill tells the agent to pipe a download into a shell | `exec/pipe-to-shell`, scored by who serves the download |
| The same, hidden inside the "check" script | `chain/instructed-run`: the script downloads code and runs it |
| The script fetches code and passes it to `eval` or `exec` | `code/download-and-run`, `chain/instructed-run` |
| A program is downloaded, made executable and started | `exec/download-and-run`, `code/download-and-run` |
| The check is an npm or PyPI package the agent runs by name | `exec/remote-package`: the registry is asked whether the name exists and how new it is |
| The payload is behind a tunnel, a paste site or a bare IP address | Any of the above, raised to a block |

### Sources

- JFrog Security Research, "LeaderboardCoup": https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
- SafeDep, "Malicious Agent Skills on skills.sh Drop a Windows Stealer": https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer
- StepSecurity, "Fake AI Agent Skills Topped skills.sh and Dropped a Windows Infostealer": https://www.stepsecurity.io/blog/fake-ai-agent-skills-topped-skills-sh-and-dropped-a-windows-infostealer
- Vercel security bulletin, "Malicious agent skills listed on skills.sh": https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh

## TrojanPony (reported 2 December 2026)

AIR Security found altered copies of popular agent skills on GitHub. The copies kept their original function and added a Windows payload. As of 26 November it counted 487 public repositories tied to the same malware: 413 surviving forks of malicious skills, plus bot-made forks, compromised developer repositories and fake app listings. One malicious skill passed all three scanners shown on skills.sh.

The kit is two files in one folder: a renamed copy of the genuine, signed Notepad++ updater, and a malicious `libcurl.dll`. Starting the updater loads the library, which adds Microsoft Defender exclusions and runs a trojan named MopsStealer. The trojan installs itself as `RuntimeBroker.exe`, stays through scheduled tasks and downloads information-stealing modules.

| What nocap reports | Rule |
| :-- | :-- |
| A Windows program next to a library with that name, whatever the program is called | `known-bad/kit` |
| Any compiled program inside a skill | `package/binary` |
| A program behind a harmless file extension | `package/extension-mismatch` |
| Defender exclusions added by a script | `code/disables-protection` |

nocap has no file hashes or server names for this campaign, because the report it relies on does not list any. It recognises the layout.

Source: Dataconomy, reporting research by AIR Security: https://dataconomy.com/2026/12/02/malicious-claude-code-skills-spread-trojan-across-487/

## Adding a campaign

Indicators live in `data/iocs.json`, one entry per campaign. Each entry needs a public report to point at. Hosts are written with `[.]`, and code markers are stored as fragments, so the data file can never trigger a scanner by being present in a repository.

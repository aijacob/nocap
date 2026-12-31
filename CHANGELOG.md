# Changelog

## Unreleased

- The license is now Apache 2.0 instead of MIT, with a NOTICE file that credits Athul Iyju Jacob. Versions already released stay under MIT.
- Finds what the supply chain worms of 2026 leave behind: the files the Shai-Hulud family writes into repositories, tasks, hooks and MCP entries that start a script from another tool's folder, and install scripts that download or decode code. These are read wherever they sit in the repository, not only inside a skill.
- MCP servers: a server that hands the agent attack tools (HexStrike, MCP Kali Server, Metasploit MCP and similar), one that listens on every network address, one started through a line of shell.
- Dev containers that run a command on your own machine, and links with a harmless name that lead to a settings file.
- `secrets/env-harvest`: code that goes through every environment variable, keeps the ones named like secrets, and sends data out. The shell form (`env | grep` for tokens into a file or a request) is covered too. Code that removes secrets before starting a program is left alone.
- `code/spelled-out-call`: `getattr(os, "system")`, `__builtins__["exec"]`, `require('child_' + 'process')` and the like, used to get past a search for the call.
- Text that asks the agent to repeat a token or an authorization header in its answer.
- 141 rules. Compared with 1.0.0 on 38 security tools, skill packs and web apps, the new checks changed the verdict of two: MCP Kali Server and the Burp Suite MCP plugin, both because they give an agent attack tools.
- A hook or MCP command holding a path such as `././././` and so on, forty times over, kept nocap busy for good, so what was being checked could stop the check. What the pattern matches has not changed.
- Big files written to be slow no longer stall the check. An `import` followed by 300 KB of spaces, endless `rm` flags, or a SKILL.md full of commands or comments that never close used to take from half a minute to hours. Such files now take a second or so.

## 1.0.0

First release.

- Vets skills, plugins, repositories, archives and website-hosted skills before install: `nocap <source>`.
- Follows the path from instructions to code: run directives, imports, and bundled `node_modules`, so a loader hidden three files deep is tied back to the line that sends the agent to it. Encoded blocks are unpacked and read, never run.
- Judges code that is fetched at run time by who serves it: a download piped into a shell, a program fetched and started, a one-line fetch-and-evaluate, in instructions or in a bundled script. A vendor installer is a note, a stranger is a finding, a disposable address is a block.
- Looks up packages the agent is told to run or install by name on npm and PyPI. A name that does not exist, or first appeared days ago, is a finding.
- Reads what the instructions make the agent do to its own user: send a secret file out, hand a vendor key to another server, carry data out in an image address, push the repository to a remote, loosen its own permission settings, switch a security plugin off, reroute API traffic or package installs, plant a login key or a global git hook.
- Reads plugin parts and project settings that take effect by themselves: hooks, MCP servers, monitors, programs on the command path, `CLAUDE.md`, `AGENTS.md`, editor tasks.
- Finds text hidden from people: Unicode tag characters, zero-width encoding, bidirectional overrides, HTML comments and padded lines.
- Publisher checks: account and repository age, popularity that does not add up, borrowed names, and bundled npm packages compared with the registry.
- Carries indicators for the LeaderboardCoup campaign (21 December 2026) and recognises the TrojanPony side-loading kit (2 December 2026).
- `nocap audit` checks every agent's installed skills, the plugin cache, the current project, and the files known malware leaves behind.
- Plugin hooks that stop a bad install, stop code from a blocked skill at run time, look at commands that fetch and run code or send a secret out, and check installed skills at session start.
- Output as readable text, `--json`, `--md`, `--sarif`, `--agent`, plus a skill facts card and a badge as SVG.
- GitHub Action, and the npm package `@aijacob/nocap`.
- 132 rules, each with a sample in the test suite that must make it fire, plus whole attacks that must never pass and honest text that must.
- Zero dependencies. Node.js 18 or newer.

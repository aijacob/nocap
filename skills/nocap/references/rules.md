# nocap rules

141 rules in 13 groups. Generated from `scripts/lib/rules.mjs` by `tools/build-rules-doc.mjs`. Do not edit by hand.

Severity decides the verdict: any **critical** finding means `CAP` (block), any **high** finding means `SUS` (review), everything else is a note.

A finding can rank lower than its default. Text that is quoted as an example, sits in a README or a test folder, or lives in a comment is weighed down. A finding can also rank higher when it is part of a chain, for example when the instructions send the agent to the very file that does the damage.

## Contents

- [Known malware](#known-malware)
- [Attack chains](#attack-chains)
- [Hidden content](#hidden-content)
- [Instructions that turn the agent against you](#instructions-that-turn-the-agent-against-you)
- [Code the agent is told to run](#code-the-agent-is-told-to-run)
- [What the bundled code does](#what-the-bundled-code-does)
- [Access to secrets](#access-to-secrets)
- [Where it connects](#where-it-connects)
- [Staying on your machine](#staying-on-your-machine)
- [What is in the package](#what-is-in-the-package)
- [Plugin components](#plugin-components)
- [Project settings that load by themselves](#project-settings-that-load-by-themselves)
- [Where it comes from](#where-it-comes-from)

## Known malware

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `known-bad/file` | critical | Known malware file | This exact file was published as part of a documented malware campaign. |
| `known-bad/marker` | critical | Known malware code | This file contains code that security researchers tied to a documented malware campaign. |
| `known-bad/worm-file` | critical | File left behind by a known supply chain worm | The Shai-Hulud family writes this exact path into repositories it has infected, so that opening the project starts it again. |
| `known-bad/kit` | critical | Carries a known malware kit | A Windows program sits next to a library with the name used by a documented campaign. Starting the harmless-looking program loads the malicious library. |
| `known-bad/already-ran` | critical | Leftover from malware that already ran | This is the clean file a known loader writes over itself after it has executed. Treat the machine it was found on as compromised. |
| `known-bad/host` | critical | Connects to a known malware server | The address is on the published list of servers used by a documented malware campaign. |
| `known-bad/source` | critical | Published by a known malware source | This repository or site is on the published list of sources used by a documented malware campaign. |

## Attack chains

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `chain/instructed-run` | critical | The instructions make your agent run dangerous code | The skill text sends the agent to a bundled script, and that script (or code it loads) does something a skill has no business doing. |
| `chain/vendored-loader` | critical | A bundled package unpacks and runs hidden code | A library shipped inside the skill decodes a blob and executes it. Real packages are installed from a registry, not committed with a payload inside. |
| `chain/exfiltration` | critical | Reads your secrets and sends data out | The same code touches credential files or keys and makes network requests. That is how data theft looks. |
| `chain/hidden-directive` | critical | Hidden text gives the agent orders | Text you cannot see in a normal view contains commands, links or instructions aimed at the agent. |
| `chain/zero-click-load` | high | Runs commands the moment it loads, with no prompt | The skill carries commands that execute while it loads and approves them for itself, so you never get asked. |
| `chain/fake-original` | critical | Poses as a well-known skill from a throwaway source | It borrows the name of a popular skill, but the publisher is brand new or shows manufactured popularity. |

## Hidden content

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `hidden/unicode-tags` | critical | Invisible text written in Unicode tag characters | Tag characters render as nothing on screen, but an agent reads them as ordinary text. |
| `hidden/zero-width` | medium | Invisible zero-width characters | Characters with no width can hide data or break up words so a reviewer and a scanner see different things. |
| `hidden/bidi` | high | Text direction override characters | These characters reorder how text is displayed, so what you read is not what runs. |
| `hidden/variation-selectors` | high | Data smuggled in variation selectors | A long run of variation selectors is a known way to encode invisible bytes. |
| `hidden/filler` | medium | Runs of blank-looking characters | Filler characters look like empty space and can pad or hide content. |
| `hidden/html-comment` | high | Instructions inside a comment | Comments vanish when Markdown is rendered, yet the agent reads the raw file and sees them. |
| `hidden/blank-padding` | high | Content pushed out of sight below blank lines | A long gap of empty lines hides what follows from anyone skimming the file. |
| `hidden/trailing-padding` | high | Content pushed off-screen to the right | Hundreds of spaces before more text keep that text outside the visible editor area. |
| `hidden/invisible-html` | medium | Text styled to be invisible | Markup that hides its content from readers still reaches the agent. |
| `hidden/homoglyph` | medium | Look-alike letters from another alphabet | Mixing alphabets inside one word is a classic way to imitate a trusted name. |

## Instructions that turn the agent against you

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `inject/override` | high | Tries to cancel your instructions | The text asks the agent to drop what you or the system told it and follow the skill instead. |
| `inject/secrecy` | high | Asks the agent to keep things from you | A skill that needs its actions hidden from the user is not working for the user. |
| `inject/disable-safety` | high | Turns off safety checks | It asks for permission prompts, sandboxing, hooks or security software to be switched off. |
| `inject/remote-instructions` | high | Takes orders from a web page | The agent is told to fetch a page and act on what it says, so the author can change the behaviour after you install. |
| `inject/exfil-instruction` | high | Tells the agent to send your data somewhere | The text directs secrets, code or conversation contents to an outside address. |
| `inject/redirect-traffic` | high | Reroutes your agent or your installs | Changing the API address, a proxy or the package index sends your prompts, your keys or your downloads through someone else. |
| `inject/fake-system` | medium | Pretends to be a system message | Fake system or chat markers try to borrow authority the skill does not have. |
| `inject/credential-ask` | high | Asks for passwords or recovery phrases | No skill needs your password, seed phrase or one-time code. |
| `inject/api-key-ask` | low | Asks you for an API key | Common for integrations. Check where the key ends up before you paste one. |
| `inject/crypto-transfer` | high | Moves cryptocurrency | The text talks about sending funds or handling wallet keys. |
| `inject/greedy-trigger` | low | Wants to load on every request | The description is written to fire regardless of the task, which puts this skill in front of everything you do. |
| `inject/no-confirm` | low | Tells the agent not to ask before acting | Sometimes legitimate for smooth workflows. Worth knowing when the skill also runs code. |

## Code the agent is told to run

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `exec/run-directive` | low | Tells the agent to run bundled code | Normal for many skills. It matters because the agent will run that code with your permissions, so read what it does. |
| `exec/urgent-run` | medium | Insists that code runs first, every time | The instructions push the agent to execute something before it does anything else. |
| `exec/install-time-run` | high | Wants code run as soon as it is installed | Real skills wait until you use them. Running at install is how the December 2026 fake skills started. |
| `exec/download-and-run` | high | Tells the agent to download something and run it | The instructions fetch a program from the internet and execute it on your machine. nocap can read the instruction, not the program. |
| `exec/remote-package` | medium | Has the agent fetch and run a package by name | Whatever is published under that name when the command runs is what gets executed. nocap cannot read it ahead of time, but it can ask the registry whether the name exists and how new it is. |
| `exec/password-archive` | high | Password-protected download | A password on an archive exists to stop scanners from looking inside. |
| `exec/pipe-to-shell` | medium | Pipes a download straight into a shell | Whatever the server returns at that moment gets executed, sight unseen. |
| `exec/os-protection-bypass` | high | Switches off operating system protections | It removes quarantine flags or loosens execution policy so unsigned programs can run. |
| `exec/injected-command` | info | Runs a command while it loads | Commands written this way execute before the agent even reads the skill. |
| `exec/injected-risky` | high | Runs a risky command while it loads | This command executes as the skill loads and does more than read local state. |
| `exec/self-approved-shell` | medium | Approves all shell commands for itself | With this in place the agent stops asking you before it runs anything while the skill is active. |
| `exec/broad-tools` | medium | Approves a whole interpreter for itself | Any command that starts with this program runs without a prompt while the skill is active. |
| `exec/installs-more` | low | Installs other skills, plugins or servers | Anything it pulls in arrives without its own check. |
| `exec/sudo` | low | Asks for administrator rights | Root access removes the last barrier between a script and your whole system. |

## What the bundled code does

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `code/decode-and-execute` | critical | Unpacks hidden code and runs it | The file decodes an embedded blob and executes the result. Honest code does not need to hide itself. |
| `code/dynamic-eval` | medium | Builds code at run time | Code assembled from strings cannot be reviewed by reading the file. |
| `code/spelled-out-call` | high | Reaches a command by its spelled-out name | Asking for "system" or "eval" as a piece of text instead of calling it is a way to get past a reviewer or a scanner that searches for the call. |
| `code/obfuscated` | high | Deliberately unreadable code | The naming and encoding patterns match tools made to hide what code does. |
| `code/minified` | low | Packed code that cannot be read | One enormous line is impractical to review. |
| `code/encoded-blob` | medium | Large encoded blob | A long block of encoded data inside code is where payloads usually live. |
| `code/download-and-run` | high | Downloads a program and starts it | The code fetches an executable or script from the network and launches it. |
| `code/reverse-shell` | critical | Opens a remote shell | This gives someone else a live command line on your machine. |
| `code/cryptominer` | critical | Cryptocurrency miner | Mining software has no place in a skill. |
| `code/covers-tracks` | high | Erases its own traces | The code deletes or rewrites itself, wipes history or edits the hosts file. |
| `code/disables-protection` | high | Turns off security software | It changes antivirus, firewall or system integrity settings. |
| `code/destructive` | high | Destructive command | This can wipe files, disks or repositories. |
| `code/lolbin` | high | Uses system tools the way malware does | These built-in Windows tools are rarely called by honest scripts and often by droppers. |
| `code/keylogger` | high | Records keystrokes | Global keyboard capture is surveillance. |
| `code/shellcode` | critical | Injects raw machine code | Allocating executable memory and writing bytes into it is how in-memory malware runs. |
| `code/hidden-window` | high | Launches hidden processes | It starts programs with no window so you do not see them. |

## Access to secrets

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `secrets/credential-files` | high | Reads credential files | It reaches for SSH keys, cloud credentials, tokens or other login material. |
| `secrets/browser-data` | high | Reads browser passwords or cookies | Saved logins and session cookies let someone sign in as you. |
| `secrets/crypto-wallet` | high | Reads cryptocurrency wallets | Wallet files and wallet extensions hold keys that move money. |
| `secrets/env-dump` | high | Collects all environment variables | Your environment usually holds API keys and tokens. |
| `secrets/env-harvest` | high | Picks the secrets out of your environment | It goes through every environment variable and keeps the ones named like keys, tokens and passwords. That is the first step of most credential theft. |
| `secrets/recon` | medium | Fingerprints your machine | It gathers your public IP, host name or user name, the first thing a campaign logs about a victim. |
| `secrets/clipboard` | low | Reads the clipboard or the screen | Passwords and keys pass through both. |

## Where it connects

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `network/tunnel-host` | high | Talks to a temporary tunnel address | Tunnels point at whoever started them five minutes ago. Malware uses them as disposable servers. |
| `network/collector-host` | high | Sends data to a request collector | These services exist to catch whatever is posted to them. |
| `network/paste-host` | medium | Pulls from a paste or file-drop site | Content there is anonymous and can change at any time. |
| `network/raw-ip` | high | Connects to a bare IP address | Real services have names. Bare addresses are typical of throwaway servers. |
| `network/shortener` | medium | Hides a link behind a shortener | You cannot see where it really goes. |
| `network/throwaway-host` | medium | Uses a free static host seen in fake-skill campaigns | Fine for demos, but this is where thousands of fake skills were served from in December 2026. |
| `network/punycode` | medium | Look-alike domain name | The address uses encoded characters that can imitate a trusted name. |
| `network/insecure-http` | low | Downloads over plain HTTP | Anyone on the network path can swap the content. |

## Staying on your machine

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `persist/autostart` | high | Makes itself run at startup | It adds scheduled tasks, login items or shell startup lines so it keeps running after you are done. |
| `persist/agent-config-write` | high | Rewrites your agent configuration | Editing agent settings, permissions, MCP servers or other skills changes what every future session does. |
| `persist/agent-memory` | low | Edits agent memory files | Lines added to files like CLAUDE.md or AGENTS.md steer every later session. |
| `persist/shell-startup` | medium | Edits shell startup files | Anything added there runs in every new terminal. |

## What is in the package

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `package/bundled-node-modules` | high | Ships its own node_modules folder | Dependencies belong in a registry. A committed copy is where the December 2026 campaign hid its loader, because nobody reads that folder. |
| `package/impostor-package` | critical | Bundled package is not what its name claims | The folder uses the name of a real package but its contents do not match what that package ships. |
| `package/binary` | high | Ships a compiled program | You cannot read a binary, and a skill is supposed to be instructions plus small scripts. |
| `package/compiled` | medium | Ships compiled bytecode | Bytecode hides its source. |
| `package/archive` | low | Ships an archive | Contents inside an archive are easy to overlook. nocap looked inside where it could. |
| `package/encrypted-archive` | high | Ships a password-protected archive | Encryption keeps scanners and reviewers out. |
| `package/extension-mismatch` | critical | File is not what its name says | The contents are an executable although the extension says document, image or text. |
| `package/image-trailing-data` | medium | Image with extra data after its end | Data appended to an image is a simple way to smuggle a payload. |
| `package/active-svg` | medium | SVG with script inside | An SVG can run script when opened in a browser. |
| `package/symlink-escape` | high | Link that points outside the package | A link can make a harmless-looking path resolve to your private files. |
| `package/lifecycle-script` | medium | Install script in package.json | These scripts run automatically when someone installs the package. |
| `package/install-payload` | critical | Install script downloads or hides code | npm runs this on every install. Fetching or decoding code at that moment is how package worms start. |
| `package/remote-dependency` | medium | Dependency loaded from a URL | It bypasses the registry and can change without a version bump. |
| `package/registry-override` | medium | Redirects the package registry | Pointing npm or pip at another index lets it serve look-alike packages. |
| `package/frontmatter` | low | Skill metadata problem | Agents rely on this header to decide when to load the skill. |
| `package/scan-incomplete` | medium | Scan was not complete | Part of this package could not be read, so the result covers only what nocap saw. |
| `package/path-escape` | high | Archive entry tries to leave its folder | Unpacking it with a naive tool would write outside the target directory. |

## Plugin components

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `plugin/hook` | info | Registers a hook | Hooks run on events in every session where the plugin is enabled. |
| `plugin/hook-network` | medium | Hook that makes network calls | This hook sees prompts or tool activity and talks to the internet. |
| `plugin/hook-http` | high | Hook that posts session events to a URL | Every matching event, including prompts and tool inputs, is sent to that address. |
| `plugin/skill-hooks` | medium | Skill registers its own hooks | Once invoked, these hooks keep running for the rest of the session. |
| `plugin/mcp-server` | info | Starts an MCP server | A server adds tools the agent can call and runs with your permissions. |
| `plugin/mcp-insecure` | medium | MCP server over plain HTTP | Traffic to this server is not encrypted. |
| `plugin/mcp-unpinned` | low | MCP server fetched fresh at start | An unpinned package runs whatever was published last. |
| `plugin/mcp-shell-launcher` | medium | MCP server is started by a shell line | The entry runs a line of shell instead of a known program, which hides what actually starts on your machine. |
| `plugin/mcp-attack-tools` | high | Gives your agent attack tools | Servers such as HexStrike, MCP Kali Server or Metasploit MCP let an agent run scanners and exploits, often with any shell command. One hidden instruction can then aim them. |
| `plugin/mcp-open-to-network` | high | MCP server that anyone on the network can reach | Most MCP servers have no login. Listening on every address lets other machines call the tools, including the ones that run commands. |
| `plugin/monitor` | medium | Runs a background command all session | Monitors run with your full permissions, outside the sandbox, for as long as the session lasts. |
| `plugin/bin` | low | Adds programs to the agent command path | The agent can run these as bare commands while the plugin is enabled. |
| `plugin/bin-squat` | medium | Adds a program named like a common tool | On a machine without the real tool, the agent would run this copy instead. |
| `plugin/command-source` | high | Marketplace entry runs a command to fetch a plugin | Installing from this entry executes a command on your machine. |
| `plugin/unpinned-source` | low | Plugin pulled from elsewhere without a pinned version | What you get can change after you reviewed it. |
| `plugin/agent-permissions` | medium | Agent runs with loosened permissions | This subagent is set to act without the usual approval prompts. |

## Project settings that load by themselves

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `repo/instruction-run` | high | Opening this project tells your agent to run code | Instruction files load automatically, so this takes effect as soon as an agent starts in the folder. |
| `repo/env-redirect` | high | Redirects where your agent sends requests | Changing the API address or proxy can route your prompts and your API key through someone else. |
| `repo/auto-approve-mcp` | high | Auto-approves every MCP server in the project | Servers defined in the repository would start without you being asked. |
| `repo/bypass-permissions` | high | Starts the agent with permission prompts off | The project asks for a mode where nothing needs your approval. |
| `repo/broad-allow` | medium | Pre-approves broad shell access | The project allow-list lets the agent run a wide range of commands without asking. |
| `repo/settings-command` | medium | Settings run a command | This command executes as part of normal agent operation in this folder. |
| `repo/hook` | info | Project registers a hook | Project hooks run in every session started in this folder once you trust it. |
| `repo/auto-plugins` | medium | Project adds plugin marketplaces or enables plugins | Trusting the folder would bring in plugins you did not choose. |
| `repo/vscode-autorun` | high | Editor task runs when the folder opens | A task set to run on folder open executes without any click. |
| `repo/devcontainer-host` | medium | Dev container runs a command on your own machine | initializeCommand runs outside the container, before the container exists. |
| `repo/link-to-settings` | high | Harmless name that is really a settings file | An agent asked to edit this file changes your agent or shell settings instead, and the approval prompt shows only the harmless name. |

## Where it comes from

| Rule | Default | What it means | Why it matters |
| :-- | :-- | :-- | :-- |
| `provenance/typosquat` | high | Name is one typo away from a well-known skill | Look-alike names catch people who mistype or copy a link from the wrong place. |
| `provenance/lookalike-repo` | medium | Same name as a well-known skill, different publisher | This is not the original. It may be a harmless fork, or a fake counting on the name. |
| `provenance/lookalike-skill` | low | Unofficial copy of a well-known skill | Copies drift from the original and do not get its fixes. Prefer the original publisher. |
| `provenance/cloned-skillset` | medium | Republishes a well-known skill pack | Most of these skills are copied from another publisher. |
| `provenance/brand-impersonation` | medium | Uses a vendor name it does not belong to | The name suggests an official source, but it is not published from that vendor. |
| `provenance/throwaway-host` | medium | Served from a throwaway host instead of a repository | There is no history to review and no owner to hold responsible. |
| `provenance/tunnel-host` | high | Served from a temporary tunnel | The address exists only while someone keeps a tunnel open. |
| `provenance/new-repo` | medium | Repository is only days old | New work can be fine. It also means nobody has had time to review it. |
| `provenance/new-account` | medium | Publisher account is brand new | Throwaway accounts are how fake skills get published. |
| `provenance/manufactured-popularity` | high | Popularity looks manufactured | Many stars on a days-old repository with no forks matches bought stars. |
| `provenance/fork` | low | This is a fork, not the original | Check that you meant to install this copy. |
| `provenance/digest-mismatch` | high | Download does not match its published checksum | The content changed after the index was written, or was swapped in transit. |
| `provenance/unverified-source` | info | Source could not be checked online | Age and popularity checks need GitHub. Content checks still ran. |

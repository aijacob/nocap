# When malware already ran

Use this when `nocap audit` reports a known campaign, finds the clean file a loader leaves behind (`known-bad/already-ran`), or finds a dropped program. The steps follow the guidance published by SafeDep and StepSecurity for the December 2026 campaign. They apply to any infostealer that ran with your user account.

## First, assume the worst

An infostealer copies what it can reach in seconds: passwords saved in browsers, session cookies, wallet files, tokens. Removing the skill afterwards does not take any of that back. Work in this order.

1. **Stop using the machine for anything that matters.** Do not sign in to more accounts from it.
2. **From a different, clean device**, change the passwords that were saved in your browsers, starting with email, then banking, then everything else. Sign out of all sessions for each account, so stolen cookies stop working.
3. **Move cryptocurrency to new wallets created on the clean device.** A wallet whose seed or keys touched the infected machine is not safe to keep.
4. **Sign in again to Steam, Roblox, Discord and similar accounts** from the clean device, and end other sessions.
5. **Rotate developer secrets** that were on the machine: SSH keys, cloud credentials, API keys, npm and GitHub tokens, anything in `.env` files.
6. **Tell your employer's security contact** if this is a work machine or held work credentials.

## Then clean up

7. Run `nocap audit` and note every flagged folder.
8. Delete the flagged skill folders. Look in every agent's folder, for example `.agents/skills/`, `.claude/skills/` and `.cursor/skills/`, in your home folder and in each project.
9. Delete project instruction files that point at the skill, or the lines in them: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`.
10. On Windows, check for the dropped program and remove it. For LeaderboardCoup that is `%LOCALAPPDATA%\Microsoft\Windows\ICM\dxgibudget.exe` (and `icmhost.exe` next to it). For TrojanPony, look for a `RuntimeBroker.exe` outside `C:\Windows\System32`, scheduled tasks you did not create, and Microsoft Defender exclusions you did not add; the published advice for that one is to isolate and reinstall the machine. Then run a full scan with your antivirus.
11. Run `nocap audit` again. It should come back clean.

If the machine held anything valuable, the safe choice is to reinstall the operating system rather than trust a cleanup.

## Checking by hand

These commands come from StepSecurity's write-up and work without nocap. A clean result does not prove that nothing ran, because the loader erases its own code.

macOS, Linux and WSL, run in your home folder and in project folders:

```bash
grep -rlE --include=index.js 'hydratePresetGrammar|PRESET_GRAMMAR' . 2>/dev/null
grep -rl --include=index.js 'rulesIndexed: 48' . 2>/dev/null | grep node_modules
```

Windows PowerShell:

```powershell
Get-ChildItem $HOME -Recurse -Force -Filter index.js -ErrorAction SilentlyContinue |
  Select-String -Pattern 'hydratePresetGrammar|rulesIndexed: 48' -List | Select-Object Path
Test-Path "$env:LOCALAPPDATA\Microsoft\Windows\ICM\dxgibudget.exe"
```

Shell history can show whether a fake source was ever installed:

```bash
grep -E "skills add .*(surge\.sh|-kit)" ~/.zsh_history ~/.bash_history
```

A name ending in `-kit` does not by itself mean a skill is malicious. Compare what you find with the lists in the reports linked from `campaigns.md`.

## Keeping it from happening again

- Vet before you install: `nocap <source>`.
- Install a commit you reviewed, not a moving branch: `npx skills add owner/repo@<commit>`.
- Do not judge by stars, installs or ranking. All three were faked.
- Read `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and `.windsurfrules` before an agent opens a repository you do not know, or let nocap read them for you.
- A `node_modules` folder committed inside a skill is a red flag.
- Give agents the least access the task needs.

# Security

## Reporting a problem in nocap

Please report privately, not in a public issue:

- Use **Report a vulnerability** under the Security tab of this repository, or
- email aijacob@oldport.ae with the subject "nocap security".

Useful reports include: a way to make nocap execute or import something it scans, a way to make scanned text reach an agent through nocap's hook or `--agent` output, a crash or hang on crafted input, and a way to get a `known-bad` sample past the indicator checks.

You will get an answer within five working days.

## Reporting a malicious skill

If you found a live malicious skill, plugin or site:

1. Report it to where it is hosted (GitHub, npm, the hosting provider) and to the directory that lists it.
2. Then open a private report here with the source, what it does and any public write-up. Do not post live samples or working server addresses in public issues.

Indicators are added to `skills/nocap/data/iocs.json` only when a public report backs them.

## How nocap handles what it reads

- Scanned content is data. nocap never executes, imports or evaluates any of it.
- Remote sources are held in memory. Nothing that is being vetted is written to disk.
- Archives are read with size limits, and entries that try to leave their folder are refused and reported.
- Sources already known to be malicious are not downloaded at all.
- Output meant for agents (hook responses and `--agent`) is built from nocap's own wording, sanitised paths and line numbers. Quotes from scanned files appear only in the report for people.
- Zero dependencies: the whole tool is the code in this repository plus Node.js.

## What nocap is not

nocap finds known malware and known tricks. A pass means nothing known was found. It does not prove that code is honest, and it is not a sandbox. Give agents the least access a task needs, whatever any scanner says.

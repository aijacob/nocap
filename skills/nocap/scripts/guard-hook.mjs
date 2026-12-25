#!/usr/bin/env node
// nocap hook entry. It runs before every shell command, so it has to be
// cheap: read the event, and load the scanner only when the command installs
// a skill or plugin, touches a folder where they live, or reaches for the
// network in a way that can run code or send something out.
const chunks = [];
const done = async () => {
  let event = {};
  try {
    event = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  } catch {
    return;
  }
  const name = event.hook_event_name;
  const command = event.tool_input && typeof event.tool_input.command === 'string' ? event.tool_input.command : '';
  if (name === 'PreToolUse' && !/skill|plugin|clone|curl|wget|\biwr\b|\birm\b|invoke-|\bscp\b|\brsync\b|\bnc\b|ncat|socat|\/dev\/tcp|base64|_BASE_URL|_PROXY|registry|index-url/i.test(command)) return;
  if (name !== 'PreToolUse' && name !== 'PreSkillShellCommand' && name !== 'SessionStart') return;
  try {
    const { guardCommand, guardSession, hookOutput } = await import('./lib/guard.mjs');
    const result = name === 'SessionStart' ? await guardSession(event) : await guardCommand(event);
    const out = hookOutput(event, result);
    if (out) process.stdout.write(out + '\n');
  } catch (err) {
    // A hook must never break the session it runs in.
    if (process.env.NOCAP_DEBUG) process.stderr.write(`nocap: ${err && err.stack ? err.stack : err}\n`);
  }
};
if (process.stdin.isTTY) done();
else {
  process.stdin.on('data', (c) => chunks.push(c));
  process.stdin.on('end', done);
  process.stdin.on('error', done);
}

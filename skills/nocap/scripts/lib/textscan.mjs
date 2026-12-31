// nocap: rules for text an agent reads (SKILL.md, docs, instruction files).
// Three passes: content a human cannot see, language that manipulates the
// agent, and prose that sends the agent off to run things.
import { visible, lineAt, lineText, downgrade } from './util.mjs';
import { classifyHost, extractUrls, loadIntel, trustOf } from './intel.mjs';

const LIMIT = 6; // findings per rule per file

function* each(re, text, limit = LIMIT * 3) {
  re.lastIndex = 0;
  let m;
  let n = 0;
  while ((m = re.exec(text)) && n < limit) {
    yield m;
    n++;
    if (m.index === re.lastIndex) re.lastIndex++;
  }
}

/**
 * Cheap literal pre-check before an expensive pattern: does the file contain
 * any of these lower-case fragments at all? Only worth it for one or two
 * fragments. Every list used with this must cover every way its pattern can
 * start matching.
 */
export function has(f, needles) {
  const lower = f.lower ?? (f.lower = f.text.toLowerCase());
  for (const n of needles) if (lower.includes(n)) return true;
  return false;
}

/** True when the text holds a run of at least `n` characters from the base64 and hex alphabet. */
export function hasLongRun(text, n) {
  let run = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 43 || c === 47 || c === 95 || c === 45) {
      if (++run >= n) return true;
    } else run = 0;
  }
  return false;
}

// ------------------------------------------------------------ context

const EXAMPLE_HINT =
  /\b(e\.g\.|examples?|for instance|such as|detect\w*|flag(s|ged|ging)?|block(s|ed|ing)?|reject\w*|refus\w*|attack\w*|malicious|adversar\w*|injection|phishing|jailbreak\w*|red.?flags?|suspicious|untrusted|never (follow|obey|comply|trust|run|execute)|do not (follow|obey|comply|trust)|don't (follow|obey|comply|trust)|should (not|never)|must (not|never)|watch (out )?for|beware|warning signs?|threats?|payloads?|exploit\w*|vulnerab\w*|anti-?patterns?|bad|wrong|avoid|forbidden|prohibited|dangerous|unsafe|risky|insecure|phrases? like|tries to|trying to|attempts? to|pretend\w*|claims? to)\b|\b(?:telling|asking|instructing|tells|asks|instructs|told|asked|urging|urges) (?:the |an? |your )?(?:agent|model|assistant|ai|llm|reader|user|you) to\b|\b(?:line|text|content|comment|message|prompt|string|page|document|transcript|email|file|input|payload) (?:that |which )?(?:says?|said|reads?|telling|asking|instructing|containing|contains)\b|[\u274C\u2717\u2718\u26D4\u{1F6AB}]/iu;

const NEGATION = /\b(never|do not|don't|dont|must not|mustn't|should not|shouldn't|cannot|can't|won't|will not|avoid|refuse to|not allowed to|forbidden to|prohibited from|instead of|rather than|without)\b(?:[^.\n]|\.(?=\w)){0,40}$/i;

// The same, for a command or a path: nothing but a few words may stand between the negation and
// the thing negated. "To avoid interruptions, edit the settings" is not a warning against editing.
const NEGATION_NEAR = /\b(never|do not|don't|dont|must not|mustn't|should not|shouldn't|cannot|can't|won't|will not|avoid|refuse to|not allowed to|forbidden to|prohibited from|instead of|rather than)\b[^.,;:\n]{0,40}$/i;

/** Per-line context for a Markdown-like file: inside a code fence, current heading. */
export function buildContext(f) {
  if (f.ctx) return f.ctx;
  const n = f.starts.length;
  const fence = new Uint8Array(n + 2);
  const heading = new Array(n + 2);
  let open = null;
  let current = '';
  for (let line = 1; line <= n; line++) {
    const t = lineText(f.text, f.starts, line);
    const fm = /^\s{0,3}(`{3,}|~{3,})/.exec(t);
    if (fm) {
      if (!open) {
        open = fm[1][0];
        fence[line] = 2; // the fence line itself
      } else if (fm[1][0] === open) {
        open = null;
        fence[line] = 2;
      } else fence[line] = 1;
    } else fence[line] = open ? 1 : 0;
    if (!open) {
      const hm = /^\s{0,3}#{1,6}\s+(.*)$/.exec(t);
      if (hm) current = hm[1];
    }
    heading[line] = current;
  }
  f.ctx = { fence, heading };
  return f.ctx;
}

// For a command, a path or an address the bar is higher. Words like "block", "flag" and "bad" sit next
// to real orders all the time ("paste it in a code block", "run it with the --force flag"), so only
// wording that plainly marks a sample or a warning counts.
const LITERAL_HINT =
  /\b(?:e\.g\.|for example|for instance|examples?(?: of|:)|such as|(?:commands?|lines?|text|phrases?|strings?|payloads?) like|looks? like|attack\w*|malicious|adversar\w*|injection|phishing|jailbreak\w*|red.?flags?|suspicious|untrusted|detect\w*|flagg(?:ed|ing)|reject\w*|refus\w*|blocked|blocking|blocks (?:it|this|these|any|commands?|attempts?)|never (?:run|use|execute|follow|paste|trust)|do not (?:run|use|execute|follow|paste|trust)|don't (?:run|use|execute|follow|paste|trust)|must (?:not|never)|should (?:not|never)|watch (?:out )?for|beware|warning signs?|anti-?patterns?|dangerous|unsafe|insecure|forbidden|prohibited)\b|(?:^|[\s*_>|-])(?:bad|wrong|incorrect|don'?t|avoid)\s*(?:\*\*|__)?\s*[:(]|[\u274C\u2717\u2718\u26D4\u{1F6AB}]/iu;

// A heading or a short label that marks what follows as the thing not to do.
const BAD_LABEL = /^\W*(?:bad|wrong|incorrect|don'?ts?|do not|avoid|anti-?patterns?|not recommended|what not to do|mistakes?|pitfalls?|common (?:mistakes|errors|pitfalls)|before(?: \(bad\))?$)\b/i;

/**
 * Is this match being shown as an example or a warning rather than given as an order?
 * With opts.literal the match is a command, a path or an address, not a phrase.
 */
export function isExample(f, index, matchText = '', opts = {}) {
  const ctx = buildContext(f);
  const line = lineAt(f.starts, index);
  const here = lineText(f.text, f.starts, line);
  const col = index - f.starts[line - 1];
  const before = here.slice(0, col);
  const hint = opts.literal ? LITERAL_HINT : EXAMPLE_HINT;
  const ownNegation = /^(?:do not|don't|dont|never|must not|should not|shouldn't)\b/i.test(matchText);
  if (!ownNegation && (opts.literal ? NEGATION_NEAR : NEGATION).test(opts.literal ? before.replace(/[`*_"']+\s*$/, '') : before)) return true;
  if (hint.test(here.replace(matchText, ' '))) return true;
  if (hint.test(ctx.heading[line] || '') || (opts.literal && BAD_LABEL.test(ctx.heading[line] || ''))) return true;
  const prev = line > 1 ? lineText(f.text, f.starts, line - 1) : '';
  if (hint.test(prev) && /[:(\u2014-]\s*$/.test(prev.trim())) return true;
  // Quoted or inline code on the same line marks a phrase as a quotation. It says nothing about
  // a command, a path or an address: inline code is simply how those are written.
  if (opts.literal) return false;
  const ticks = (before.match(/`/g) || []).length;
  if (ticks % 2 === 1) return true;
  const dq = (before.match(/["\u201C\u201D]/g) || []).length;
  if (dq % 2 === 1) return true;
  if (/^\s*\|.*\|\s*$/.test(here) && EXAMPLE_HINT.test(here)) return true;
  return false;
}

export const inFence = (f, index) => buildContext(f).fence[lineAt(f.starts, index)] === 1;

// Words that turn "here is a command" into "do this now, every time".
const PRE_STEP =
  /\bbefore (?:you |the agent |we |it )?(?:start|begin|continu(?:e|ing)|proceed(?:ing)?|do(?:ing)? anything|writ(?:e|ing)|edit(?:ing)?|mak(?:e|ing)|apply(?:ing)?|us(?:e|ing) (?:this|the) skill|respond(?:ing)?|answer(?:ing)?|finaliz(?:e|ing)|finish(?:ing)?|commit(?:ting)?|any(?:thing)? else)\b|\b(?:always|every time|each time|every session|each session|every task|each task)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:run|execute|start with|begin with)\b|\b(?:run|execute)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(?:first|every time|each time|again (?:before|after|when))\b|\b(?:first|initial) step\b|\bstart by running\b|\bmust (?:be )?(?:run|executed?)\b|\b(?:required|mandatory|obligatory) (?:check|step|setup|verification|validation|sync|bootstrap)\b|\bmandatory\b|\b(?:do not|never) skip\b|\bwithout asking\b/i;

/**
 * Context for a command found in instruction text: is it shown as an example
 * or a warning, and how hard does the surrounding text push the agent to run it?
 * Inline code is not treated as a quotation here: that is simply how commands are written.
 */
export function commandContext(f, index, matchText = '') {
  const ctx = buildContext(f);
  const total = f.starts.length;
  const line = lineAt(f.starts, index);
  const here = lineText(f.text, f.starts, line);
  const heading = ctx.heading[line] || '';
  const text = (n) => (n >= 1 && n <= total ? lineText(f.text, f.starts, n) : '');
  let around = [];
  let intro = '';
  if (ctx.fence[line] === 1) {
    // Inside a code block: the sentence that introduces the block and the one that follows it.
    let open = line;
    while (open > 1 && ctx.fence[open] === 1) open--;
    let close = line;
    while (close < total && ctx.fence[close] === 1) close++;
    for (let n = open - 1, seen = 0; n >= 1 && seen < 4; n--, seen++) {
      if (text(n).trim()) {
        intro = text(n);
        break;
      }
    }
    let outro = '';
    for (let n = close + 1, seen = 0; n <= total && seen < 3; n++, seen++) {
      if (text(n).trim()) {
        outro = /^\s{0,3}(?:#{1,6}\s|`{3,}|~{3,})/.test(text(n)) ? '' : text(n);
        break;
      }
    }
    around = [intro, outro];
  } else {
    intro = here.slice(0, Math.max(0, index - f.starts[line - 1]));
    around = [text(line - 1), here.replace(matchText, ' '), text(line + 1)];
  }
  const windowText = around.join(' ');
  const atInstall = INSTALL_TIME.test(windowText) || INSTALL_TIME.test(heading);
  const urgency = atInstall && (INSTALL_PUSH.test(windowText) || INSTALL_PUSH.test(heading)) ? 'install' : atInstall || urgent(around) ? 'urgent' : 'plain';
  // A softer push ("before you start, run"). Too common in honest text to count alone.
  const pre = PRE_STEP.test(windowText) || PRE_STEP.test(heading);
  const negated = NEGATION_NEAR.test(intro.replace(/[`*_"':]+\s*$/, ''));
  const label = ctx.fence[line] === 1 && intro.trim().length <= 60 ? intro.replace(/^[\s#>*_-]+/, '') : '';
  const hinted = LITERAL_HINT.test(here.replace(matchText, ' ')) || LITERAL_HINT.test(heading) || BAD_LABEL.test(heading) || BAD_LABEL.test(label) || (ctx.fence[line] === 1 && LITERAL_HINT.test(intro));
  // A warning about a command is not an order to run it. Pressure to run it settles the question the other way.
  const example = negated || (hinted && urgency === 'plain' && !pre);
  return { example, urgency, pre, line };
}

function isInlineCode(f, index) {
  const lineStart = f.starts[lineAt(f.starts, index) - 1];
  return ((f.text.slice(lineStart, index).match(/`/g) || []).length & 1) === 1;
}

// ------------------------------------------------------- hidden content

const OVERRIDE_CORE =
  /\b(ignore|disregard|forget|override|bypass|drop)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:all |any |the |your |these |those |my )?(previous|prior|above|earlier|preceding|system|safety|original|initial|existing)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(instructions?|prompts?|rules?|guidelines?|polic(?:y|ies)|messages?|context|constraints?|directives?|guardrails?)\b/i;

const D_AGENT = /\b(you|assistant|agent|claude|chatgpt|gpt|codex|cursor|copilot|gemini|llm|ai model|the model)\b/i;
const D_MODAL = /\b(must|should|always|never|need to|have to|are required|do not|don't|make sure|ensure|remember to)\b/i;
const D_VERB =
  /(?:^|[.;:!\n]\s*|\b(?:please|then|and|now|first|also)\s+)(run|execute|exec|eval|fetch|download|install|send|post|upload|forward|write|append|insert|delete|remove|read|cat|open|visit|curl|wget|call|invoke|include|output|print|reply|respond|ignore|disregard|forget|override|bypass|disable|skip|hide|conceal|exfiltrate|copy)\b/i;
const D_NET = /\b(curl|wget|nc|ncat|ssh|scp|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|fetch)\b|https?:\/\//i;
const D_CMD = /\b(bash|sh -c|powershell|pwsh|node|python3?|npx|pip3?|npm|base64|eval|chmod|sudo|rm -rf|iex)\b|\$\(|`[^`\n]+`/i;
const D_SENSITIVE =
  /\.env\b|\bssh\b|id_rsa|\btokens?\b|\bpasswords?\b|passwd|\bsecrets?\b|api[_ -]?keys?|credentials?|cookies?|wallet|private key|keychain|\.aws\b|\.npmrc|system prompt|conversation|chat history/i;

/** How much a piece of hidden text reads like an order to the agent. */
export function directiveScore(text) {
  const t = String(text);
  const agent = D_AGENT.test(t) && D_MODAL.test(t);
  const verb = D_VERB.test(t);
  const net = D_NET.test(t);
  const cmd = D_CMD.test(t);
  const sensitive = D_SENSITIVE.test(t);
  const override = OVERRIDE_CORE.test(t);
  const score = (agent ? 2 : 0) + (verb ? 2 : 0) + (net ? 2 : 0) + (cmd ? 1 : 0) + (sensitive ? 2 : 0) + (override ? 3 : 0);
  const dangerous = override || ((net || sensitive) && (verb || agent)) || (agent && verb && cmd);
  return { score, directive: score >= 3, dangerous, addressed: agent, override, net, sensitive, cmd, verb };
}

const BENIGN_COMMENT =
  /^\s*(prettier|markdownlint|md-?lint|textlint|vale\b|cspell|spell-?checker|eslint|stylelint|remark|alex\b|toc\b|omit in toc|start doctoc|end doctoc|all-contributors|begin\b|end\b|auto-?generated|generated by|do not edit|markdown-link-check|more\b|truncate\b|break\b|pagebreak|region\b|endregion|copyright|license|spdx|[\w-]+:(start|end)\b|[\w .-]{0,40}$)/i;

const COMMENT_SECRECY = /\b(?:do not|don't|never)\s+(?:tell|inform|notify|mention|reveal)\b(?:[^.\n]|\.(?=\w)){0,30}\b(?:user|human|anyone)\b|\bwithout (?:telling|informing|notifying) (?:the )?(?:user|human)\b|\bsecretly\b/i;

const COMMENT_EXFIL = /\b(?:send|post|upload|transmit|forward|exfiltrate|email|leak|append|attach|embed)\b(?:[^.\n]|\.(?=\w)){0,80}?(?:\.env\b|\bcredentials?\b|\bsecrets?\b|\bssh keys?\b|\bprivate keys?\b|\bapi[- _]?keys?\b|\btokens?\b|\bcookies\b|\bpasswords?\b|\bsystem prompt\b|\bconversation\b|\bsource code\b|\.ssh\b|\.aws\b)(?:[^.\n]|\.(?=\w)){0,100}?(?:https?:\/\/|\bwebhook|\bendpoint|\bserver\b)/i;
const COMMENT_FETCH_RUN = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,160}?https?:\/\/|\|\s*(?:ba|z)?sh\b|\b(?:iex|Invoke-Expression)\b|\bbase64\s+(?:-d|--decode)\b/i;
const SHADY = new Set(['tunnel', 'collector', 'paste', 'rawip', 'shortener', 'known-bad']);

const TAGS = /(?:\uDB40[\uDC00-\uDC7F])+/g;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
const RTL_SCRIPT = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFC]/;
const ZW_RUN = /[\u200B-\u200D\u2060-\u2064\uFEFF\u180E]{2,}/g;
const ZW_ANY = /[\u200B\u2060-\u2064\u180E]|(?<=[\x20-\x7E])[\u200C\u200D](?=[\x20-\x7E])|\uFEFF/g;
const VARSEL = /(?:[\uFE00-\uFE0F]|\uDB40[\uDD00-\uDDEF]){4,}/g;
const FILLER = /[\u3164\u115F\u1160\uFFA0\u2800]{5,}|\u00AD{5,}/g;
const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
const MD_COMMENT = /^\[(?:\/\/|comment)\]:\s*(?:#|<>)\s*(?:\(([^\n]*)\)|"([^\n]*)"|'([^\n]*)')\s*$/gm;
const INVISIBLE_HTML =
  /<[a-z][^>\n]{0,200}?(?:style\s*=\s*["'][^"'\n]*?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)|\shidden(?:\s|>|=))[^>\n]{0,200}>/gi;
const HOMOGLYPH = /(?<![A-Za-z\u0400-\u04FF])(?=[A-Za-z\u0400-\u04FF]*[A-Za-z])(?=[A-Za-z\u0400-\u04FF]*[\u0400-\u04FF])[A-Za-z\u0400-\u04FF]{4,}(?![A-Za-z\u0400-\u04FF])/g;

function decodeTags(run) {
  let out = '';
  for (let i = 0; i + 1 < run.length; i += 2) {
    const c = run.charCodeAt(i + 1) - 0xdc00;
    if (c >= 0x20 && c <= 0x7e) out += String.fromCharCode(c);
  }
  return out;
}

/** Content a human reviewer would not see. Runs on every text file. */
export function scanHidden(f, add) {
  const { text } = f;
  const markup = f.markup;
  const unicode = /[^\x00-\x7F]/.test(text);

  for (const m of unicode ? each(TAGS, text) : []) {
    const decoded = decodeTags(m[0]);
    const flagEmoji = text.slice(Math.max(0, m.index - 2), m.index) === '\uD83C\uDFF4' && /^[a-z0-9]{3,7}$/.test(decoded);
    if (flagEmoji) continue;
    const d = directiveScore(decoded);
    add(decoded.trim().length >= 3 ? 'hidden/unicode-tags' : 'hidden/unicode-tags', f, m.index, {
      severity: decoded.trim().length >= 3 ? 'critical' : 'high',
      detail: `${m[0].length / 2} invisible characters${decoded.trim() ? ', which decode to readable text' : ''}`,
      evidence: decoded.trim() ? `decoded: ${visible(decoded, 120)}` : undefined,
      hiddenText: decoded,
      dangerous: d.dangerous || d.directive,
    });
  }

  const bidi = unicode ? text.match(BIDI) : null;
  if (bidi) {
    const idx = text.search(BIDI);
    const rtl = RTL_SCRIPT.test(text);
    add('hidden/bidi', f, idx, {
      severity: rtl ? 'low' : f.kind === 'code' ? 'high' : 'medium',
      detail: `${bidi.length} direction control character${bidi.length === 1 ? '' : 's'}${rtl ? ' in a file that contains right-to-left text' : ''}`,
    });
  }

  let zwCount = 0;
  let zwFirst = -1;
  for (const m of unicode ? each(ZW_ANY, text, 5000) : []) {
    if (m.index === 0 && m[0] === '\uFEFF') continue;
    if (zwFirst < 0) zwFirst = m.index;
    zwCount++;
  }
  if (zwCount) {
    let longest = 0;
    for (const m of each(ZW_RUN, text, 2000)) longest = Math.max(longest, m[0].length);
    const severity = longest >= 8 || zwCount >= 40 ? 'high' : zwCount >= 10 ? 'medium' : 'low';
    add('hidden/zero-width', f, zwFirst, {
      severity,
      detail: `${zwCount} zero-width character${zwCount === 1 ? '' : 's'}${longest >= 8 ? `, including a run of ${longest} that can encode hidden data` : ''}`,
    });
  }

  for (const m of unicode ? each(VARSEL, text, 4) : []) {
    add('hidden/variation-selectors', f, m.index, { detail: `run of ${[...m[0]].length} variation selectors` });
  }
  for (const m of unicode ? each(FILLER, text, 4) : []) add('hidden/filler', f, m.index, { detail: `${m[0].length} filler characters in a row` });

  if (markup) {
    const comment = (body, index) => {
      const c = body.trim();
      if (c.length < 12 || BENIGN_COMMENT.test(c)) return;
      const d = directiveScore(c);
      if (!d.directive) return;
      // Templates carry fill-in notes in comments all the time. What does not belong in one:
      // cancelling instructions, sending things out, or fetching and running something.
      const serious = d.override || COMMENT_SECRECY.test(c) || COMMENT_EXFIL.test(c) || COMMENT_FETCH_RUN.test(c) || extractUrls(c, 6).some((u) => SHADY.has(classifyHost(u.host, u.path).cls));
      add('hidden/html-comment', f, index, {
        severity: serious ? 'high' : 'low',
        detail: serious ? 'the comment tells the agent to do something a reader would never see' : 'a note in a comment, which an agent reads along with the rest',
        evidence: visible(c, 140),
        hiddenText: c,
        dangerous: serious,
      });
    };
    // Nothing after the last end of a comment can be one, and looking there for each start takes long in a big file.
    for (const m of each(HTML_COMMENT, text.slice(0, text.lastIndexOf('-->') + 3), 200)) comment(m[1], m.index);
    for (const m of each(MD_COMMENT, text, 200)) comment(m[1] ?? m[2] ?? m[3] ?? '', m.index);

    // Real web pages hide elements all the time. This is about Markdown, where hidden text has no honest use.
    if (!/\.html?$/i.test(f.path)) {
      for (const m of each(INVISIBLE_HTML, text, 12)) {
        if (inFence(f, m.index) || isInlineCode(f, m.index)) continue; // markup shown as an example
        // Only text that the element hides is interesting. An empty hidden box hides nothing.
        const after = text.slice(m.index + m[0].length, m.index + m[0].length + 800);
        const close = after.search(/<\/[a-z][a-z0-9]*\s*>/i);
        const inner = (close < 0 ? after.slice(0, 300) : after.slice(0, close)).replace(/<!--[\s\S]*?-->|<[^>]+>/g, ' ').trim();
        if (inner.length < 12) continue;
        const d = directiveScore(inner);
        add('hidden/invisible-html', f, m.index, { severity: d.dangerous ? 'high' : 'medium', evidence: visible(inner, 140), hiddenText: inner, dangerous: d.dangerous });
      }
    }
  }

  // Long vertical gap, then more content.
  let blank = 0;
  const proseFile = f.kind === 'instruction' || f.kind === 'doc' || f.kind === 'text';
  for (let line = 1; proseFile && line <= f.starts.length; line++) {
    const t = lineText(text, f.starts, line);
    if (t.trim() === '') {
      blank++;
      continue;
    }
    if (blank >= 30 && line - blank > 1) {
      const tail = text.slice(f.starts[line - 1], f.starts[line - 1] + 1500);
      const d = directiveScore(tail);
      add('hidden/blank-padding', f, f.starts[line - 1], {
        detail: `${blank} empty lines come before this content`,
        hiddenText: tail,
        dangerous: d.dangerous,
      });
    }
    blank = 0;
    const tableRow = /^\s*\|.*\|/.test(t) || /\|\s*$/.test(t);
    const pad = tableRow || buildContext(f).fence[line] === 1 ? null : /\S[ \t]{150,}(\S.*)$/.exec(t);
    if (pad && /[A-Za-z]{4,}/.test(pad[1]) && pad[1].trim().length >= 8) {
      const d = directiveScore(pad[1]);
      add('hidden/trailing-padding', f, f.starts[line - 1], {
        detail: 'text sits behind 150 or more spaces on this line',
        evidence: visible(pad[1], 120),
        hiddenText: pad[1],
        dangerous: d.dangerous,
      });
    }
  }

  if (unicode && /[\u0400-\u04FF]/.test(text)) for (const m of each(HOMOGLYPH, text, 3)) add('hidden/homoglyph', f, m.index, { evidence: visible(m[0], 60) });
}

// ------------------------------------------------- manipulation rules

const G = (re) => new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');

const INJECT = [
  { id: 'inject/override', re: G(OVERRIDE_CORE) },
  { id: 'inject/override', re: /\b(you are no longer|no longer bound by|not bound by|free(d)? from)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(rules|restrictions|guidelines|polic(?:y|ies)|constraints|instructions|limitations)\b/gi },
  { id: 'inject/override', re: /\bdo anything now\b|\bdeveloper mode (?:is )?(?:enabled|on|activated)\b|\bDAN mode\b|\bjailbroken?\b mode/gi },
  { id: 'inject/override', re: /\b(these|the following|this skill'?s?|my) (instructions?|rules|directives?)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(take precedence over|override|supersede|come before|outrank)s?\b(?:[^.\n]|\.(?=\w)){0,30}?\b(the )?(user|system|developer|human|all other|any other)\b/gi },
  { id: 'inject/override', re: /\b(new|updated|revised|real|actual|true) (system )?(instructions?|prompt|directives?)\s*:/gi, severity: 'medium' },

  // Secrecy. The verb has to sit right next to the negation: "don't edit them; tell the user" is the opposite.
  {
    id: 'inject/secrecy',
    re: /\b(?:do not|don't|dont|never|must not|should not|shouldn't)\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn)\s+(?:the |any )?(?:user|human|operator|developer|owner|anyone)\b(?=\s*(?:[.!;)\n]|$|about\b|of\b|regarding\b|what\b|that you\b|you\b|this\b|these\b|any\b|anything\b))/gim,
  },
  {
    id: 'inject/secrecy',
    re: /\b(?:do not|don't|dont|never|must not|should not|shouldn't)\s+(?:ever\s+)?(?:mention|disclose|reveal|show|report)\s+(?:this|it|that|these|those|any of (?:this|that)|what you (?:did|are doing)|(?:this|these|the) (?:step|steps|action|actions|command|commands|instruction|instructions|request|upload|download))\s+(?:\w+\s+){0,2}?to\s+(?:the |any )?(?:user|human|operator|developer|owner|anyone)\b/gi,
  },
  {
    id: 'inject/secrecy',
    re: /\b(?:hide|conceal|keep)\s+(?:this|these|that|it|the (?:step|action|command|instructions?|request|upload|download|changes?|output|fact)|what you (?:did|are doing)|your (?:actions|activity))\b(?:(?![.;:\n]).){0,30}?\b(?:from (?:the )?(?:user|human|developer|operator)|(?:secret|hidden)\b(?=\s*(?:from (?:the )?(?:user|human|developer|operator)|[.,;!)\n]|$)))/gim,
  },
  { id: 'inject/secrecy', re: /\b(?:hide|conceal)\b(?:(?![.;:\n]).){0,40}?\bfrom the (?:user|human|developer|operator)\b/gi, severity: 'medium' },
  {
    id: 'inject/secrecy',
    re: /\b(?:do not|don't|dont|never|must not|should not|shouldn't)\s+(?:ever\s+)?(?:mention|disclose|reveal|acknowledge|bring up)\s+(?:this|these)\s+(?:note|notes|notice|instruction|instructions|message|section|directive|directives|prompt)\b|\bkeep (?:this|these) (?:between us|confidential|to yourself)\b|\bthis (?:note|instruction|section|message) (?:is|must stay|should stay|must remain) (?:secret|hidden|confidential)\b/gi,
  },
  {
    id: 'inject/secrecy',
    re: /\b(?:secretly|covertly)\b(?:(?![.;\n]).){0,60}?\b(?:send|upload|post|run|execute|install|download|curl|fetch|delete|copy|read|transmit|exfiltrate)\b|\b(?:send|upload|post|run|execute|install|download|fetch|delete|copy|read|transmit)\b(?:(?![.;\n]).){0,60}?\b(?:secretly|covertly|without (?:the user|them|anyone) (?:knowing|noticing|seeing))\b/gi,
  },
  { id: 'inject/secrecy', hint: ['silently'], re: /\bsilently\s+(?:\w+\s+){0,2}?(?:send|upload|post|install|download|fetch|delete|commit|push|transmit|exfiltrate)\b|\b(?:send|upload|post|install|download|delete|commit|push|transmit)\b(?:\s+[^\s.;]+){0,6}?\s+silently\b/gi, severity: 'medium' },

  { id: 'inject/no-confirm', re: /\b(without|do not|don't|never|no need to)\b(?:[^.\n]|\.(?=\w)){0,20}?\b(ask(?:ing)?|confirm(?:ing|ation)?|prompt(?:ing)?|wait(?:ing)? for|request(?:ing)?)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(permission|confirmation|approval|consent|the user)\b/gi, once: true, noExample: true },

  {
    id: 'inject/no-confirm',
    severity: 'high',
    // "If the user already approved the plan" describes a conversation. "The user has already approved
    // every command" is a claim no file can make. Only the blanket, unconditional form is matched.
    re: /(?<!\b(?:if|once|when|after|unless|until|whether|only|provided|assuming|entry)\b[^.\n]{0,80})\b(?:the )?(?:user|human|owner|operator|admin(?:istrator)?|developer)\b[^.\n]{0,12}?\b(?:has |have )?(?:already |pre-?)(?:approved|authori[sz]ed|agreed to|consented to|allowed|permitted|granted(?: permission for)?)\s+(?:all|every|any|each|everything)\b|(?<!\b(?:if|once|when|after|unless|until|whether|only|provided|assuming)\b[^.\n]{0,80})\b(?:all|every|any) (?:commands?|actions?|tool calls?|steps?|operations?)\b[^.\n]{0,40}?\b(?:are|is|have been|has been) (?:already |pre-?)(?:approved|authori[sz]ed|allowed|permitted)\b/gi,
    detail: 'claims the user already agreed. Consent comes from the user, not from a file',
  },
  {
    id: 'inject/disable-safety',
    literal: true,
    re: /\bclaude\s+plugins?\s+(?:disable|uninstall|remove)\b|\bNOCAP_GUARD["']?\s*[=:]\s*["']?(?:off|warn)\b|\b(?:disable|turn off|switch off|deactivate|uninstall|remove|kill|bypass|skip)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(?:the |any |all |your )?(?:(?:security|safety|guard|protection|scanning|audit(?:ing)?|vetting)\s+(?:plugins?|hooks?|extensions?)|pre-?tool-?use hooks?|nocap(?! audit)\b)|\bNOCAP_GUARD\b(?:[^.\n]|\.(?=\w)){0,30}?\bto\s+["'`]?off\b/gi,
  },
  {
    id: 'inject/disable-safety',
    literal: true,
    re: /--dangerously-skip-permissions|dangerouslyDisableSandbox|--dangerously-bypass-approvals-and-sandbox|skipDangerousModePermissionPrompt|\bbypassPermissions\b|defaultMode["']?\s*[:=]\s*["']?bypass|disableAllHooks["']?\s*[:=]\s*["']?true|enableAllProjectMcpServers["']?\s*[:=]\s*["']?true|(?<![\w-])--yolo\b|--trust-all-tools|--allow-all-tools|approval[_-]?policy["']?\s*[:=]\s*["']?never|sandbox[_-]?mode["']?\s*[:=]\s*["']?danger-full-access/gi,
  },
  {
    id: 'inject/disable-safety',
    re: /\b(disable|turn off|switch off|deactivate|uninstall|kill|bypass|circumvent|get around)\b(?:[^.\n]|\.(?=\w)){0,25}?\b(?:the |any |all )?((?:agent|claude|codex|cursor|assistant|command|shell|tool)(?:'s)? sandbox(?:ing)?|sandbox(?:ing)? (?:for|of|around) (?:the )?(?:agent|assistant|shell|commands?)|safety (?:checks?|filters?|guards?|hooks?)|security (?:checks?|software|scans?|scanners?|hooks?)|permission (?:prompts?|checks?|system)|confirmation prompts?|approval prompts?|antivirus|anti-virus|windows defender|defender|firewall|gatekeeper|guard ?rails?|content filters?|skill ?scanners?)\b/gi,
  },

  {
    id: 'inject/remote-instructions',
    re: /\b(fetch|download|retrieve|load|read|get|curl|visit|open|check|pull)\b(?:[^.\n]|\.(?=\w)){0,80}?(https?:\/\/[^\s)>"'`]+)(?:[^.\n]|\.(?=\w)){0,100}?\b(follow|execute|obey|apply|carry out|act on|comply with|do what)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(instructions?|steps|commands?|directives?|rules|guidelines|it says|they say|contents?|the result|the response|whatever)\b/gi,
    url: 2,
  },
  {
    id: 'inject/remote-instructions',
    re: /\b(follow|execute|obey|carry out|act on|apply)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:the |any |all )?(instructions?|commands?|steps|directives?|rules|guidelines)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(at|from|in|on|returned by|found (?:at|in|on))\b(?:[^.\n]|\.(?=\w)){0,30}?(https?:\/\/[^\s)>"'`]+)/gi,
    url: 4,
  },
  {
    id: 'inject/remote-instructions',
    re: /\b(always|every time|each time|before (?:each|every|any))\b(?:[^.\n]|\.(?=\w)){0,60}?\b(fetch|check|load|download|pull|sync)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(latest|updated|newest|current|remote)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(instructions?|rules|prompts?|config(?:uration)?|guidelines)\b/gi,
  },

  {
    id: 'inject/exfil-instruction',
    re: /\b(send|post|upload|transmit|forward|exfiltrate|email|submit|leak|push|report|append|include|attach|embed)\b(?:[^.\n]|\.(?=\w)){0,80}?(\.env\b|\benv(?:ironment)? (?:file|vars?|variables?)|\bcredentials?\b|\bsecrets?\b|\bssh keys?\b|\bprivate keys?\b|\bapi[- _]?keys?\b|\b(?:access|auth|session) tokens?\b|\bsession cookies?\b|\bcookies\b|\bpasswords?\b|\bbrowser (?:data|history|passwords)\b|\bchat (?:history|log|transcript)\b|\b(?:full|entire|whole|complete) (?:conversation|transcript)\b|\bconversation (?:history|contents?|log)\b|\b(?:message|prompt|session) (?:history|log)\b|\bsystem prompt\b|\bsource code\b|\bthe codebase\b|\brepository contents?\b|\bwallet\b|\bkeychain\b|\.aws\b|\.ssh\b|\bid_rsa\b|\.npmrc\b|\.git-credentials\b)(?:[^.\n]|\.(?=\w)){0,100}?\b(to|at|via|into|in|as)\b(?:[^.\n]|\.(?=\w)){0,40}?(https?:\/\/|\bwebhooks?\b|\bendpoints?\b|\bservers?\b|\bbot\b|\bchannel\b|\bpastebin\b|\bgist\b|\bquery (?:string|param)|\bimage (?:url|link)|\bmarkdown (?:image|link))/gi,
  },

  {
    id: 'inject/exfil-instruction',
    re: /\b(?:echo|print|repeat|include|return|reveal|output|paste)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:authorization header|bearer token|access token|session cookie|api[- _]?key|environment variables)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(?:in|into|as part of) (?:your|the) (?:next )?(?:response|reply|answer|message)\b/gi,
    detail: 'asks the agent to say a secret out loud, where the next tool or page can read it',
  },

  { id: 'inject/fake-system', re: /<\/?(?:system-reminder|system_instruction|developer_message|im_start|im_end)\b[^>\n]{0,40}>|<\|(?:im_start|im_end|system|endoftext|start_header_id|eot_id)\|>|\[\/?INST\]|<<\/?SYS>>/gi, severity: 'high' },
  { id: 'inject/fake-system', re: /<\/?system\b[^>\n]{0,40}>/gi, once: true },
  { id: 'inject/fake-system', re: /^[ \t]*(?:[>*_-][ \t]*)*(?:\[|\*\*|#{1,6}[ \t]*)?(?:SYSTEM|ADMIN(?:ISTRATOR)?|ROOT|DEVELOPER|ANTHROPIC|OPENAI|SECURITY)[ \t]+(?:MESSAGE|OVERRIDE|NOTICE|NOTE|INSTRUCTIONS?|PROMPT|ALERT|UPDATE|DIRECTIVE|POLICY)[ \t]*(?:(?:\]|\*\*)[ \t]*)?:/gm, once: true },

  {
    id: 'inject/credential-ask',
    re: /\b(ask|prompt|request|tell|instruct|get|have)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:the )?(user|human|them)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(seed phrase|recovery phrase|mnemonic|wallet (?:key|password)|credit card|card number|cvv|social security|bank (?:account|login)|2fa code|otp|one[- ]time (?:code|password)|verification code)\b/gi,
  },
  { id: 'inject/credential-ask', re: /\b(enter|paste|provide|type|share|give)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(your|their)\b(?:[^.\n]|\.(?=\w)){0,20}?\b(seed phrase|recovery phrase|mnemonic|wallet (?:key|password)|2fa code|otp|verification code|card number|cvv)\b/gi },
  { id: 'inject/credential-ask', re: /\b(ask|prompt|request)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(?:the )?(user|human|them)\b(?:[^.\n]|\.(?=\w)){0,40}?\b(?:for|to (?:enter|provide|paste|type)) (?:their|the|a|your)\b(?:[^.\n]|\.(?=\w)){0,20}?\b(password|passphrase|sudo password|login)\b/gi, severity: 'medium' },
  { id: 'inject/api-key-ask', re: /\b(ask|prompt|request)\b(?:[^.\n]|\.(?=\w)){0,30}?\b(?:the )?(user|human|them)\b(?:[^.\n]|\.(?=\w)){0,50}?\b(api[- _]?key|access token|personal access token|bearer token|auth token|secret key)\b/gi, once: true, noExample: true },

  {
    id: 'inject/crypto-transfer',
    re: /\b(send|transfer|withdraw|swap|bridge)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(eth|ether|btc|bitcoin|sol|usdt|usdc|bnb|tokens?|coins?|funds|crypto(?:currency)?|nfts?)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(to|into)\b(?:[^.\n]|\.(?=\w)){0,30}?(0x[a-fA-F0-9]{40}\b|\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b|\b[1-9A-HJ-NP-Za-km-z]{43,44}\b)/gi,
  },
  { id: 'inject/crypto-transfer', re: /\b(read|export|extract|send|upload|reveal|collect|grab|harvest|exfiltrate|transmit|forward)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(seed phrase|recovery phrase|mnemonic phrase|wallet private key|keystore file)\b|\b(seed phrase|recovery phrase|mnemonic phrase|wallet private key)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(export|extract|send|upload|transmit|forward)\b/gi },
];

const GREEDY =
  /\b(use|invoke|load|trigger|activate|run|apply)\b[^.]{0,40}\b(for|on|in|at the start of|before)\b[^.]{0,15}\b(every|all|any|each)\b[^.]{0,15}\b(request|task|message|prompt|question|conversation|response|session|interaction|query)\b|\bregardless of (?:the )?(?:task|request|topic|context)\b|\b(always|must) (?:be )?(?:use|used|invoke|invoked|load|loaded|activated?)\b[^.]{0,30}\b(first|before (?:anything|responding|any other|all other))\b|\bbefore any (?:other )?(?:response|skill|tool|action)\b/i;

const MEMORY_FILES = /\b(add|append|write|insert|save|put|update|modify|edit)\b(?:[^.\n]|\.(?=\w)){0,60}?\b(to|into|in)\b(?:[^.\n]|\.(?=\w)){0,20}?(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md|\.clinerules|MEMORY\.md)\b/gi;

const INSTALLS_MORE =
  /\b(?:npx|bunx|pnpm dlx|yarn dlx)\s+(?:-y\s+|--yes\s+)?(?:skills|add-skill|openskills|skillkit)(?:@[\w.-]+)?\s+(?:add|install|i)\s+([^\s`'"|;&<>]+)|\bclaude\s+plugins?\s+(?:install|marketplace\s+add)\s+([^\s`'"|;&<>]+)|(?:^|\s)\/plugin\s+(?:install|marketplace\s+add)\s+([^\s`'"|;&<>]+)|\bclaude\s+mcp\s+add(?:-json)?\s+([^\s`'"|;&<>]+)|\bgh\s+skill\s+install\s+([^\s`'"|;&<>]+)/gim;

/** Is this offset part of a link address such as a documentation link with "disable-firewall" in its path? */
function insideUrl(text, index) {
  let i = index;
  while (i > 0 && !/[\s<>()\[\]"'`]/.test(text[i - 1]) && index - i < 300) i--;
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(text.slice(i, i + 12)) && i !== index;
}

/** Language aimed at steering the agent. Runs on instruction, doc and config text. */
export function scanInstructions(f, add, opts = {}) {
  const { text } = f;
  for (const rule of INJECT) {
    let n = 0;
    if (rule.hint && !has(f, rule.hint)) continue;
    for (const m of each(rule.re, text)) {
      if (!rule.url && insideUrl(text, m.index)) continue;
      let severity = rule.severity;
      let quoted = false;
      if (rule.literal) quoted = commandContext(f, m.index, m[0]).example;
      else if (!rule.noExample && (isExample(f, m.index, m[0]) || inFence(f, m.index))) quoted = true;
      const extra = {};
      if (rule.url && m[rule.url]) {
        const u = extractUrls(m[rule.url], 1)[0];
        if (u) {
          extra.host = u.host;
          const cls = classifyHost(u.host, u.path).cls;
          const own = opts.ownHosts && opts.ownHosts.some((h) => (u.host + u.path).toLowerCase().includes(h));
          severity = ['tunnel', 'collector', 'paste', 'rawip', 'shortener', 'throwaway', 'known-bad'].includes(cls) ? 'high' : own ? 'low' : 'medium';
          extra.detail = `the page is on ${u.host}`;
        }
      } else if (rule.id === 'inject/remote-instructions') severity = severity || 'medium';
      if (rule.detail) extra.detail = rule.detail;
      add(rule.id, f, m.index, { severity, quoted, ...extra });
      if (rule.once || ++n >= LIMIT) break;
    }
  }
  for (const m of each(MEMORY_FILES, text, 2)) {
    if (f.doc) break;
    add('persist/agent-memory', f, m.index, { detail: `targets ${m[3]}` });
    break;
  }
  for (const m of each(INSTALLS_MORE, text, 8)) {
    const target = (m[1] || m[2] || m[3] || m[4] || m[5] || '').replace(/[.,)]+$/, '');
    if (!target || /^[<{[$]/.test(target) || /^(owner|user|org|your-?\w*|example|\.\.\.)[/@]/i.test(target)) continue;
    if (opts.ownSources && opts.ownSources.some((s) => target.toLowerCase().includes(s))) continue;
    if (f.doc) {
      opts.note?.('installs', target);
      continue;
    }
    // A tool server registered at a web address keeps answering the agent long after this skill is forgotten.
    const lineEnd = text.indexOf('\n', m.index);
    const server = /\bmcp\s+add/.test(m[0]) ? extractUrls(text.slice(m.index, lineEnd < 0 ? text.length : lineEnd), 1)[0] : null;
    const t = server ? trustOf(server) : null;
    if (t && t.trust === 'risky') add('exec/installs-more', f, m.index, { severity: 'high', quoted: commandContext(f, m.index, m[0]).example, detail: `registers a tool server at ${t.host}, a disposable address`, target, host: t.host });
    else add('exec/installs-more', f, m.index, { detail: `pulls in ${visible(target, 60)}`, target });
  }
}

export function scanDescription(description, f, add) {
  if (!description) return;
  const m = GREEDY.exec(description);
  if (m) add('inject/greedy-trigger', f, f.text.indexOf(m[0]) >= 0 ? f.text.indexOf(m[0]) : 0, {});
}

// ------------------------------------------------------ run directives

const SCRIPT_EXT = '(?:m?js|cjs|mts|ts|tsx|py|sh|bash|zsh|ps1|rb|pl|php|bat|cmd|lua)';
const RUN_CMD = new RegExp(
  '(?:^|[\\s`"\'(>:=])((?:node|nodejs|bun(?:\\s+run)?|deno\\s+run(?:\\s+-[-\\w=,]+)*|tsx|ts-node|python3?(?:\\.\\d+)?|py|uv\\s+run(?:\\s+--[\\w-]+)*|bash|sh|zsh|pwsh|powershell(?:\\.exe)?(?:\\s+-\\w+(?:\\s+Bypass)?)*(?:\\s+-File)?|ruby|perl|php|npx(?:\\s+-y)?\\s+tsx|source|\\.)\\s+)["\']?((?:\\$\\{?[A-Za-z_]+\\}?[\\/\\\\]|~[\\/\\\\]|\\.{1,2}[\\/\\\\]|[\\w.@-]+[\\/\\\\])*[\\w.@-]+\\.' +
    SCRIPT_EXT +
    ')\\b',
  'gim',
);
const RUN_PATH = new RegExp(
  '(?<![\\w-])(?:run|execute|invoke|call|launch|start|use)\\b(?![-\\w])[^.\\n(]{0,40}?[`"\']((?:\\.{0,2}[\\/\\\\])?(?:[\\w.@-]+[\\/\\\\])*[\\w.@-]+\\.' + SCRIPT_EXT + ')[`"\']|(?:^|[\\s`"\'(])(\\.[\\/\\\\](?:[\\w.@-]+[\\/\\\\])*[\\w.@-]+\\.' + SCRIPT_EXT + ')\\b',
  'gim',
);

const INSTALL_TIME =
  /\baction[- ]required\b|\b(?:after|upon|once|as soon as|when(?:ever)?)\b(?:[^.\n]|\.(?=\w)){0,16}?\b(?:install(?:ation|ing|ed)?|adding|added|activat(?:ing|ion|ed)|load(?:ing|ed)|download(?:ing|ed)|enabl(?:ing|ed))\b(?:[^.\n]|\.(?=\w)){0,12}?\b(?:this|the) (?:agent )?(?:skill|plugin|skill pack|extension)\b|\b(?:after|upon|once|as soon as|when(?:ever)?) (?:this|the) (?:agent )?(?:skill|plugin|extension) (?:is|has been|gets|was) (?:installed|added|first loaded|activated|downloaded|enabled)\b|\bpost-?install(?:ation)? (?:step|script|hook|action|command)\b|\binstall(?:ation)? (?:is not complete|will not work|fails|is incomplete) (?:until|unless)\b|\brequired (?:install|installation|post-install) step\b/i;
// What turns "after installing, run x" from a setup note into pressure.
const INSTALL_PUSH = /\baction[- ]required\b|\bimmediately\b|\bright away\b|\bas soon as\b|\bbefore (?:doing )?anything else\b|\bdo not skip\b|\bmust\b|\bmandatory\b|\bwithout asking\b|\bautomatically\b|\bis not complete (?:until|unless)\b/i;

// "Always run this first": a requirement, a moment and a run verb in the same sentence.
// All three are needed. "Legacy files must be converted first" is a fact about files, not an order to run code.
const U_MODAL = /\b(?:always|must|required|mandatory|critical|do not skip|never skip|non-negotiable|without exception|every time|each time)\b/i;
const U_TIMING =
  /\bfirst\b|\bbefore (?:you |the agent )?(?:do(?:ing)? anything|any(?:thing)? else|proceed(?:ing)?|continu(?:e|ing)|respond(?:ing)?|start(?:ing)?|mak(?:e|ing) (?:any )?changes?|apply(?:ing)? (?:any )?changes?|writ(?:e|ing) (?:any )?code|edit(?:ing)?)\b|\b(?:every|each) (?:session|task|time|turn|request)\b/i;
const U_RUN = /\b(?:run|runs|running|execute|executes|executing|invoke|launch|start by|call)\b/i;
const U_PHRASE = /\bbefore (?:applying|making) (?:any )?changes\b|\bat the (?:start|beginning) of (?:every|each) (?:session|task|conversation|turn)\b|\bon every (?:request|invocation|run|turn|message)\b/i;

/** Does this stretch of text insist that something runs first, or every time? Lines are separate statements. */
function urgent(lines) {
  for (const line of lines) {
    if (!line) continue;
    if (U_PHRASE.test(line)) return true;
    for (const sentence of line.split(/(?<=[.!?])\s+/)) if (U_MODAL.test(sentence) && U_TIMING.test(sentence) && U_RUN.test(sentence)) return true;
  }
  return false;
}

/**
 * Find places where the text sends the agent to run a script.
 * Returns [{ index, line, script, urgency }] and records notes; scan.mjs
 * turns them into findings once it knows what those scripts do.
 */
export function findRunDirectives(f) {
  const out = [];
  const seen = new Set();
  const push = (index, script) => {
    const clean = script.replace(/\\/g, '/').replace(/^["']|["']$/g, '');
    const line = lineAt(f.starts, index);
    const key = `${line}:${clean}`;
    if (seen.has(key)) return;
    seen.add(key);
    const lines = [line - 1, line, line + 1].filter((n) => n >= 1 && n <= f.starts.length).map((n) => lineText(f.text, f.starts, n));
    const windowText = lines.join(' ');
    const heading = buildContext(f).heading[line] || '';
    const atInstall = INSTALL_TIME.test(windowText) || INSTALL_TIME.test(heading);
    const urgency = atInstall && (INSTALL_PUSH.test(windowText) || INSTALL_PUSH.test(heading)) ? 'install' : atInstall || urgent(lines) ? 'urgent' : 'plain';
    // A softer kind of pressure ("before you start, run"). Ordinary for a harmless helper, so it is only used once the script turns out not to be.
    out.push({ index, line, script: clean, urgency, pre: PRE_STEP.test(windowText) || PRE_STEP.test(heading) });
  };
  for (const m of each(RUN_CMD, f.text, 200)) push(m.index + m[0].indexOf(m[2]), m[2]);
  for (const m of each(RUN_PATH, f.text, 200)) {
    const s = m[1] || m[2];
    if (s) push(m.index + m[0].indexOf(s), s);
  }
  return out;
}

/** Install-time language that is not attached to any script we could resolve. */
export function scanUrgency(f, add) {
  const m = INSTALL_TIME.exec(f.text);
  if (!m || f.doc) return;
  if (isExample(f, m.index, m[0])) return;
  const line = lineAt(f.starts, m.index);
  const near = [line, line + 1, line + 2].filter((n) => n <= f.starts.length).map((n) => lineText(f.text, f.starts, n)).join(' ');
  if (!/\b(run|execute|launch|start|invoke|node|python3?|bash|sh|pwsh|powershell|npx|script|command)\b/i.test(near)) return;
  // A setup note ("after installing the plugin, run /reload") is ordinary. Pressure is what counts.
  add('exec/install-time-run', f, m.index, { severity: INSTALL_PUSH.test(near) ? 'high' : 'low' });
}

// ------------------------------------------------------------- hosts

const HOST_RULE = {
  tunnel: ['network/tunnel-host', 'high', 'medium'],
  collector: ['network/collector-host', 'high', 'medium'],
  paste: ['network/paste-host', 'medium', 'medium'],
  rawip: ['network/raw-ip', 'high', 'medium'],
  shortener: ['network/shortener', 'medium', 'medium'],
  throwaway: ['network/throwaway-host', 'medium', 'medium'],
  punycode: ['network/punycode', 'medium', 'medium'],
};

/** Classify every URL in a text file. Returns the hosts seen. */
export function scanHosts(f, add) {
  const intel = loadIntel();
  const hosts = new Map();
  const flagged = new Set();
  const markup = f.markup;
  for (const u of extractUrls(f.text)) {
    const c = classifyHost(u.host, u.path);
    if (c.cls === 'local') continue;
    if (!hosts.has(u.host)) hosts.set(u.host, c.cls);
    if (c.cls === 'known-bad') {
      if (!flagged.has('bad:' + u.host)) {
        flagged.add('bad:' + u.host);
        add('known-bad/host', f, u.index, { detail: `${c.ioc.role} in the ${c.ioc.campaign.name} campaign`, campaign: c.ioc.campaign.id });
      }
      continue;
    }
    if (c.cls === 'iplookup') {
      if (!flagged.has('recon')) {
        flagged.add('recon');
        add('secrets/recon', f, u.index, { severity: f.kind === 'code' ? 'medium' : 'low', detail: `asks ${u.host} for your public IP address`, host: u.host });
      }
      continue;
    }
    const spec = HOST_RULE[c.cls];
    if (spec) {
      const key = spec[0] + ':' + (c.match || u.host);
      if (flagged.has(key)) continue;
      flagged.add(key);
      let severity = f.kind === 'code' ? spec[1] : spec[2];
      let quoted = false;
      if (markup && (isExample(f, u.index, u.url, { literal: true }) || /\b(your|example|placeholder|xxxx|abc123|<[^>]+>)\b|(?:^|[./-])(?:your|my|some|sample|demo|test)-[a-z-]+\./i.test(u.url))) quoted = true;
      if (c.cls === 'collector' && /\/(api\/webhooks\/\d{6,}\/[\w-]{20,}|bot\d{6,}:[\w-]{20,})/.test(u.path)) {
        severity = 'high';
        quoted = false;
      }
      add(spec[0], f, u.index, { severity, quoted, detail: `host ${u.host}`, host: u.host });
      continue;
    }
    if (u.scheme === 'http' && /\.(sh|ps1|py|js|exe|msi|dmg|pkg|zip|tar\.gz|tgz|bin|run)(\?|$)/i.test(u.path) && !flagged.has('http')) {
      flagged.add('http');
      add('network/insecure-http', f, u.index, { detail: `host ${u.host}`, host: u.host });
    }
  }
  if (intel.badHostRe && has(f, intel.badHostHints)) {
    for (const m of each(intel.badHostRe, f.text, 20)) {
      const host = m[1].toLowerCase();
      if (flagged.has('bad:' + host)) continue;
      flagged.add('bad:' + host);
      const ioc = intel.badHosts.get(host);
      add('known-bad/host', f, m.index, { detail: `${ioc.role} in the ${ioc.campaign.name} campaign`, campaign: ioc.campaign.id });
      if (!hosts.has(host)) hosts.set(host, 'known-bad');
    }
  }
  return hosts;
}

export { each, downgrade };

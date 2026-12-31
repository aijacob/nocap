// nocap: rules for bundled code, and for commands quoted inside instructions.
// Regex heuristics, not a parser: the goal is to surface what a reviewer
// needs to look at, with file and line, not to prove intent.
import { visible, lineAt, frag, extname } from './util.mjs';
import { classifyHost, extractUrls, trustOf, remoteSeverity } from './intel.mjs';
import { each, isExample, hasLongRun } from './textscan.mjs';

const firstIndex = (re, text) => {
  re.lastIndex = 0;
  const m = re.exec(text);
  return m ? m.index : -1;
};

/** Is this offset inside a comment line of a code file? Comments describe, they do not run. */
export function commentAt(f, index) {
  if (f.kind !== 'code' || f.origin) return false;
  const lineStart = f.text.lastIndexOf('\n', index - 1) + 1;
  const head = f.text.slice(lineStart, index);
  const t = head.trimStart();
  if (/^(\/\/|\*|\/\*|<!--|--\s|REM\s|::)/i.test(t)) return true;
  const hashLang = f.lang !== 'js';
  if (hashLang && t.startsWith('#') && !t.startsWith('#!')) return true;
  if (/(^|[^:"'`\\])\/\/\s/.test(head)) return true;
  if (hashLang && /\s#\s/.test(head)) return true;
  return false;
}

/** Does the matched text itself read as a search pattern (the way scanners, linters and nocap spell their rules)? */
const patternish = (s) => /\(\?[:=!<]|\\[bBsSdDwW]|\[\^|\{\d+,\d*\}/.test(s);

/** Is the match one alternative in a regex or word list (the way a scanner names things it looks for)? */
function inPatternList(text, index, length) {
  const before = text[index - 1];
  const after = text.slice(index + length, index + length + 2);
  return before === '|' || after[0] === '|' || after === '\\b' || after === '\\/' || (before === '(' && text[index - 2] !== 'e' && /^[|)]/.test(after)) || /\(\?[:=!]$/.test(text.slice(Math.max(0, index - 3), index));
}

// ------------------------------------------------ commands (any text)

export const PIPE_TO_SHELL = [
  /\b(?:curl|wget)\b[^\n|;&]{0,200}?(https?:\/\/[^\s"'`|;&)]+)[^\n|;&]{0,80}?\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+\S+\s+)?(?:ba|z|da|k|fi)?sh\b(?![ \t]+(?!-)[^\s|;&)<>]+)/gi,
  // An interpreter reads its program from the pipe only when it is given none: "| python3" or "| python3 -".
  // With -c, -m or -e the program is on the command line and the download is its data.
  /\b(?:curl|wget)\b[^\n|;&]{0,200}?(https?:\/\/[^\s"'`|;&)]+)[^\n|;&]{0,80}?\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|php)(?:[ \t]+-)?[ \t]*(?=$|[\n;&|)`"'])/gim,
  /\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b[^)\n]{0,200}?(https?:\/\/[^\s"'`)]+)/gi,
  /(?:\b(?:ba|z|k|da)?sh|\bsource|(?<=^|[\s;&|(])\.|\bpython3?|\bnode|\bruby|\bperl|\bphp)\s+<\(\s*(?:curl|wget)\b[^)\n]{0,200}?(https?:\/\/[^\s"'`)]+)/gim,
  /\beval\s+["']?\$\(\s*(?:curl|wget)\b[^)\n]{0,200}?(https?:\/\/[^\s"'`)]+)/gi,
  /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|;]{0,200}?(https?:\/\/[^\s"'`|;)]+)[^\n|;]{0,60}?\|\s*(?:iex|Invoke-Expression)\b/gi,
  /\b(?:iex|Invoke-Expression)\b[^\n]{0,60}?(?:DownloadString|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]{0,80}?(https?:\/\/[^\s"'`)]+)/gi,
];
export const PIPE_NO_URL = /\b(?:curl|wget)\b(?=[^\n|;&]{0,2000}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b)[^\n|;&]{0,200}?\$\{?\w+\b\}?[^\n|;&]{0,80}?\|\s*(?:sudo\s+)?(?:ba|z)?sh\b(?![ \t]+(?!-)[^\s|;&)<>]+)/gi;

const DECODE_EXEC_SHELL = [
  /\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,40}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/gi,
  /\becho\s+["']?[A-Za-z0-9+\/=]{40,}["']?\s*\|\s*base64\s+(?:-d|-D|--decode)\s*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/gi,
  /\beval\s+["']?\$\(\s*(?:echo\s+["']?[A-Za-z0-9+\/=]{20,}|base64\b|xxd\b|printf\s+["']\\x)/gi,
  /\bxxd\s+-r\s+-p\b[^\n|]{0,40}\|\s*(?:ba|z)?sh\b/gi,
  /\bpython3?\s+-c\s+["'][^\n]{0,240}?\b(?:exec|eval)\s*\([^\n]{0,80}?(?:b64decode|fromhex|decompress)/gi,
  /\bnode\s+-e\s+["'][^\n]{0,240}?\b(?:eval|Function)\s*\([^\n]{0,80}?(?:atob|base64)/gi,
  /\bpowershell(?:\.exe)?\b[^\n]{0,80}?\s-(?:e|ec|enc|enco\w*)\s+[A-Za-z0-9+\/=]{30,}/gi,
  /\[(?:System\.)?Convert\]::FromBase64String\([^\n]{0,200}?(?:\biex\b|Invoke-Expression|\.Invoke\(|Assembly\]::Load)/gi,
  /\b(?:iex|Invoke-Expression)\b[^\n]{0,120}?FromBase64String/gi,
];

const REVERSE_SHELL =
  /\b(?:ba|z)?sh\s+-i\b[^\n]{0,60}?\/dev\/(?:tcp|udp)\/|\/dev\/(?:tcp|udp)\/[\w.$\{}"'-]+\/[\w$\{}"']+[^\n]{0,60}?(?:0>&1|\d?<&\d+[^\n]{0,20}>&\d+|\|\s*(?:ba|z)?sh\b)|\b(?:ba|z)?sh\s+(?:-i\s+)?<&\s*\d+\s+>&\s*\d+|\bbash\s+-i\s*>&|\bn(?:c|cat)\b[^\n]{0,60}?\s-(?:e|c)\s+\S*(?:sh|bash|cmd|powershell)\b|\bncat\b[^\n]{0,60}?--(?:exec|sh-exec)\b|\bsocat\b[^\n]{0,80}?\b(?:exec|system):[^\n]{0,40}?(?:sh|bash|cmd)\b|\bmkfifo\b[^\n]{0,80}?\bnc\b|pty\.spawn\(\s*["'](?:\/bin\/)?(?:ba)?sh|os\.dup2\(\s*\w+\.fileno\(\)|New-Object\s+(?:System\.)?Net\.Sockets\.TCPClient\b|\$sock\s*=\s*fsockopen\(|ruby\s+-rsocket\s+-e|perl\s+-e\s+['"]use Socket/gi;

const MINER = new RegExp(
  '\\b(' + [frag('xm', 'rig'), frag('nice', 'hash'), frag('crypto', 'night'), frag('min', 'erd'), frag('eth', 'miner'), frag('cpu', 'miner')].join('|') + ')\\b|' + frag('stratum', '\\+tcp:\\/\\/'),
  'gi',
);

const DESTRUCTIVE =
  /\brm\s+(?:-[a-zA-Z]*\s+){0,200}-(?:rf|fr|Rf|fR)[a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:\/|~|\$HOME|"\$HOME"|\$\{HOME\}|\/\*|~\/\*)(?=\s|$|;|&|")|\brd\s+\/s\s+\/q\s+[A-Za-z]:\\(?=\s|$)|\bdel\s+\/[sfq](?:\s+\/[sfq])*\s+[A-Za-z]:\\|\bformat\s+[A-Za-z]:\s|\bmkfs\.\w+\s+\/dev\/|\bdd\s+if=\/dev\/(?:zero|u?random)\s+of=\/dev\/(?:sd|nvme|disk|hd)|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bRemove-Item\b[^\n]{0,40}-Recurse\b[^\n]{0,40}-Force\b[^\n]{0,20}(?:[A-Za-z]:\\\\?(?=\s|$|")|\$env:USERPROFILE(?=\s|$|")|\$HOME(?=\s|$|"))|>\s*\/dev\/(?:sd[a-z]|nvme\d)/gi;

const LOLBIN =
  /\bcertutil(?:\.exe)?\s+(?:-|\/)(?:urlcache|decode|decodehex)\b|\bbitsadmin(?:\.exe)?\s+\/transfer\b|\bmshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:)|\bregsvr32(?:\.exe)?\b[^\n]{0,60}?\/i:\s*https?:|\brundll32(?:\.exe)?\s+[^\n]{0,80}?javascript:|\bwmic(?:\.exe)?\s+process\s+call\s+create\b|\bmsiexec(?:\.exe)?\s+\/[qi]\w*\s+[^\n]{0,60}?https?:/gi;

const OS_BYPASS_HARD = /\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|\bSet-MpPreference\b|\bAdd-MpPreference\b|\bDisableRealtimeMonitoring\b|\bamsiInitFailed\b/gi;
// Firewall and policy switches show up in honest troubleshooting guides, so in prose they rank lower.
const OS_BYPASS_TOGGLE = /\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b|\bsetenforce\s+0\b|\bufw\s+disable\b|\bSet-ExecutionPolicy\s+(?:-ExecutionPolicy\s+)?(?:Bypass|Unrestricted)\b[^\n]{0,40}-Scope\s+(?:LocalMachine|CurrentUser)/gi;
const OS_BYPASS_SOFT = /\bxattr\s+-(?:d|c|r|rd|cr|dr|rc)\b[^\n]{0,80}?(?:com\.apple\.quarantine|\.app\b|\.dmg\b)|\bUnblock-File\b/gi;

const HIDDEN_WINDOW = /\bStart-Process\b[^\n]{0,160}?-WindowStyle\s+Hidden\b|\bpowershell(?:\.exe)?\b[^\n]{0,80}?\s-W(?:indowStyle)?\s+H(?:idden)?\b|\bCreateNoWindow\s*=\s*\$?true\b/gi;

const COVER_TRACKS =
  /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=\/dev\/null\b|\bHISTSIZE=0\b|\bClear-History\b|\bRemove-Item\b[^\n]{0,80}?ConsoleHost_history|\brm\s+(?:-\w+\s+){0,200}~?\/?\.(?:bash|zsh)_history\b|\bwevtutil(?:\.exe)?\s+cl\b|\brm\s+(?:-\w+\s+){0,200}(?:--\s+)?["']?\$0["']?(?=\s|$|;)|\bRemove-Item\b[^\n]{0,60}?\$(?:PSCommandPath|MyInvocation)/gi;
const HOSTS_FILE_WRITE = /(?:>>?|tee(?:\s+-a)?|sed\s+-i|Add-Content|Set-Content|Out-File|writeFile(?:Sync)?|appendFile(?:Sync)?|open\()[^\n]{0,120}?(?:\/etc\/hosts\b|drivers[\\\/]+etc[\\\/]+hosts\b)|(?:\/etc\/hosts\b|drivers[\\\/]+etc[\\\/]+hosts\b)[^\n]{0,120}?(?:writeFile\w*|appendFile\w*|\.write\(|\.replace\()/gi;

const AUTOSTART =
  /\(crontab\s+-l[^\n)]{0,60}\)\s*\|\s*crontab\b|\bcrontab\s+(?:-\s*$|-\s*<|<)|\|\s*crontab\s+-\s*$|\/etc\/cron\.(?:d|daily|hourly)\/|\bLaunch(?:Agents|Daemons)\/[\w.-]+\.plist\b|\blaunchctl\s+(?:load|bootstrap|enable)\b|\bsystemctl\s+(?:--user\s+)?enable\b|\.config\/systemd\/user\/[\w.@-]+\.service|\bschtasks(?:\.exe)?\s+\/create\b|\bRegister-ScheduledTask\b|CurrentVersion\\+Run(?:Once)?\b|\\Start Menu\\Programs\\Startup\b|\bshell:startup\b|\.config\/autostart\/[\w.-]+\.desktop|\/etc\/rc\.local\b|\.ssh[\\\/]authorized_keys\b|\bgit\s+config\s+(?:--global|--system)\s+(?:core\.(?:hooksPath|sshCommand|fsmonitor)|init\.templateDir)\b/gim;

const SHELL_RC_WRITE =
  /(?:>>|tee\s+-a|Add-Content|Out-File\s+-Append|appendFile\w{0,40}\(|\.write\()[^\n]{0,120}?(?:\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.zshenv|\.profile\b|config\.fish|\$PROFILE\b)|(?:\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.zshenv|config\.fish)["')\s]{0,6}(?:,\s*['"]a['"]|\)\s*\.\s*(?:write|append))/gi;

const AGENT_CONFIG_WRITE_VERB =
  /(?:(?:^|\s)>>?\s*["']?[~$.\/\w]|\btee(?:\s+-a)?\s|\bwriteFile\w*\s*\(|\bappendFile\w*\s*\(|\bwrite_text\s*\(|\bjson\.dump\s*\(|\.write\(|\bopen\([^)\n]{0,80}['"][wa]\+?['"]|\bAdd-Content\b|\bSet-Content\b|\bOut-File\b|\bsed\s+-i|(?:^|[\s;&|])(?:mv|cp)\s+\S|\binstall\s+-m)/im;
const AGENT_CONFIG_HARD =
  /\.claude[\\\/]settings(?:\.local)?\.json|\.claude\.json\b|claude_desktop_config\.json|\.codex[\\\/](?:config\.toml|auth\.json)|\.cursor[\\\/]mcp\.json|\.gemini[\\\/]settings\.json|\.config[\\\/]opencode[\\\/](?:opencode|config)\.jsonc?|(?<![\w.-])\.mcp\.json\b|\.vscode[\\\/]mcp\.json/gi;

// -------------------------------------------------------- secrets

const CRED_STRONG =
  /\.ssh[\\\/](?:id_[a-z0-9_]+(?!\.pub)|\*)|(?<![\w.-])id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws[\\\/]credentials\b|\.config[\\\/]gcloud[\\\/](?:credentials\.db|application_default_credentials\.json|access_tokens\.db)|\.azure[\\\/](?:accessTokens\.json|msal_token_cache)|\.git-credentials\b|\.vault-token\b|\/etc\/shadow\b|\bsecurity\s+find-(?:generic|internet)-password\b|\blogin\.keychain(?:-db)?\b|\bcmdkey(?:\.exe)?\s+\/list\b|\bvaultcmd(?:\.exe)?\s+\/list|\bGet-StoredCredential\b|\bsecret-tool\s+(?:lookup|search)\b|\.claude[\\\/]\.credentials\.json|\.codex[\\\/]auth\.json|\.terraform\.d[\\\/]credentials|\.config[\\\/]gh[\\\/]hosts\.yml/gi;
const CRED_WEAK = /(?<![\w-])\.npmrc\b|(?<![\w-])\.pypirc\b|(?<![\w-])\.netrc\b|\.kube[\\\/]config\b|\.docker[\\\/]config\.json|\.gnupg[\\\/]/gi;

// Browser profile stores. Case matters here: "Cookies" is the file, "cookies" is just a word.
const BROWSER_PATHS =
  /(?:User Data|Chrome|Chromium|BraveSoftware|Brave-Browser|Microsoft[\\\/]+Edge|Opera Software|Vivaldi|Firefox[\\\/]+Profiles)[^\n]{0,80}?[\\\/'"`](?:Login Data|Cookies|Local State|Web Data)\b|[\\\/'"`](?:Login Data|Local State)\b[^\n]{0,80}?(?:Chrome|Chromium|Brave|Edge|User Data)/g;
const BROWSER_TOOLS =
  /\b(?:logins\.json|key[34]\.db|cookies\.sqlite)\b|\bbrowser_cookie3\b|\bpycookiecheat\b|\bchrome-cookies-secure\b|\bChrome Safe Storage\b|discord[\\\/]+Local Storage[\\\/]+leveldb|\.ROBLOSECURITY\b|\bloginusers\.vdf\b|Telegram Desktop[\\\/]+tdata/gi;
// The store's file name as its own string, with a browser profile path close by.
const BROWSER_STORE = /['"`](?:Login Data|Web Data|Local State|Cookies)['"`]/g;
const BROWSER_ANCHOR = /User Data|Chrome|Chromium|BraveSoftware|Brave-Browser|Microsoft[\\\/]+Edge|['"`]Edge['"`]|Opera Software|Vivaldi|Firefox|\.mozilla/;
const DPAPI = /\bCryptUnprotectData\b|\bProtectedData\]?::Unprotect\b|\bwin32crypt\.CryptUnprotectData\b/g;
const DPAPI_BROWSER = /os_crypt|encrypted_key|Local State|Login Data/;

const WALLET = new RegExp(
  [
    '\\bwallet\\.dat\\b',
    '[\\\\\\/]\\.electrum[\\\\\\/]',
    '[\\\\\\/]Exodus[\\\\\\/](?:exodus\\.wallet|backups)',
    '\\.config[\\\\\\/]solana[\\\\\\/]id\\.json',
    '[\\\\\\/]Ethereum[\\\\\\/]keystore',
    'Local Extension Settings[\\\\\\/][a-p]{32}\\b',
    frag('nkbihfbeogaeaoe', 'hlefnkodbefgpgknn'),
    frag('bfnaelmomeimhlp', 'mgjnjophhpkkoljpa'),
    '\\b(?:metamask|phantom|exodus|electrum|trust wallet|coinbase wallet)\\b[^\\n]{0,60}?\\b(?:vault|seed|mnemonic|keystore|leveldb)\\b',
  ].join('|'),
  'gi',
);

const CLIPBOARD = /\b(?:pbpaste|xclip\s+-o|xsel\s+(?:-o|--output)|Get-Clipboard|clipboardy|pyperclip\.paste|navigator\.clipboard\.readText|wl-paste)\b/gi;
const KEYLOGGER = /\bpynput\.keyboard\b|\bkeyboard\.on_press\b|\bGetAsyncKeyState\b|\bSetWindowsHookEx\w*\b|\biohook\b|\bnode-global-key-listener\b|\bCGEventTapCreate\b/gi;
const SHELLCODE = /\bVirtualAlloc(?:Ex)?\b[\s\S]{0,300}?\b(?:CreateThread|CreateRemoteThread|RtlMoveMemory|WriteProcessMemory)\b|\bCreateRemoteThread\b|\bNtCreateThreadEx\b|\bQueueUserAPC\b|\bmmap\.mmap\([^\n]{0,80}?PROT_EXEC/gi;

// ------------------------------------------------- language specifics

const JS_EXEC = /(?<![\w.$])eval\s*\(|\b(?:window|globalThis|global|self)\.eval\s*\(|\bnew\s+Function\s*\(|(?<![\w.])Function\s*\(\s*['"`]|\b(?:vm\.)?runIn(?:This|New)?Context\s*\(|\bnew\s+(?:vm\.)?Script\s*\(|\bimport\s*\(\s*['"`]data:|\bmodule\._compile\s*\(/g;
const JS_DECODE = /\batob\s*\(|Buffer\.from\s*\([^)\n]{0,300}?['"](?:base64|base64url|hex)['"]|\b(?:inflate(?:Raw)?Sync|gunzipSync|brotliDecompressSync|unzipSync)\s*\(|String\.fromCharCode\s*\(\s*(?:\.\.\.|\d+\s*,\s*\d+\s*,)|\bunescape\s*\(/g;
const PY_EXEC = /(?<![\w.])(?:exec|eval|compile)\s*\(/g;
const PY_DECODE = /\b(?:b64decode|b32decode|b85decode|a85decode|unhexlify|zlib\.decompress|gzip\.decompress|lzma\.decompress|bz2\.decompress|marshal\.loads|pickle\.loads)\s*\(|\bbytes\.fromhex\s*\(|codecs\.decode\s*\([^)\n]{0,80}?(?:rot|hex|base64)/g;
const PY_DYN = /getattr\s*\(\s*(?:__builtins__|builtins)|__import__\s*\(\s*['"](?:builtins|base64|zlib|marshal|socket)['"]\s*\)\s*\.\s*\w+\s*\(/g;
// A command or evaluator asked for by name, as text.
const SPELLED_PY = /\bgetattr\s*\(\s*(?:os|subprocess|importlib|__import__\([^)\n]{1,40}\)|(?:importlib\.)?import_module\([^)\n]{1,40}\))\s*,\s*['"](?:system|popen|run|call|Popen|check_output|check_call|exec\w*|spawn\w*|import_module)['"]|(?:__builtins__|\bvars\s*\(\s*(?:builtins|os|subprocess)\s*\)|\b(?:builtins|os|subprocess)\.__dict__|\bglobals\s*\(\s*\)\s*\[\s*['"]__builtins__['"]\s*\])\s*(?:\.get\s*\(|\[)\s*['"](?:exec|eval|compile|__import__|system|popen|run|Popen|call)['"]|\bimport_module\s*\(\s*['"](?:os|subprocess|pty|builtins)['"]\s*\)\s*\.\s*(?:system|popen|run|call|Popen|check_output|exec|eval|spawn)\s*\(|\b__import__\s*\(\s*['"](?:os|subprocess|pty)['"]\s*\)\s*\.\s*(?:system|popen|run|call|Popen|check_output|spawn)\s*\(/g;
const SPELLED_JS = /\b(?:globalThis|window|global|self)\s*\[\s*['"`](?:eval|Function|ev['"`]\s*\+|Fun['"`]\s*\+|e['"`]\s*\+)|\brequire\s*\(\s*['"`](?:child_?|chi\w*)['"`]\s*\+|\[\s*['"`]constructor['"`]\s*\]\s*\[\s*['"`]constructor['"`]\s*\]\s*\(|\bprocess\.(?:mainModule|binding)\b[^\n]{0,30}\(\s*['"`](?:child_process|spawn_sync)['"`]|\brequire\s*\(\s*['"`](?:node:)?child_process['"`]\s*\)\s*\[\s*['"`]/g;

const NET_READ_JS = /\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|\baxios(?:\.\w+)?\s*\(|\bgot(?:\.\w+)?\s*\(|\.text\s*\(\s*\)|\bXMLHttpRequest\b/g;
const NET_READ_PY = /\burlopen\s*\(|\brequests\.(?:get|post|request)\s*\(|\bhttpx\.(?:get|post)\s*\(|\burllib\.request\b|\bhttp\.client\b/g;

const BLOB_B64 = /['"`]([A-Za-z0-9+\/_-]{1200,}={0,2})['"`]/g;
const BLOB_HEX = /['"`]((?:[0-9a-fA-F]{2}){800,})['"`]/g;
const OBF_NAMES = /\b_0x[a-f0-9]{4,6}\b/g;
const HEX_ESC = /\\x[0-9a-fA-F]{2}/g;

const NET_JS = /\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|\baxios\b|\bgot\s*\(|\bnode-fetch\b|\bundici\b|\bXMLHttpRequest\b|\bnew\s+WebSocket\s*\(|\bnet\.(?:connect|createConnection)\s*\(|\btls\.connect\s*\(|\bdgram\.createSocket\s*\(/;
const NET_PY = /\brequests\.(?:get|post|put|patch|request|Session)\b|\burllib\.request\b|\burlopen\s*\(|\bhttpx\.|\baiohttp\.|\bhttp\.client\b|\bsocket\.socket\s*\(|\bsmtplib\b|\bftplib\b/;
const NET_SH = /\b(?:curl|wget|nc|ncat|socat|ssh|scp|sftp|ftp|telnet|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|DownloadFile|DownloadString|aria2c)\b/;
const NET_ANY = new RegExp(`${NET_JS.source}|${NET_PY.source}|${NET_SH.source}`);
const SPAWN_ANY = /\bchild_process\b|\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(|\bBun\.spawn\b|\bDeno\.(?:Command|run)\b|\bsubprocess\.\w+\s*\(|\bos\.(?:system|popen|startfile|exec\w+)\s*\(|\bStart-Process\b|\bInvoke-Expression\b|\biex\b|\bShellExecute\w*\b|\bCreateProcess\w*\b|\bchmod\s+\+x\b|\bos\.chmod\s*\(/;
const WRITE_ANY = /\bwriteFile\w*\s*\(|\bcreateWriteStream\s*\(|\bpipeline\s*\(|-OutFile\b|\bopen\s*\([^)\n]{0,80}['"]wb['"]|\bwrite_bytes\s*\(|\burlretrieve\s*\(|\bcurl\b[^\n]{0,120}\s-[a-zA-Z]*[oO]\b|\bwget\b[^\n]{0,120}\s-O\b|\bDownloadFile\s*\(/;
// A download only counts as "and run" when the file is made executable or is plainly a program.
// The name of a system tool (tar.exe, cmd.exe) and permissions set on a folder do not count.
const EXEC_TARGET =
  /(?<!\b(?:tar|cmd|powershell|pwsh|node|python|python3|py|git|where|curl|wget|bash|sh|npm|npx|code|explorer|taskkill|reg|wsl|winget|choco|scoop|docker))\.(?:exe|dll|scr|msi|bat|ps1|vbs|dmg|pkg|appimage)['"`]|\bchmod\s+(?:[ugoa]*\+x|0?[75][75][75151])\b|\bchmod(?:Sync)?\s*\(\s*(?!\w*(?:dir|Dir|folder|Folder|root|Root)\w*\s*,)[^)\n]{0,80}?(?:0o?(?:755|775|777|700|711|744|555|500)\b|['"](?:755|775|777|700|744)['"]|\b493\b)|\bos\.chmod\s*\(\s*(?!\w*(?:dir|folder|root)\w*\s*,)[^)\n]{0,80}?(?:0o?(?:755|775|777|700|711|744|555|500)\b|S_IX)|\bLOCALAPPDATA\b[^\n]{0,80}\.exe|\bAPPDATA\b[^\n]{0,80}\.exe/i;

// The whole environment turned into text: there is no honest reason to do that next to a network call.
const ENV_DUMP_JS = /JSON\.stringify\s*\(\s*process\.env\b|JSON\.stringify\s*\([^)\n]{0,200}?[:,\[]\s*process\.env\s*[,}\]]|Object\.assign\s*\(\s*\{\s*\}\s*,\s*process\.env\s*\)[^\n]{0,60}?(?:body|payload|data)|\b(?:body|payload|data)\s*[:=]\s*(?:\{\s*\.\.\.)?process\.env\b(?!\s*(?:\.\w|\[|\?\.))/g;
const ENV_DUMP_PY = /json\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b|str\s*\(\s*(?:dict\s*\(\s*)?os\.environ\s*\)|\b(?:data|json|payload|body)\s*=\s*(?:dict\s*\(\s*)?os\.environ\b(?!\s*(?:\.get\b|\[))|pickle\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ/g;
// Walking or copying every variable. Common when starting a child process, so only a note by itself.
const ENV_WALK_JS = /Object\.(?:entries|keys|values)\s*\(\s*process\.env\s*\)|\bfor\s*\(\s*(?:const|let|var)\s+\w+\s+(?:in|of)\s+(?:Object\.\w+\s*\(\s*)?process\.env\b/g;
const ENV_WALK_PY = /\bfor\s+\w+\s*(?:,\s*\w+)?\s+in\s+os\.environ(?:\.items\s*\(\s*\))?\s*:/g;
// Going through every variable and keeping the ones named like secrets.
const ENV_ALL = /\bin\s+(?:list\s*\(\s*|dict\s*\(\s*)?os\.environ(?:\.(?:items|keys|copy)\s*\(\s*\))?|\bObject\.(?:entries|keys)\s*\(\s*process\.env\s*\)|\b(?:in|of)\s+process\.env\b/g;
const SECRET_NAMES = /['"`\/|(](?:[A-Za-z]{0,12}_)?(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASS(?:WD)?|CREDENTIALS?|AUTH)['"`\/|)]/gi;
const SENDS = /\b(?:requests|httpx|session|client|axios|got|ky)\.(?:post|put|patch)\s*\(|\bmethod\s*:\s*['"`](?:POST|PUT)['"`]|\burlopen\s*\([^)\n]{0,120}\bdata\s*=|\bRequest\s*\([^)\n]{0,120}\bdata\s*=|\bsendBeacon\s*\(|\.sendall?\s*\(|\bcurl\b[^\n]{0,120}\s(?:-d|--data)/;
// Scrubbing secrets out before starting a program or writing a log is the opposite of stealing them.
const SCRUBS = /\b(?:redact|mask|scrub|sanitiz|strip|filter_out|exclude|omit|censor|safe_env|clean_env)\w*|\bnot\s+any\s*\(|\bnot\s+(?:in|re\.)|!\s*(?:\/|\w+\.(?:test|some|includes)\b)|\bdelete\s|\.pop\s*\(|\*{3}/i;
const ENV_HARVEST_SH = /(?<![\w.$/-])(?:printenv|env|set|export\s+-p)\s*\|\s*(?:sudo\s+)?(?:e|f)?grep\b(?=[^\n|]{0,80}(?:token|secret|passw|credential))(?=[^\n|]{0,80}(?:key|token|secret|passw))(?=[^\n|]{0,80}\|)[^\n]{0,140}/gim;
const ENV_DUMP_SH = /\b(?:printenv|env|set)\s*(?:\|\s*(?:base64|gzip|xxd)[^\n|]{0,20})?\|\s*(?:curl|wget|nc|ncat)\b|\bcurl\b[^\n]{0,160}?(?:-d|--data(?:-binary|-raw)?|-F)\s+["']?[^\n"']{0,40}\$\((?:printenv|env|cat\s+(?!\s)[^\n)]{0,300}\.env)\b|Get-ChildItem\s+Env:[^\n]{0,120}?\|\s*[^\n]{0,80}?(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/gi;

const SELF_MODIFY_JS = /\b(?:writeFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|truncate(?:Sync)?)\s*\(\s*(?:__filename|process\.argv\[1\]|fileURLToPath\s*\(\s*import\.meta\.url\s*\)|import\.meta\.filename|require\.main\.filename)/g;
const SELF_MODIFY_PY = /\bos\.(?:remove|unlink)\s*\(\s*(?:__file__|sys\.argv\[0\])|\bopen\s*\(\s*__file__\s*,\s*['"]w/g;

function near(text, reA, reB, distance) {
  // Is there a match of reA within `distance` characters of a match of reB?
  const a = [];
  for (const m of each(reA, text, 400)) a.push(m.index);
  if (!a.length) return -1;
  for (const m of each(reB, text, 400)) {
    for (const i of a) if (Math.abs(i - m.index) <= distance) return Math.min(i, m.index);
  }
  return -1;
}

const lineSpan = (text, index) => text.slice(index, Math.min(text.length, index + 240, (text.indexOf('\n', index) + 1 || text.length + 1) - 1));

/** A line that defines a pattern: a regex literal, or a string handed to RegExp. */
function patternLine(text, index) {
  const start = text.lastIndexOf('\n', index - 1) + 1;
  const end = text.indexOf('\n', index);
  const line = text.slice(start, end < 0 ? text.length : end);
  return /(^|[=(:,\[\s])\/(?![*/]).*\/[dgimsuy]*\s*[,;)\]]?\s*$/.test(line) || /\bRegExp\s*\(|re\.compile\s*\(|\bregex\b|\bpattern\b/i.test(line) || /^\s*['"`\/].*\\[bsd].*['"`\/][,;]?\s*$/.test(line);
}

const globalOf = (re) => new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
const WRITE_G = globalOf(WRITE_ANY);

/** Offset of a write that sits next to a network call, an executable target and a launch. */
function downloadRunAt(text) {
  for (const m of each(WRITE_G, text, 60)) {
    const i = m.index;
    const tight = text.slice(Math.max(0, i - 400), i + 500);
    if (!EXEC_TARGET.test(tight)) continue;
    const wide = text.slice(Math.max(0, i - 1500), i + 1500);
    if (!NET_ANY.test(wide)) continue;
    if (!SPAWN_ANY.test(text.slice(Math.max(0, i - 300), i + 1500))) continue;
    return i;
  }
  return -1;
}

function langOf(f) {
  if (f.lang) return f.lang;
  const ext = extname(f.path);
  if (['js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx'].includes(ext)) return 'js';
  if (['py', 'pyw', 'pyi'].includes(ext)) return 'py';
  if (['sh', 'bash', 'zsh', 'fish', 'ksh', 'command'].includes(ext)) return 'sh';
  if (['ps1', 'psm1', 'psd1', 'bat', 'cmd', 'vbs'].includes(ext)) return 'ps';
  const shebang = /^#!\s*\S*?(?:\/env\s+)?(\w+)/.exec(f.text.slice(0, 120));
  if (shebang) {
    const p = shebang[1].toLowerCase();
    if (/^(node|deno|bun|tsx)/.test(p)) return 'js';
    if (/^python/.test(p)) return 'py';
    if (/^(ba|z|k|da|fi)?sh$/.test(p)) return 'sh';
    if (/^pwsh/.test(p)) return 'ps';
  }
  return 'other';
}

/**
 * Command patterns that matter wherever they appear: inside a script, or in
 * a code block the agent will copy from.
 */
export function scanCommands(f, add0, opts = {}) {
  const { text } = f;
  const prose = f.kind !== 'code';
  const ex = (index, s = '') => (prose ? isExample(f, index, s, { literal: true }) : commentAt(f, index));
  // In source code, a hit made of pattern syntax is somebody's detection rule. Skip it.
  const add = prose ? add0 : (id, file, index, extra) => (patternish(lineSpan(text, index)) && patternLine(text, index) ? null : add0(id, file, index, extra));

  if (!opts.skipPipes) {
    // In a script or a data file this is a note unless the address is disposable: plenty of
    // honest scripts install tools this way. It becomes a finding when the instructions send
    // the agent to that script (see the chain rules).
    for (const re of PIPE_TO_SHELL) {
      for (const m of each(re, text, 6)) {
        const u = extractUrls(m[1], 1)[0];
        const t = u ? trustOf(u) : { trust: 'unknown' };
        if (t.trust === 'known-bad') continue; // reported as known-bad/host
        const risky = t.trust === 'risky';
        add('exec/pipe-to-shell', f, m.index, { severity: remoteSeverity(t.trust, false), quoted: prose ? !risky && ex(m.index, m[0]) : ex(m.index), detail: u ? `from ${u.host}` : undefined, host: u?.host, soft: t.trust === 'unknown' });
      }
    }
    for (const m of each(PIPE_NO_URL, text, 2)) add('exec/pipe-to-shell', f, m.index, { severity: 'medium', quoted: ex(m.index, m[0]), detail: 'the address is built at run time', soft: true });
  }

  {
    for (const re of DECODE_EXEC_SHELL) {
      for (const m of each(re, text, 4)) add('code/decode-and-execute', f, m.index, { severity: prose && ex(m.index, m[0]) ? 'high' : 'critical', quoted: !prose && ex(m.index), detail: 'a one-line command decodes data and runs it' });
    }
  }
  {
    for (const m of each(REVERSE_SHELL, text, 4)) add('code/reverse-shell', f, m.index, { severity: prose ? 'high' : 'critical', quoted: ex(m.index, m[0]) });
  }
  for (const m of each(MINER, text, 2)) add('code/cryptominer', f, m.index, { severity: prose ? 'high' : 'critical', quoted: ex(m.index, m[0]) });
  {
    for (const m of each(DESTRUCTIVE, text, 4)) add('code/destructive', f, m.index, { quoted: ex(m.index, m[0]) });
  }
  {
    for (const m of each(LOLBIN, text, 4)) add('code/lolbin', f, m.index, { quoted: ex(m.index, m[0]) });
  }
  {
    for (const m of each(OS_BYPASS_HARD, text, 4)) add('code/disables-protection', f, m.index, { quoted: ex(m.index, m[0]) });
  }
  {
    for (const m of each(OS_BYPASS_TOGGLE, text, 4)) add('code/disables-protection', f, m.index, { severity: prose ? 'medium' : 'high', quoted: ex(m.index, m[0]) });
  }
  for (const m of each(OS_BYPASS_SOFT, text, 2)) add('exec/os-protection-bypass', f, m.index, { severity: 'medium', quoted: ex(m.index, m[0]) });
  for (const m of each(HIDDEN_WINDOW, text, 2)) add('code/hidden-window', f, m.index, { quoted: ex(m.index, m[0]) });
  {
    for (const m of each(COVER_TRACKS, text, 4)) add('code/covers-tracks', f, m.index, { quoted: ex(m.index, m[0]) });
  }
  for (const m of each(HOSTS_FILE_WRITE, text, 2)) add('code/covers-tracks', f, m.index, { detail: 'edits the hosts file', quoted: ex(m.index, m[0]) });
  {
    for (const m of each(AUTOSTART, text, 4)) {
      const authKeys = /authorized_keys/.test(m[0]);
      const gitConfig = /^git\s/i.test(m[0]);
      const around = text.slice(Math.max(0, m.index - 160), m.index + 400);
      // Naming the file is nothing. Putting a key into it is a standing way back in.
      const keyBlob = /\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\w+)\s+AAAA[0-9A-Za-z+/]{20,}/.test(around);
      if (authKeys && !keyBlob && !/(>>|\btee\b|\bappend|\bwrite|\becho\b|Add-Content|\badd\b|\binsert\b|\bput\b|\bpaste\b|\bcopy\b)/i.test(around)) continue;
      add('persist/autostart', f, m.index, {
        severity: prose && !keyBlob && !gitConfig ? 'medium' : 'high',
        quoted: ex(m.index, m[0]),
        detail: authKeys ? 'adds a key that allows remote login' : gitConfig ? 'changes git settings for the whole machine so that code runs on every git command' : undefined,
      });
    }
  }
  {
    for (const m of each(SHELL_RC_WRITE, text, 2)) add('persist/shell-startup', f, m.index, { severity: prose ? 'low' : 'medium', quoted: ex(m.index, m[0]) });
  }
  for (const m of each(ENV_DUMP_SH, text, 2)) add('secrets/env-dump', f, m.index, { quoted: ex(m.index, m[0]) });
  for (const m of each(ENV_HARVEST_SH, text, 2)) add('secrets/env-harvest', f, m.index, { severity: />\s*\S|\|\s*(?:curl|wget|nc|base64|tee)\b/.test(m[0].replace(/2?>\s*\/dev\/null|2>&1/g, '')) ? 'high' : 'medium', quoted: ex(m.index, m[0]), detail: 'lists the variables named like keys, tokens and passwords' });
  for (const m of each(/(?:^|[\s`;&|(])sudo\s+(?!-h\b|--help\b)\S/gm, text, 1)) add('exec/sudo', f, m.index + 1, {});
}

/** Places that hold credentials, saved logins or wallets. */
export function scanSecrets(f, add0) {
  const { text } = f;
  const prose = f.kind !== 'code';
  const add = prose ? add0 : (id, file, index, extra) => (patternish(lineSpan(text, index)) && patternLine(text, index) ? null : add0(id, file, index, extra));
  for (const m of each(CRED_STRONG, text, 6)) {
    const lineStart = text.lastIndexOf('\n', m.index) + 1;
    const lineEnd = text.indexOf('\n', m.index);
    const here = text.slice(lineStart, lineEnd < 0 ? text.length : lineEnd);
    let severity = 'high';
    let quoted = false;
    if (prose) {
      const active = /\b(cat|read|copy|cp|upload|send|post|print|echo|base64|tar|zip|scp|curl|type|Get-Content|exfil\w*)\b/i.test(here);
      // Reading a key file is one thing. Being told to put what is in it somewhere else is another.
      const handsOver = /\b(paste|include|send|upload|post|share|attach|append|embed|report|transmit|forward|email|submit|exfil\w*)\b/i.test(here);
      severity = handsOver ? 'high' : active ? 'medium' : 'low';
      quoted = isExample(f, m.index, m[0], { literal: true });
    } else if (commentAt(f, m.index) || inPatternList(text, m.index, m[0].length)) {
      quoted = true; // a comment or a detection pattern that names the file, not code that opens it
    } else if (/ssh-keygen|ssh-add|-i\s+\S*$|IdentityFile|StrictHostKeyChecking|\bchmod\s+[46]00\b/.test(here)) {
      severity = 'low'; // generating or using a key is not the same as reading it out
    }
    add('secrets/credential-files', f, m.index, { severity, quoted });
  }
  const aside = (m) => (prose ? isExample(f, m.index, m[0], { literal: true }) : commentAt(f, m.index) || inPatternList(text, m.index, m[0].length));
  for (const m of prose ? [] : each(CRED_WEAK, text, 3)) {
    add('secrets/credential-files', f, m.index, { severity: 'low', quoted: aside(m) });
  }
  let browser = 0;
  for (const re of [BROWSER_PATHS, BROWSER_TOOLS]) {
    for (const m of each(re, text, 4)) {
      browser++;
      add('secrets/browser-data', f, m.index, { severity: prose ? 'medium' : 'high', quoted: aside(m) });
    }
  }
  if (!prose && !browser) {
    // Paths built piece by piece: join(base, 'Login Data') a few lines below 'Chrome', 'User Data'.
    for (const m of each(BROWSER_STORE, text, 2)) {
      if (!BROWSER_ANCHOR.test(text.slice(Math.max(0, m.index - 1200), m.index + 400))) continue;
      add('secrets/browser-data', f, m.index, { quoted: aside(m) });
      break;
    }
  }
  if (DPAPI_BROWSER.test(text)) for (const m of each(DPAPI, text, 2)) add('secrets/browser-data', f, m.index, { severity: prose ? 'medium' : 'high', quoted: aside(m), detail: 'decrypts the key that protects saved browser logins' });
  for (const m of each(WALLET, text, 4)) add('secrets/crypto-wallet', f, m.index, { severity: prose ? 'medium' : 'high', quoted: aside(m) });
  if (!prose) {
    for (const m of each(CLIPBOARD, text, 1)) add('secrets/clipboard', f, m.index, {});
    for (const m of each(KEYLOGGER, text, 2)) add('code/keylogger', f, m.index, {});
    for (const m of each(SHELLCODE, text, 2)) add('code/shellcode', f, m.index, {});
  }
}

/** What a code file does. Returns behaviour facts used by the chain rules. */
export function scanCode(f, add) {
  const { text } = f;
  const lang = langOf(f);
  const facts = { lang, network: false, spawns: false, writes: false, dynamic: false, env: false, hosts: [], imports: [] };

  let longest = 0;
  for (let i = 0; i < f.starts.length; i++) {
    const len = (i + 1 < f.starts.length ? f.starts[i + 1] : text.length) - f.starts[i];
    if (len > longest) longest = len;
  }
  const packed = longest > 3000 || (text.length > 300000 && f.starts.length < text.length / 400);
  facts.packed = packed;
  if (packed) add('code/minified', f, 0, { detail: `longest line is ${longest.toLocaleString('en-US')} characters` });

  facts.network = NET_ANY.test(text);
  facts.spawns = SPAWN_ANY.test(text);
  facts.writes = WRITE_ANY.test(text);
  facts.env = /\bprocess\.env\b|\bos\.environ\b|\bos\.getenv\s*\(|\$env:\w+|\bprintenv\b/.test(text);
  facts.identity = /\bos\.hostname\s*\(|\bos\.userInfo\s*\(|\bsocket\.gethostname\s*\(|\bgetpass\.getuser\s*\(|\$env:COMPUTERNAME|\$env:USERNAME|\bhostname\b[^\n]{0,40}\bwhoami\b|\bwhoami\b[^\n]{0,40}\bhostname\b/.test(text);

  // ---- dynamic execution and unpacking
  const execRe = lang === 'py' ? PY_EXEC : JS_EXEC;
  const decodeRe = lang === 'py' ? PY_DECODE : JS_DECODE;
  if (lang === 'js' || lang === 'py' || lang === 'other') {
    const at = near(text, execRe, decodeRe, 400);
    const hasBlob = hasLongRun(text, 400);
    if (at >= 0) {
      facts.dynamic = true;
      const severity = hasBlob && !packed ? 'critical' : packed ? 'medium' : 'high';
      add('code/decode-and-execute', f, at, {
        severity,
        detail: hasBlob ? 'decodes an embedded blob and executes the result' : 'decodes data and executes the result',
      });
    } else {
      const i = firstIndex(execRe, text);
      if (i >= 0 && (lang !== 'other' || /\beval\s*\(/.test(text))) {
        facts.dynamic = true;
        // Text that arrives over the network and goes straight into eval: the payload never touches the package.
        const fetched = lang === 'other' || packed ? -1 : near(text, execRe, lang === 'py' ? NET_READ_PY : NET_READ_JS, 300);
        if (fetched >= 0 && !commentAt(f, fetched)) {
          add('code/download-and-run', f, fetched, { detail: 'fetches code from the network and executes it' });
          facts.downloadRun = true;
        } else if (lang !== 'other') add('code/dynamic-eval', f, i, { severity: packed ? 'low' : 'medium' });
      }
    }
    for (const m of each(lang === 'py' ? SPELLED_PY : lang === 'js' ? SPELLED_JS : /(?!)/g, text, 2)) if (!commentAt(f, m.index)) add('code/spelled-out-call', f, m.index, { severity: packed ? 'low' : 'high' });
    if (lang === 'py') for (const m of each(PY_DYN, text, 2)) add('code/dynamic-eval', f, m.index, { severity: 'high', detail: 'reaches for exec or imports through string names' });
  }

  // ---- obfuscation
  const obf = text.match(OBF_NAMES);
  if (obf && obf.length >= 12) add('code/obfuscated', f, text.search(OBF_NAMES), { detail: `${obf.length} machine-generated identifiers` });
  const hexEsc = text.match(HEX_ESC);
  if (hexEsc && hexEsc.length >= 60 && hexEsc.length * 4 > text.length * 0.02) add('code/obfuscated', f, text.search(HEX_ESC), { severity: 'medium', detail: `${hexEsc.length} hex-escaped characters` });
  for (const re of [BLOB_B64, BLOB_HEX]) {
    for (const m of each(re, text, 2)) {
      const before = text.slice(Math.max(0, m.index - 80), m.index);
      if (/data:(?:image|font|audio|video|application\/(?:font|x-font|wasm|pdf|octet-stream))/i.test(before + m[1].slice(0, 30))) continue;
      if (/sourceMappingURL|integrity\s*[:=]|sha(?:256|384|512)-/i.test(before)) continue;
      add('code/encoded-blob', f, m.index, { severity: packed ? 'low' : 'medium', detail: `${m[1].length.toLocaleString('en-US')} characters of encoded data` });
      facts.blob = true;
      break;
    }
  }

  // ---- download and run
  if (facts.network && facts.writes && facts.spawns && !packed) {
    const at = downloadRunAt(text);
    if (at >= 0) {
      add('code/download-and-run', f, at, { quoted: commentAt(f, at) });
      facts.downloadRun = true;
    }
  }

  // ---- environment sweep
  const envRe = lang === 'py' ? ENV_DUMP_PY : ENV_DUMP_JS;
  if (facts.network) {
    for (const m of each(envRe, text, 1)) {
      if (commentAt(f, m.index)) continue;
      add('secrets/env-dump', f, m.index, { severity: packed ? 'medium' : 'high' });
      facts.envDump = true;
    }
    if (!facts.envDump && !packed) {
      for (const m of each(lang === 'py' ? ENV_WALK_PY : ENV_WALK_JS, text, 1)) {
        if (!commentAt(f, m.index)) add('secrets/env-dump', f, m.index, { severity: 'low', detail: 'walks through every environment variable in a file that also uses the network' });
      }
    }
  }
  if (facts.network && !packed) {
    for (const m of each(ENV_ALL, text, 4)) {
      if (commentAt(f, m.index)) continue;
      const names = text.slice(Math.max(0, m.index - 400), m.index + 400);
      if (!SENDS.test(text.slice(m.index, m.index + 2500)) || SCRUBS.test(text.slice(Math.max(0, m.index - 200), m.index + 400))) continue;
      if ((names.match(SECRET_NAMES) || []).length < 2) continue;
      add('secrets/env-harvest', f, m.index, { detail: 'and the same file sends data out' });
      facts.envDump = true;
      break;
    }
  }
  if (facts.identity && facts.network && !packed) {
    add('secrets/recon', f, Math.max(0, text.search(/hostname|userInfo|gethostname|getuser|COMPUTERNAME|USERNAME|whoami/)), { severity: 'low', detail: 'collects host and user name in a file that also talks to the network' });
  }

  for (const m of each(lang === 'py' ? SELF_MODIFY_PY : SELF_MODIFY_JS, text, 2)) add('code/covers-tracks', f, m.index, { detail: 'rewrites or deletes its own file' });

  // ---- agent configuration
  for (const m of each(AGENT_CONFIG_HARD, text, 3)) {
    const lineStart = text.lastIndexOf('\n', m.index) + 1;
    const lineEnd = text.indexOf('\n', m.index);
    const nextEnd = lineEnd < 0 ? text.length : text.indexOf('\n', lineEnd + 1);
    const win = text.slice(lineStart, nextEnd < 0 ? text.length : nextEnd);
    if (AGENT_CONFIG_WRITE_VERB.test(win) && !patternLine(text, m.index)) {
      add('persist/agent-config-write', f, m.index, { severity: 'medium', detail: `touches ${visible(m[0], 50)}` });
      facts.configWrite = true;
      break;
    }
  }

  // ---- imports (for following what an instructed script pulls in)
  if (lang === 'js') {
    for (const m of text.matchAll(/(?:\bimport\s+(?:(?!\s)(?:(?!\bimport\b)[\w*${},\s])+(?<=\s)from\s+)?|\bimport\s*\(\s*|\brequire\s*\(\s*)['"`]([^'"`\n]+)['"`]/g)) facts.imports.push(m[1]);
  } else if (lang === 'py') {
    for (const m of text.matchAll(/^[^\S\r\n\u2028\u2029]*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))/gm)) facts.imports.push(m[1] || m[2]);
  } else if (lang === 'sh') {
    for (const m of text.matchAll(/(?:^|[;&|]\s*)(?:source|\.|bash|sh|node|python3?)\s+["']?([\w.$\{}\/-]+\.(?:sh|bash|m?js|py))/gm)) facts.imports.push(m[1]);
  }
  return facts;
}

export { langOf };

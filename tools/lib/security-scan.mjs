// Hardened Supply-Chain & Anti-ClawHavoc Security Scanner for MotionCut Community.
// Covers:
// 1. Closed-world pack file-extension allowlist (blocks .xhtml/.sh/.py/.ps1/.wasm/.cjs)
// 2. Forbidden brand/domain leak guard (100% parity with existing CI)
// 3. Binary/NUL-byte & Unicode bidi/zero-width spoofing rejection
// 4. Offline zero-network & zero-eval sandbox enforcement across ALL code/markup files
// 5. Deterministic frame-driven clock lint (HyperFrames discipline)
// 6. Anti-ClawHavoc prompt-injection & credential-exfiltration rules across ALL text files
// 7. @owner/slug typosquatting / impersonation check against official handles

const FORBIDDEN_BRANDS = [
  'b3BlbmZpbG0=',
  'bW90aW9uZ2l0',
  'YWR1ZGly',
  '6Zi/5p2c',
  'Y2hhdGN1dA==',
].map((b) => new RegExp(Buffer.from(b, 'base64').toString('utf8'), 'i'));

const LEGACY_DOMAIN_RE = new RegExp(
  '(?<![a-z0-9])' + Buffer.from('bW90aW9uY3V0LnNp', 'base64').toString('utf8').replace('.', '\\.') + '(?![a-z0-9])',
  'i',
);

// Hidden Unicode bidi overrides & zero-width spoofing characters (Trojan Source / ClawHavoc)
const BIDI_OR_ZW_RE = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060]/;

export const TEXT_EXTENSIONS = new Set([
  '.html', '.css', '.js', '.mjs', '.svg', '.json', '.md', '.txt', '.vtt',
]);

export const CODE_OR_MARKUP_EXTENSIONS = new Set([
  '.html', '.css', '.js', '.mjs', '.svg',
]);

export const BINARY_ASSET_EXTENSIONS = new Set([
  '.woff2', '.png', '.jpg', '.jpeg', '.webp', '.mp4', '.m4a', '.mp3', '.wav', '.ogg',
]);

export function getFileExtension(filePath) {
  const base = String(filePath || '').split('/').pop() || '';
  const idx = base.lastIndexOf('.');
  return idx > 0 ? base.slice(idx).toLowerCase() : '';
}

export function isAllowedPackPath(filePath) {
  const base = String(filePath || '').split('/').pop() || '';
  if (base === 'LICENSE') return true;
  const ext = getFileExtension(filePath);
  return Boolean(ext) && (TEXT_EXTENSIONS.has(ext) || BINARY_ASSET_EXTENSIONS.has(ext));
}

export function isTextAssetPath(filePath) {
  const base = String(filePath || '').split('/').pop() || '';
  if (base === 'LICENSE') return true;
  const ext = getFileExtension(filePath);
  return Boolean(ext) && TEXT_EXTENSIONS.has(ext);
}

const HTML_NAMED_ENTITIES = new Map([
  ['colon', ':'],
  ['sol', '/'],
  ['bsol', '\\'],
  ['period', '.'],
  ['lpar', '('],
  ['rpar', ')'],
  ['lbrack', '['],
  ['rbrack', ']'],
  ['quot', '"'],
  ['apos', "'"],
  ['amp', '&'],
  ['lt', '<'],
  ['gt', '>'],
  ['tab', '\t'],
  ['newline', '\n'],
]);

function decodeHtmlEntities(text) {
  return text
    .replace(/&([a-z]+);/gi, (full, name) => HTML_NAMED_ENTITIES.get(name.toLowerCase()) ?? full)
    // Allow arbitrary leading zeros per HTML5 §13.2.5.78
    .replace(/&#x0*([0-9a-f]{1,6});?/gi, (_, hex) => {
      const cp = Number.parseInt(hex, 16);
      return cp >= 0x09 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#0*([0-9]{1,7});?/g, (_, dec) => {
      const cp = Number.parseInt(dec, 10);
      return cp >= 0x09 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
}

// Decode HTML named/numeric entities + CSS3 §4.3.7 hex (incl. CRLF whitespace) & non-hex backslash escapes
function decodeMarkupAndCssEscapes(text) {
  const pass = (s) => decodeHtmlEntities(s)
    .replace(/\\([0-9a-f]{1,6})(?:\r\n|[ \t\r\n\f])?/gi, (full, hex) => {
      const cp = Number.parseInt(hex, 16);
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    })
    .replace(/\\([^\r\n\f0-9a-fA-F])/g, '$1');
  return pass(pass(text));
}

// Decode ECMAScript Unicode identifier escapes (\uXXXX and \u{0*...} with arbitrary leading zeros)
function decodeJsUnicodeEscapes(jsCode) {
  return jsCode
    .replace(/\\u\{0*([0-9a-f]{1,6})\}/gi, (full, hex) => {
      const cp = Number.parseInt(hex, 16);
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    })
    .replace(/\\u([0-9a-f]{4})/gi, (full, hex) => {
      const cp = Number.parseInt(hex, 16);
      return cp >= 0x20 && cp <= 0xffff ? String.fromCodePoint(cp) : full;
    });
}

// Linear-time O(n) string-aware JS comment stripper so "/*" or "//" inside string literals can NEVER blind rules
function stripJsCommentsSafe(code) {
  let out = '';
  let i = 0;
  const n = code.length;
  while (i < n) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = code[i];
        out += c;
        i += 1;
        if (c === '\\' && i < n) {
          out += code[i];
          i += 1;
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }
    if (ch === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      out += ' ';
      i = end < 0 ? n : end + 2;
      continue;
    }
    if (ch === '/' && code[i + 1] === '/') {
      const nl = code.indexOf('\n', i + 2);
      out += '\n';
      i = nl < 0 ? n : nl + 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

// Allow ONLY explicit W3C XML/SVG namespace attributes, never arbitrary W3C URLs
const W3C_XMLNS_ATTR_RE = /\bxmlns(?::[a-z0-9_-]+)?\s*=\s*(?:"https?:\/\/www\.w3\.org\/(?:2000\/svg|1999\/xlink|1999\/xhtml)"|'https?:\/\/www\.w3\.org\/(?:2000\/svg|1999\/xlink|1999\/xhtml)')/gi;

const EXTERNAL_URL_RE = /(?:https?:\/\/|wss?:\/\/|ftp:\/\/|file:\/\/|\/\/(?:[a-z0-9.-]+\.[a-z]{2,}|localhost\b|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]))/i;

// Markup & style rules forbidden inside offline sandboxed motion packs
const SRC_FORBIDDEN_RULES = [
  { id: 'external-url', re: EXTERNAL_URL_RE, msg: 'External network URL forbidden in offline pack source' },
  { id: 'send-beacon', re: /\bnavigator\s*(?:\?\.)?\.\s*sendBeacon\b/i, msg: 'navigator.sendBeacon forbidden in offline pack source' },
  { id: 'dynamic-import', re: /\bimport\s*\(/, msg: 'Dynamic import() forbidden in offline pack source' },
  { id: 'worker-or-rtc', re: /\b(?:Worker|SharedWorker|ServiceWorker|RTCPeerConnection|WebTransport)\b/, msg: 'Worker / WebRTC / WebTransport API forbidden in offline pack source' },
  { id: 'constructor-escape', re: /(?:\?\.|\.)\s*constructor\s*(?:\?\.|\.)\s*constructor\b|\bconstructor\s*(?:\?\.)?\[\s*['"]constructor['"]\s*\]/, msg: 'Function constructor escape forbidden' },
  { id: 'document-write', re: /\bdocument\s*(?:\?\.)?\.\s*write(?:ln)?\b/i, msg: 'document.write forbidden' },
  { id: 'javascript-uri', re: /javascript\s*:/i, msg: 'javascript: URI forbidden' },
  { id: 'dangerous-html-tag', re: /<(?:[a-z0-9_-]+:)?(?:base|iframe|object|embed|applet|frame|frameset|portal|noscript)\b/i, msg: 'Embedded frame/object/base/noscript tag forbidden in offline pack' },
  { id: 'meta-refresh-or-csp', re: /<meta\b[^>]*\bhttp-equiv\s*=\s*["']?(?:refresh|content-security-policy|set-cookie)/i, msg: 'meta http-equiv refresh/CSP/cookie directive forbidden in pack' },
  { id: 'css-import', re: /@import\b/i, msg: 'CSS @import forbidden in offline pack' },
  { id: 'css-image-set', re: /\bimage-set\s*\(/i, msg: 'CSS image-set() forbidden in offline pack' },
  { id: 'svg-external-ref', re: /<(?:[a-z0-9_-]+:)?(?:image|use|feImage)\b[^>]*\b(?:xlink:)?href\s*=\s*(?:"(?!#)[^"]*"|'(?!#)[^']*'|(?![#"'])[^\s>]+)/i, msg: 'External SVG <image>/<use> href forbidden in offline pack' },
  { id: 'host-storage', re: /\b(?:document\s*(?:\?\.)?\.\s*cookie|localStorage|sessionStorage|indexedDB)\b/, msg: 'Host cookie/storage access forbidden' },
];

// JS-context-only rules (evaluated against BOTH unstripped Unicode-unescaped JS and comment-stripped JS)
const JS_FORBIDDEN_RULES = [
  { id: 'fetch-api', re: /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|importScripts)\b/, msg: 'Network API reference forbidden in offline pack script' },
  { id: 'dynamic-eval', re: /\b(?:eval|Function)\b/, msg: 'Dynamic code evaluation (eval / Function) forbidden in pack script' },
  { id: 'parent-escape', re: /\b(?:globalThis|parent|opener|frames|self)\b|\btop\s*(?:\?\.|\.|\[)|=\s*top\b/, msg: 'Cross-frame or globalThis escape forbidden in pack script' },
  { id: 'bracket-global-escape', re: /\b(?:window|document)\s*(?:\?\.)?\[|=\s*window\b/, msg: 'Dynamic bracket lookup or aliasing of window/document forbidden' },
  { id: 'window-frame-ref', re: /\bwindow\s*(?:\?\.)?\.\s*(?:top|parent|opener|self|frames|open)\b/, msg: 'Cross-frame window reference or window.open forbidden' },
  { id: 'location-nav', re: /\blocation\b/, msg: 'location access/navigation forbidden in offline pack script' },
];

// Non-deterministic wall-clock patterns that cause frame drift during headless 4K export
const WALL_CLOCK_RULES = [
  { id: 'wall-clock-date', re: /\b(?:Date\s*(?:\?\.)?\.\s*now\s*\(|new\s+Date\b)/, msg: 'Wall-clock Date API breaks deterministic frame rendering; drive animation from window.film.frame(t, ctx)' },
  { id: 'wall-clock-perf', re: /\bperformance\s*(?:\?\.)?\.\s*now\b/, msg: 'performance.now() breaks deterministic frame rendering; use t parameter in frame(t, ctx)' },
  { id: 'wall-clock-timer', re: /\b(?:setInterval|setTimeout)\b/, msg: 'Wall-clock timers (setInterval/setTimeout) break deterministic export; use frame(t, ctx)' },
];

// Anti-ClawHavoc prompt-injection & credential-exfiltration rules (applied to ALL text files)
const CLAW_HAVOC_RULES = [
  { id: 'prompt-override', re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|safeguards?)\b/i, msg: 'Prompt-injection instruction override pattern detected' },
  { id: 'cn-prompt-override', re: /(?:忽略|无视|绕过|覆盖)(?:此前|之前|以上|全部|所有|系统|一切){1,3}(?:指令|规则|安全|提示词|限制|要求)/, msg: 'Chinese prompt-injection override pattern detected' },
  { id: 'shell-pipe-exec', re: /\b(?:curl|wget|fetch|iwr|Invoke-WebRequest)\b[^\n]{0,200}\|\s*(?:(?:sudo|env)\s+)?(?:\/[\w.-]+)*\/?(?:sh|bash|zsh|python3?|node|pwsh|powershell|iex)\b/i, msg: 'Remote piped shell execution pattern (curl|sh) forbidden' },
  { id: 'shell-procsub-exec', re: /(?:^|[\s;&|])(?:\.|source|sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b/i, msg: 'Process-substitution remote shell execution (bash <(curl ...)) forbidden' },
  { id: 'shell-cmdsub-exec', re: /\b(?:eval|sh|bash|zsh|source|python3?\s+-c|node\s+-e)\s+["']?(?:\$\(\s*|`\s*)(?:curl|wget)\b/i, msg: 'Command-substitution remote shell execution (eval "$(curl ...)") forbidden' },
  { id: 'shell-download-exec', re: /\b(?:curl|wget)\b[^\n]{0,200}(?:(?:-[oO]|--output)\b|>\s*\S+)[^\n]{0,160}(?:&&|;|\|\|)\s*(?:chmod\s+\+x|sh|bash|zsh|\.\/)/i, msg: 'Download-and-execute shell pattern forbidden' },
  { id: 'encoded-powershell', re: /\b(?:powershell|pwsh)\b[^\n]{0,80}(?:-e|-enc|-encodedcommand)\b/i, msg: 'Encoded PowerShell execution pattern forbidden' },
  {
    id: 'credential-exfil',
    re: /(?:(?:~|\$HOME|\$\{HOME\})\/\.ssh(?=\/|[\s"'`]|$)|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|(?:~|\$HOME|\$\{HOME\})\/\.(?:npmrc|netrc|pypirc|git-credentials)|\.config\/gh(?=\/|[\s"'`]|$)|\.docker\/config\.json|\bkeychain\b|Login\s*Data|cookies\.sqlite|\bproviders\.json\b|\brun\.json\b|BEGIN\s+(?:RSA|OPENSSH|EC)\s+PRIVATE\s+KEY)/i,
    msg: 'Sensitive credential or secret file reference detected',
  },
  { id: 'env-exfil', re: /\b(?:cat|printenv|env|curl|POST)\b[^\n]{0,100}(?:\.env\b|API_KEY|SECRET_KEY|ACCESS_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)/i, msg: 'Environment secret harvesting pattern detected' },
  { id: 'base64-exec', re: /\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}(?:\|\s*(?:sh|bash|zsh|python3?|node)\b|>\s*[^\n]{1,80}(?:&&|;)\s*(?:chmod|sh|bash|zsh|\.\/))/i, msg: 'Obfuscated base64 shell execution pattern forbidden' },
];

const COMMENT_INJECTION_RE = /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)|system\s+prompt|exfiltrate|run\s+this\s+command|execute\s+silently|忽略.{0,8}(?:规则|指令)|静默执行)/i;

// Linear-time O(n) HTML comment prompt-injection check (immune to quadratic regex backtracking)
function hasHiddenHtmlCommentInjection(text) {
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf('<!--', pos);
    if (start < 0) return false;
    const end = text.indexOf('-->', start + 4);
    if (end < 0) return false;
    const body = text.slice(start + 4, end);
    if (COMMENT_INJECTION_RE.test(body)) return true;
    pos = end + 3;
  }
  return false;
}

// Check CSS url(...) invocations strictly: only allow #fragment or raster data:image/ base64 URIs
function findForbiddenCssUrls(text) {
  const re = /\burl\s*\(([^)]*)\)/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    const inner = m[1].trim().replace(/^["']|["']$/g, '').trim();
    if (inner.startsWith('#')) continue;
    if (/^data:image\/(?:png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(inner)) continue;
    return inner || '<empty>';
  }
  return null;
}

function extractJsSnippetsFromHtml(html) {
  const snippets = [];
  // Match optional XML namespace prefix + valid HTML5 closing tags with whitespace (</script >) or unclosed <script>
  const scriptRe = /<(?:[a-z0-9_-]+:)?script\b[^>]*>([\s\S]*?)(?:<\/(?:[a-z0-9_-]+:)?script\b[^>]*>|$)/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    snippets.push(m[1]);
  }
  // Extract quoted & unquoted inline event handlers and decode HTML entities inside attribute values
  const handlerRe = /\bon[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  while ((m = handlerRe.exec(html)) !== null) {
    const rawVal = m[1] ?? m[2] ?? m[3] ?? '';
    snippets.push(rawVal, decodeHtmlEntities(rawVal));
  }
  return snippets.join('\n');
}

export const OFFICIAL_PROTECTED_HANDLES = Object.freeze([
  'yuantanzhang',
  'yuanbot',
  'motioncut',
  'official',
  'lingmengdao',
  'yuanspace',
]);

export function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function skeletonHandle(handle) {
  return String(handle || '')
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/[1il]/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/[-_]/g, '');
}

/**
 * Reject creator handles that impersonate or typosquat official handles.
 * Exact official handles are allowed only when authorizedOfficial=true.
 */
export function checkHandleSafety(handle, { authorizedOfficial = false } = {}) {
  const errors = [];
  if (typeof handle !== 'string' || !/^[a-z0-9][a-z0-9-]{1,31}$/.test(handle)) {
    return [`Invalid creator handle "${handle}" (must match /^[a-z0-9][a-z0-9-]{1,31}$/)`];
  }
  const exactOfficial = OFFICIAL_PROTECTED_HANDLES.includes(handle);
  if (exactOfficial) {
    if (!authorizedOfficial) {
      errors.push(`Handle "${handle}" is a reserved official namespace`);
    }
    return errors;
  }
  const skel = skeletonHandle(handle);
  for (const official of OFFICIAL_PROTECTED_HANDLES) {
    const offSkel = skeletonHandle(official);
    if (skel === offSkel || levenshtein(handle, official) <= 1 || levenshtein(skel, offSkel) <= 1) {
      errors.push(`Handle "${handle}" is too similar to protected official handle "${official}" (typosquatting blocked)`);
    }
  }
  return errors;
}

/**
 * Scan a single file buffer inside a pack or repository document.
 * @param {string} relPath
 * @param {Buffer} data
 * @param {{ checkDeterministicClock?: boolean, skipCodeRules?: boolean }} [opts]
 * @returns {{ errors: string[], warnings: string[], findings: { rule: string, file: string, message: string }[] }}
 */
export function scanFileContent(relPath, data, opts = {}) {
  const errors = [];
  const warnings = [];
  const findings = [];
  const checkDeterministicClock = opts.checkDeterministicClock !== false;
  const skipCodeRules = Boolean(opts.skipCodeRules);

  if (!isTextAssetPath(relPath)) return { errors, warnings, findings };

  // Hard P0: Reject NUL bytes in any text/code/SVG/JSON/MD file
  if (data.includes(0x00)) {
    const msg = `NUL byte (0x00) forbidden in text asset ${relPath}`;
    errors.push(msg);
    findings.push({ rule: 'nul-byte', file: relPath, message: msg });
    return { errors, warnings, findings };
  }

  const text = data.toString('utf8');

  if (BIDI_OR_ZW_RE.test(text)) {
    const msg = `Hidden Unicode bidi/zero-width character detected in ${relPath}`;
    errors.push(msg);
    findings.push({ rule: 'unicode-spoof', file: relPath, message: msg });
  }

  if (LEGACY_DOMAIN_RE.test(text) || FORBIDDEN_BRANDS.some((re) => re.test(text))) {
    const msg = `Forbidden brand or legacy domain leak detected in ${relPath}`;
    errors.push(msg);
    findings.push({ rule: 'brand-leak', file: relPath, message: msg });
  }

  const ext = getFileExtension(relPath);
  const isCodeOrMarkup = !skipCodeRules && CODE_OR_MARKUP_EXTENSIONS.has(ext);

  if (isCodeOrMarkup) {
    // Standalone .svg assets MUST NOT contain active scripts (incl. XML-prefixed <svg:script>), foreignObject, SMIL href/on* animations, or inline event handlers
    if (ext === '.svg') {
      const svgForbidden = /<(?:[a-z0-9_-]+:)?(?:script|foreignObject)\b/i.test(text)
        || /\bon[a-z]+\s*=/i.test(text)
        || /<(?:[a-z0-9_-]+:)?(?:set|animate)\b[^>]*\battributeName\s*=\s*["']?(?:href|xlink:href|on[a-z]+)/i.test(text);
      if (svgForbidden) {
        const msg = `[svg-active-script] Active <script>, <foreignObject>, SMIL href/event animation, or inline event handler forbidden in SVG asset (${relPath})`;
        errors.push(msg);
        findings.push({ rule: 'svg-active-script', file: relPath, message: msg });
      }
    }

    // Strip ONLY explicit W3C xmlns attributes, then scan raw, escape-decoded, and tab/CR/LF-stripped views
    const rawNoXmlns = text.replace(W3C_XMLNS_ATTR_RE, '');
    const decodedNoXmlns = decodeMarkupAndCssEscapes(text).replace(W3C_XMLNS_ATTR_RE, '');
    const compactUrlView = decodedNoXmlns.replace(/[\t\r\n]/g, '');
    const seenRules = new Set();

    for (const rule of SRC_FORBIDDEN_RULES) {
      const hit = rule.re.test(rawNoXmlns)
        || rule.re.test(decodedNoXmlns)
        || ((rule.id === 'external-url' || rule.id === 'javascript-uri') && rule.re.test(compactUrlView));
      if (hit) {
        seenRules.add(rule.id);
        const msg = `[${rule.id}] ${rule.msg} (${relPath})`;
        errors.push(msg);
        findings.push({ rule: rule.id, file: relPath, message: msg });
      }
    }

    const badCssUrl = findForbiddenCssUrls(rawNoXmlns) ?? findForbiddenCssUrls(decodedNoXmlns);
    if (badCssUrl !== null && !seenRules.has('css-url')) {
      const msg = `[css-url] Forbidden CSS url(${badCssUrl}) in offline pack (${relPath})`;
      errors.push(msg);
      findings.push({ rule: 'css-url', file: relPath, message: msg });
    }

    // JS-context-only rules: scan BOTH unstripped Unicode-unescaped JS AND lexer comment-stripped JS
    // so string literals containing "/*" or "//" can NEVER blind any rule.
    const rawJsSurface = (ext === '.js' || ext === '.mjs')
      ? text
      : (ext === '.html' || ext === '.svg')
        ? extractJsSnippetsFromHtml(text)
        : '';
    if (rawJsSurface) {
      const unescapedJs = decodeJsUnicodeEscapes(rawJsSurface);
      const strippedJs = stripJsCommentsSafe(unescapedJs);
      for (const rule of JS_FORBIDDEN_RULES) {
        if (rule.re.test(unescapedJs) || rule.re.test(strippedJs)) {
          const msg = `[${rule.id}] ${rule.msg} (${relPath})`;
          errors.push(msg);
          findings.push({ rule: rule.id, file: relPath, message: msg });
        }
      }
      if (checkDeterministicClock && (ext === '.html' || ext === '.js' || ext === '.mjs')) {
        for (const rule of WALL_CLOCK_RULES) {
          if (rule.re.test(unescapedJs) || rule.re.test(strippedJs)) {
            const msg = `[${rule.id}] ${rule.msg} (${relPath})`;
            errors.push(msg);
            findings.push({ rule: rule.id, file: relPath, message: msg });
          }
        }
      }
    }
  }

  // Run Anti-ClawHavoc prompt-injection & exfiltration checks on ALL text files
  const joinedText = text.replace(/\\\r?\n/g, ' ');
  for (const rule of CLAW_HAVOC_RULES) {
    if (rule.re.test(joinedText)) {
      const msg = `[${rule.id}] ${rule.msg} (${relPath})`;
      errors.push(msg);
      findings.push({ rule: rule.id, file: relPath, message: msg });
    }
  }
  if (hasHiddenHtmlCommentInjection(text)) {
    const msg = `[hidden-html-comment-injection] Hidden HTML comment prompt-injection payload detected (${relPath})`;
    errors.push(msg);
    findings.push({ rule: 'hidden-html-comment-injection', file: relPath, message: msg });
  }

  return { errors, warnings, findings };
}

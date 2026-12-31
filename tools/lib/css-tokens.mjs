// Normative 24 --mc-* CSS token schema & strict linear-time CSS sanitization for .motioncut v3.0.

export const NORMATIVE_TOKENS = Object.freeze([
  // Canvas Surfaces & Text (6)
  '--mc-bg', '--mc-surface', '--mc-surface-alt', '--mc-ink', '--mc-ink-muted', '--mc-border',
  // Transparent Overlay (3)
  '--mc-overlay-surface', '--mc-overlay-ink', '--mc-overlay-scrim',
  // Accent & Status (6)
  '--mc-accent', '--mc-accent-soft', '--mc-accent-ink', '--mc-positive', '--mc-warning', '--mc-danger',
  // Elevation, Radii & Type (7)
  '--mc-shadow', '--mc-radius-sm', '--mc-radius-md', '--mc-radius-lg',
  '--mc-font-display', '--mc-font-body', '--mc-font-mono',
  // Motion Curves (2)
  '--mc-ease-enter', '--mc-ease-exit',
]);

export const COLOR_TOKENS = new Set([
  '--mc-bg', '--mc-surface', '--mc-surface-alt', '--mc-ink', '--mc-ink-muted', '--mc-border',
  '--mc-overlay-surface', '--mc-overlay-ink', '--mc-overlay-scrim',
  '--mc-accent', '--mc-accent-soft', '--mc-accent-ink', '--mc-positive', '--mc-warning', '--mc-danger',
]);

const RADIUS_TOKENS = new Set(['--mc-radius-sm', '--mc-radius-md', '--mc-radius-lg']);
const FONT_TOKENS = new Set(['--mc-font-display', '--mc-font-body', '--mc-font-mono']);
const EASE_TOKENS = new Set(['--mc-ease-enter', '--mc-ease-exit']);
const ALLOWED_TOKENS_DOC_KEYS = new Set(['schema', 'surfaceDefault', 'tokens', 'captionVars']);

const FORBIDDEN_CSS_RE = /url\s*\(|image-set\s*\(|expression\s*\(|attr\s*\(|calc\s*\(|@import|javascript:|data:|behavior\s*:|-moz-binding|[{};<>\\\x00-\x1f\x7f]/i;
const HEX_COLOR_RE = /^#(?:[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
const ALPHA_RE = /^(?:0(?:\.\d+)?|1(?:\.0+)?|\.\d+)$/;
const NON_NEG_LENGTH_RE = /^(?:0|\d+(?:\.\d+)?(?:px|rem|em|%|vw|vh))$/i;
const SIGNED_SHADOW_LEN_RE = /^(?:0|-?\d+(?:\.\d+)?(?:px|rem|em))$/i;
const NON_NEG_SHADOW_LEN_RE = /^(?:0|\d+(?:\.\d+)?(?:px|rem|em))$/i;
const NUMBER_RE = /^-?(?:\d+(?:\.\d+)?|\.\d+)$/;

function isValidAlpha(s) {
  if (!ALPHA_RE.test(s)) return false;
  const n = Number(s);
  return Number.isFinite(n) && n >= 0 && n <= 1;
}

export function isValidColor(raw) {
  const v = raw.trim();
  if (/^transparent$/i.test(v)) return true;
  if (HEX_COLOR_RE.test(v)) return true;

  const rgbMatch = /^rgba?\(\s*([^)]+)\s*\)$/i.exec(v);
  if (rgbMatch) {
    const parts = rgbMatch[1].split(',').map((s) => s.trim());
    if (parts.length !== 3 && parts.length !== 4) return false;
    const isPct = parts[0].endsWith('%');
    for (let i = 0; i < 3; i++) {
      const p = parts[i];
      if (isPct) {
        if (!/^\d+(?:\.\d+)?%$/.test(p)) return false;
        const n = Number(p.slice(0, -1));
        if (!Number.isFinite(n) || n < 0 || n > 100) return false;
      } else {
        if (!/^\d{1,3}$/.test(p)) return false;
        const n = Number(p);
        if (!Number.isInteger(n) || n < 0 || n > 255) return false;
      }
    }
    if (parts.length === 4 && !isValidAlpha(parts[3])) return false;
    return true;
  }

  const hslMatch = /^hsla?\(\s*([^)]+)\s*\)$/i.exec(v);
  if (hslMatch) {
    const parts = hslMatch[1].split(',').map((s) => s.trim());
    if (parts.length !== 3 && parts.length !== 4) return false;
    const hMatch = /^(\d+(?:\.\d+)?)(?:deg)?$/i.exec(parts[0]);
    if (!hMatch) return false;
    const h = Number(hMatch[1]);
    if (!Number.isFinite(h) || h < 0 || h > 360) return false;
    for (let i = 1; i <= 2; i++) {
      if (!/^\d+(?:\.\d+)?%$/.test(parts[i])) return false;
      const n = Number(parts[i].slice(0, -1));
      if (!Number.isFinite(n) || n < 0 || n > 100) return false;
    }
    if (parts.length === 4 && !isValidAlpha(parts[3])) return false;
    return true;
  }

  return false;
}

export function isValidFontFamily(raw) {
  const parts = raw.split(',');
  if (parts.length === 0 || parts.length > 12) return false;
  for (const part of parts) {
    const item = part.trim();
    if (!item) return false;
    if ((item.startsWith('"') && item.endsWith('"')) || (item.startsWith("'") && item.endsWith("'"))) {
      const inner = item.slice(1, -1);
      if (!inner.trim() || inner.length > 64 || !/^[A-Za-z0-9 _.-]+$/.test(inner)) return false;
    } else if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(item)) {
      return false;
    }
  }
  return true;
}

export function isValidEase(raw) {
  const v = raw.trim().toLowerCase();
  if (v === 'linear' || v === 'ease' || v === 'ease-in' || v === 'ease-out' || v === 'ease-in-out') {
    return true;
  }
  const m = /^cubic-bezier\(\s*([^)]+)\s*\)$/.exec(v);
  if (!m) return false;
  const parts = m[1].split(',').map((s) => s.trim());
  if (parts.length !== 4) return false;
  const nums = [];
  for (const p of parts) {
    if (!NUMBER_RE.test(p)) return false;
    const n = Number(p);
    if (!Number.isFinite(n)) return false;
    nums.push(n);
  }
  const [x1, y1, x2, y2] = nums;
  return x1 >= 0 && x1 <= 1 && x2 >= 0 && x2 <= 1 && Math.abs(y1) <= 10 && Math.abs(y2) <= 10;
}

function splitTopLevelCommas(str) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth < 0) return null;
    } else if (ch === ',' && depth === 0) {
      out.push(str.slice(start, i));
      start = i + 1;
    }
  }
  if (depth !== 0) return null;
  out.push(str.slice(start));
  return out;
}

function tokenizeTopLevelSpaces(str) {
  const tokens = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === '(') { depth += 1; cur += ch; }
    else if (ch === ')') {
      depth -= 1;
      if (depth < 0) return null;
      cur += ch;
    } else if (/\s/.test(ch) && depth === 0) {
      if (cur) { tokens.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (depth !== 0) return null;
  if (cur) tokens.push(cur);
  return tokens;
}

export function isValidShadow(raw) {
  const v = raw.trim();
  if (/^none$/i.test(v)) return true;
  const layers = splitTopLevelCommas(v);
  if (!layers || layers.length === 0 || layers.length > 6) return false;
  for (const layer of layers) {
    const tokens = tokenizeTopLevelSpaces(layer.trim());
    if (!tokens || tokens.length < 3 || tokens.length > 6) return false;
    let idx = 0;
    if (tokens[0].toLowerCase() === 'inset') idx += 1;
    const lengths = [];
    while (idx < tokens.length && SIGNED_SHADOW_LEN_RE.test(tokens[idx])) {
      lengths.push(tokens[idx]);
      idx += 1;
    }
    if (lengths.length < 2 || lengths.length > 4) return false;
    // Blur radius (3rd length) cannot be negative per CSS Backgrounds spec
    if (lengths.length >= 3 && !NON_NEG_SHADOW_LEN_RE.test(lengths[2])) return false;
    if (idx !== tokens.length - 1) return false;
    if (!isValidColor(tokens[idx])) return false;
  }
  return true;
}

function isValidLengthList(raw) {
  const parts = raw.trim().split(/\s+/);
  if (parts.length < 1 || parts.length > 4) return false;
  return parts.every((p) => NON_NEG_LENGTH_RE.test(p));
}

function isValidCaptionLiteralValue(raw) {
  const v = raw.trim();
  if (!v) return false;
  if (isValidColor(v)) return true;
  if (isValidLengthList(v)) return true;
  if (/^(?:\d{1,4}(?:\.\d+)?|normal|bold|bolder|lighter)$/i.test(v)) return true;
  if (isValidShadow(v)) return true;
  if (isValidFontFamily(v)) return true;
  return false;
}

/**
 * Validate a single normative --mc-* CSS token value.
 * @param {string} name
 * @param {unknown} value
 * @returns {string | null} error message or null if valid
 */
export function validateTokenValue(name, value) {
  if (typeof value !== 'string' || value.length > 220 || !value.trim()) {
    return `Token ${name} must be a non-empty string <= 220 chars`;
  }
  const v = value.trim();
  if (FORBIDDEN_CSS_RE.test(value) || /\bvar\s*\(/i.test(value)) {
    return `Token ${name} contains forbidden CSS construct: ${v}`;
  }
  if (COLOR_TOKENS.has(name)) {
    return isValidColor(v) ? null : `Token ${name} must be a valid literal color (got ${v})`;
  }
  if (RADIUS_TOKENS.has(name)) {
    return NON_NEG_LENGTH_RE.test(v) ? null : `Token ${name} must be a non-negative CSS length (got ${v})`;
  }
  if (FONT_TOKENS.has(name)) {
    return isValidFontFamily(v) ? null : `Token ${name} must be a safe font-family list (got ${v})`;
  }
  if (EASE_TOKENS.has(name)) {
    return isValidEase(v) ? null : `Token ${name} must be a valid easing curve (got ${v})`;
  }
  if (name === '--mc-shadow') {
    return isValidShadow(v) ? null : `Token ${name} must be a safe box-shadow literal (got ${v})`;
  }
  return `Unknown normative token: ${name}`;
}

/**
 * Validate a complete motioncut.tokens.v3 JSON object.
 * @param {unknown} doc
 * @returns {string[]} array of error strings (empty when valid)
 */
export function validateTokensDocument(doc) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return ['tokens document must be a JSON object'];
  }
  for (const k of Object.keys(doc)) {
    if (!ALLOWED_TOKENS_DOC_KEYS.has(k)) {
      errors.push(`Unknown top-level key not allowed in motioncut.tokens.v3: ${k}`);
    }
  }
  if (doc.schema !== 'motioncut.tokens.v3') {
    errors.push(`tokens.schema must be "motioncut.tokens.v3" (got ${JSON.stringify(doc.schema)})`);
  }
  if (doc.surfaceDefault !== undefined && !['canvas', 'overlay'].includes(doc.surfaceDefault)) {
    errors.push('tokens.surfaceDefault must be "canvas" or "overlay"');
  }
  if (!doc.tokens || typeof doc.tokens !== 'object' || Array.isArray(doc.tokens)) {
    errors.push('tokens.tokens must be an object containing all 24 normative --mc-* tokens');
  } else {
    const keys = Object.keys(doc.tokens);
    const normativeSet = new Set(NORMATIVE_TOKENS);
    for (const req of NORMATIVE_TOKENS) {
      if (!Object.prototype.hasOwnProperty.call(doc.tokens, req)) {
        errors.push(`Missing required normative token ${req}`);
      } else {
        const err = validateTokenValue(req, doc.tokens[req]);
        if (err) errors.push(err);
      }
    }
    for (const k of keys) {
      if (!normativeSet.has(k)) {
        errors.push(`Non-normative token key not allowed in motioncut.tokens.v3: ${k}`);
      }
    }
  }
  if (!doc.captionVars || typeof doc.captionVars !== 'object' || Array.isArray(doc.captionVars)) {
    errors.push('tokens.captionVars must be an object with literal-only CSS custom properties');
  } else {
    for (const [k, v] of Object.entries(doc.captionVars)) {
      if (!/^--[a-z][a-z0-9-]{0,40}$/.test(k) || k.startsWith('--mc-')) {
        errors.push(`Invalid or reserved captionVars key: ${k}`);
        continue;
      }
      if (typeof v !== 'string' || v.length > 220 || !v.trim()) {
        errors.push(`captionVars.${k} must be a non-empty literal string <= 220 chars`);
        continue;
      }
      if (FORBIDDEN_CSS_RE.test(v) || /\bvar\s*\(/i.test(v) || !isValidCaptionLiteralValue(v)) {
        errors.push(`captionVars.${k} contains forbidden CSS, arbitrary function, or var() indirection: ${v}`);
      }
    }
  }
  return errors;
}

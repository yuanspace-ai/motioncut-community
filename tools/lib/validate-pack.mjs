// Full MotionCut v3.0+ manifest, directory, and .motioncut ZIP archive validator.
// Enforces spec/motioncut-v3.md + spec/motioncut-registry.md invariants.

import fs from 'node:fs';
import path from 'node:path';
import { compareCodeUnits, sha256Hex } from './canonical-json.mjs';
import { COLOR_TOKENS, validateTokensDocument } from './css-tokens.mjs';
import { checkHandleSafety, isAllowedPackPath, scanFileContent } from './security-scan.mjs';
import { assertNoPathCollisions, assertSafeEntryPath, readStrictZip } from './zip.mjs';

export const FORBIDDEN_COMMERCIAL_KEYS = new Set([
  'price', 'priceCents', 'price_cents', 'accessTier', 'access_tier',
  'tier', 'paid', 'vip', 'sku', 'skuCode', 'sku_code',
  'distributionScope', 'distribution_scope',
]);

const VALID_KINDS = new Set(['card', 'template', 'style']);
const VALID_ASPECTS = new Set(['16:9', '9:16', '3:4', '4:3', '1:1', '21:9']);
const VALID_PARAM_TYPES = new Set(['text', 'number', 'color', 'boolean', 'enum', 'image', 'video', 'audio']);
const VALID_CAPABILITIES = new Set(['canvas2d', 'webgl2', 'svg', 'audio-reactive', 'caption-bridge', 'ai-dna']);
export const SEMVER_RE = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,63}$/;
const HANDLE_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;

const MAX_CARD_OR_STYLE_BYTES = 16 * 1024 * 1024;
const MAX_TEMPLATE_BYTES = 64 * 1024 * 1024;
const MAX_FONT_BYTES = 2 * 1024 * 1024;
const MAX_SPRITE_BYTES = 80 * 1024;
const MIN_REAL_PREVIEW_BYTES = 128;

/**
 * Recursively collect all files in a pack directory (rejecting symlinks, unsafe paths & collisions).
 * Sorted by UTF-16 code-unit order so archives are 100% locale-independent.
 * @param {string} rootDir
 * @returns {{ path: string, data: Buffer }[]}
 */
export function collectPackDirectoryFiles(rootDir) {
  const files = [];
  function walk(dir, relPrefix) {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => compareCodeUnits(a.name, b.name));
    for (const ent of entries) {
      if (ent.name === '.DS_Store' || ent.name === 'Thumbs.db') continue;
      const full = path.join(dir, ent.name);
      const stat = fs.lstatSync(full);
      if (stat.isSymbolicLink()) {
        throw new Error(`Symlink forbidden in pack directory: ${relPrefix}${ent.name}`);
      }
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (stat.isDirectory()) {
        walk(full, rel);
      } else if (stat.isFile()) {
        assertSafeEntryPath(rel);
        files.push({ path: rel, data: fs.readFileSync(full) });
      }
    }
  }
  walk(rootDir, '');
  // Ensure motioncut.json is first if present, remaining sorted deterministically by code units
  files.sort((a, b) => {
    if (a.path === 'motioncut.json') return -1;
    if (b.path === 'motioncut.json') return 1;
    return compareCodeUnits(a.path, b.path);
  });
  assertNoPathCollisions(files.map((f) => f.path));
  return files;
}

function hasDeterministicFilmFrame(htmlText) {
  return /\bwindow\s*\.\s*film\b/.test(htmlText) && /\bframe\s*\(/.test(htmlText);
}

function findCommercialKeysRecursive(value, prefix = '', out = []) {
  if (!value || typeof value !== 'object') return out;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      findCommercialKeysRecursive(value[i], `${prefix}[${i}]`, out);
    }
    return out;
  }
  for (const [k, v] of Object.entries(value)) {
    const loc = prefix ? `${prefix}.${k}` : k;
    if (FORBIDDEN_COMMERCIAL_KEYS.has(k)) {
      out.push(loc);
    }
    if (v && typeof v === 'object') {
      findCommercialKeysRecursive(v, loc, out);
    }
  }
  return out;
}

/**
 * Validate a set of in-memory files representing a pack (either unpacked dir or parsed ZIP).
 * @param {{ path: string, data: Buffer }[]} entries
 * @param {{
 *   sourceKind: 'directory' | 'archive',
 *   expectedOwner?: string,
 *   expectedSlug?: string,
 *   allowLegacyPlaceholderPreviews?: boolean,
 *   authorizedOfficial?: boolean,
 * }} opts
 */
export function validatePackEntries(entries, opts = { sourceKind: 'directory' }) {
  const errors = [];
  const warnings = [];
  const byPath = new Map();
  let totalBytes = 0;

  if (!Array.isArray(entries) || entries.length === 0) {
    return { ok: false, errors: ['Pack contains no files'], warnings, manifest: null, permissions: null };
  }

  if (opts.sourceKind === 'archive' && entries[0].path !== 'motioncut.json') {
    errors.push(`motioncut.json MUST be entry #1 in .motioncut archive (found ${entries[0].path})`);
  }

  const safePaths = [];
  for (const ent of entries) {
    try {
      assertSafeEntryPath(ent.path);
      safePaths.push(ent.path);
    } catch (err) {
      errors.push(err.message);
      continue;
    }
    if (!isAllowedPackPath(ent.path)) {
      errors.push(`Disallowed file extension or filename in pack: ${ent.path}`);
    }
    byPath.set(ent.path, ent.data);
    totalBytes += ent.data.length;
    if (ent.path.toLowerCase().endsWith('.woff2') && ent.data.length > MAX_FONT_BYTES) {
      errors.push(`Font ${ent.path} exceeds 2 MiB limit (${ent.data.length} bytes)`);
    }
    if (ent.path.startsWith('previews/') && ent.path.toLowerCase().includes('scrub') && ent.data.length > MAX_SPRITE_BYTES) {
      errors.push(`Scrub sprite ${ent.path} exceeds 80 KiB limit (${ent.data.length} bytes)`);
    }
    const scan = scanFileContent(ent.path, ent.data, { checkDeterministicClock: true });
    errors.push(...scan.errors);
    warnings.push(...scan.warnings);
  }

  try {
    assertNoPathCollisions(safePaths);
  } catch (err) {
    errors.push(err.message);
  }

  const manifestBuf = byPath.get('motioncut.json');
  if (!manifestBuf) {
    return { ok: false, errors: [...errors, 'Missing motioncut.json'], warnings, manifest: null, permissions: null };
  }

  let manifest;
  try {
    manifest = JSON.parse(manifestBuf.toString('utf8'));
  } catch (err) {
    return { ok: false, errors: [...errors, `Invalid JSON in motioncut.json: ${err.message}`], warnings, manifest: null, permissions: null };
  }

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { ok: false, errors: [...errors, 'motioncut.json must be a JSON object'], warnings, manifest: null, permissions: null };
  }

  // Forbidden commercial keys anywhere recursively in motioncut.json
  for (const loc of findCommercialKeysRecursive(manifest)) {
    errors.push(`Forbidden commercial key "${loc}" inside motioncut.json`);
  }

  if (manifest.schema !== 'motioncut.v3') {
    errors.push(`manifest.schema must be "motioncut.v3" (got ${JSON.stringify(manifest.schema)})`);
  }
  if (typeof manifest.id !== 'string' || !SLUG_RE.test(manifest.id)) {
    errors.push(`manifest.id must match ${SLUG_RE} (got ${JSON.stringify(manifest.id)})`);
  }
  if (opts.expectedSlug && manifest.id !== opts.expectedSlug) {
    errors.push(`manifest.id "${manifest.id}" does not match expected slug "${opts.expectedSlug}"`);
  }
  if (typeof manifest.version !== 'string' || !SEMVER_RE.test(manifest.version)) {
    errors.push(`manifest.version must be valid SemVer (got ${JSON.stringify(manifest.version)})`);
  }
  if (!VALID_KINDS.has(manifest.kind)) {
    errors.push(`manifest.kind must be one of card | template | style (got ${JSON.stringify(manifest.kind)})`);
  }

  // Size limit by kind
  const sizeCap = manifest.kind === 'template' ? MAX_TEMPLATE_BYTES : MAX_CARD_OR_STYLE_BYTES;
  if (totalBytes > sizeCap) {
    errors.push(`Total unpacked size ${totalBytes} exceeds ${sizeCap} byte limit for kind=${manifest.kind}`);
  }

  // Title & summary
  if (!manifest.title || typeof manifest.title !== 'object' || (!manifest.title['zh-CN'] && !manifest.title.en)) {
    errors.push('manifest.title must include at least "zh-CN" or "en"');
  }
  if (!manifest.summary || typeof manifest.summary !== 'object' || (!manifest.summary['zh-CN'] && !manifest.summary.en)) {
    errors.push('manifest.summary must include at least "zh-CN" or "en"');
  }

  // Creator handle & typosquatting check
  const handle = manifest.creator?.handle;
  if (typeof handle !== 'string' || !HANDLE_RE.test(handle)) {
    errors.push(`manifest.creator.handle invalid: ${JSON.stringify(handle)}`);
  } else {
    if (opts.expectedOwner && handle !== opts.expectedOwner) {
      errors.push(`manifest.creator.handle "${handle}" does not match directory owner "@${opts.expectedOwner}"`);
    }
    errors.push(...checkHandleSafety(handle, { authorizedOfficial: Boolean(opts.authorizedOfficial) }));
  }

  // LICENSE file required
  if (typeof manifest.license !== 'string' || !manifest.license.trim()) {
    errors.push('manifest.license must be a non-empty SPDX/license identifier');
  }
  if (!byPath.has('LICENSE')) {
    errors.push('Missing required LICENSE file');
  }

  // Responsive check
  if (!manifest.responsive || !['adaptive', 'fixed'].includes(manifest.responsive.mode)) {
    errors.push('manifest.responsive.mode must be "adaptive" or "fixed"');
  }
  if (!Array.isArray(manifest.responsive?.aspects) || manifest.responsive.aspects.length === 0) {
    errors.push('manifest.responsive.aspects must be a non-empty array');
  } else {
    for (const asp of manifest.responsive.aspects) {
      if (!VALID_ASPECTS.has(asp)) errors.push(`Unsupported responsive aspect ratio: ${asp}`);
    }
  }

  // Optional engine negotiation checks
  if (manifest.minEngineVersion !== undefined && (typeof manifest.minEngineVersion !== 'string' || !SEMVER_RE.test(manifest.minEngineVersion))) {
    errors.push(`manifest.minEngineVersion must be valid SemVer (got ${JSON.stringify(manifest.minEngineVersion)})`);
  }
  if (manifest.requires !== undefined) {
    if (!Array.isArray(manifest.requires) || manifest.requires.some((r) => !VALID_CAPABILITIES.has(r))) {
      errors.push('manifest.requires contains invalid capability flag');
    }
  }
  if (manifest.aiDna !== undefined && manifest.kind !== 'style') {
    errors.push('manifest.aiDna is only allowed on kind="style" packs');
  }

  // Three mutually exclusive kinds contract
  let tokensDoc = null;
  let deterministicClock = true;

  if (manifest.kind === 'card') {
    if (typeof manifest.entry !== 'string' || !manifest.entry.startsWith('src/') || !manifest.entry.toLowerCase().endsWith('.html')) {
      errors.push('card pack must declare an .html entry under src/');
    } else if (!byPath.has(manifest.entry)) {
      errors.push(`card entry file missing: ${manifest.entry}`);
    } else {
      const html = byPath.get(manifest.entry).toString('utf8');
      if (!hasDeterministicFilmFrame(html)) {
        deterministicClock = false;
        errors.push(`card entry ${manifest.entry} must define deterministic window.film.frame(t, ctx)`);
      }
    }
    if (manifest.tokens !== null) errors.push('card pack must set tokens: null');
    if (manifest.tracks !== null) errors.push('card pack must set tracks: null');
  } else if (manifest.kind === 'style') {
    if (typeof manifest.tokens !== 'string' || !manifest.tokens.startsWith('src/') || !manifest.tokens.toLowerCase().endsWith('.json')) {
      errors.push('style pack must declare a .json tokens file under src/ (e.g. "src/tokens.json")');
    } else if (!byPath.has(manifest.tokens)) {
      errors.push(`style tokens file missing: ${manifest.tokens}`);
    } else {
      try {
        tokensDoc = JSON.parse(byPath.get(manifest.tokens).toString('utf8'));
        errors.push(...validateTokensDocument(tokensDoc));
      } catch (err) {
        errors.push(`Invalid JSON in ${manifest.tokens}: ${err.message}`);
      }
    }
    if (manifest.tracks !== null) errors.push('style pack must set tracks: null');
    if (manifest.entry !== null && manifest.entry !== undefined) {
      if (typeof manifest.entry !== 'string' || !manifest.entry.startsWith('src/') || !manifest.entry.toLowerCase().endsWith('.html')) {
        errors.push('style entry preview (when present) must be an .html file under src/');
      } else if (!byPath.has(manifest.entry)) {
        errors.push(`style entry preview missing: ${manifest.entry}`);
      } else if (!hasDeterministicFilmFrame(byPath.get(manifest.entry).toString('utf8'))) {
        deterministicClock = false;
        warnings.push(`style entry ${manifest.entry} does not declare window.film.frame(t, ctx)`);
      }
    }
  } else if (manifest.kind === 'template') {
    if (manifest.tokens !== null) errors.push('template pack must set tokens: null');
    if (manifest.entry !== null && manifest.entry !== undefined) {
      if (typeof manifest.entry !== 'string' || !manifest.entry.startsWith('src/') || !manifest.entry.toLowerCase().endsWith('.html')) {
        errors.push('template entry (when present) must be an .html file under src/');
      } else if (!byPath.has(manifest.entry)) {
        errors.push(`template entry missing: ${manifest.entry}`);
      }
    }
    if (!Array.isArray(manifest.tracks) || manifest.tracks.length === 0) {
      errors.push('template pack must declare non-empty tracks array');
    } else {
      for (const track of manifest.tracks) {
        for (const clip of track.clips ?? []) {
          if (clip.src !== undefined) {
            if (typeof clip.src !== 'string' || !clip.src.startsWith('src/')) {
              errors.push(`template track clip src must live under src/ (got ${JSON.stringify(clip.src)})`);
            } else if (!byPath.has(clip.src)) {
              errors.push(`template track clip src missing: ${clip.src}`);
            } else if (clip.src.toLowerCase().endsWith('.html')) {
              if (!hasDeterministicFilmFrame(byPath.get(clip.src).toString('utf8'))) {
                deterministicClock = false;
                errors.push(`template scene ${clip.src} must define deterministic window.film.frame(t, ctx)`);
              }
            }
          }
        }
      }
    }
  }

  // Params validation
  if (manifest.params !== undefined) {
    if (!Array.isArray(manifest.params)) {
      errors.push('manifest.params must be an array');
    } else {
      const seenKeys = new Set();
      for (const p of manifest.params) {
        if (!p || typeof p !== 'object') { errors.push('Invalid param entry'); continue; }
        if (typeof p.key !== 'string' || !/^[a-zA-Z][a-zA-Z0-9_-]{0,40}$/.test(p.key)) {
          errors.push(`Invalid param.key: ${JSON.stringify(p.key)}`);
        } else if (seenKeys.has(p.key)) {
          errors.push(`Duplicate param.key: ${p.key}`);
        } else {
          seenKeys.add(p.key);
        }
        if (!VALID_PARAM_TYPES.has(p.type)) {
          errors.push(`Invalid param.type for ${p.key}: ${JSON.stringify(p.type)}`);
        }
        if (p.type === 'color') {
          if (p.default !== null) {
            errors.push(`Color param "${p.key}" MUST set default: null (adaptive theming contract)`);
          }
          if (!COLOR_TOKENS.has(p.fallbackToken)) {
            errors.push(`Color param "${p.key}" MUST reference a normative color fallbackToken (got ${JSON.stringify(p.fallbackToken)})`);
          }
        }
        if (['image', 'video', 'audio'].includes(p.type) && p.default !== null) {
          if (typeof p.default !== 'string' || !p.default.startsWith('assets/') || !byPath.has(p.default)) {
            errors.push(`Media param "${p.key}" default must be null or an existing assets/ path`);
          }
        }
      }
    }
  }

  // Previews integrity check (including explicit scrubSprite size cap regardless of filename)
  if (manifest.previews && typeof manifest.previews === 'object') {
    for (const [k, rel] of Object.entries(manifest.previews)) {
      if (typeof rel !== 'string') continue;
      const previewData = byPath.get(rel);
      if (k === 'scrubSprite' && previewData && previewData.length > MAX_SPRITE_BYTES) {
        errors.push(`Declared preview.scrubSprite (${rel}) exceeds 80 KiB limit (${previewData.length} bytes)`);
      }
      if (opts.sourceKind === 'archive') {
        if (!previewData) {
          errors.push(`Declared preview "${k}" (${rel}) is missing from archive`);
        } else if (previewData.length < MIN_REAL_PREVIEW_BYTES) {
          if (opts.allowLegacyPlaceholderPreviews) {
            warnings.push(`Legacy example preview ${rel} uses ${previewData.length}-byte placeholder stub`);
          } else {
            errors.push(`Declared preview "${k}" (${rel}) is only ${previewData.length} bytes; omit previews rather than forging placeholder media bytes (spec §3.4)`);
          }
        }
      } else if (!opts.allowLegacyPlaceholderPreviews) {
        if (!previewData) {
          errors.push(`Declared preview "${k}" (${rel}) does not exist in pack directory; omit previews if unused`);
        } else if (previewData.length < MIN_REAL_PREVIEW_BYTES) {
          errors.push(`Declared preview "${k}" (${rel}) appears to be a ${previewData.length}-byte stub`);
        }
      }
    }
  }

  // Closed-world checksums.json check for archives
  let checksumsSha256 = null;
  if (opts.sourceKind === 'archive') {
    const csBuf = byPath.get('checksums.json');
    if (!csBuf) {
      errors.push('Archive missing closed-world checksums.json');
    } else {
      checksumsSha256 = sha256Hex(csBuf);
      try {
        const cs = JSON.parse(csBuf.toString('utf8'));
        if (cs.schema !== 'motioncut.checksums.v3' || !cs.files || typeof cs.files !== 'object' || Array.isArray(cs.files)) {
          errors.push('Invalid checksums.json schema');
        } else {
          const expectedFiles = [...byPath.keys()].filter((p) => p !== 'checksums.json' && p !== 'signature.json').sort(compareCodeUnits);
          const recordedFiles = Object.keys(cs.files).sort(compareCodeUnits);
          if (JSON.stringify(expectedFiles) !== JSON.stringify(recordedFiles)) {
            errors.push(`checksums.json closed-world mismatch: expected [${expectedFiles.join(', ')}], got [${recordedFiles.join(', ')}]`);
          }
          for (const rel of expectedFiles) {
            const actualBuf = byPath.get(rel);
            const rec = cs.files[rel];
            if (!rec || rec.bytes !== actualBuf.length || rec.sha256 !== sha256Hex(actualBuf)) {
              errors.push(`SHA-256 or byte-length mismatch in checksums.json for ${rel}`);
            }
          }
        }
      } catch (err) {
        errors.push(`Invalid checksums.json: ${err.message}`);
      }
    }
  }

  // Compute deterministic transparency permissions (ClawHub + Raycast safety pattern)
  const hasSkill = [...byPath.keys()].some((p) => /(?:^|\/)SKILL\.md$/i.test(p));
  const permissions = {
    network: 'none',
    filesystem: 'none',
    sandbox: 'isolated-iframe',
    deterministicClock,
    hasSkill,
    declaredCapabilities: Array.isArray(manifest.requires) ? [...manifest.requires].sort(compareCodeUnits) : [],
  };

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    manifest,
    tokensDoc,
    permissions,
    totalUnpackedBytes: totalBytes,
    checksumsSha256,
    files: [...byPath.keys()],
  };
}

/**
 * Validate either an unpacked directory or a packed .motioncut ZIP file on disk.
 * @param {string} targetPath
 * @param {object} [opts]
 */
export function validatePackPath(targetPath, opts = {}) {
  const st = fs.statSync(targetPath);
  if (st.isDirectory()) {
    const entries = collectPackDirectoryFiles(targetPath);
    return validatePackEntries(entries, { ...opts, sourceKind: 'directory' });
  }
  const raw = fs.readFileSync(targetPath);
  let parsed;
  try {
    parsed = readStrictZip(raw, { maxTotalUnpackedBytes: MAX_TEMPLATE_BYTES, requireManifestFirst: true });
  } catch (err) {
    return { ok: false, errors: [`ZIP security validation failed: ${err.message}`], warnings: [], manifest: null, permissions: null };
  }
  const res = validatePackEntries(parsed.entries, { ...opts, sourceKind: 'archive' });
  return { ...res, archiveSha256: sha256Hex(raw), archiveBytes: raw.length };
}

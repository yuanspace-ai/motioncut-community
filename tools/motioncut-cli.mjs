#!/usr/bin/env node
// Standalone zero-dependency MotionCut Community CLI (inspired by shadcn CLI + clawhub inspect).
//
// Commands:
//   validate <pack-dir-or-.motioncut> [--official] [--allow-legacy-previews]
//   pack <pack-dir> --out <file.motioncut> [--official]
//   inspect <@owner/slug[@version]> [--registry <url-or-local-dir>]
//   add <@owner/slug[@version]> [--registry <url-or-local-dir>] [--out <target-dir>] [--trust-official]

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDeterministicPackArchive, loadOfficialAllowlist } from './build-registry.mjs';
import { compareCodeUnits, prettyCanonicalJson, sha256Hex } from './lib/canonical-json.mjs';
import { OFFICIAL_PROTECTED_HANDLES } from './lib/security-scan.mjs';
import { SEMVER_RE, validatePackEntries, validatePackPath } from './lib/validate-pack.mjs';
import { assertSafeEntryPath, readStrictZip } from './lib/zip.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OFFICIAL_SET = new Set(OFFICIAL_PROTECTED_HANDLES);
const BOOLEAN_FLAGS = new Set(['official', 'allow-legacy-previews', 'trust-official', 'help']);
const VALUE_FLAGS = new Set(['out', 'registry']);

const MAX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_ARCHIVE_BYTES = 64 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 15_000;

const TRUSTED_OFFICIAL_REMOTE_PREFIXES = [
  'https://motioncut.dev/',
  'https://motioncut.cn/',
  'https://yuanspace-ai.github.io/motioncut-community/',
  'https://raw.githubusercontent.com/yuanspace-ai/motioncut-community/main/',
];

const FORBIDDEN_LOCK_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 2) {
        const key = a.slice(2, eq);
        const val = a.slice(eq + 1);
        if (BOOLEAN_FLAGS.has(key)) {
          const lower = val.toLowerCase();
          if (lower === 'true' || lower === '1') flags[key] = true;
          else if (lower === 'false' || lower === '0') flags[key] = false;
          else throw new Error(`Invalid boolean value for --${key}: ${JSON.stringify(val)}`);
        } else {
          flags[key] = val;
        }
        continue;
      }
      const key = a.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = argv[i + 1];
      if (VALUE_FLAGS.has(key)) {
        if (!next || next.startsWith('--')) {
          throw new Error(`Flag --${key} requires a value`);
        }
        flags[key] = next;
        i += 1;
      } else if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

export function parsePackRef(ref) {
  const trimmed = String(ref || '').trim();
  const m = /^@([a-z0-9][a-z0-9-]{1,31})\/([a-z0-9][a-z0-9-]{1,63})(?:@([^\s/\\]+))?$/.exec(trimmed);
  if (!m) {
    throw new Error(`Invalid pack reference "${ref}". Expected @owner/slug or @owner/slug@semver`);
  }
  const version = m[3] || null;
  if (version !== null && !SEMVER_RE.test(version)) {
    throw new Error(`Invalid SemVer version "${version}" in pack reference "${ref}"`);
  }
  return { owner: m[1], slug: m[2], version, qualifiedId: `@${m[1]}/${m[2]}` };
}

function isLocalhostHost(hostname) {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
}

function assertSafeRelativeResourcePath(relPath) {
  if (typeof relPath !== 'string' || !relPath.length) {
    throw new Error('Registry resource path must be a non-empty string');
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(relPath) || relPath.startsWith('/') || relPath.includes('?') || relPath.includes('#') || relPath.includes('%')) {
    throw new Error(`Unsafe non-relative registry resource path forbidden: ${relPath}`);
  }
  return assertSafeEntryPath(relPath);
}

async function readStreamWithLimit(res, maxBytes, label) {
  const cl = Number(res.headers.get('content-length') || '0');
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new Error(`Remote resource ${label} exceeds maximum byte limit (${cl} > ${maxBytes})`);
  }
  if (!res.body) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) throw new Error(`Remote resource ${label} exceeds maximum byte limit (${maxBytes})`);
    return buf;
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    const b = Buffer.from(chunk);
    total += b.length;
    if (total > maxBytes) {
      throw new Error(`Remote resource ${label} exceeds maximum byte limit (${maxBytes})`);
    }
    chunks.push(b);
  }
  return Buffer.concat(chunks, total);
}

export async function readResource(registryBase, relPath, { maxBytes = MAX_JSON_BYTES } = {}) {
  const safeRel = assertSafeRelativeResourcePath(relPath);

  if (/^https?:\/\//i.test(registryBase)) {
    const baseStr = registryBase.endsWith('/') ? registryBase : `${registryBase}/`;
    const baseUrl = new URL(baseStr);
    if (baseUrl.protocol !== 'https:' && !(baseUrl.protocol === 'http:' && isLocalhostHost(baseUrl.hostname))) {
      throw new Error(`Refusing insecure non-HTTPS remote registry URL: ${baseUrl.href}`);
    }
    const url = new URL(safeRel, baseUrl);
    if (
      url.origin !== baseUrl.origin
      || url.protocol !== baseUrl.protocol
      || !url.pathname.startsWith(baseUrl.pathname)
      || url.search
      || url.hash
    ) {
      throw new Error(`Registry resource URL escapes registry origin/prefix: ${relPath} -> ${url.href}`);
    }
    const res = await fetch(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`Registry fetch failed (${res.status}) for ${url.href}`);
    return readStreamWithLimit(res, maxBytes, url.href);
  }

  const realRoot = fs.realpathSync(path.resolve(registryBase));
  const candidate = path.resolve(realRoot, safeRel);
  if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
    throw new Error(`Registry relative path escapes root: ${relPath}`);
  }
  const realTarget = fs.realpathSync(candidate);
  if (!realTarget.startsWith(realRoot + path.sep)) {
    throw new Error(`Registry file symlink escapes root: ${relPath}`);
  }
  const st = fs.statSync(realTarget);
  if (!st.isFile()) throw new Error(`Registry path is not a regular file: ${relPath}`);
  if (st.size > maxBytes) {
    throw new Error(`Local registry resource ${relPath} exceeds byte limit (${st.size} > ${maxBytes})`);
  }
  return fs.readFileSync(realTarget);
}

function isOfficialRegistryAuthorized(registryBase, qualifiedId, flags) {
  if (Boolean(flags['trust-official'])) return true;
  if (/^https?:\/\//i.test(registryBase)) {
    const normalized = registryBase.endsWith('/') ? registryBase : `${registryBase}/`;
    return TRUSTED_OFFICIAL_REMOTE_PREFIXES.some((prefix) => normalized === prefix);
  }
  try {
    const realBase = fs.realpathSync(path.resolve(registryBase));
    const realRepo = fs.realpathSync(REPO_ROOT);
    if (realBase !== realRepo) return false;
    const allowlist = loadOfficialAllowlist(realRepo);
    return allowlist.has(qualifiedId);
  } catch {
    return false;
  }
}

async function loadRegistryItem(refStr, registryBase) {
  const parsed = parsePackRef(refStr);
  const indexBuf = await readResource(registryBase, 'registry/index.json', { maxBytes: MAX_JSON_BYTES });
  const indexDoc = JSON.parse(indexBuf.toString('utf8'));
  if (!indexDoc || typeof indexDoc !== 'object' || indexDoc.schema !== 'motioncut.registry.v1' || !Array.isArray(indexDoc.items)) {
    throw new Error(`Unsupported or malformed registry schema: ${indexDoc?.schema}`);
  }
  const row = indexDoc.items.find((it) => it && it.qualifiedId === parsed.qualifiedId);
  if (!row) {
    throw new Error(`Pack ${parsed.qualifiedId} not found in registry`);
  }
  if (typeof row.version !== 'string' || !SEMVER_RE.test(row.version)) {
    throw new Error(`Invalid SemVer version in registry index for ${parsed.qualifiedId}: ${JSON.stringify(row.version)}`);
  }
  if (row.owner !== parsed.owner || row.slug !== parsed.slug) {
    throw new Error(`Registry index row owner/slug mismatch for ${parsed.qualifiedId}`);
  }
  if (parsed.version && row.version !== parsed.version) {
    throw new Error(`Pinned version mismatch for ${parsed.qualifiedId}: requested ${parsed.version}, registry has ${row.version}`);
  }
  if (typeof row.itemUrl !== 'string' || typeof row.downloadUrl !== 'string') {
    throw new Error(`Malformed itemUrl or downloadUrl in registry index for ${parsed.qualifiedId}`);
  }

  const itemBuf = await readResource(registryBase, row.itemUrl, { maxBytes: MAX_JSON_BYTES });
  const itemDoc = JSON.parse(itemBuf.toString('utf8'));
  if (!itemDoc || typeof itemDoc !== 'object' || Array.isArray(itemDoc)) {
    throw new Error(`Malformed item descriptor for ${parsed.qualifiedId}`);
  }
  if (itemDoc.schema !== 'motioncut.registry-item.v1') {
    throw new Error(`Unsupported item descriptor schema: ${itemDoc.schema}`);
  }
  if (
    itemDoc.qualifiedId !== parsed.qualifiedId
    || itemDoc.owner !== parsed.owner
    || itemDoc.slug !== parsed.slug
  ) {
    throw new Error(`Item descriptor identity mismatch: expected ${parsed.qualifiedId}, got ${itemDoc.qualifiedId}`);
  }
  if (typeof itemDoc.version !== 'string' || !SEMVER_RE.test(itemDoc.version) || itemDoc.version !== row.version) {
    throw new Error(`Item descriptor version mismatch: index=${row.version}, item=${JSON.stringify(itemDoc.version)}`);
  }
  const expectedPinned = `${parsed.qualifiedId}@${row.version}`;
  if (itemDoc.pinnedRef !== expectedPinned) {
    throw new Error(`Item descriptor pinnedRef mismatch: expected ${expectedPinned}, got ${itemDoc.pinnedRef}`);
  }
  if (itemDoc.downloadUrl !== row.downloadUrl) {
    throw new Error(`Item descriptor downloadUrl differs from registry index for ${parsed.qualifiedId}`);
  }
  if (
    !row.integrity
    || !itemDoc.integrity
    || itemDoc.integrity.archiveSha256 !== row.integrity.archiveSha256
    || itemDoc.integrity.archiveBytes !== row.integrity.archiveBytes
    || itemDoc.integrity.checksumsSha256 !== row.integrity.checksumsSha256
  ) {
    throw new Error(`Integrity metadata mismatch between registry index and item descriptor for ${parsed.qualifiedId}`);
  }
  return { parsed, indexDoc, row, itemDoc };
}

async function cmdValidate(positional, flags) {
  const target = positional[0];
  if (!target) throw new Error('Usage: motioncut-cli validate <pack-dir-or-.motioncut>');
  const abs = path.resolve(target);
  const res = validatePackPath(abs, {
    allowLegacyPlaceholderPreviews: Boolean(flags['allow-legacy-previews']),
    authorizedOfficial: Boolean(flags.official),
  });
  console.log(JSON.stringify({
    ok: res.ok,
    id: res.manifest?.id ?? null,
    version: res.manifest?.version ?? null,
    kind: res.manifest?.kind ?? null,
    permissions: res.permissions,
    warnings: res.warnings,
    errors: res.errors,
  }, null, 2));
  if (!res.ok) process.exit(1);
}

async function cmdPack(positional, flags) {
  const packDir = positional[0];
  const outFile = flags.out;
  if (!packDir || typeof outFile !== 'string') {
    throw new Error('Usage: motioncut-cli pack <pack-dir> --out <file.motioncut>');
  }
  const absDir = path.resolve(packDir);
  const authorizedOfficial = Boolean(flags.official);
  const check = validatePackPath(absDir, {
    allowLegacyPlaceholderPreviews: false,
    authorizedOfficial,
  });
  if (!check.ok) {
    console.error(JSON.stringify({ ok: false, errors: check.errors }, null, 2));
    process.exit(1);
  }
  const built = buildDeterministicPackArchive(absDir);
  // Round-trip audit built archive before writing bytes to disk
  const roundTripZip = readStrictZip(built.zip, { requireManifestFirst: true });
  const roundTripVal = validatePackEntries(roundTripZip.entries, {
    sourceKind: 'archive',
    allowLegacyPlaceholderPreviews: false,
    authorizedOfficial,
  });
  if (!roundTripVal.ok) {
    throw new Error(`Built archive failed round-trip audit: ${roundTripVal.errors.join('; ')}`);
  }

  const absOut = path.resolve(outFile);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  fs.writeFileSync(absOut, built.zip);
  console.log(JSON.stringify({
    ok: true,
    out: absOut,
    archiveSha256: built.archiveSha256,
    archiveBytes: built.zip.length,
    checksumsSha256: built.checksumsSha256,
  }, null, 2));
}

async function cmdInspect(positional, flags) {
  const refStr = positional[0];
  if (!refStr) throw new Error('Usage: motioncut-cli inspect <@owner/slug[@version]> [--registry <url-or-dir>] [--trust-official]');
  const registryBase = typeof flags.registry === 'string' ? flags.registry : REPO_ROOT;
  const { parsed, itemDoc } = await loadRegistryItem(refStr, registryBase);
  const officialTrusted = isOfficialRegistryAuthorized(registryBase, parsed.qualifiedId, flags);
  if (OFFICIAL_SET.has(parsed.owner) && !officialTrusted) {
    throw new Error(`Refusing to trust spoofed official namespace "${parsed.qualifiedId}" from untrusted registry (pass --trust-official to override)`);
  }
  const verifiedOfficial = Boolean(OFFICIAL_SET.has(parsed.owner) && officialTrusted && itemDoc.verifiedOfficial);
  const safeParams = Array.isArray(itemDoc.params) ? itemDoc.params : [];
  console.log(JSON.stringify({
    pinnedRef: itemDoc.pinnedRef,
    kind: itemDoc.kind,
    verifiedOfficial,
    title: itemDoc.title,
    summary: itemDoc.summary,
    license: itemDoc.license,
    responsive: itemDoc.responsive,
    permissions: itemDoc.permissions,
    lineage: itemDoc.lineage,
    integrity: itemDoc.integrity,
    params: safeParams
      .filter((p) => p && typeof p === 'object')
      .map((p) => ({ key: p.key, type: p.type, default: p.default })),
    files: Array.isArray(itemDoc.files) ? itemDoc.files : [],
  }, null, 2));
}

function loadSafeLockPackages(lockPath) {
  const packages = Object.create(null);
  if (!fs.existsSync(lockPath)) return packages;
  try {
    const raw = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    if (raw && typeof raw === 'object' && !Array.isArray(raw) && raw.packages && typeof raw.packages === 'object' && !Array.isArray(raw.packages)) {
      for (const [k, v] of Object.entries(raw.packages)) {
        if (!FORBIDDEN_LOCK_KEYS.has(k) && /^@[a-z0-9][a-z0-9-]{1,31}\/[a-z0-9][a-z0-9-]{1,63}$/.test(k)) {
          packages[k] = v;
        }
      }
    }
  } catch { /* reset corrupt lockfile safely */ }
  return packages;
}

async function cmdAdd(positional, flags) {
  const refStr = positional[0];
  if (!refStr) throw new Error('Usage: motioncut-cli add <@owner/slug[@version]> [--registry <url-or-dir>] [--out <dir>] [--trust-official]');
  const registryBase = typeof flags.registry === 'string' ? flags.registry : REPO_ROOT;
  const outDir = path.resolve(typeof flags.out === 'string' ? flags.out : path.join(process.cwd(), '.motioncut-packs'));
  const { parsed, row, itemDoc } = await loadRegistryItem(refStr, registryBase);

  const archiveBuf = await readResource(registryBase, itemDoc.downloadUrl, { maxBytes: MAX_ARCHIVE_BYTES });
  const actualSha = sha256Hex(archiveBuf);
  if (actualSha !== itemDoc.integrity.archiveSha256 || archiveBuf.length !== itemDoc.integrity.archiveBytes) {
    throw new Error(`Integrity mismatch for ${itemDoc.pinnedRef}: expected ${itemDoc.integrity.archiveSha256}, got ${actualSha}`);
  }

  // Fail-closed local security & ZIP audit before writing any bytes to disk
  const zipParsed = readStrictZip(archiveBuf, {
    maxTotalUnpackedBytes: MAX_ARCHIVE_BYTES,
    requireManifestFirst: true,
  });

  const officialTrusted = isOfficialRegistryAuthorized(registryBase, parsed.qualifiedId, flags);
  const allowLegacy = officialTrusted && itemDoc.downloadUrl.startsWith('examples/dist/');

  const verify = validatePackEntries(zipParsed.entries, {
    sourceKind: 'archive',
    expectedOwner: parsed.owner,
    expectedSlug: parsed.slug,
    allowLegacyPlaceholderPreviews: allowLegacy,
    authorizedOfficial: officialTrusted && OFFICIAL_SET.has(parsed.owner),
  });
  if (!verify.ok) {
    throw new Error(`Security audit failed for ${itemDoc.pinnedRef}: ${verify.errors.join('; ')}`);
  }

  // Cross-verify locally audited archive manifest & checksums against registry metadata
  const verifiedVersion = verify.manifest.version;
  if (verifiedVersion !== row.version || verifiedVersion !== itemDoc.version) {
    throw new Error(`Archive manifest version "${verifiedVersion}" does not match registry version "${row.version}"`);
  }
  if (verify.checksumsSha256 !== itemDoc.integrity.checksumsSha256) {
    throw new Error(`Archive checksums.json SHA-256 mismatch: expected ${itemDoc.integrity.checksumsSha256}, got ${verify.checksumsSha256}`);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const realOutDir = fs.realpathSync(outDir);
  const fileName = `${parsed.owner}__${parsed.slug}@${verifiedVersion}.motioncut`;
  if (/[\\/]/.test(fileName) || fileName.includes('..')) {
    throw new Error(`Unsafe target filename computed: ${fileName}`);
  }
  const targetFile = path.resolve(realOutDir, fileName);
  if (!targetFile.startsWith(realOutDir + path.sep)) {
    throw new Error(`Computed target file escapes output directory: ${targetFile}`);
  }
  fs.writeFileSync(targetFile, archiveBuf);

  // Write pinned lock entry strictly from locally verified archive audit (never untrusted remote metadata)
  const lockPath = path.join(realOutDir, 'motioncut-lock.json');
  const packages = loadSafeLockPackages(lockPath);
  const verifiedPinnedRef = `${parsed.qualifiedId}@${verifiedVersion}`;
  packages[parsed.qualifiedId] = {
    version: verifiedVersion,
    pinnedRef: verifiedPinnedRef,
    file: fileName,
    archiveSha256: actualSha,
    checksumsSha256: verify.checksumsSha256,
    permissions: verify.permissions,
    registry: /^https?:\/\//i.test(registryBase) ? registryBase : 'local',
  };

  const sortedPackages = {};
  for (const k of Object.keys(packages).sort(compareCodeUnits)) {
    sortedPackages[k] = packages[k];
  }
  const lock = { schema: 'motioncut.lock.v1', packages: sortedPackages };
  fs.writeFileSync(lockPath, prettyCanonicalJson(lock));

  console.log(JSON.stringify({
    ok: true,
    installed: verifiedPinnedRef,
    file: targetFile,
    lockFile: lockPath,
    archiveSha256: actualSha,
    checksumsSha256: verify.checksumsSha256,
    permissions: verify.permissions,
  }, null, 2));
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  try {
    const { positional, flags } = parseFlags(rest);
    if (cmd === 'validate') await cmdValidate(positional, flags);
    else if (cmd === 'pack') await cmdPack(positional, flags);
    else if (cmd === 'inspect') await cmdInspect(positional, flags);
    else if (cmd === 'add') await cmdAdd(positional, flags);
    else {
      console.log('MotionCut Community CLI\n\nCommands:\n  validate <dir-or-.motioncut> [--official]\n  pack <dir> --out <file.motioncut> [--official]\n  inspect <@owner/slug[@version]> [--registry <url-or-dir>] [--trust-official]\n  add <@owner/slug[@version]> [--registry <url-or-dir>] [--out <dir>] [--trust-official]');
      process.exit(cmd ? 1 : 0);
    }
  } catch (err) {
    console.error(`[error] ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}

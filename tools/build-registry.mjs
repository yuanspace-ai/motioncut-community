#!/usr/bin/env node
// Builds deterministic .motioncut archives for contributor packs under packs/@<owner>/<slug>/
// and emits the decentralized static JSON Registry (motioncut.registry.v1) for both
// official examples/ and community packs/ with zero npm dependencies.
//
// Usage:
//   node tools/build-registry.mjs          # Build archives & regenerate registry/
//   node tools/build-registry.mjs --check  # Verify zero drift (CI gate)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson, compareCodeUnits, prettyCanonicalJson, sha256Hex } from './lib/canonical-json.mjs';
import { OFFICIAL_PROTECTED_HANDLES } from './lib/security-scan.mjs';
import { collectPackDirectoryFiles, SEMVER_RE, validatePackEntries, validatePackPath } from './lib/validate-pack.mjs';
import { buildDeterministicZip, readStrictZip } from './lib/zip.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REGISTRY_DIR = path.join(REPO_ROOT, 'registry');
const PACKS_DIR = path.join(REPO_ROOT, 'packs');
const EXAMPLES_DIR = path.join(REPO_ROOT, 'examples');
export const OFFICIAL_ALLOWLIST_REL = 'registry/official-allowlist.json';
const PRESERVED_REGISTRY_INPUTS = new Set([OFFICIAL_ALLOWLIST_REL]);

const OFFICIAL_HANDLES_SET = new Set(OFFICIAL_PROTECTED_HANDLES);
const QUALIFIED_ID_RE = /^@([a-z0-9][a-z0-9-]{1,31})\/([a-z0-9][a-z0-9-]{1,63})$/;
const SHA256_RE = /^[a-f0-9]{64}$/;

/**
 * Load & validate maintainer-owned registry/official-allowlist.json (protected by CODEOWNERS).
 * Official handles (@yuantanzhang, @yuanbot, etc.) are ONLY authorized when explicitly listed here.
 */
export function loadOfficialAllowlist(repoRoot = REPO_ROOT) {
  const allowPath = path.join(repoRoot, OFFICIAL_ALLOWLIST_REL);
  if (!fs.existsSync(allowPath)) {
    throw new Error(`Missing maintainer official allowlist: ${OFFICIAL_ALLOWLIST_REL}`);
  }
  const doc = JSON.parse(fs.readFileSync(allowPath, 'utf8'));
  if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.schema !== 'motioncut.official-allowlist.v1') {
    throw new Error(`Invalid schema in ${OFFICIAL_ALLOWLIST_REL}`);
  }
  if (!Array.isArray(doc.officialPacks)) {
    throw new Error(`officialPacks must be an array in ${OFFICIAL_ALLOWLIST_REL}`);
  }
  const set = new Set();
  for (const id of doc.officialPacks) {
    const m = QUALIFIED_ID_RE.exec(String(id || ''));
    if (!m) throw new Error(`Invalid pack ID in ${OFFICIAL_ALLOWLIST_REL}: ${JSON.stringify(id)}`);
    if (!OFFICIAL_HANDLES_SET.has(m[1])) {
      throw new Error(`Non-official handle "@${m[1]}" listed in ${OFFICIAL_ALLOWLIST_REL}`);
    }
    if (set.has(id)) throw new Error(`Duplicate entry "${id}" in ${OFFICIAL_ALLOWLIST_REL}`);
    set.add(id);
  }
  return set;
}

/**
 * Pack an unpacked pack directory into a deterministic .motioncut ZIP buffer with closed-world checksums.json.
 * @param {string} packDir
 * @returns {{ zip: Buffer, archiveSha256: string, checksumsSha256: string, checksums: object }}
 */
export function buildDeterministicPackArchive(packDir) {
  const sourceEntries = collectPackDirectoryFiles(packDir)
    .filter((e) => e.path !== 'checksums.json' && e.path !== 'signature.json');

  const filesMap = {};
  for (const e of sourceEntries) {
    filesMap[e.path] = { bytes: e.data.length, sha256: sha256Hex(e.data) };
  }
  const checksums = { files: filesMap, schema: 'motioncut.checksums.v3' };
  const checksumsBuf = Buffer.from(canonicalJson(checksums), 'utf8');
  const allEntries = [...sourceEntries, { path: 'checksums.json', data: checksumsBuf }];
  const zip = buildDeterministicZip(allEntries);
  return {
    zip,
    archiveSha256: sha256Hex(zip),
    checksumsSha256: sha256Hex(checksumsBuf),
    checksums,
  };
}

export function buildRegistryJsonSchema() {
  const localizedObj = {
    type: 'object',
    additionalProperties: false,
    properties: {
      'zh-CN': { type: 'string', minLength: 1 },
      en: { type: 'string', minLength: 1 },
    },
  };
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'https://motioncut.dev/schemas/registry.v1.schema.json',
    title: 'MotionCut Decentralized Registry Index (motioncut.registry.v1)',
    type: 'object',
    required: [
      'schema', 'registryVersion', 'registryId', 'title', 'specUrl',
      'playgroundUrl', 'catalogDigest', 'itemCount', 'kinds', 'items',
    ],
    additionalProperties: false,
    properties: {
      schema: { const: 'motioncut.registry.v1' },
      registryVersion: { type: 'string', pattern: '^1\\.0\\.' },
      registryId: { type: 'string', minLength: 2, maxLength: 64 },
      title: localizedObj,
      specUrl: { type: 'string', minLength: 1 },
      playgroundUrl: { type: 'string', minLength: 1 },
      catalogDigest: { type: 'string', pattern: '^[a-f0-9]{64}$' },
      itemCount: { type: 'integer', minimum: 0 },
      kinds: {
        type: 'object',
        required: ['card', 'template', 'style'],
        additionalProperties: false,
        properties: {
          card: { type: 'integer', minimum: 0 },
          template: { type: 'integer', minimum: 0 },
          style: { type: 'integer', minimum: 0 },
        },
      },
      items: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: [
            'qualifiedId', 'pinnedRef', 'owner', 'slug', 'version', 'kind', 'verifiedOfficial',
            'title', 'summary', 'license', 'genres', 'durationSec', 'responsive', 'paramCount',
            'lineage', 'permissions', 'integrity', 'itemUrl', 'downloadUrl', 'sourceDir', 'playgroundUrl',
          ],
          properties: {
            qualifiedId: { type: 'string', pattern: '^@[a-z0-9][a-z0-9-]{1,31}/[a-z0-9][a-z0-9-]{1,63}$' },
            pinnedRef: { type: 'string', pattern: '^@[a-z0-9][a-z0-9-]{1,31}/[a-z0-9][a-z0-9-]{1,63}@[0-9]+\\.[0-9]+\\.[0-9]+' },
            owner: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,31}$' },
            slug: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,63}$' },
            version: { type: 'string', pattern: '^(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)' },
            kind: { enum: ['card', 'template', 'style'] },
            verifiedOfficial: { type: 'boolean' },
            title: localizedObj,
            summary: localizedObj,
            license: { type: 'string', minLength: 1 },
            genres: { type: 'array', items: { type: 'string' } },
            durationSec: { type: ['number', 'null'] },
            responsive: {
              type: 'object',
              required: ['mode', 'aspects'],
              properties: {
                mode: { enum: ['adaptive', 'fixed'] },
                aspects: { type: 'array', minItems: 1, items: { enum: ['16:9', '9:16', '3:4', '4:3', '1:1', '21:9'] } },
                safeAreaAware: { type: 'boolean' },
                surface: { enum: ['canvas', 'overlay'] },
                themes: { type: 'array', items: { type: 'string' } },
              },
            },
            paramCount: { type: 'integer', minimum: 0 },
            lineage: {
              type: 'object',
              required: ['derivedFrom'],
              additionalProperties: false,
              properties: {
                derivedFrom: { type: ['string', 'null'] },
              },
            },
            integrity: {
              type: 'object',
              additionalProperties: false,
              required: ['archiveSha256', 'archiveBytes', 'checksumsSha256'],
              properties: {
                archiveSha256: { type: 'string', pattern: '^[a-f0-9]{64}$' },
                archiveBytes: { type: 'integer', minimum: 1 },
                checksumsSha256: { type: 'string', pattern: '^[a-f0-9]{64}$' },
              },
            },
            permissions: {
              type: 'object',
              additionalProperties: false,
              required: ['network', 'filesystem', 'sandbox', 'deterministicClock', 'hasSkill', 'declaredCapabilities'],
              properties: {
                network: { const: 'none' },
                filesystem: { const: 'none' },
                sandbox: { const: 'isolated-iframe' },
                deterministicClock: { type: 'boolean' },
                hasSkill: { type: 'boolean' },
                declaredCapabilities: { type: 'array', items: { type: 'string' } },
              },
            },
            itemUrl: { type: 'string', pattern: '^registry/items/@[a-z0-9-]+/[a-z0-9-]+\\.json$' },
            downloadUrl: { type: 'string', pattern: '^(?:examples/dist|registry/dist/@[a-z0-9-]+)/[a-z0-9@._+-]+\\.motioncut$' },
            sourceDir: { type: 'string', pattern: '^(?:examples/[a-z0-9-]+|packs/@[a-z0-9-]+/[a-z0-9-]+)$' },
            playgroundUrl: { type: 'string', pattern: '^v3/index\\.html\\?pack=' },
          },
        },
      },
    },
  };
}

/**
 * Runtime structural validator enforcing every rule of registry/schema/registry.v1.schema.json
 * (including additionalProperties: false on root, kinds, items, integrity, permissions, lineage).
 */
export function validateRegistryIndexSchema(doc) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return ['registry index must be a JSON object'];
  }
  const allowedRoot = new Set([
    'schema', 'registryVersion', 'registryId', 'title', 'specUrl',
    'playgroundUrl', 'catalogDigest', 'itemCount', 'kinds', 'items',
  ]);
  for (const k of Object.keys(doc)) {
    if (!allowedRoot.has(k)) errors.push(`Unexpected root key in registry/index.json: ${k}`);
  }
  for (const k of allowedRoot) {
    if (!Object.prototype.hasOwnProperty.call(doc, k)) errors.push(`Missing required root key in registry/index.json: ${k}`);
  }
  if (doc.schema !== 'motioncut.registry.v1') errors.push(`Invalid registry schema: ${doc.schema}`);
  if (typeof doc.registryVersion !== 'string' || !/^1\.0\./.test(doc.registryVersion)) errors.push(`Invalid registryVersion: ${doc.registryVersion}`);
  if (typeof doc.registryId !== 'string' || doc.registryId.length < 2 || doc.registryId.length > 64) errors.push('Invalid registryId');
  if (typeof doc.catalogDigest !== 'string' || !SHA256_RE.test(doc.catalogDigest)) errors.push('Invalid catalogDigest');
  if (!Number.isInteger(doc.itemCount) || !Array.isArray(doc.items) || doc.itemCount !== doc.items.length) {
    errors.push('itemCount must equal items.length');
  }
  const allowedKinds = new Set(['card', 'template', 'style']);
  if (!doc.kinds || typeof doc.kinds !== 'object' || Array.isArray(doc.kinds)) {
    errors.push('kinds must be an object');
  } else {
    for (const k of Object.keys(doc.kinds)) {
      if (!allowedKinds.has(k)) errors.push(`Unexpected kinds key: ${k}`);
    }
    for (const k of allowedKinds) {
      if (!Number.isInteger(doc.kinds[k]) || doc.kinds[k] < 0) errors.push(`Invalid kinds.${k}`);
    }
  }

  const allowedItemKeys = new Set([
    'qualifiedId', 'pinnedRef', 'owner', 'slug', 'version', 'kind', 'verifiedOfficial',
    'title', 'summary', 'license', 'genres', 'durationSec', 'responsive', 'paramCount',
    'lineage', 'permissions', 'integrity', 'itemUrl', 'downloadUrl', 'sourceDir', 'playgroundUrl',
  ]);
  const allowedIntegrityKeys = new Set(['archiveSha256', 'archiveBytes', 'checksumsSha256']);
  const allowedPermKeys = new Set(['network', 'filesystem', 'sandbox', 'deterministicClock', 'hasSkill', 'declaredCapabilities']);

  for (const [idx, row] of (doc.items || []).entries()) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      errors.push(`items[${idx}] must be an object`);
      continue;
    }
    for (const k of Object.keys(row)) {
      if (!allowedItemKeys.has(k)) errors.push(`Unexpected key in items[${idx}]: ${k}`);
    }
    for (const k of allowedItemKeys) {
      if (!Object.prototype.hasOwnProperty.call(row, k)) errors.push(`Missing key in items[${idx}]: ${k}`);
    }
    if (!QUALIFIED_ID_RE.test(String(row.qualifiedId || ''))) errors.push(`items[${idx}].qualifiedId invalid`);
    if (!SEMVER_RE.test(String(row.version || ''))) errors.push(`items[${idx}].version invalid SemVer`);
    if (row.pinnedRef !== `${row.qualifiedId}@${row.version}`) errors.push(`items[${idx}].pinnedRef mismatch`);
    if (!allowedKinds.has(row.kind)) errors.push(`items[${idx}].kind invalid`);
    if (typeof row.verifiedOfficial !== 'boolean') errors.push(`items[${idx}].verifiedOfficial must be boolean`);
    for (const locKey of ['title', 'summary']) {
      const obj = row[locKey];
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        errors.push(`items[${idx}].${locKey} must be an object`);
      } else {
        for (const lk of Object.keys(obj)) {
          if (lk !== 'zh-CN' && lk !== 'en') errors.push(`Unexpected key in items[${idx}].${locKey}: ${lk}`);
          else if (typeof obj[lk] !== 'string' || !obj[lk].length) errors.push(`Invalid items[${idx}].${locKey}.${lk}`);
        }
      }
    }
    if (!row.lineage || typeof row.lineage !== 'object' || Array.isArray(row.lineage)) {
      errors.push(`items[${idx}].lineage invalid`);
    } else {
      const lKeys = Object.keys(row.lineage);
      if (lKeys.length !== 1 || lKeys[0] !== 'derivedFrom' || (row.lineage.derivedFrom !== null && typeof row.lineage.derivedFrom !== 'string')) {
        errors.push(`items[${idx}].lineage must contain only derivedFrom: string | null`);
      }
    }
    if (!/^registry\/items\/@[a-z0-9-]+\/[a-z0-9-]+\.json$/.test(String(row.itemUrl || ''))) errors.push(`items[${idx}].itemUrl invalid`);
    if (!/^(?:examples\/dist|registry\/dist\/@[a-z0-9-]+)\/[a-z0-9@._+-]+\.motioncut$/.test(String(row.downloadUrl || ''))) errors.push(`items[${idx}].downloadUrl invalid`);
    if (!/^(?:examples\/[a-z0-9-]+|packs\/@[a-z0-9-]+\/[a-z0-9-]+)$/.test(String(row.sourceDir || ''))) errors.push(`items[${idx}].sourceDir invalid`);
    if (!/^v3\/index\.html\?pack=/.test(String(row.playgroundUrl || ''))) errors.push(`items[${idx}].playgroundUrl invalid`);
    if (!row.integrity || typeof row.integrity !== 'object') {
      errors.push(`items[${idx}].integrity invalid`);
    } else {
      for (const k of Object.keys(row.integrity)) {
        if (!allowedIntegrityKeys.has(k)) errors.push(`Unexpected key in items[${idx}].integrity: ${k}`);
      }
      if (!SHA256_RE.test(String(row.integrity.archiveSha256 || ''))) errors.push(`items[${idx}].integrity.archiveSha256 invalid`);
      if (!SHA256_RE.test(String(row.integrity.checksumsSha256 || ''))) errors.push(`items[${idx}].integrity.checksumsSha256 invalid`);
      if (!Number.isInteger(row.integrity.archiveBytes) || row.integrity.archiveBytes < 1) errors.push(`items[${idx}].integrity.archiveBytes invalid`);
    }
    if (!row.permissions || typeof row.permissions !== 'object') {
      errors.push(`items[${idx}].permissions invalid`);
    } else {
      for (const k of Object.keys(row.permissions)) {
        if (!allowedPermKeys.has(k)) errors.push(`Unexpected key in items[${idx}].permissions: ${k}`);
      }
      if (row.permissions.network !== 'none' || row.permissions.filesystem !== 'none' || row.permissions.sandbox !== 'isolated-iframe') {
        errors.push(`items[${idx}].permissions violates closed-world offline sandbox`);
      }
    }
  }
  return errors;
}

function buildItemDescriptor({ qualifiedId, owner, slug, validation, archiveSha256, archiveBytes, checksumsSha256, downloadUrl, sourceDir, verifiedOfficial, sourceEntries }) {
  const m = validation.manifest;
  const descriptor = {
    schema: 'motioncut.registry-item.v1',
    qualifiedId,
    pinnedRef: `${qualifiedId}@${m.version}`,
    owner,
    slug,
    version: m.version,
    kind: m.kind,
    verifiedOfficial,
    title: m.title,
    summary: m.summary,
    license: m.license,
    genres: Array.isArray(m.genres) ? m.genres : [],
    durationSec: typeof m.durationSec === 'number' ? m.durationSec : null,
    entry: m.entry ?? null,
    tokensPath: m.tokens ?? null,
    capabilities: m.capabilities ?? {},
    responsive: m.responsive,
    placement: m.placement ?? null,
    params: Array.isArray(m.params) ? m.params : [],
    anchors: Array.isArray(m.anchors) ? m.anchors : [],
    tracks: m.tracks ?? null,
    minEngineVersion: m.minEngineVersion ?? null,
    requires: Array.isArray(m.requires) ? m.requires : [],
    ...(m.aiDna ? { aiDna: m.aiDna } : {}),
    ...(validation.tokensDoc ? { styleTokens: validation.tokensDoc } : {}),
    lineage: m.lineage ?? { derivedFrom: null },
    permissions: validation.permissions,
    integrity: {
      archiveSha256,
      archiveBytes,
      checksumsSha256,
    },
    downloadUrl,
    sourceDir,
    playgroundUrl: `v3/index.html?pack=${encodeURIComponent(qualifiedId)}`,
    files: sourceEntries.map((e) => ({
      path: e.path,
      bytes: e.data.length,
      sha256: sha256Hex(e.data),
    })),
  };

  const summaryRow = {
    qualifiedId,
    pinnedRef: `${qualifiedId}@${m.version}`,
    owner,
    slug,
    version: m.version,
    kind: m.kind,
    verifiedOfficial,
    title: m.title,
    summary: m.summary,
    license: m.license,
    genres: descriptor.genres,
    durationSec: descriptor.durationSec,
    responsive: m.responsive,
    paramCount: descriptor.params.length,
    lineage: descriptor.lineage,
    permissions: validation.permissions,
    integrity: descriptor.integrity,
    itemUrl: `registry/items/@${owner}/${slug}.json`,
    downloadUrl,
    sourceDir,
    playgroundUrl: descriptor.playgroundUrl,
  };

  return { descriptor, summaryRow };
}

function verifyExampleSourceMatchesArchive(slug, sourceEntries, distPath) {
  const errors = [];
  const parsed = readStrictZip(fs.readFileSync(distPath), { requireManifestFirst: true });
  const zipMap = new Map(parsed.entries.map((e) => [e.path, e.data]));
  const srcMap = new Map(sourceEntries.map((e) => [e.path, e.data]));

  for (const [rel, srcBuf] of srcMap.entries()) {
    const zipBuf = zipMap.get(rel);
    if (!zipBuf) {
      errors.push(`examples/${slug}: source file "${rel}" missing from examples/dist/${slug}.motioncut`);
    } else if (!zipBuf.equals(srcBuf)) {
      errors.push(`examples/${slug}: source-vs-dist byte drift in "${rel}"`);
    }
  }
  for (const rel of zipMap.keys()) {
    if (rel === 'checksums.json' || rel === 'signature.json' || rel.startsWith('previews/') || rel.startsWith('assets/')) {
      continue;
    }
    if (!srcMap.has(rel)) {
      errors.push(`examples/dist/${slug}.motioncut: unmirrored code/manifest entry "${rel}" missing from examples/${slug}/`);
    }
  }
  return errors;
}

export function computeDesiredRegistryOutputs(repoRoot = REPO_ROOT) {
  const packsDir = path.join(repoRoot, 'packs');
  const examplesDir = path.join(repoRoot, 'examples');
  const outputs = new Map(); // repo-relative path -> Buffer
  const summaryRows = [];
  const seenQualified = new Set();
  const allErrors = [];
  const allWarnings = [];

  let officialAllowlist;
  try {
    officialAllowlist = loadOfficialAllowlist(repoRoot);
  } catch (err) {
    return { outputs, indexDoc: null, errors: [err.message], warnings: [] };
  }

  // 1. Official starter reference packs under examples/<slug>/ + examples/dist/<slug>.motioncut
  if (fs.existsSync(examplesDir)) {
    const dirs = fs.readdirSync(examplesDir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && d.name !== 'dist')
      .map((d) => d.name)
      .sort(compareCodeUnits);

    for (const slug of dirs) {
      const dirPath = path.join(examplesDir, slug);
      const distPath = path.join(examplesDir, 'dist', `${slug}.motioncut`);
      if (!fs.existsSync(distPath)) {
        allErrors.push(`Missing reference archive ${path.relative(repoRoot, distPath)}`);
        continue;
      }
      // Read creator handle first so we authorize ONLY explicitly allowlisted official packs
      let tentativeOwner = null;
      try {
        tentativeOwner = JSON.parse(fs.readFileSync(path.join(dirPath, 'motioncut.json'), 'utf8'))?.creator?.handle ?? null;
      } catch { /* caught by validatePackPath */ }
      const tentativeQualified = tentativeOwner ? `@${tentativeOwner}/${slug}` : '';
      const isAuthorizedOfficial = Boolean(
        tentativeOwner && OFFICIAL_HANDLES_SET.has(tentativeOwner) && officialAllowlist.has(tentativeQualified),
      );

      const dirVal = validatePackPath(dirPath, {
        expectedSlug: slug,
        allowLegacyPlaceholderPreviews: true,
        authorizedOfficial: isAuthorizedOfficial,
      });
      const zipVal = validatePackPath(distPath, {
        expectedSlug: slug,
        allowLegacyPlaceholderPreviews: true,
        authorizedOfficial: isAuthorizedOfficial,
      });
      if (!dirVal.ok) allErrors.push(...dirVal.errors.map((e) => `examples/${slug}: ${e}`));
      if (!zipVal.ok) allErrors.push(...zipVal.errors.map((e) => `examples/dist/${slug}.motioncut: ${e}`));
      allWarnings.push(...dirVal.warnings.map((w) => `examples/${slug}: ${w}`));
      if (!dirVal.ok || !zipVal.ok || !zipVal.manifest) continue;

      const sourceEntries = collectPackDirectoryFiles(dirPath);
      const parityErrors = verifyExampleSourceMatchesArchive(slug, sourceEntries, distPath);
      if (parityErrors.length) {
        allErrors.push(...parityErrors);
        continue;
      }

      const owner = zipVal.manifest.creator.handle;
      const qualifiedId = `@${owner}/${slug}`;
      if (seenQualified.has(qualifiedId)) {
        allErrors.push(`Duplicate qualified pack ID: ${qualifiedId}`);
        continue;
      }
      seenQualified.add(qualifiedId);

      const { descriptor, summaryRow } = buildItemDescriptor({
        qualifiedId,
        owner,
        slug,
        validation: zipVal,
        archiveSha256: zipVal.archiveSha256,
        archiveBytes: zipVal.archiveBytes,
        checksumsSha256: zipVal.checksumsSha256,
        downloadUrl: `examples/dist/${slug}.motioncut`,
        sourceDir: `examples/${slug}`,
        verifiedOfficial: isAuthorizedOfficial,
        sourceEntries,
      });
      outputs.set(`registry/items/@${owner}/${slug}.json`, Buffer.from(prettyCanonicalJson(descriptor), 'utf8'));
      summaryRows.push(summaryRow);
    }
  }

  // 2. Open Community Contributor Packs under packs/@<owner>/<slug>/
  if (fs.existsSync(packsDir)) {
    const ownerDirs = fs.readdirSync(packsDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort(compareCodeUnits);

    for (const ownerFolder of ownerDirs) {
      if (!ownerFolder.startsWith('@')) {
        allErrors.push(`Contributor folder under packs/ MUST start with "@" (found packs/${ownerFolder})`);
        continue;
      }
      const owner = ownerFolder.slice(1);
      const ownerPath = path.join(packsDir, ownerFolder);
      const slugDirs = fs.readdirSync(ownerPath, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort(compareCodeUnits);

      for (const slug of slugDirs) {
        const packDir = path.join(ownerPath, slug);
        const qualifiedId = `@${owner}/${slug}`;
        const isAuthorizedOfficial = OFFICIAL_HANDLES_SET.has(owner) && officialAllowlist.has(qualifiedId);

        const dirVal = validatePackPath(packDir, {
          expectedOwner: owner,
          expectedSlug: slug,
          allowLegacyPlaceholderPreviews: false,
          authorizedOfficial: isAuthorizedOfficial,
        });
        if (!dirVal.ok) {
          allErrors.push(...dirVal.errors.map((e) => `packs/@${owner}/${slug}: ${e}`));
          continue;
        }
        allWarnings.push(...dirVal.warnings.map((w) => `packs/@${owner}/${slug}: ${w}`));

        if (seenQualified.has(qualifiedId)) {
          allErrors.push(`Duplicate qualified pack ID across examples/ and packs/: ${qualifiedId}`);
          continue;
        }
        seenQualified.add(qualifiedId);

        const built = buildDeterministicPackArchive(packDir);
        const version = dirVal.manifest.version;
        const distRel = `registry/dist/@${owner}/${slug}@${version}.motioncut`;

        // Round-trip verify the built archive strictly!
        const roundTrip = validateArchiveBuffer(built.zip, {
          expectedOwner: owner,
          expectedSlug: slug,
          authorizedOfficial: isAuthorizedOfficial,
        });
        if (!roundTrip.ok) {
          allErrors.push(...roundTrip.errors.map((e) => `${distRel}: ${e}`));
          continue;
        }

        const sourceEntries = collectPackDirectoryFiles(packDir);
        const { descriptor, summaryRow } = buildItemDescriptor({
          qualifiedId,
          owner,
          slug,
          validation: dirVal,
          archiveSha256: built.archiveSha256,
          archiveBytes: built.zip.length,
          checksumsSha256: built.checksumsSha256,
          downloadUrl: distRel,
          sourceDir: `packs/@${owner}/${slug}`,
          verifiedOfficial: isAuthorizedOfficial,
          sourceEntries,
        });

        outputs.set(distRel, built.zip);
        outputs.set(`registry/items/@${owner}/${slug}.json`, Buffer.from(prettyCanonicalJson(descriptor), 'utf8'));
        summaryRows.push(summaryRow);
      }
    }
  }

  summaryRows.sort((a, b) => compareCodeUnits(a.qualifiedId, b.qualifiedId));
  const kinds = { card: 0, template: 0, style: 0 };
  for (const row of summaryRows) {
    if (Object.prototype.hasOwnProperty.call(kinds, row.kind)) kinds[row.kind] += 1;
  }

  const catalogDigest = sha256Hex(canonicalJson(summaryRows.map((r) => ({
    id: r.pinnedRef,
    sha256: r.integrity.archiveSha256,
  }))));

  const indexDoc = {
    schema: 'motioncut.registry.v1',
    registryVersion: '1.0.0',
    registryId: 'motioncut-official-open',
    title: {
      'zh-CN': 'MotionCut 开放动效资产注册表',
      en: 'MotionCut Open Motion Asset Registry',
    },
    specUrl: 'spec/motioncut-registry.md',
    playgroundUrl: 'v3/index.html',
    catalogDigest,
    itemCount: summaryRows.length,
    kinds,
    items: summaryRows,
  };

  const schemaErrors = validateRegistryIndexSchema(indexDoc);
  if (schemaErrors.length) allErrors.push(...schemaErrors);

  outputs.set('registry/index.json', Buffer.from(prettyCanonicalJson(indexDoc), 'utf8'));
  outputs.set('registry/schema/registry.v1.schema.json', Buffer.from(prettyCanonicalJson(buildRegistryJsonSchema()), 'utf8'));

  return { outputs, indexDoc, errors: allErrors, warnings: allWarnings };
}

function validateArchiveBuffer(zipBuf, opts) {
  const parsed = readStrictZip(zipBuf, { requireManifestFirst: true });
  return validatePackEntries(parsed.entries, {
    ...opts,
    sourceKind: 'archive',
    allowLegacyPlaceholderPreviews: false,
  });
}

export function listExistingRegistryFiles(dir = REGISTRY_DIR, relPrefix = 'registry') {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    const rel = `${relPrefix}/${ent.name}`;
    if (ent.isSymbolicLink()) out.push(rel);
    else if (ent.isDirectory()) out.push(...listExistingRegistryFiles(full, rel));
    else if (ent.isFile()) out.push(rel);
  }
  return out.sort(compareCodeUnits);
}

export function findRegistryDrift(outputs, repoRoot = REPO_ROOT) {
  const existing = listExistingRegistryFiles(path.join(repoRoot, 'registry'));
  const drift = [];
  for (const f of existing) {
    if (!outputs.has(f) && !PRESERVED_REGISTRY_INPUTS.has(f)) {
      drift.push(`Stale file in registry/: ${f}`);
    }
  }
  for (const [rel, buf] of outputs.entries()) {
    const abs = path.join(repoRoot, rel);
    if (!fs.existsSync(abs)) {
      drift.push(`Missing generated registry file: ${rel}`);
    } else if (fs.lstatSync(abs).isSymbolicLink()) {
      drift.push(`Symlink forbidden in registry/: ${rel}`);
    } else if (!fs.readFileSync(abs).equals(buf)) {
      drift.push(`Registry drift detected in ${rel} (run: node tools/build-registry.mjs)`);
    }
  }
  return drift;
}

function main() {
  const checkOnly = process.argv.includes('--check');
  const { outputs, indexDoc, errors, warnings } = computeDesiredRegistryOutputs();

  if (warnings.length) {
    for (const w of warnings) console.warn(`[warn] ${w}`);
  }
  if (errors.length) {
    for (const e of errors) console.error(`[error] ${e}`);
    process.exit(1);
  }

  if (checkOnly) {
    const drift = findRegistryDrift(outputs);
    if (drift.length) {
      for (const d of drift) console.error(`[drift] ${d}`);
      process.exit(1);
    }
    console.log(JSON.stringify({
      ok: true,
      mode: 'check',
      itemCount: indexDoc.itemCount,
      kinds: indexDoc.kinds,
      catalogDigest: indexDoc.catalogDigest,
      filesVerified: outputs.size,
    }));
    return;
  }

  // Clean stale generated files under registry/ (preserving maintainer inputs) then write deterministic outputs
  const existing = listExistingRegistryFiles(REGISTRY_DIR);
  for (const rel of existing) {
    if (!outputs.has(rel) && !PRESERVED_REGISTRY_INPUTS.has(rel)) {
      fs.rmSync(path.join(REPO_ROOT, rel), { force: true });
    }
  }
  for (const [rel, buf] of outputs.entries()) {
    const abs = path.join(REPO_ROOT, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, buf);
  }
  console.log(JSON.stringify({
    ok: true,
    mode: 'build',
    itemCount: indexDoc.itemCount,
    kinds: indexDoc.kinds,
    catalogDigest: indexDoc.catalogDigest,
    filesWritten: outputs.size,
  }));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}

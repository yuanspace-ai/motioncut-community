#!/usr/bin/env node
// Unified repository-wide verification gate for motioncut-community:
// 1. Legacy v2 + index.html byte-freeze against SHA256SUMS
// 2. Full strict ZIP + schema + 24-token CSS + offline sandbox + deterministic clock + Anti-ClawHavoc scan
// 3. Official namespace allowlist & examples/ source-vs-dist byte parity
// 4. Zero drift & zero stale files in registry/, plus JSON Schema structural check on registry/index.json
// 5. Zero forbidden brand/domain leaks, NUL bytes & bidi spoofing across all non-frozen files (incl. .github/ & tests)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  computeDesiredRegistryOutputs,
  findRegistryDrift,
  validateRegistryIndexSchema,
} from './build-registry.mjs';
import { compareCodeUnits, sha256Hex } from './lib/canonical-json.mjs';
import { scanFileContent } from './lib/security-scan.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function walkFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkFiles(full));
    else if (ent.isFile()) out.push(full);
  }
  return out.sort(compareCodeUnits);
}

function verifyFrozenSha256Sums() {
  const lines = fs.readFileSync(path.join(REPO_ROOT, 'SHA256SUMS'), 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  for (const line of lines) {
    const m = /^([a-f0-9]{64})\s+(.+)$/.exec(line);
    if (!m) throw new Error(`Malformed SHA256SUMS line: ${line}`);
    const [, expected, rel] = m;
    const abs = path.join(REPO_ROOT, rel);
    if (!fs.existsSync(abs)) throw new Error(`Frozen file missing: ${rel}`);
    const actual = sha256Hex(fs.readFileSync(abs));
    if (actual !== expected) {
      throw new Error(`Frozen file modified: ${rel} (expected ${expected}, got ${actual})`);
    }
  }
  return lines.length;
}

const DOC_ONLY_RULES = new Set(['nul-byte', 'unicode-spoof', 'brand-leak']);
const TEST_ONLY_RULES = new Set(['brand-leak']);

function verifyRepoWideHygiene() {
  const scanRoots = ['spec', 'examples', 'packs', 'registry', 'v3', 'tools', '.github', 'CONTRIBUTING.md'];
  const errors = [];
  let scanned = 0;

  for (const root of scanRoots) {
    const absRoot = path.join(REPO_ROOT, root);
    if (!fs.existsSync(absRoot)) continue;
    const files = fs.statSync(absRoot).isDirectory() ? walkFiles(absRoot) : [absRoot];
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs).replace(/\\/g, '/');
      if (rel.endsWith('.motioncut')) continue;
      const data = fs.readFileSync(abs);

      // Unit tests intentionally include synthetic NUL/bidi/injection test vectors,
      // but MUST STILL enforce zero brand/legacy-domain leaks!
      if (rel.startsWith('tools/tests/')) {
        const res = scanFileContent('doc/test.txt', data, { checkDeterministicClock: false, skipCodeRules: true });
        for (const f of res.findings) {
          if (TEST_ONLY_RULES.has(f.rule)) errors.push(`${rel}: ${f.message}`);
        }
        scanned += 1;
        continue;
      }

      const isDocOrTool = rel.startsWith('spec/')
        || rel.startsWith('v3/')
        || rel.startsWith('tools/')
        || rel.startsWith('.github/')
        || rel.startsWith('registry/')
        || rel === 'CONTRIBUTING.md';

      // Scan YAML / CODEOWNERS / docs as text via a .txt pseudo-extension
      const pseudoRel = isDocOrTool
        ? 'doc/file.txt'
        : rel.replace(/^(?:examples\/[^/]+|packs\/@[^/]+\/[^/]+)\//, '');

      const res = scanFileContent(pseudoRel, data, {
        checkDeterministicClock: !isDocOrTool,
        skipCodeRules: isDocOrTool,
      });
      for (const f of res.findings) {
        if (isDocOrTool && !DOC_ONLY_RULES.has(f.rule)) continue;
        errors.push(`${rel}: ${f.message}`);
      }
      scanned += 1;
    }
  }
  return { scanned, errors };
}

function main() {
  const frozenCount = verifyFrozenSha256Sums();
  const { outputs, indexDoc, errors, warnings } = computeDesiredRegistryOutputs();

  if (errors.length) {
    for (const e of errors) console.error(`[pack-error] ${e}`);
    process.exit(1);
  }
  for (const w of warnings) console.warn(`[warn] ${w}`);

  if (indexDoc.itemCount < 7) {
    throw new Error(`Expected >= 7 registry packs, got ${indexDoc.itemCount}`);
  }
  for (const k of ['card', 'template', 'style']) {
    if (!(indexDoc.kinds[k] >= 1)) throw new Error(`Missing registry pack for kind=${k}`);
  }

  // Verify zero drift AND zero stale files on disk in registry/
  const drift = findRegistryDrift(outputs);
  if (drift.length) {
    throw new Error(`Registry drift/stale files detected:\n  - ${drift.join('\n  - ')}\nRun: node tools/build-registry.mjs`);
  }

  // Validate on-disk registry/index.json strictly against registry.v1.schema.json contract
  const onDiskIndex = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'registry/index.json'), 'utf8'));
  const schemaErrors = validateRegistryIndexSchema(onDiskIndex);
  if (schemaErrors.length) {
    throw new Error(`registry/index.json schema validation failed:\n  - ${schemaErrors.join('\n  - ')}`);
  }

  const hygiene = verifyRepoWideHygiene();
  if (hygiene.errors.length) {
    for (const e of hygiene.errors) console.error(`[hygiene-error] ${e}`);
    process.exit(1);
  }

  console.log(JSON.stringify({
    ok: true,
    frozenFilesVerified: frozenCount,
    registryItems: indexDoc.itemCount,
    kinds: indexDoc.kinds,
    catalogDigest: indexDoc.catalogDigest,
    textFilesScanned: hygiene.scanned,
  }, null, 2));
}

main();

// Deterministic canonical JSON serialization (RFC 8785 UTF-16 code-unit key ordering) and SHA-256 utilities.

import crypto from 'node:crypto';

export function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sortValue(value) {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort(compareCodeUnits)) {
      if (value[key] !== undefined) out[key] = sortValue(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalJson(value) {
  return JSON.stringify(sortValue(value));
}

export function prettyCanonicalJson(value) {
  return JSON.stringify(sortValue(value), null, 2) + '\n';
}

// Zero-dependency deterministic ZIP reader & writer for .motioncut v3.0 archives.
// Enforces closed-world archive safety: deterministic timestamps, strict UTF-8,
// no duplicates or case/NFC/file-vs-directory collisions, no symlinks (any hostOs
// or DOS reparse/dir attributes), no extra/comment/deflate-trailer smuggling,
// no path traversal, no Windows reserved device names, and no polyglot bytes.

import zlib from 'node:zlib';

const DOS_TIME_1980 = 0x0000;
const DOS_DATE_1980 = 0x0021; // 1980-01-01
const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true });
const MAX_UINT16 = 0xffff;
const MAX_UINT32 = 0xffffffff;

const WINDOWS_RESERVED = new Set([
  'con', 'prn', 'aux', 'nul',
  'com0', 'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9',
  'lpt0', 'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9',
]);

// Control chars (C0, DEL, C1) + bidi override & zero-width spoofing codepoints
const UNSAFE_PATH_CHARS_RE = /[\x00-\x1f\x7f-\x9f\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069]/;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Validate a relative archive path for cross-platform safety (POSIX + Windows + macOS).
 * @param {string} rawPath
 * @returns {string} normalized NFC forward-slash path
 */
export function assertSafeEntryPath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.length) {
    throw new Error('Archive entry path must be a non-empty string');
  }
  if (rawPath.length > 512) {
    throw new Error(`Archive entry path exceeds 512 chars: ${rawPath.slice(0, 64)}...`);
  }
  if (UNSAFE_PATH_CHARS_RE.test(rawPath) || rawPath.includes('\\') || rawPath.startsWith('/') || rawPath.endsWith('/')) {
    throw new Error(`Unsafe archive entry path: ${JSON.stringify(rawPath)}`);
  }
  if (rawPath !== rawPath.normalize('NFC')) {
    throw new Error(`Non-NFC Unicode archive entry path forbidden (macOS collision risk): ${JSON.stringify(rawPath)}`);
  }
  if (/^[a-zA-Z]:/.test(rawPath)) {
    throw new Error(`Drive-qualified archive entry path forbidden: ${rawPath}`);
  }
  const segments = rawPath.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`Path traversal or empty segment in archive entry: ${rawPath}`);
    }
    if (/[<>:"|?*]/.test(seg) || seg.endsWith('.') || seg.endsWith(' ')) {
      throw new Error(`Invalid cross-platform filename segment in archive entry: ${rawPath}`);
    }
    const stemRaw = seg.split('.')[0].trim().toLowerCase();
    const stemNfkc = seg.normalize('NFKC').split('.')[0].trim().toLowerCase();
    if (WINDOWS_RESERVED.has(stemRaw) || WINDOWS_RESERVED.has(stemNfkc)) {
      throw new Error(`Windows reserved device name forbidden in archive entry: ${rawPath}`);
    }
  }
  return rawPath;
}

/**
 * Assert no case-insensitive/NFC duplicates and no file-vs-directory prefix collisions.
 * @param {string[]} safePaths
 */
export function assertNoPathCollisions(safePaths) {
  const seenFiles = new Set();
  const seenDirs = new Set();
  for (const safePath of safePaths) {
    const folded = safePath.normalize('NFC').toLowerCase();
    if (seenFiles.has(folded)) {
      throw new Error(`Duplicate or case-colliding archive entry: ${safePath}`);
    }
    if (seenDirs.has(folded)) {
      throw new Error(`File-vs-directory path collision in archive: ${safePath}`);
    }
    const parts = folded.split('/');
    let prefix = '';
    for (let i = 0; i < parts.length - 1; i++) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
      if (seenFiles.has(prefix)) {
        throw new Error(`File-vs-directory path collision in archive: ${safePath} conflicts with file ${prefix}`);
      }
      seenDirs.add(prefix);
    }
    seenFiles.add(folded);
  }
}

/**
 * Build a deterministic ZIP buffer from an array of { path, data } entries.
 * Preserves caller order (motioncut.json MUST be first, remaining sorted by code-unit).
 * @param {{ path: string, data: Uint8Array | Buffer | string }[]} rawEntries
 * @returns {Buffer}
 */
export function buildDeterministicZip(rawEntries) {
  if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
    throw new Error('Cannot build empty ZIP archive');
  }
  if (rawEntries.length >= MAX_UINT16) {
    throw new Error(`ZIP entry count reaches/exceeds non-ZIP64 uint16 sentinel (${rawEntries.length})`);
  }

  const entries = rawEntries.map((entry) => {
    const safePath = assertSafeEntryPath(entry.path);
    const data = typeof entry.data === 'string'
      ? Buffer.from(entry.data, 'utf8')
      : Buffer.from(entry.data);
    if (data.length >= MAX_UINT32) {
      throw new Error(`Entry ${safePath} reaches/exceeds 32-bit non-ZIP64 sentinel`);
    }
    return { path: safePath, data };
  });
  assertNoPathCollisions(entries.map((e) => e.path));

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.path, 'utf8');
    if (nameBuf.length >= MAX_UINT16) {
      throw new Error(`Filename byte length reaches/exceeds uint16 sentinel: ${entry.path}`);
    }
    if (offset >= MAX_UINT32) {
      throw new Error('ZIP local header offset reaches/exceeds 32-bit non-ZIP64 sentinel');
    }
    const crc = crc32(entry.data);
    const deflated = zlib.deflateRawSync(entry.data, { level: 9 });
    const useDeflate = deflated.length < entry.data.length;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? deflated : entry.data;
    if (payload.length >= MAX_UINT32) {
      throw new Error(`Compressed entry reaches/exceeds 32-bit non-ZIP64 sentinel: ${entry.path}`);
    }

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(DOS_TIME_1980, 10);
    localHeader.writeUInt16LE(DOS_DATE_1980, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(payload.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra len

    localParts.push(localHeader, nameBuf, payload);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // Unix + 2.0
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(DOS_TIME_1980, 12);
    centralHeader.writeUInt16LE(DOS_DATE_1980, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(payload.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra len
    centralHeader.writeUInt16LE(0, 32); // comment len
    centralHeader.writeUInt16LE(0, 34); // disk start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file 0644
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  if (offset >= MAX_UINT32 || centralBuf.length >= MAX_UINT32) {
    throw new Error('ZIP central directory reaches/exceeds 32-bit non-ZIP64 sentinel');
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function decodeStrictUtf8(buf, label) {
  try {
    return STRICT_UTF8.decode(buf);
  } catch {
    throw new Error(`Invalid UTF-8 byte sequence in ${label}`);
  }
}

/**
 * Strictly parse & validate a .motioncut ZIP archive.
 * Rejects polyglot leading/trailing bytes, extra/comment fields, deflate trailing bytes,
 * symlinks across all hostOs values, DOS dir/reparse attributes, encrypted/streaming flags,
 * invalid UTF-8, central-vs-local mismatches, path/NFC/file-vs-dir collisions, and zip bombs.
 * @param {Buffer | Uint8Array} input
 * @param {{ maxTotalUnpackedBytes?: number, maxEntries?: number, requireManifestFirst?: boolean }} [opts]
 * @returns {{ entries: { path: string, data: Buffer, compressedBytes: number, method: number }[], totalUnpackedBytes: number }}
 */
export function readStrictZip(input, opts = {}) {
  const maxTotalUnpackedBytes = opts.maxTotalUnpackedBytes ?? 64 * 1024 * 1024;
  const maxEntries = opts.maxEntries ?? 256;
  const requireManifestFirst = Boolean(opts.requireManifestFirst);
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);

  if (buf.length < 22) throw new Error('Archive too small to be a valid ZIP');
  if (buf.readUInt32LE(0) !== 0x04034b50) {
    throw new Error('Archive has leading non-ZIP bytes or invalid local header magic');
  }

  // Strict EOCD strictly at end with zero comment length (rejects trailing polyglot bytes & ZIP comments)
  const eocdOffset = buf.length - 22;
  if (buf.readUInt32LE(eocdOffset) !== 0x06054b50) {
    throw new Error('Missing EOCD at archive end, ZIP comment present, or trailing polyglot bytes detected');
  }
  if (buf.readUInt16LE(eocdOffset + 20) !== 0) {
    throw new Error('ZIP archive comments are forbidden in strict .motioncut archives');
  }

  const diskNo = buf.readUInt16LE(eocdOffset + 4);
  const cdDisk = buf.readUInt16LE(eocdOffset + 6);
  const entryCountDisk = buf.readUInt16LE(eocdOffset + 8);
  const entryCountTotal = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (diskNo !== 0 || cdDisk !== 0 || entryCountDisk !== entryCountTotal) {
    throw new Error('Multi-disk ZIP archives are forbidden');
  }
  if (entryCountTotal === 0 || entryCountTotal > maxEntries) {
    throw new Error(`ZIP entry count out of bounds: ${entryCountTotal} (max ${maxEntries})`);
  }
  if (cdOffset === MAX_UINT32 || cdSize === MAX_UINT32 || entryCountTotal === MAX_UINT16) {
    throw new Error('ZIP64 sentinel values are forbidden in strict .motioncut archives');
  }
  if (cdOffset + cdSize !== eocdOffset) {
    throw new Error('Central directory does not end cleanly at EOCD (trailing gap/polyglot detected)');
  }

  const parsedPaths = [];
  const entries = [];
  let cursor = cdOffset;
  let totalUnpackedBytes = 0;
  let expectedNextLocalOffset = 0;

  for (let i = 0; i < entryCountTotal; i++) {
    if (cursor + 46 > eocdOffset) throw new Error('Truncated central directory entry');
    if (buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid central directory signature at entry #${i}`);
    }
    const flags = buf.readUInt16LE(cursor + 8);
    const method = buf.readUInt16LE(cursor + 10);
    const crc = buf.readUInt32LE(cursor + 16);
    const compSize = buf.readUInt32LE(cursor + 20);
    const uncompSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const diskStart = buf.readUInt16LE(cursor + 34);
    const extAttrs = buf.readUInt32LE(cursor + 38);
    const localOffset = buf.readUInt32LE(cursor + 42);

    if (diskStart !== 0) throw new Error('Multi-disk central directory entry forbidden');
    if ((flags & ~0x0800) !== 0) {
      throw new Error(`Forbidden ZIP general purpose bit flags 0x${flags.toString(16)} (encrypted/streaming/patched entries forbidden)`);
    }
    if (method !== 0 && method !== 8) {
      throw new Error(`Unsupported ZIP compression method ${method}`);
    }
    if (extraLen !== 0 || commentLen !== 0) {
      throw new Error(`Central directory extra/comment fields forbidden (extra=${extraLen}, comment=${commentLen})`);
    }
    if (compSize === MAX_UINT32 || uncompSize === MAX_UINT32 || localOffset === MAX_UINT32) {
      throw new Error('ZIP64 entry fields forbidden in strict .motioncut archives');
    }

    // Reject Unix symlinks / special files across ALL hostOs values (covers Linux hostOs=3 & macOS hostOs=19)
    const unixMode = (extAttrs >>> 16) & 0o170000;
    if (unixMode === 0o120000) throw new Error('Symlink entry forbidden in archive');
    if (unixMode !== 0 && unixMode !== 0o100000) {
      throw new Error(`Non-regular file mode 0o${unixMode.toString(8)} forbidden in archive`);
    }
    // Reject DOS volume-label (0x08), directory (0x10), and Windows reparse-point/symlink (0x0400) bits
    const dosAttrs = extAttrs & 0xffff;
    if ((dosAttrs & 0x0418) !== 0) {
      throw new Error(`Forbidden DOS/Windows directory or reparse attribute 0x${dosAttrs.toString(16)}`);
    }

    const nameEnd = cursor + 46 + nameLen;
    if (nameEnd > eocdOffset) {
      throw new Error('Central directory entry exceeds directory bounds');
    }
    const cdNameBuf = buf.subarray(cursor + 46, nameEnd);
    const hasNonAscii = cdNameBuf.some((b) => b >= 0x80);
    if (hasNonAscii && (flags & 0x0800) === 0) {
      throw new Error(`Non-ASCII archive filename at entry #${i} MUST set UTF-8 flag (0x0800)`);
    }
    const rawName = decodeStrictUtf8(cdNameBuf, `central directory entry #${i}`);
    const safePath = assertSafeEntryPath(rawName);
    parsedPaths.push(safePath);

    if (localOffset !== expectedNextLocalOffset) {
      throw new Error(`Non-contiguous local header offset at ${safePath} (got ${localOffset}, expected ${expectedNextLocalOffset})`);
    }
    if (localOffset + 30 > cdOffset) throw new Error(`Local header out of bounds for ${safePath}`);
    if (buf.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid local header signature for ${safePath}`);
    }
    const localFlags = buf.readUInt16LE(localOffset + 6);
    const localMethod = buf.readUInt16LE(localOffset + 8);
    const localCrc = buf.readUInt32LE(localOffset + 14);
    const localCompSize = buf.readUInt32LE(localOffset + 18);
    const localUncompSize = buf.readUInt32LE(localOffset + 22);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);

    if (localExtraLen !== 0) {
      throw new Error(`Local header extra field forbidden for ${safePath} (${localExtraLen} bytes)`);
    }
    if (
      localFlags !== flags
      || localMethod !== method
      || localCrc !== crc
      || localCompSize !== compSize
      || localUncompSize !== uncompSize
    ) {
      throw new Error(`Central/local header metadata mismatch for ${safePath}`);
    }

    const dataStart = localOffset + 30 + localNameLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > cdOffset) throw new Error(`Compressed payload out of bounds for ${safePath}`);
    const localNameBuf = buf.subarray(localOffset + 30, localOffset + 30 + localNameLen);
    if (!localNameBuf.equals(cdNameBuf)) {
      throw new Error(`Central/local raw filename byte mismatch for ${safePath}`);
    }

    totalUnpackedBytes += uncompSize;
    if (totalUnpackedBytes > maxTotalUnpackedBytes) {
      throw new Error(`Archive exceeds maximum unpacked size limit (${maxTotalUnpackedBytes} bytes)`);
    }

    const compressed = buf.subarray(dataStart, dataEnd);
    let data;
    if (method === 0) {
      if (compSize !== uncompSize) {
        throw new Error(`Stored entry size mismatch for ${safePath}`);
      }
      data = Buffer.from(compressed);
    } else {
      const inflated = zlib.inflateRawSync(compressed, {
        maxOutputLength: Math.max(1, uncompSize + 1),
        info: true,
      });
      if (inflated.engine.bytesWritten !== compressed.length) {
        throw new Error(`Deflate stream trailing-byte smuggling detected in ${safePath} (consumed ${inflated.engine.bytesWritten} of ${compressed.length} bytes)`);
      }
      data = inflated.buffer;
    }
    if (data.length !== uncompSize) {
      throw new Error(`Decompressed size mismatch for ${safePath}: expected ${uncompSize}, got ${data.length}`);
    }
    if (crc32(data) !== crc) {
      throw new Error(`CRC-32 mismatch for ${safePath}`);
    }

    entries.push({ path: safePath, data, compressedBytes: compSize, method });
    expectedNextLocalOffset = dataEnd;
    cursor = nameEnd;
  }

  assertNoPathCollisions(parsedPaths);

  if (cursor !== eocdOffset || expectedNextLocalOffset !== cdOffset) {
    throw new Error('Archive contains unindexed gap bytes between entries and central directory');
  }
  if (requireManifestFirst && entries[0]?.path !== 'motioncut.json') {
    throw new Error(`motioncut.json MUST be entry #1 in .motioncut archive (found ${entries[0]?.path})`);
  }

  return { entries, totalUnpackedBytes };
}

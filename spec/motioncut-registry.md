# MotionCut Decentralized Registry & Supply-Chain Security Specification (`motioncut.registry.v1`)

> Status: **Normative v1.0**  
> Companion to: [`./motioncut-v3.md`](./motioncut-v3.md)

## 1. Purpose

`motioncut.registry.v1` defines a **zero-infrastructure, static-HTTP decentralized registry protocol** so that:
- This open community repository (`motioncut-community`),
- Any independent creator website (e.g. a personal domain or static CDN bucket), and
- Enterprise or partner studios

can all publish `.motioncut` v3.0 packs in one identical machine-readable format, consumable by YuanBot Desktop Studio, web showcases, and the zero-dependency CLI (`tools/motioncut-cli.mjs`) with zero lock-in.

---

## 2. Static File Layout

Any conforming static origin exposes four paths:

```text
<registry-origin>/
├── registry/index.json                          # Schema: "motioncut.registry.v1"
├── registry/official-allowlist.json             # Maintainer-controlled official allowlist (CODEOWNERS)
├── registry/schema/registry.v1.schema.json      # JSON Schema Draft 2020-12
├── registry/items/@<owner>/<slug>.json          # Schema: "motioncut.registry-item.v1"
└── registry/dist/@<owner>/<slug>@<ver>.motioncut
```

- All JSON files MUST be serialized with deterministic UTF-16 code-unit sorted keys (RFC 8785 key order, locale-independent).
- `catalogDigest` in `registry/index.json` is the SHA-256 over the canonical JSON array of `{ id: pinnedRef, sha256: archiveSha256 }` entries.
- Creative manifests and open registry files MUST NEVER include commercial fields anywhere in the JSON tree (`price`, `priceCents`, `accessTier`, `tier`, `paid`, `vip`, `sku`, `distributionScope`).

---

## 3. Owner-Qualified Identifiers, Official Governance & Pinned Installs

Every pack is addressed by an owner-qualified identifier:

- Latest lookup: `@<owner>/<slug>` (e.g. `@yuantanzhang/quote-callout-card`)
- Pinned install (RECOMMENDED): `@<owner>/<slug>@<semver>` (e.g. `@yuantanzhang/quote-callout-card@1.0.0`)

### Anti-Typosquatting & Official Namespace Authorization
- Protected official namespaces (`yuantanzhang`, `yuanbot`, `motioncut`, `official`, `lingmengdao`, `yuanspace`) require explicit inclusion in maintainer-owned `registry/official-allowlist.json` (protected by `.github/CODEOWNERS`). Unlisted PRs under protected namespaces fail closed in CI.
- Third-party handles within Levenshtein edit distance `<= 1` or visual homoglyph/leet skeleton collision (`0/o`, `1/i/l`, `3/e`, `5/s`, hyphen stripping) of any protected handle are rejected in CI.
- When consuming a third-party remote registry via `tools/motioncut-cli.mjs add --registry <url>`, protected official namespaces are rejected by default unless the registry origin is an official MotionCut origin or the user explicitly passes `--trust-official`.

### Pinned Lockfile (`motioncut-lock.json`)
Clients and CLI installations record exact locally-audited `version`, `archiveSha256`, `checksumsSha256`, and `permissions` into `motioncut-lock.json`. Third-party packs MUST NOT silently auto-update without explicit user review.

---

## 4. Supply-Chain & Anti-Prompt-Injection Security Gates

Every pack submitted under `packs/@<owner>/<slug>/` MUST pass all six deterministic gates before merge:

1. **Strict Closed-World ZIP Integrity**:
   - `motioncut.json` MUST be entry `#1` with fixed deterministic DOS timestamp (`1980-01-01 00:00:00`) and locale-independent code-unit entry ordering.
   - No leading/trailing polyglot bytes, no ZIP comments, no local or central extra fields, no deflate trailing-byte smuggling, no encrypted/streaming/patched flags, no symlinks across any `hostOs` or DOS reparse/dir bits, strict UTF-8 & NFC-normalized paths, no `..` traversal, no Windows reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM0`-`9`, `LPT0`-`9`), no case-insensitive collisions, and no file-vs-directory prefix collisions.
   - `checksums.json` MUST cover every other entry in the archive with exact byte length and SHA-256.
2. **Closed-World File Extension Allowlist**:
   - Packs may contain only allowed text/code/markup extensions (`.html`, `.css`, `.js`, `.mjs`, `.svg`, `.json`, `.md`, `.txt`, `.vtt`, `LICENSE`) and binary media/font extensions (`.woff2`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.mp4`, `.m4a`, `.mp3`, `.wav`, `.ogg`). Executable or alternate markup formats (`.xhtml`, `.htm`, `.cjs`, `.sh`, `.py`, `.ps1`, `.wasm`, etc.) are rejected.
3. **Normative 24-Token CSS Sanitization**:
   - Style packs (`kind: "style"`) MUST provide all 24 `--mc-*` tokens matching strict range-checked literal grammars (0..255 RGB, 0..360/0..100% HSL, non-negative radii, valid `[0, 1]` cubic-bezier X coordinates, balanced font names, and linear-time box-shadow validation); `url(...)`, `image-set(...)`, `expression(...)`, `attr(...)`, `@import`, `javascript:`, braces, semicolons, unknown top-level keys, and `var(...)` indirection inside `captionVars` are rejected.
4. **Offline Zero-Network Sandbox Enforcement**:
   - ALL `.html`, `.css`, `.js`, `.mjs`, and `.svg` files anywhere in the pack (after decoding HTML numeric entities & CSS hex escapes) MUST NOT reference external `http://`, `https://`, `ws://`, `wss://`, or protocol-relative `//` URLs (excluding explicit W3C `xmlns` attributes), nor use `<meta http-equiv="refresh">`, `<base>`, `<iframe>`, `<object>`, `<embed>`, CSS `@import`/`image-set()`/external `url()`, SVG external `<image>`/`<use>`, `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `Worker`, `RTCPeerConnection`, `import()`, `navigator.sendBeacon`, `eval`, `Function`, `.constructor.constructor`, `document.write`, dynamic `window[...]`/`globalThis`/`parent`/`top` escapes, or host storage APIs.
5. **Deterministic Frame-Driven Clock Discipline**:
   - Motion cards and template scenes (all under `src/*.html`) MUST implement `window.film.frame(t, ctx)` and MUST NOT depend on wall-clock APIs (`Date.now()`, `new Date()`, `performance.now()`, `setInterval`, `setTimeout`) so preview and 4K headless frame capture remain 100% deterministic.
6. **Anti-Prompt-Injection & Credential Exfiltration Scan**:
   - ALL text files (including `.md`, `SKILL.md`, `.json`, `tokens.json`, `.txt`, `LICENSE`, `.vtt`, and code/markup) are scanned to reject NUL bytes (`0x00`), hidden Unicode bidi/zero-width spoofing characters, prompt-injection instruction overrides (including linear-time HTML comment scanning), remote shell execution (`curl | sh`, `bash <(curl ...)`, download-and-exec, encoded PowerShell, `base64 -d` exec, backslash line-continuation obfuscation), and references to local credential paths (`~/.ssh/`, `$HOME/.ssh/`, `id_rsa`, `.aws/credentials`, `~/.npmrc`, `~/.netrc`, `.config/gh/`, `.docker/config.json`, `.env`, `keychain`, `providers.json`, `run.json`).
7. **Honest Previews, `examples/` Parity & Remix Lineage**:
   - Contributor packs MUST omit `previews` rather than forging tiny placeholder files (`< 128 bytes`).
   - `examples/<slug>/` source files MUST match `examples/dist/<slug>.motioncut` byte-for-byte.
   - Remixed packs declare `lineage.derivedFrom` pointing to their parent `@owner/slug@version`.

---

## 5. Declarative Permission Summary

Every `registry/items/@<owner>/<slug>.json` publishes a deterministic `permissions` summary audited by CI so users can inspect capabilities before installation (`node tools/motioncut-cli.mjs inspect @owner/slug`):

```json
{
  "network": "none",
  "filesystem": "none",
  "sandbox": "isolated-iframe",
  "deterministicClock": true,
  "hasSkill": false,
  "declaredCapabilities": ["caption-bridge"]
}
```

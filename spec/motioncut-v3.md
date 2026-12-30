# `.motioncut` v3.0 Open Motion Asset Specification

> Status: **Normative v3.0+ (Backwards-Compatible Runtime & Authoring Unification)**  
> Media Type: `application/vnd.motioncut+zip`  
> File Extension: `.motioncut`

## 1. Design Principles

1. **Single Universal Format Across Web & Desktop**: One `.motioncut` archive powers YuanBot Desktop Studio, official showcase websites, and partner sub-sites with zero fork drift.
2. **Strict Decoupling of Creative Package vs. Commercial Metadata**: A `.motioncut` ZIP contains **only** creative assets, manifest metadata, and integrity/signature proofs. Pricing, VIP tiers, SKUs, and distribution scopes live strictly outside the ZIP in the Hub database so pricing updates never require re-uploading or re-signing packages.
3. **Three Mutually Exclusive Asset Kinds**:
   - `card` — A standalone HTML/CSS/JS/SVG motion graphic component (`entry` non-null; `tokens: null`, `tracks: null`).
   - `template` — A multi-scene timeline composition referencing scenes, media/audio slots, keyframes, and voice ducking (`tracks` non-empty array; `tokens: null`).
   - `style` — A visual design system defining the exact 24 normative `--mc-*` CSS tokens plus literal-only `captionVars` in a referenced `tokens` JSON file (`tokens: "src/tokens.json"`; `tracks: null`).
4. **Honest Responsive Declaration**: Every pack declares `responsive.mode` as either `"adaptive"` (reflows cleanly across declared `aspects` such as `16:9`, `9:16`, `3:4`, `1:1`) or `"fixed"` (explicitly pinned to its authored aspect ratio).
5. **Offline Self-Containment & Zero-Trust Execution**: Packs execute offline inside isolated `*.localhost` sandbox origins with zero external network fetches, strict CSS token allowlists, and Ed25519 signature verification against a pinned multi-key trust ring.

---

## 2. Canonical Archive Structure

A valid `.motioncut` archive is a deterministic ZIP file with **no** duplicate paths (including case-insensitive collisions for Windows/macOS parity), symlinks, path traversal (`..`), Windows reserved device segments, polyglot trailing bytes, or extra unhashed entries:

```text
<pack-slug>.motioncut (ZIP, motioncut.json MUST be entry #1)
├── motioncut.json          # Normative v3.0+ manifest (schema: "motioncut.v3")
├── src/                    # Source HTML/CSS/JS/SVG and (for style packs) src/tokens.json
├── assets/                 # Optional local fonts (.woff2 ≤ 2MB), images, audio slots
├── previews/               # Optional for local authoring/export; Hub publishes real poster/scrubSprite/video
├── LICENSE                 # Plain-text license (e.g. CC0-1.0, MIT, Commercial)
├── checksums.json          # Closed-world SHA-256 map of every other entry (injected by Signer)
└── signature.json          # Detached Ed25519 signature envelope over canonical checksums.json
```

### Size Limits

| Artifact | Hard Limit |
|---|---:|
| Unpacked `card` or `style` pack | 16 MiB |
| Unpacked `template` pack | 64 MiB |
| Single `.woff2` font file | 2 MiB |
| Scrub sprite (`previews/*.webp`) | 80 KiB |

---

## 3. Normative `motioncut.json` Schema

### 3.1 Common Top-Level Fields

```json
{
  "schema": "motioncut.v3",
  "id": "metric-pulse-card",
  "version": "1.0.0",
  "kind": "card",
  "title": { "zh-CN": "核心指标脉冲数据卡", "en": "Metric Pulse KPI Card" },
  "summary": { "zh-CN": "...", "en": "..." },
  "genres": ["promo", "tutorial", "talk"],
  "creator": { "handle": "yuantanzhang", "collection": "official-base" },
  "license": "CC0-1.0",
  "entry": "src/index.html",
  "tokens": null,
  "durationSec": 4.0,
  "capabilities": {
    "themeable": true,
    "editableParams": true,
    "anchorAware": true
  },
  "responsive": {
    "mode": "adaptive",
    "aspects": ["16:9", "9:16", "3:4", "1:1"],
    "safeAreaAware": true,
    "surface": "canvas",
    "themes": ["light", "dark"]
  },
  "params": [],
  "anchors": [],
  "keyframes": {},
  "tracks": null,
  "previews": {
    "poster": "previews/poster.webp",
    "scrubSprite": "previews/scrub-sprite.webp",
    "video": "previews/preview.mp4"
  },
  "checksums": "checksums.json",
  "lineage": { "derivedFrom": null }
}
```

### 3.2 Forbidden Commercial Fields Inside ZIP

Manifests MUST NOT contain `price`, `priceCents`, `price_cents`, `accessTier`, `access_tier`, `tier`, `paid`, `vip`, `sku`, `skuCode`, `sku_code`, `distributionScope`, or `distribution_scope`. Validators MUST reject packages containing any of these keys.

### 3.3 `params` Contract

- Each parameter declares `key`, `type` (`"text" | "number" | "color" | "boolean" | "enum" | "image" | "video" | "audio"`), `label`, and `default`.
- Color parameters (`"type": "color"`) MUST set `"default": null` and declare `"fallbackToken"` referencing one of the normative color tokens (e.g. `"--mc-accent"`). This ensures cards automatically adapt when the project switches style packs unless the user explicitly overrides the color.
- Media parameters (`"image" | "video" | "audio"`) MUST set `"default"` to `null` or a safe relative path under `assets/` present in the archive, and MAY set `"accept"` to a subset of `["image", "video", "audio"]`.
- Multi-scene `template` parameters MAY set `"clipId"` to bind a parameter cleanly to a specific scene clip.

### 3.4 Optional `previews`, Engine Negotiation & Style `aiDna` (v3.0+ Backwards-Compatible Extensions)

- **`previews` (Optional)**: Local authoring, CLI migration, and Studio export archives MAY omit `previews` rather than forging placeholder media bytes. Whenever `previews` is declared, every referenced file MUST exist in the archive, appear in `checksums.json`, and respect size limits (`scrubSprite ≤ 80 KiB`).
- **Forward-Compatibility Negotiation**: Manifests MAY declare `minEngineVersion` (SemVer string, e.g. `"1.0.151"`) and `requires` (array of capability flags: `"canvas2d" | "webgl2" | "svg" | "audio-reactive" | "caption-bridge" | "ai-dna"`).
- **Unified AI Visual DNA (`aiDna`, `kind: "style"` only)**: Style packs MAY embed an optional `aiDna` object (`category`, `medium`, `fpsFeel`, `easing`, `typography`, `materials`, `lighting`, `motion`, `camera`, `motionCodeSpec`, `imagePrompt`, `videoPrompt`, `negativePrompt`, `captionPreset`, `radarQuery`, `radarKeywords`, `avoid`) so 24-Token live skins and AI image/video style guides travel in one unified `.motioncut` file.

---

## 4. Normative 24 `--mc-*` Style Tokens (`kind: "style"`)

Style packs reference a `tokens` JSON file (`"schema": "motioncut.tokens.v3"`, e.g. `src/tokens.json`) defining **all 24 normative CSS custom properties** plus literal-only `captionVars`:

| Group | Count | Tokens |
|---|---:|---|
| Canvas Surfaces & Text | 6 | `--mc-bg`, `--mc-surface`, `--mc-surface-alt`, `--mc-ink`, `--mc-ink-muted`, `--mc-border` |
| Transparent Overlay | 3 | `--mc-overlay-surface`, `--mc-overlay-ink`, `--mc-overlay-scrim` |
| Accent & Status | 6 | `--mc-accent`, `--mc-accent-soft`, `--mc-accent-ink`, `--mc-positive`, `--mc-warning`, `--mc-danger` |
| Elevation, Radii & Type | 7 | `--mc-shadow`, `--mc-radius-sm`, `--mc-radius-md`, `--mc-radius-lg`, `--mc-font-display`, `--mc-font-body`, `--mc-font-mono` |
| Motion Curves | 2 | `--mc-ease-enter`, `--mc-ease-exit` |

### Strict CSS Sanitization

- Token values MUST match strict allowlist grammars (hex/rgb/hsl colors, safe font families, px/rem/em/% radii, numeric box-shadows, `cubic-bezier(...)` / standard easing keywords).
- `url(...)`, `expression(...)`, `@import`, `javascript:`, braces, and semicolons are strictly rejected.
- `captionVars` MUST contain literal CSS values only (no `var(...)` indirection) so subtitle engines can materialize resolved values directly into self-contained project `theme.json` files.

---

## 5. Runtime Bridge (`mc-bridge.js`), Theme/Caption Injection & Sandbox Isolation

1. Each preview or render frame runs under a unique per-frame `*.localhost` subdomain bound to its server-side scope token (case-insensitive hostname match; mismatch returns HTTP `403`).
2. The host injects `mc-bridge.js` before author scripts and establishes a 2-step authenticated `MessageChannel` handshake with a one-time nonce so arbitrary pages cannot spoof control messages.
3. The timeline host exposes `/__film/motioncut-theme.json` (always HTTP `200` with JSON object or `null`, resolving outer project roots across sub-timelines/parts/covers) and `/__film/fonts/mc-theme/<file>.woff2` (strict non-symlink containment) so Studio previews, headless 4K exports, and hardware compositors load all 24 `--mc-*` CSS tokens, bundled `.woff2` `@font-face` rules, literal `captionVars` (`[data-film-captions]`), and responsive `--mc-safe-{top,right,bottom,left}` variables (with `data-mc-avoid-captions` awareness) identically.
4. Motion cards read resolved overrides and timeline state (`t`, `duration`, `fps`, `aspect`, `surface`, `theme`, `cues`) deterministically for frame-accurate headless capture.

---

## 6. Signature Verification & Revocations

- Catalogs (`motioncut.catalog.v3`) and revocation feeds (`motioncut.revocations.v1`) are serialized using RFC 8785 canonical JSON and signed with Ed25519 keys belonging to a pinned multi-key trust ring.
- `channelSeq` and `revocationSeq` are strictly monotonic; clients reject any rollback to a lower sequence number.
- Offline entitlements use signed `motioncut.offline-lease.v1` receipts (72-hour grace for VIP subscriptions; permanent `sub`-bound receipts for individual buyouts).

---

## 7. Legacy Compatibility Notice

Existing `/community/v2/catalog.json` and `/community/v2/shards/*.json` files in this repository are **permanently byte-frozen** (verified by CI against `SHA256SUMS`) to preserve backward compatibility with shipped desktop releases.

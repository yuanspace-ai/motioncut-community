# Contributing to MotionCut Community

MotionCut Community accepts open-source `.motioncut` v3.0 packs (`card`, `template`, `style`) via standard GitHub Pull Requests. CI automatically validates schema compliance, deterministic frame rendering, CSS token safety, ZIP integrity, and supply-chain security before merge.

## Directory Layout

Place your pack under `packs/@<your-handle>/<pack-slug>/`:

```text
packs/
└── @your-handle/
    └── my-motion-card/
        ├── motioncut.json     # schema: "motioncut.v3"
        ├── LICENSE            # e.g. CC0-1.0 or MIT
        └── src/
            └── index.html     # Deterministic window.film.frame(t, ctx)
```

- Your `<your-handle>` must match `motioncut.json -> creator.handle` (`^[a-z0-9][a-z0-9-]{1,31}$`).
- Protected official namespaces (`@yuantanzhang`, `@yuanbot`, `@motioncut`, etc.) are maintainer-only and gated by `registry/official-allowlist.json` + `.github/CODEOWNERS`.
- Do **not** modify frozen legacy files listed in `SHA256SUMS` (`index.html`, `community/v2/**`).
- Do **not** include commercial keys (`price`, `vip`, `tier`, `sku`, `accessTier`, etc.) anywhere inside `motioncut.json`.
- Do **not** forge placeholder preview binaries; omit `previews` unless supplying real media assets.
- Only allowed extensions (`.html`, `.css`, `.js`, `.mjs`, `.svg`, `.json`, `.md`, `.txt`, `.vtt`, `LICENSE`, `.woff2`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.mp4`, `.m4a`, `.mp3`, `.wav`, `.ogg`) are permitted inside packs.

## Local Workflow (Zero npm Dependencies, Node 22+)

1. Validate your pack locally:
   ```bash
   node tools/motioncut-cli.mjs validate packs/@your-handle/my-motion-card
   ```
2. Rebuild deterministic `.motioncut` archives and static registry index:
   ```bash
   node tools/build-registry.mjs
   ```
3. Run the complete verification & security test suite:
   ```bash
   node --test tools/tests/*.test.mjs && node tools/verify-all.mjs
   ```
4. Preview your pack interactively in the live 24-Token playground by serving the repo locally and opening `v3/index.html`.
5. Open a Pull Request — GitHub Actions runs all checks automatically and verifies zero drift with `node tools/build-registry.mjs --check`.

## Inspecting & Installing Packs via CLI

```bash
# Inspect permissions, SHA-256 integrity, and params before installing
node tools/motioncut-cli.mjs inspect @yuantanzhang/quote-callout-card

# Install a pinned version with strict SHA-256 + security audit into ./my-packs
node tools/motioncut-cli.mjs add @yuantanzhang/quote-callout-card@1.0.0 --out ./my-packs

# Installing from a trusted self-hosted mirror carrying official namespaces requires explicit opt-in
node tools/motioncut-cli.mjs add @yuantanzhang/quote-callout-card@1.0.0 --registry https://mirror.example --trust-official --out ./my-packs
```

## Pack Submission Summary

- **Pack ID**: `@<owner>/<slug>@<version>`
- **Kind**: `card` / `template` / `style`
- **License**: (e.g. `CC0-1.0`, `MIT`)
- **Derived From (if remix)**: `null` or `@owner/parent@version`

## Pre-Submit Verification Checklist

- [ ] Pack lives under `packs/@<owner>/<slug>/` with matching `creator.handle` and `id`
- [ ] `node tools/motioncut-cli.mjs validate packs/@<owner>/<slug>` passes with 0 errors
- [ ] `node tools/build-registry.mjs` regenerated `registry/` with zero drift
- [ ] `node --test tools/tests/*.test.mjs && node tools/verify-all.mjs` passed locally
- [ ] Zero external network URLs, zero wall-clock timers, zero commercial fields in `motioncut.json`
- [ ] Frozen legacy files (`SHA256SUMS`, `index.html`, `community/v2/**`) untouched

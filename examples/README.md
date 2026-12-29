# MotionCut v3.0 Open Starter Packs

Free, universal, multi-genre `.motioncut` v3.0 reference packs covering all three mutually exclusive asset kinds (`card`, `template`, `style`), generated directly from the normative `yuanbot` starter builder.

| Slug | Kind | Responsive | Description |
|---|---|---|---|
| `metric-pulse-card` | `card` | `adaptive` (16:9, 9:16, 3:4, 1:1) | Universal metric card with adaptive safe areas, theming, and multi-driver cues. |
| `kinetic-lower-third` | `card` | `adaptive` (16:9, 9:16, 3:4, 1:1) | Transparent overlay lower-third with scrim readability and caption avoidance. |
| `cinema-grain-overlay` | `card` | `adaptive` (16:9, 9:16, 3:4, 1:1) | Looping transparent film-grain overlay for MV, Vlog, and cinema edits. |
| `beat-flash-wipe` | `card` | `adaptive` (16:9, 9:16, 3:4, 1:1) | Cut-snapping rhythmic wipe transition with style accent theming. |
| `multi-scene-opener` | `template` | `adaptive` (16:9, 9:16, 3:4, 1:1) | 3-track starter template with opener title, cut wipe, visual slot, and auto-duck audio slot. |
| `studio-clean-light` | `style` | `adaptive` (16:9, 9:16, 3:4, 1:1) | Clean bright canvas + crisp overlay scrim tokens + synced caption style. |
| `midnight-cinema-dark` | `style` | `adaptive` (16:9, 9:16, 3:4, 1:1) | Matte cinematic dark palette with vibrant accent and independent overlay scrims. |

## Layout

- Readable unpacked source files (`motioncut.json`, `src/`, `LICENSE`) live under `examples/<slug>/`.
- Canonical unsigned reference archives live under `examples/dist/<slug>.motioncut`. Official Hub releases inject closed-world `checksums.json` and detached Ed25519 `signature.json` before dual-region distribution.

See [`../spec/motioncut-v3.md`](../spec/motioncut-v3.md) for the full normative specification.

# AURA GApps

Zero-Blob, brick-safe OpenGApps AROMA successor for Android 14–17 (API 34–37, `arm64-v8a`), powered by [AURA](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA).

## Zero-Blob Guarantee

This repository contains **zero** proprietary binaries (`.apk`, `.jar`, `.so`, `.ko`, `.odex`, `.img`, `.zip`, or keystores). All module chunks are built ephemerally in GitHub Actions from official Google Pixel Full-OTA images (via HTTP-Range CrAU streaming, peak disk < 2.5 GB) and official upstream MicroG releases, then distributed as SHA-256 + Ed25519-signed GitHub Release assets.

## Delivery Modes (Triple-Delivery)

1. **Offline-AIO ZIP** (`AURA-GApps-Offline-API<XX>-arm64-<date>.zip`) — complete flashable AROMA-style experience with `aura-installer-lite`, `aura-manifest.toml`, and all signed module chunks.
2. **Online Net-Installer ZIP** (`AURA-GApps-Online-API<XX>-arm64-<date>.zip`, ~4–5 MB) — ships only `aura-installer-lite`, `aura-manifest.toml`, and Ed25519-signed `catalog-<api>.toml` (+ `.sig`); downloads only selected chunks on demand.
3. **Browser Web Builder** — client-side custom ZIP builder hosted in the AURA portal (`site/gapps-builder.html`) using the same signed `catalog-<api>.toml` and chunks.

## API Matrix

| API | Android | Reference Pixel Flagship | Codename | Build ID | Status |
|-----|---------|--------------------------|----------|----------|--------|
| 34  | 14      | Pixel 8 Pro              | `husky`  | `AP2A.240905.003` | active |
| 35  | 15      | Pixel 9 Pro XL           | `komodo` | `BP1A.250505.005` | active |
| 36  | 16      | Pixel 10 Pro XL          | `mustang`| `CP1A.260505.005` | active |
| 37  | 17      | Pixel 11 Pro XL          | `kodiak` | `CP4A.261205.008.B2` | active |

## Structure

- `sources/` — declarative Pixel Full-OTA URLs/SHA-256 (`pixel-devices.toml`) & pinned MicroG signing certs (`microg.toml`).
- `recipes/` — year-agnostic, Package-ID-based module recipes (`00-core-gms.toml` through `40-safe-props.toml`) + explicit `blocklist.toml`.
- `scripts/` — pure-Python HTTP-Range CrAU extractor, module slicer, MicroG verifier, anti-bootloop CI gates, chunk builder & Ed25519 signer, and package assembler.
- `templates/70-aura-gapps.sh.in` — A/B-compatible `addon.d-v2` ROM-OTA survival template.
- `.github/workflows/` — `validate-recipes.yml` (Zero-Blob gate + unit tests) and `build-release.yml` (Triple-Delivery CI factory).

## Local Validation & Tests

```bash
python3 -m unittest discover -s tests -v
```

Requires Python 3.11+ (tested on 3.14+/3.15). Optional `cryptography` enables Ed25519 signing and PKCS#7 MicroG cert inspection; `zstd` CLI or Python 3.14+ `compression.zstd` enables `.tar.zst` chunk generation.

## License

Dual-licensed under `MIT OR Apache-2.0`. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

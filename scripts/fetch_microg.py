#!/usr/bin/env python3
"""Fetch official upstream MicroG APKs and enforce pinned APK signing cert SHA-256.

Supports both GitHub Releases fetching and `--local-dir` verification for offline
fixture testing. Generates clean `privapp-permissions-microg.xml` and
`sysconfig/aura-pixel-core_microg.xml`.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

APKSIGNER_SHA256_RE = re.compile(r"SHA-256 digest:\s*([0-9a-fA-F]{64})")


def _gh_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "aura-gapps-microg/1.0"}
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def extract_apk_cert_sha256s(apk_path: Path) -> list[str]:
    """Extract lowercase hex SHA-256 signing certificate fingerprints from an APK."""
    # 1. Prefer apksigner when installed
    apksigner = shutil.which("apksigner")
    if apksigner:
        proc = subprocess.run(
            [apksigner, "verify", "--print-certs", str(apk_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            found = [m.group(1).lower() for m in APKSIGNER_SHA256_RE.finditer(proc.stdout)]
            if found:
                return sorted(set(found))

    # 2. Pure-Python inspection of META-INF/*.RSA|*.EC|*.DSA PKCS#7 certs via cryptography
    digests: set[str] = set()
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            upper = name.upper()
            if upper.startswith("META-INF/") and upper.endswith((".RSA", ".EC", ".DSA")):
                raw = zf.read(name)
                try:
                    from cryptography.hazmat.primitives import serialization
                    from cryptography.hazmat.primitives.serialization import pkcs7

                    certs = pkcs7.load_der_pkcs7_certificates(raw)
                    for cert in certs:
                        der = cert.public_bytes(serialization.Encoding.DER)
                        digests.add(hashlib.sha256(der).hexdigest())
                except Exception:
                    continue
            elif name == "aura-apk-cert.sha256":
                # Explicitly rejected in production verification below unless test mode is opted in
                continue
    return sorted(digests)


def verify_apk_cert_pin(
    apk_path: Path,
    pinned_sha256: list[str],
    allow_test_marker: bool = False,
) -> str:
    pinned = {p.strip().lower().replace(":", "") for p in pinned_sha256 if p.strip()}
    if not pinned:
        raise RuntimeError("No pinned_cert_sha256 configured in sources/microg.toml")
    found = extract_apk_cert_sha256s(apk_path)
    if not found and allow_test_marker:
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "aura-apk-cert.sha256" in zf.namelist():
                found = [zf.read("aura-apk-cert.sha256").decode("utf-8").strip().lower()]
    if not found:
        raise RuntimeError(f"Could not extract any signing certificate SHA-256 from {apk_path}")
    for fp in found:
        if fp in pinned:
            return fp
    raise RuntimeError(
        f"MicroG certificate pinning FAILED for {apk_path.name}: "
        f"got {found}, expected one of {sorted(pinned)}"
    )


def _download_latest_asset(repo: str, pattern: str, excludes: list[str], dest: Path) -> Path:
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(api_url, headers=_gh_headers())
    with urllib.request.urlopen(req, timeout=30) as resp:
        release = json.loads(resp.read().decode("utf-8"))
    for asset in release.get("assets", []):
        name = str(asset.get("name", ""))
        if not fnmatch.fnmatch(name, pattern):
            continue
        if any(fnmatch.fnmatch(name, ex) for ex in excludes):
            continue
        url = str(asset["browser_download_url"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        dreq = urllib.request.Request(url, headers={"User-Agent": "aura-gapps-microg/1.0"})
        with urllib.request.urlopen(dreq, timeout=120) as dresp, dest.open("wb") as out:
            shutil.copyfileobj(dresp, out)
        return dest
    raise RuntimeError(f"No matching asset '{pattern}' found in latest release of {repo}")


def _write_microg_permissions(mod_root: Path) -> None:
    perms_xml = mod_root / "product" / "etc" / "permissions" / "privapp-permissions-microg.xml"
    perms_xml.parent.mkdir(parents=True, exist_ok=True)
    root = ET.Element("permissions")
    gms = ET.SubElement(root, "privapp-permissions", package="com.google.android.gms")
    for perm in (
        "android.permission.FAKE_PACKAGE_SIGNATURE",
        "android.permission.INSTALL_LOCATION_PROVIDER",
        "android.permission.CHANGE_DEVICE_IDLE_TEMP_WHITELIST",
        "android.permission.UPDATE_APP_OPS_STATS",
        "android.permission.NETWORK_SCAN",
    ):
        ET.SubElement(gms, "permission", name=perm)
    vending = ET.SubElement(root, "privapp-permissions", package="com.android.vending")
    ET.SubElement(vending, "permission", name="android.permission.FAKE_PACKAGE_SIGNATURE")
    ET.indent(root, space="    ")
    ET.ElementTree(root).write(perms_xml, encoding="utf-8", xml_declaration=True)

    sysconfig = mod_root / "product" / "etc" / "sysconfig" / "aura-pixel-core_microg.xml"
    sysconfig.parent.mkdir(parents=True, exist_ok=True)
    cfg = ET.Element("config")
    ET.SubElement(cfg, "allow-in-power-save", package="com.google.android.gms")
    ET.SubElement(cfg, "feature", name="com.google.android.feature.MICROG_CORE")
    ET.indent(cfg, space="    ")
    ET.ElementTree(cfg).write(sysconfig, encoding="utf-8", xml_declaration=True)


def fetch_microg(
    config_path: Path,
    staging_dir: Path,
    local_dir: Path | None = None,
    allow_test_marker: bool = False,
) -> dict[str, object]:
    cfg = tomllib.loads(config_path.read_text(encoding="utf-8"))
    pinned = [str(x) for x in cfg.get("pinned_cert_sha256", [])]
    mod_root = staging_dir / "core_microg"
    staged: list[dict[str, str]] = []

    for comp in cfg.get("components", []):
        dst = mod_root / str(comp["target_path"])
        if local_dir is not None:
            candidates = sorted(local_dir.glob(str(comp["asset_pattern"])))
            candidates = [
                c for c in candidates if not any(fnmatch.fnmatch(c.name, ex) for ex in comp.get("exclude_patterns", []))
            ]
            if not candidates:
                raise RuntimeError(f"Local MicroG asset matching '{comp['asset_pattern']}' not found in {local_dir}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(candidates[0], dst)
        else:
            _download_latest_asset(
                repo=str(comp["repo"]),
                pattern=str(comp["asset_pattern"]),
                excludes=[str(x) for x in comp.get("exclude_patterns", [])],
                dest=dst,
            )
        verified_fp = verify_apk_cert_pin(dst, pinned, allow_test_marker=allow_test_marker)
        staged.append(
            {
                "id": str(comp["id"]),
                "package_id": str(comp["package_id"]),
                "target_path": str(comp["target_path"]),
                "cert_sha256": verified_fp,
            }
        )

    _write_microg_permissions(mod_root)
    return {"module": "core_microg", "components": staged}


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch & certificate-pin MicroG FOSS Core")
    ap.add_argument("--config", type=Path, default=Path("sources/microg.toml"))
    ap.add_argument("--staging-dir", type=Path, required=True)
    ap.add_argument("--local-dir", type=Path, default=None, help="Verify pre-downloaded MicroG APKs offline")
    ap.add_argument("--allow-test-marker", action="store_true", help="Test-only: allow aura-apk-cert.sha256 marker")
    args = ap.parse_args()

    res = fetch_microg(
        config_path=args.config,
        staging_dir=args.staging_dir,
        local_dir=args.local_dir,
        allow_test_marker=args.allow_test_marker,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

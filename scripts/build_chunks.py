#!/usr/bin/env python3
"""Deterministic Chunk Builder & Ed25519 Catalog Signer for AURA GApps.

Packs each validated module directory into a normalized POSIX USTAR `.tar.zst`
(using Python 3.14+ `compression.zstd`, `zstandard`, or `zstd` CLI at level 16–19),
computes SHA-256 + unpacked MB, emits `catalog-<api>.toml` matching
`crates/aura-pkg/src/chunks.rs::ChunkCatalog` (`schema_version = 1`), signs the
raw bytes with Ed25519 (`catalog-<api>.toml.sig`), and writes `SHA256SUMS.txt`.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

try:
    import compression.zstd as py_zstd  # Python 3.14+
except ImportError:  # pragma: no cover
    py_zstd = None  # type: ignore[assignment]

try:
    import zstandard as zstd_pkg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    zstd_pkg = None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _create_deterministic_tar_bytes(mod_dir: Path) -> tuple[bytes, int]:
    buf = io.BytesIO()
    unpacked_bytes = 0
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for p in sorted(mod_dir.rglob("*")):
            rel = p.relative_to(mod_dir).as_posix()
            if rel.startswith("/") or ".." in rel.split("/"):
                raise ValueError(f"Unsafe path in module '{mod_dir.name}': {rel}")
            ti = tarfile.TarInfo(name=rel)
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            if p.is_dir():
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            elif p.is_file():
                data = p.read_bytes()
                ti.type = tarfile.REGTYPE
                ti.mode = 0o644
                ti.size = len(data)
                unpacked_bytes += len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue(), unpacked_bytes


def _compress_zstd(raw_tar: bytes, level: int = 16) -> bytes:
    if py_zstd is not None:
        return py_zstd.compress(raw_tar, level=level)
    if zstd_pkg is not None:
        return zstd_pkg.ZstdCompressor(level=level).compress(raw_tar)
    if shutil.which("zstd"):
        proc = subprocess.run(
            ["zstd", f"-{level}", "--stdout", "-q"],
            input=raw_tar,
            capture_output=True,
            check=True,
        )
        return proc.stdout
    raise RuntimeError("No zstd encoder available (need Python 3.14+ compression.zstd, zstandard, or zstd CLI)")


def _toml_str(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def sign_ed25519_hex(message: bytes, secret_seed_hex: str) -> tuple[str, str]:
    seed = bytes.fromhex(secret_seed_hex.strip())
    if len(seed) != 32:
        raise ValueError(f"Ed25519 secret seed must be 32 bytes (64 hex chars), got {len(seed)}")
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        sk = Ed25519PrivateKey.from_private_bytes(seed)
        sig = sk.sign(message)
        pk = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return pk.hex(), sig.hex()
    except ImportError:
        from nacl.signing import SigningKey  # type: ignore[import-not-found]

        sk = SigningKey(seed)
        signed = sk.sign(message)
        return sk.verify_key.encode().hex(), signed.signature.hex()


def build_chunks_and_catalog(
    staging_dir: Path,
    out_dir: Path,
    api_level: int,
    release_tag: str,
    base_url: str | None = None,
    zstd_level: int = 16,
    sign_key_hex: str | None = None,
) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    chunks_dir = out_dir / "chunks" / f"api{api_level}"
    chunks_dir.mkdir(parents=True, exist_ok=True)

    mod_dirs = sorted(p for p in staging_dir.iterdir() if p.is_dir())
    if not mod_dirs:
        raise RuntimeError(f"No module directories found in {staging_dir}")

    entries: list[dict[str, object]] = []
    sha_lines: list[str] = []

    for mod_dir in mod_dirs:
        mod_id = mod_dir.name
        tar_bytes, unpacked_bytes = _create_deterministic_tar_bytes(mod_dir)
        compressed = _compress_zstd(tar_bytes, level=zstd_level)
        filename = f"{mod_id}.tar.zst"
        chunk_path = chunks_dir / filename
        chunk_path.write_bytes(compressed)
        digest = _sha256_file(chunk_path)
        unpacked_mb = max(1, math.ceil(unpacked_bytes / (1024 * 1024))) if unpacked_bytes > 0 else 0
        url = f"{base_url.rstrip('/')}/{filename}" if base_url else None
        entries.append(
            {
                "id": mod_id,
                "filename": filename,
                "sha256": digest,
                "size_bytes": len(compressed),
                "unpacked_mb": unpacked_mb,
                "compression": "zstd",
                "url": url,
                "mirrors": [],
            }
        )
        sha_lines.append(f"{digest}  chunks/api{api_level}/{filename}")

    # Emit catalog-<api>.toml strictly matching aura-pkg::chunks::ChunkCatalog
    lines = [
        "schema_version = 1",
        f"api_level = {api_level}",
        f"release_tag = {_toml_str(release_tag)}",
    ]
    if base_url:
        lines.append(f"base_url = {_toml_str(base_url)}")
    lines.append("")
    for e in entries:
        lines.extend(
            [
                "[[chunks]]",
                f"id = {_toml_str(str(e['id']))}",
                f"filename = {_toml_str(str(e['filename']))}",
                f"sha256 = {_toml_str(str(e['sha256']))}",
                f"size_bytes = {int(e['size_bytes'])}",
                f"unpacked_mb = {int(e['unpacked_mb'])}",
                f"compression = {_toml_str(str(e['compression']))}",
            ]
        )
        if e["url"]:
            lines.append(f"url = {_toml_str(str(e['url']))}")
        lines.append("mirrors = []")
        lines.append("")

    catalog_text = "\n".join(lines).rstrip("\n") + "\n"
    catalog_bytes = catalog_text.encode("utf-8")
    catalog_name = f"catalog-api{api_level}.toml"
    catalog_path = out_dir / catalog_name
    catalog_path.write_bytes(catalog_bytes)
    catalog_sha = _sha256_file(catalog_path)
    sha_lines.append(f"{catalog_sha}  {catalog_name}")

    pubkey_hex: str | None = None
    sig_hex: str | None = None
    sig_path: Path | None = None
    key_hex = (sign_key_hex or os.environ.get("AURA_GAPPS_SIGNING_KEY", "")).strip()
    if key_hex:
        pubkey_hex, sig_hex = sign_ed25519_hex(catalog_bytes, key_hex)
        sig_path = out_dir / f"{catalog_name}.sig"
        sig_path.write_text(sig_hex + "\n", encoding="utf-8")
        sha_lines.append(f"{_sha256_file(sig_path)}  {catalog_name}.sig")

    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    return {
        "api_level": api_level,
        "release_tag": release_tag,
        "catalog_path": str(catalog_path),
        "sig_path": str(sig_path) if sig_path else None,
        "ed25519_pubkey": pubkey_hex,
        "ed25519_sig": sig_hex,
        "sha256sums_path": str(sums_path),
        "chunk_count": len(entries),
        "chunks": entries,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build deterministic .tar.zst chunks & Ed25519-signed catalog.toml")
    ap.add_argument("--staging-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--api-level", type=int, required=True)
    ap.add_argument("--release-tag", required=True)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--zstd-level", type=int, default=16)
    ap.add_argument("--sign-key-hex", default=None)
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    res = build_chunks_and_catalog(
        staging_dir=args.staging_dir,
        out_dir=args.out_dir,
        api_level=args.api_level,
        release_tag=args.release_tag,
        base_url=args.base_url,
        zstd_level=args.zstd_level,
        sign_key_hex=args.sign_key_hex,
    )
    text = json.dumps(res, indent=2)
    print(text)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

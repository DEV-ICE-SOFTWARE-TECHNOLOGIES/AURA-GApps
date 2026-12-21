#!/usr/bin/env python3
"""Synthetic fixture test suite for AURA-GApps (Zero-Blob, runs completely offline)."""

from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import assemble_packages  # noqa: E402
import build_chunks  # noqa: E402
import extract_modules  # noqa: E402
import fetch_microg  # noqa: E402
import fetch_pixel_range  # noqa: E402
import validate_payload  # noqa: E402

# RFC 8032 §7.1 TEST 1 keypair (matches AURA crates/aura-pkg/src/verify.rs)
TEST_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
TEST_PUBKEY_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
AURA_EXE = REPO_ROOT.parent / "AURA" / "target" / "debug" / "aura.exe"

FORBIDDEN_EXTS = {
    ".apk", ".jar", ".so", ".ko", ".odex", ".vdex", ".art",
    ".img", ".zip", ".jks", ".keystore", ".p12", ".pk8",
}


# ── Helpers for synthetic fixtures ───────────────────────────────────────────

def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_field_varint(field_no: int, val: int) -> bytes:
    return _pb_varint((field_no << 3) | 0) + _pb_varint(val)


def _pb_field_bytes(field_no: int, payload: bytes) -> bytes:
    return _pb_varint((field_no << 3) | 2) + _pb_varint(len(payload)) + payload


def _build_synthetic_crau_ota(out_zip: Path) -> dict[str, bytes]:
    """Build a STORE-compressed OTA ZIP containing a valid CrAU v2 payload.bin."""
    block_size = 4096
    product_data = b"PRODUCT_BLOCK_0".ljust(block_size, b"\x11") + (b"\x00" * block_size)
    system_ext_data = b"SYSEXT_BLOCK_0".ljust(block_size, b"\x22")
    system_data = b"SYSTEM_BLOCK_0".ljust(block_size, b"\x33")
    vendor_data = b"VENDOR_MUST_NOT_BE_READ".ljust(block_size, b"\x99")

    blob = bytearray()
    parts_pb = b""

    def add_partition(name: str, full_bytes: bytes, ops: list[tuple[int, int, int, bytes]]) -> None:
        nonlocal parts_pb
        info_pb = _pb_field_varint(1, len(full_bytes)) + _pb_field_bytes(2, hashlib.sha256(full_bytes).digest())
        part_pb = _pb_field_bytes(1, name.encode("utf-8")) + _pb_field_bytes(7, info_pb)
        for op_type, start_blk, num_blk, payload in ops:
            offset = len(blob)
            blob.extend(payload)
            ext_pb = _pb_field_varint(1, start_blk) + _pb_field_varint(2, num_blk)
            op_pb = (
                _pb_field_varint(1, op_type)
                + _pb_field_varint(2, offset)
                + _pb_field_varint(3, len(payload))
                + _pb_field_bytes(6, ext_pb)
            )
            part_pb += _pb_field_bytes(8, op_pb)
        parts_pb += _pb_field_bytes(13, part_pb)

    add_partition(
        "product",
        product_data,
        [
            (fetch_pixel_range.OP_REPLACE, 0, 1, product_data[:block_size]),
            (fetch_pixel_range.OP_ZERO, 1, 1, b""),
        ],
    )
    add_partition(
        "system_ext",
        system_ext_data,
        [(fetch_pixel_range.OP_REPLACE_BZ, 0, 1, bz2.compress(system_ext_data))],
    )
    add_partition(
        "system",
        system_data,
        [(fetch_pixel_range.OP_REPLACE_XZ, 0, 1, lzma.compress(system_data))],
    )
    add_partition(
        "vendor",
        vendor_data,
        [(fetch_pixel_range.OP_REPLACE, 0, 1, vendor_data)],
    )

    manifest = _pb_field_varint(3, block_size) + parts_pb
    header = b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0)
    payload_bin = header + manifest + bytes(blob)

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("META-INF/com/android/metadata", "ota-type=AB\n")
        zf.writestr("payload.bin", payload_bin)

    return {
        "product": product_data,
        "system_ext": system_ext_data,
        "system": system_data,
        "vendor": vendor_data,
    }


def _make_mock_apk(
    apk_path: Path,
    package_id: str,
    *,
    include_dex: bool = True,
    uses_libraries: list[str] | None = None,
    is_rro: bool = False,
    has_code: bool = True,
    cert_sha256: str | None = None,
) -> None:
    apk_path.parent.mkdir(parents=True, exist_ok=True)
    meta = {
        "package_id": package_id,
        "version_code": 100,
        "uses_libraries": uses_libraries or [],
        "is_rro": is_rro,
        "has_code": has_code,
    }
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"MANIFEST")
        zf.writestr("aura-apk-meta.json", json.dumps(meta))
        if include_dex:
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 16)
        if cert_sha256 is not None:
            zf.writestr("aura-apk-cert.sha256", cert_sha256)


def _make_minimal_elf64_with_dt_needed(out_so: Path, needed_lib: str) -> None:
    """Create a tiny valid ELF64 file with a single DT_NEEDED entry."""
    out_so.parent.mkdir(parents=True, exist_ok=True)
    strtab = b"\x00" + needed_lib.encode("utf-8") + b"\x00"
    strtab_off = 0x100
    dyn_off = 0x80
    # 3 dynamic entries: DT_STRTAB, DT_NEEDED, DT_NULL (16 bytes each = 48 bytes)
    dynamic = (
        struct.pack("<qQ", 5, strtab_off)
        + struct.pack("<qQ", 1, 1)
        + struct.pack("<qQ", 0, 0)
    )
    # Two program headers: PT_LOAD (maps whole file at vaddr 0), PT_DYNAMIC
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x200, 0x200, 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dynamic), len(dynamic), 8)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 183, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    # Actually place phdrs immediately after 64-byte ehdr: 64 + 2*56 = 176 (0xB0)
    # Move dyn_off & strtab_off past 0xB0
    dyn_off = 0xC0
    strtab_off = 0x100
    # 4 dynamic entries: DT_STRTAB (5), DT_STRSZ (10), DT_NEEDED (1), DT_NULL (0)
    dynamic = (
        struct.pack("<qQ", 5, strtab_off)
        + struct.pack("<qQ", 10, len(strtab))
        + struct.pack("<qQ", 1, 1)
        + struct.pack("<qQ", 0, 0)
    )
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dynamic), len(dynamic), 8)
    buf = bytearray(0x200)
    buf[0:64] = ehdr
    buf[64:120] = ph_load
    buf[120:176] = ph_dyn
    buf[dyn_off : dyn_off + len(dynamic)] = dynamic
    buf[strtab_off : strtab_off + len(strtab)] = strtab
    out_so.write_bytes(bytes(buf))


class TestAuraGAppsPipeline(unittest.TestCase):
    def test_zero_blob_repo_hygiene(self) -> None:
        for p in REPO_ROOT.rglob("*"):
            if ".git" in p.parts or "__pycache__" in p.parts:
                continue
            if p.is_file():
                name_l = p.name.lower()
                self.assertFalse(
                    p.suffix.lower() in FORBIDDEN_EXTS or name_l.endswith((".tar.zst", ".tar.lz4")),
                    f"Forbidden binary file found in repo: {p}",
                )

    def test_recipes_and_sources_schema(self) -> None:
        sources = sorted((REPO_ROOT / "sources").glob("*.toml"))
        self.assertGreaterEqual(len(sources), 2)
        for sp in sources:
            data = tomllib.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(data.get("schema_version"), 1)

        blocklist = extract_modules.load_blocklist(REPO_ROOT / "recipes" / "blocklist.toml")
        self.assertIn("oat/*", blocklist["path_patterns"])
        self.assertIn("*SystemUIGoogle*", blocklist["path_patterns"])

        modules = extract_modules.load_recipes(REPO_ROOT / "recipes")
        ids = [m["id"] for m in modules]
        item_ids = [m["item_id"] for m in modules]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate module IDs")
        self.assertEqual(len(item_ids), len(set(item_ids)), "Duplicate item IDs")

        item_set = set(item_ids)
        dep_graph: dict[str, list[str]] = {}
        for m in modules:
            for dep in m.get("depends", []):
                self.assertIn(dep, item_set, f"Unknown depends '{dep}' in {m['id']}")
            for conf in m.get("conflicts", []):
                self.assertIn(conf, item_set, f"Unknown conflict '{conf}' in {m['id']}")
            for app in m.get("apps", []):
                for g in app.get("folder_globs", []):
                    g_norm = str(g).replace("\\", "/").lstrip("/")
                    if app.get("is_rro") or g_norm == "overlay" or g_norm.startswith("overlay/"):
                        self.assertTrue(
                            extract_modules.is_safe_overlay_glob(g_norm),
                            f"Overly broad overlay glob '{g}' in {m['id']}/{app.get('name')}",
                        )
            dep_graph[m["item_id"]] = list(m.get("depends", []))

        # Cycle detection
        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(node: str) -> None:
            self.assertNotIn(node, visiting, f"Cycle detected at {node}")
            if node in visited:
                return
            visiting.add(node)
            for nxt in dep_graph.get(node, []):
                dfs(nxt)
            visiting.remove(node)
            visited.add(node)

        for n in dep_graph:
            dfs(n)

    def test_fetch_pixel_range_crau_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ota_zip = root / "pixel-ota.zip"
            expected = _build_synthetic_crau_ota(ota_zip)
            seen_parts: list[str] = []

            def fake_extractor(part: str, img_path: Path, dst: Path) -> None:
                seen_parts.append(part)
                self.assertTrue(img_path.exists())
                raw = img_path.read_bytes()
                self.assertEqual(raw, expected[part])
                dst.mkdir(parents=True, exist_ok=True)
                (dst / "extracted.bin").write_bytes(b"ok")
                if part == "system":
                    (dst / "etc" / "permissions").mkdir(parents=True, exist_ok=True)
                    (dst / "etc" / "permissions" / "keep.xml").write_text("<permissions/>", encoding="utf-8")
                    (dst / "app").mkdir(parents=True, exist_ok=True)
                    (dst / "app" / "drop.txt").write_text("drop", encoding="utf-8")
                elif part in ("product", "system_ext"):
                    # Seed oat/, 32-bit lib/, and blocklisted etc/ dirs to verify immediate pruning
                    (dst / "priv-app" / "Demo" / "oat" / "arm64").mkdir(parents=True, exist_ok=True)
                    (dst / "priv-app" / "Demo" / "oat" / "arm64" / "Demo.odex").write_bytes(b"ODEX")
                    (dst / "priv-app" / "Demo" / "lib" / "armeabi-v7a").mkdir(parents=True, exist_ok=True)
                    (dst / "priv-app" / "Demo" / "lib" / "armeabi-v7a" / "lib32.so").write_bytes(b"32")
                    (dst / "priv-app" / "Demo" / "lib" / "arm64").mkdir(parents=True, exist_ok=True)
                    (dst / "priv-app" / "Demo" / "lib" / "arm64" / "lib64.so").write_bytes(b"64")
                    (dst / "lib").mkdir(parents=True, exist_ok=True)
                    (dst / "lib" / "libroot32.so").write_bytes(b"32")
                    for bdir in ("firmware", "felica", "CarrierSettings"):
                        (dst / "etc" / bdir).mkdir(parents=True, exist_ok=True)
                        (dst / "etc" / bdir / "blob.bin").write_bytes(b"BLOCK")

            out_dir = root / "extracted"
            work_dir = root / "work"
            report = fetch_pixel_range.fetch_and_extract_partitions(
                source=str(ota_zip),
                out_dir=out_dir,
                work_dir=work_dir,
                extractor=fake_extractor,
            )
            self.assertEqual(seen_parts, ["system", "system_ext", "product"])
            self.assertNotIn("vendor", report["partitions"])
            # Extract-and-burn: no lingering .img files
            self.assertEqual(list(work_dir.glob("*.img")), [])
            # System pruning kept etc/permissions and dropped app/drop.txt
            self.assertTrue((out_dir / "system" / "etc" / "permissions" / "keep.xml").exists())
            self.assertFalse((out_dir / "system" / "app" / "drop.txt").exists())
            # product & system_ext immediate pruning dropped oat/, 32-bit lib/, and blocklist etc/ dirs while keeping arm64
            for part in ("product", "system_ext"):
                pdir = out_dir / part
                self.assertFalse((pdir / "priv-app" / "Demo" / "oat").exists())
                self.assertFalse((pdir / "priv-app" / "Demo" / "lib" / "armeabi-v7a").exists())
                self.assertFalse((pdir / "lib").exists())
                self.assertTrue((pdir / "priv-app" / "Demo" / "lib" / "arm64" / "lib64.so").exists())
                for bdir in ("firmware", "felica", "CarrierSettings"):
                    self.assertFalse((pdir / "etc" / bdir).exists())
            # Explicitly forbid vendor requests
            with self.assertRaises(ValueError):
                fetch_pixel_range.fetch_and_extract_partitions(
                    source=str(ota_zip),
                    out_dir=out_dir,
                    work_dir=work_dir,
                    partitions=["vendor"],
                    extractor=fake_extractor,
                )

    def test_extract_modules_slicing_and_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ext = root / "extracted"
            # GMS Core APK + oat/ + 32-bit lib
            gms_dir = ext / "product" / "priv-app" / "PrebuiltGmsCoreSc"
            _make_mock_apk(gms_dir / "PrebuiltGmsCoreSc.apk", "com.google.android.gms")
            (gms_dir / "oat" / "arm64").mkdir(parents=True)
            (gms_dir / "oat" / "arm64" / "PrebuiltGmsCoreSc.odex").write_bytes(b"ODEX")
            (gms_dir / "lib" / "armeabi-v7a").mkdir(parents=True)
            (gms_dir / "lib" / "armeabi-v7a" / "lib32.so").write_bytes(b"32")
            (gms_dir / "lib" / "arm64-v8a").mkdir(parents=True)
            (gms_dir / "lib" / "arm64-v8a" / "lib64.so").write_bytes(b"64")

            # Blocklisted SystemUIGoogle (must be ignored/rejected)
            sysui_dir = ext / "system_ext" / "priv-app" / "SystemUIGoogle"
            _make_mock_apk(sysui_dir / "SystemUIGoogle.apk", "com.android.systemui.google")

            # Multi-package privapp permissions XML
            perm_dir = ext / "product" / "etc" / "permissions"
            perm_dir.mkdir(parents=True)
            (perm_dir / "privapp-permissions-google.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<permissions>
  <privapp-permissions package="com.google.android.gms">
    <permission name="android.permission.DUMP"/>
  </privapp-permissions>
  <privapp-permissions package="com.unrelated.bloat">
    <permission name="android.permission.REBOOT"/>
  </privapp-permissions>
</permissions>
""",
                encoding="utf-8",
            )

            staging = root / "staging"
            rep = extract_modules.extract_all_modules(ext, REPO_ROOT / "recipes", staging)
            self.assertIn("core_gms", rep["modules"])
            self.assertTrue(len(rep["blocked_ignored"]) >= 1)
            # oat/ & lib32 stripped; arm64 preserved
            self.assertFalse(any(staging.rglob("*.odex")))
            self.assertFalse(any("armeabi-v7a" in p.as_posix() for p in staging.rglob("*")))
            self.assertTrue(any(p.name == "lib64.so" for p in staging.rglob("*.so")))
            # XML permission sliced to ONLY com.google.android.gms
            sliced_xml = staging / "core_gms" / "product" / "etc" / "permissions" / "privapp-permissions-aura-core_gms.xml"
            self.assertTrue(sliced_xml.exists())
            parsed = ET.parse(sliced_xml).getroot()
            pkgs = [el.attrib["package"] for el in parsed.findall("privapp-permissions")]
            self.assertEqual(pkgs, ["com.google.android.gms"])
            # Curated feature XML emitted
            feat_xml = staging / "core_gms" / "product" / "etc" / "sysconfig" / "aura-pixel-core_gms.xml"
            self.assertTrue(feat_xml.exists())

    def test_validate_payload_anti_bootloop_gates(self) -> None:
        microg_cfg = tomllib.loads((REPO_ROOT / "sources" / "microg.toml").read_text(encoding="utf-8"))
        good_pin = microg_cfg["pinned_cert_sha256"][0]

        def make_clean_staging(staging: Path) -> None:
            _make_mock_apk(staging / "core_gms" / "product" / "priv-app" / "GmsCore" / "GmsCore.apk", "com.google.android.gms")
            _make_mock_apk(
                staging / "google_webview" / "product" / "overlay" / "GoogleWebViewOverlay" / "GoogleWebViewOverlay.apk",
                "com.google.android.overlay.googlewebview",
                include_dex=False,
                is_rro=True,
            )
            _make_mock_apk(
                staging / "core_microg" / "product" / "priv-app" / "GmsCore" / "GmsCore.apk",
                "com.google.android.gms",
                cert_sha256=good_pin,
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Clean passes (including DEX-less RRO overlay & pinned MicroG)
            clean = root / "clean"
            make_clean_staging(clean)
            res = validate_payload.validate_staging(
                clean, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertTrue(res["ok"], f"Expected clean pass, got: {res['errors']}")

            # 2. Missing classes.dex in non-RRO APK
            nodex = root / "nodex"
            make_clean_staging(nodex)
            _make_mock_apk(nodex / "gboard" / "product" / "app" / "LatinIMEGooglePrebuilt" / "LatinIMEGooglePrebuilt.apk", "com.google.android.inputmethod.latin", include_dex=False)
            res = validate_payload.validate_staging(
                nodex, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("classes.dex" in e for e in res["errors"]))

            # 3. Leftover oat/ artifact
            oat_bad = root / "oat"
            make_clean_staging(oat_bad)
            oat_file = oat_bad / "core_gms" / "product" / "priv-app" / "GmsCore" / "oat" / "arm64" / "GmsCore.odex"
            oat_file.parent.mkdir(parents=True)
            oat_file.write_bytes(b"ODEX")
            res = validate_payload.validate_staging(
                oat_bad, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("oat" in e for e in res["errors"]))

            # 4. Missing non-optional <uses-library>
            lib_bad = root / "lib_bad"
            make_clean_staging(lib_bad)
            _make_mock_apk(
                lib_bad / "google_dialer" / "product" / "priv-app" / "GoogleDialer" / "GoogleDialer.apk",
                "com.google.android.dialer",
                uses_libraries=["com.google.android.dialer.support"],
            )
            res = validate_payload.validate_staging(
                lib_bad, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("uses-library" in e for e in res["errors"]))

            # 5. Forbidden vendor DT_NEEDED in arm64 ELF64 .so
            so_bad = root / "so_bad"
            make_clean_staging(so_bad)
            _make_minimal_elf64_with_dt_needed(
                so_bad / "core_gms" / "product" / "priv-app" / "GmsCore" / "lib" / "arm64-v8a" / "libfoo.so",
                "libedgetpu_client.so",
            )
            res = validate_payload.validate_staging(
                so_bad, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("DT_NEEDED" in e for e in res["errors"]))

            # 6. Malformed XML
            xml_bad = root / "xml_bad"
            make_clean_staging(xml_bad)
            bad_xml = xml_bad / "core_gms" / "product" / "etc" / "permissions" / "broken.xml"
            bad_xml.parent.mkdir(parents=True)
            bad_xml.write_text("<permissions><unclosed>", encoding="utf-8")
            res = validate_payload.validate_staging(
                xml_bad, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("malformed XML" in e for e in res["errors"]))

            # 7. Blocklist hit
            bl_bad = root / "bl_bad"
            make_clean_staging(bl_bad)
            _make_mock_apk(
                bl_bad / "core_gms" / "system_ext" / "priv-app" / "SystemUIGoogle" / "SystemUIGoogle.apk",
                "com.android.systemui.google",
            )
            res = validate_payload.validate_staging(
                bl_bad, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("blocklist" in e for e in res["errors"]))

            # 8. MicroG signing cert mismatch
            mg_bad = root / "mg_bad"
            make_clean_staging(mg_bad)
            _make_mock_apk(
                mg_bad / "core_microg" / "product" / "priv-app" / "GmsCore" / "GmsCore.apk",
                "com.google.android.gms",
                cert_sha256="00" * 32,
            )
            res = validate_payload.validate_staging(
                mg_bad, REPO_ROOT / "recipes", REPO_ROOT / "sources" / "microg.toml", allow_test_microg_marker=True
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("MicroG cert pin" in e for e in res["errors"]))

    def test_build_chunks_assemble_and_aura_cli_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            staging = root / "staging"
            # Create two modules with non-trivial compressible payloads
            gms_apk = staging / "core_gms" / "product" / "priv-app" / "PrebuiltGmsCore" / "PrebuiltGmsCore.apk"
            gms_apk.parent.mkdir(parents=True)
            gms_apk.write_bytes(b"GMS_PAYLOAD_" * 5000)
            wp_apk = staging / "pixel_wallpapers" / "product" / "priv-app" / "WallpaperPickerGoogle" / "WallpaperPickerGoogle.apk"
            wp_apk.parent.mkdir(parents=True)
            wp_apk.write_bytes(bytes((i * 37) % 256 for i in range(60000)))

            dist = root / "dist"
            build_rep = build_chunks.build_chunks_and_catalog(
                staging_dir=staging,
                out_dir=dist,
                api_level=35,
                release_tag="api35-20261220",
                base_url="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps/releases/download/api35-20261220",
                zstd_level=16,
                sign_key_hex=TEST_SEED_HEX,
            )
            self.assertEqual(build_rep["ed25519_pubkey"], TEST_PUBKEY_HEX)
            catalog_path = Path(str(build_rep["catalog_path"]))
            sig_path = Path(str(build_rep["sig_path"]))
            self.assertTrue(catalog_path.exists())
            self.assertTrue(sig_path.exists())

            asm_rep = assemble_packages.assemble_packages(
                recipes_dir=REPO_ROOT / "recipes",
                chunks_root=dist,
                out_dir=root / "pkgs",
                api_level=35,
                date_tag="20261220",
                ed25519_pubkey=TEST_PUBKEY_HEX,
                catalog_url="https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps/releases/latest/download/catalog-api35.toml",
                addon_d_template=REPO_ROOT / "templates" / "70-aura-gapps.sh.in",
                aura_bin=AURA_EXE if AURA_EXE.exists() else None,
                profile="thin",
                verify_with_aura=False,
            )
            offline_zip = Path(str(asm_rep["offline_zip"]))
            online_zip = Path(str(asm_rep["online_zip"]))
            self.assertTrue(offline_zip.exists())
            self.assertTrue(online_zip.exists())
            self.assertLess(online_zip.stat().st_size, offline_zip.stat().st_size)

            if AURA_EXE.exists():
                sig_hex = sig_path.read_text(encoding="utf-8").strip()
                p_cat = subprocess.run(
                    [str(AURA_EXE), "verify", str(catalog_path), "--pubkey", TEST_PUBKEY_HEX, "--sig", sig_hex],
                    capture_output=True, text=True,
                )
                self.assertEqual(p_cat.returncode, 0, f"aura verify catalog failed: {p_cat.stdout}\n{p_cat.stderr}")

                chunk_info = build_rep["chunks"][0]
                chunk_file = dist / "chunks" / "api35" / chunk_info["filename"]
                p_chk = subprocess.run(
                    [str(AURA_EXE), "verify", str(chunk_file), "--sha256", chunk_info["sha256"]],
                    capture_output=True, text=True,
                )
                self.assertEqual(p_chk.returncode, 0, f"aura verify chunk failed: {p_chk.stdout}\n{p_chk.stderr}")

                p_off = subprocess.run([str(AURA_EXE), "inspect", str(offline_zip)], capture_output=True, text=True)
                self.assertEqual(p_off.returncode, 0, f"aura inspect offline failed: {p_off.stdout}\n{p_off.stderr}")

                p_on = subprocess.run([str(AURA_EXE), "inspect", str(online_zip)], capture_output=True, text=True)
                self.assertEqual(p_on.returncode, 0, f"aura inspect online failed: {p_on.stdout}\n{p_on.stderr}")

    def test_prune_system_partition_symlinks_and_restrictive_modes(self) -> None:
        import os
        import stat
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside_secret"
            outside.mkdir()
            sentinel = outside / "do_not_touch.txt"
            sentinel.write_text("host-data", encoding="utf-8")

            sys_dir = root / "system"
            keep_perm = sys_dir / "system" / "etc" / "permissions" / "privapp-permissions-google.xml"
            keep_sys = sys_dir / "system" / "etc" / "sysconfig" / "google.xml"
            keep_perm.parent.mkdir(parents=True)
            keep_sys.parent.mkdir(parents=True)
            keep_perm.write_text("<permissions/>", encoding="utf-8")
            keep_sys.write_text("<config/>", encoding="utf-8")

            # Restrictive EROFS-style directories (mnt 0555, data 0000 on POSIX)
            mnt_dir = sys_dir / "mnt"
            mnt_file = mnt_dir / "dummy.txt"
            mnt_dir.mkdir()
            mnt_file.write_text("mnt", encoding="utf-8")
            data_dir = sys_dir / "data"
            data_file = data_dir / "secret.txt"
            data_dir.mkdir()
            data_file.write_text("data", encoding="utf-8")

            # Empty unused ancestor that should be pruned away
            empty_dir = sys_dir / "system" / "app"
            empty_dir.mkdir(parents=True)

            symlink_path = sys_dir / "d"
            created_real_symlink = False
            try:
                os.symlink(outside.resolve(), symlink_path, target_is_directory=True)
                created_real_symlink = True
            except OSError:
                # Non-Developer-Mode Windows: create a dir placeholder and simulate symlink semantics
                symlink_path.mkdir()

            if os.name == "posix":
                os.chmod(mnt_file, 0o444)
                os.chmod(mnt_dir, 0o555)
                os.chmod(data_file, 0o000)
                os.chmod(data_dir, 0o000)
                os.chmod(outside, 0o000)
            else:
                os.chmod(mnt_file, stat.S_IREAD)
                os.chmod(mnt_dir, stat.S_IREAD)
                os.chmod(data_file, stat.S_IREAD)
                os.chmod(data_dir, stat.S_IREAD)

            try:
                if created_real_symlink:
                    fetch_pixel_range._prune_system_partition(sys_dir)
                else:
                    real_islink = os.path.islink
                    real_unlink = os.unlink
                    unlinked: list[str] = []

                    def fake_islink(p: str | os.PathLike[str]) -> bool:
                        if os.fspath(p) == os.fspath(symlink_path):
                            return True
                        return real_islink(p)

                    def fake_unlink(p: str | os.PathLike[str]) -> None:
                        if os.fspath(p) == os.fspath(symlink_path):
                            unlinked.append(os.fspath(p))
                            os.rmdir(p)
                            return
                        real_unlink(p)

                    with mock.patch("os.path.islink", side_effect=fake_islink), mock.patch(
                        "os.unlink", side_effect=fake_unlink
                    ):
                        fetch_pixel_range._prune_system_partition(sys_dir)
                    self.assertIn(os.fspath(symlink_path), unlinked)
            finally:
                if os.name == "posix":
                    os.chmod(outside, 0o700)

            self.assertTrue(keep_perm.exists())
            self.assertTrue(keep_sys.exists())
            self.assertFalse(symlink_path.exists())
            self.assertFalse(mnt_dir.exists())
            self.assertFalse(data_dir.exists())
            self.assertFalse(empty_dir.exists())
            # External target directory must remain completely untouched
            self.assertTrue(outside.exists())
            self.assertTrue(sentinel.exists())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "host-data")

    def test_detect_image_filesystem_and_ext4_dispatch(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Sparse image (magic at 0x000)
            sparse_img = root / "sparse.img"
            buf = bytearray(2048)
            buf[0:4] = b"\x3a\xff\x26\xed"
            sparse_img.write_bytes(bytes(buf))
            self.assertEqual(fetch_pixel_range.detect_image_filesystem(sparse_img), "sparse")

            # 2. EROFS image (magic at 0x400)
            erofs_img = root / "erofs.img"
            buf = bytearray(2048)
            buf[0x400:0x404] = b"\xe2\xe1\xf5\xe0"
            erofs_img.write_bytes(bytes(buf))
            self.assertEqual(fetch_pixel_range.detect_image_filesystem(erofs_img), "erofs")

            # 3. EXT4 image (magic at 0x438)
            ext4_img = root / "ext4.img"
            buf = bytearray(2048)
            buf[0x438:0x43A] = b"\x53\xef"
            ext4_img.write_bytes(bytes(buf))
            self.assertEqual(fetch_pixel_range.detect_image_filesystem(ext4_img), "ext4")

            # 4. Unknown image -> "unknown" + diagnostic RuntimeError
            unk_img = root / "unknown.img"
            unk_img.write_bytes(b"\x00" * 2048)
            self.assertEqual(fetch_pixel_range.detect_image_filesystem(unk_img), "unknown")
            diag = fetch_pixel_range.describe_image_header(unk_img)
            self.assertIn("size=2048 bytes", diag)
            self.assertIn("@0x000=00000000", diag)
            self.assertIn("@0x400=00000000", diag)
            self.assertIn("@0x438=0000", diag)
            with self.assertRaises(RuntimeError) as ctx:
                fetch_pixel_range.default_image_extractor("system", unk_img, root / "out_unk")
            self.assertIn("@0x438=0000", str(ctx.exception))

            # 5. EXT4 dispatch via debugfs
            out_ext4 = root / "out_ext4"
            calls: list[list[str]] = []

            def fake_run_debugfs(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[0] == "debugfs":
                    (out_ext4 / "system" / "etc" / "permissions").mkdir(parents=True, exist_ok=True)
                    (out_ext4 / "system" / "etc" / "permissions" / "ok.xml").write_text("<permissions/>", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name == "debugfs" else None), mock.patch(
                "subprocess.run", side_effect=fake_run_debugfs
            ):
                fetch_pixel_range.default_image_extractor("system", ext4_img, out_ext4)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], "debugfs")
            self.assertIn("rdump / ", calls[0][2])
            self.assertTrue((out_ext4 / "system" / "etc" / "permissions" / "ok.xml").exists())

            # 6. EXT4 fallback to 7z when debugfs leaves destination empty
            out_7z = root / "out_7z"
            fb_calls: list[list[str]] = []

            def fake_run_7z_fallback(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                fb_calls.append(cmd)
                if cmd[0] == "7z":
                    (out_7z / "etc" / "sysconfig").mkdir(parents=True, exist_ok=True)
                    (out_7z / "etc" / "sysconfig" / "google.xml").write_text("<config/>", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch(
                "shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("debugfs", "7z") else None
            ), mock.patch("subprocess.run", side_effect=fake_run_7z_fallback):
                fetch_pixel_range.default_image_extractor("system", ext4_img, out_7z)
            self.assertEqual([c[0] for c in fb_calls], ["debugfs", "7z"])
            self.assertTrue((out_7z / "etc" / "sysconfig" / "google.xml").exists())

            # 7. Sparse -> simg2img -> ext4 -> debugfs, and temp .raw removed
            out_sparse = root / "out_sparse"
            sp_calls: list[list[str]] = []

            def fake_run_sparse(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                sp_calls.append(cmd)
                if cmd[0] == "simg2img":
                    Path(cmd[2]).write_bytes(ext4_img.read_bytes())
                elif cmd[0] == "debugfs":
                    (out_sparse / "etc" / "permissions").mkdir(parents=True, exist_ok=True)
                    (out_sparse / "etc" / "permissions" / "sp.xml").write_text("<permissions/>", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch(
                "shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("simg2img", "debugfs") else None
            ), mock.patch("subprocess.run", side_effect=fake_run_sparse):
                fetch_pixel_range.default_image_extractor("system", sparse_img, out_sparse)
            self.assertEqual([c[0] for c in sp_calls], ["simg2img", "debugfs"])
            self.assertFalse(sparse_img.with_name(f"{sparse_img.name}.raw").exists())
            self.assertTrue((out_sparse / "etc" / "permissions" / "sp.xml").exists())

    def test_range_coalescing_reduces_requests_and_matches_sha256(self) -> None:
        block_size = 4096
        # Build a 12-block product partition with 10 data ops + 2 interleaved OP_ZERO ops
        blocks: list[bytes] = []
        blob = bytearray()
        ops: list[fetch_pixel_range.InstallOperation] = []

        for idx in range(12):
            if idx in (3, 8):
                blocks.append(b"\x00" * block_size)
                ops.append(
                    fetch_pixel_range.InstallOperation(
                        op_type=fetch_pixel_range.OP_ZERO,
                        data_offset=0,
                        data_length=0,
                        dst_extents=[fetch_pixel_range.Extent(start_block=idx, num_blocks=1)],
                    )
                )
            else:
                raw_blk = f"BLOCK_{idx:02d}_".encode("ascii") * (block_size // 9)
                raw_blk = raw_blk[:block_size].ljust(block_size, b"X")
                blocks.append(raw_blk)
                if idx == 6:
                    # Insert a small 2 KB gap (<= 64 KB) that must still coalesce
                    blob.extend(b"\xaa" * 2048)
                elif idx == 10:
                    # Insert a large 128 KB gap (> 64 KB) that must split into a 2nd batch
                    blob.extend(b"\xbb" * (128 * 1024))
                off = len(blob)
                if idx % 2 == 0:
                    payload = bz2.compress(raw_blk)
                    op_type = fetch_pixel_range.OP_REPLACE_BZ
                else:
                    payload = raw_blk
                    op_type = fetch_pixel_range.OP_REPLACE
                blob.extend(payload)
                ops.append(
                    fetch_pixel_range.InstallOperation(
                        op_type=op_type,
                        data_offset=off,
                        data_length=len(payload),
                        dst_extents=[fetch_pixel_range.Extent(start_block=idx, num_blocks=1)],
                    )
                )

        expected_img = b"".join(blocks)
        expected_sha = hashlib.sha256(expected_img).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            blob_file = root / "payload.bin"
            blob_file.write_bytes(bytes(blob))

            manifest = fetch_pixel_range.PayloadManifest(
                version=2,
                block_size=block_size,
                manifest_size=0,
                metadata_signature_size=0,
                data_blob_offset=0,
                partitions={
                    "product": fetch_pixel_range.PartitionPlan(
                        name="product",
                        size=len(expected_img),
                        expected_sha256=expected_sha,
                        operations=ops,
                    )
                },
            )
            out_img = root / "product.img"
            with fetch_pixel_range.RangeSource(str(blob_file)) as src:
                size, sha = fetch_pixel_range.reconstruct_partition_image(src, manifest, "product", out_img)
                # 10 data ops across 1 >64 KB gap => only 2 coalesced range reads!
                self.assertEqual(src.range_requests, 2)
            self.assertEqual(size, len(expected_img))
            self.assertEqual(sha, expected_sha)
            self.assertEqual(out_img.read_bytes(), expected_img)

    def test_http_range_source_retries_on_connection_reset_and_reuses_keepalive(self) -> None:
        from unittest import mock

        payload = b"0123456789ABCDEF" * 64  # 1024 bytes
        attempts = {"get": 0, "conns": 0}

        class FakeResponse:
            def __init__(self, status: int, body: bytes, headers: list[tuple[str, str]]) -> None:
                self.status = status
                self._body = body
                self._headers = headers

            def getheaders(self) -> list[tuple[str, str]]:
                return self._headers

            def read(self) -> bytes:
                return self._body

        class FakeHTTPSConnection:
            def __init__(self, host: str, port: int | None = None, timeout: int = 120) -> None:
                attempts["conns"] += 1
                self.host = host
                self.port = port
                self.timeout = timeout
                self.closed = False
                self._last_method = ""
                self._last_headers: dict[str, str] = {}

            def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
                self._last_method = method
                self._last_headers = dict(headers or {})
                if method == "GET":
                    attempts["get"] += 1
                    if attempts["get"] <= 2:
                        raise ConnectionResetError(104, "Connection reset by peer")

            def getresponse(self) -> FakeResponse:
                if self._last_method == "HEAD":
                    return FakeResponse(
                        200,
                        b"",
                        [("Content-Length", str(len(payload))), ("Connection", "keep-alive")],
                    )
                rng = self._last_headers["Range"].removeprefix("bytes=")
                s_str, e_str = rng.split("-")
                s, e = int(s_str), int(e_str)
                return FakeResponse(206, payload[s : e + 1], [("Connection", "keep-alive")])

            def close(self) -> None:
                self.closed = True

        with mock.patch("http.client.HTTPSConnection", FakeHTTPSConnection), mock.patch("time.sleep") as mock_sleep:
            with fetch_pixel_range.HttpRangeSource(
                "https://dl.google.com/dl/android/aosp/test-ota.zip",
                max_retries=6,
                backoff_base=1.0,
            ) as src:
                self.assertEqual(src.total_size, len(payload))
                chunk1 = src.read_range(16, 143)
                chunk2 = src.read_range(144, 271)

        self.assertEqual(chunk1, payload[16:144])
        self.assertEqual(chunk2, payload[144:272])
        # 2 failed GETs + 2 successful GETs = 4 GET attempts; 2 backoff sleeps
        self.assertEqual(attempts["get"], 4)
        self.assertEqual(mock_sleep.call_count, 2)
        # Keep-alive reused the connection between chunk1 and chunk2 (1 initial + 2 reconnects after reset = 3)
        self.assertEqual(attempts["conns"], 3)

    def test_validate_payload_allows_codeless_stub_and_rejects_code_apk_without_dex(self) -> None:
        from unittest import mock

        xmltree_has_code_false = """N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    A: android:versionCode(0x0101021b)=2025
    E: application (line=10)
      A: android:hasCode(0x0101000c)=(type 0x12)0x0
      A: android:label(0x01010001)="Pixel Wallpapers"
"""
        xmltree_code_app = """N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    E: application (line=10)
      A: android:label(0x01010001)="Gboard"
"""
        self.assertEqual(validate_payload.parse_aapt2_xmltree_has_code(xmltree_has_code_false), (False, False))
        self.assertEqual(validate_payload.parse_aapt2_xmltree_has_code(xmltree_code_app), (None, False))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Stub & resource APKs (hasCode=false via aapt2 xmltree, synthetic has_code=False, recipe allow_no_dex, -Stub.apk)
            staging_ok = root / "staging_ok"
            _make_mock_apk(
                staging_ok / "google_chrome" / "product" / "app" / "Chrome-Stub" / "Chrome-Stub.apk",
                "com.android.chrome",
                include_dex=False,
                has_code=False,
            )
            _make_mock_apk(
                staging_ok / "google_webview" / "product" / "app" / "WebViewGoogle-Stub" / "WebViewGoogle-Stub.apk",
                "com.google.android.webview",
                include_dex=False,
            )
            _make_mock_apk(
                staging_ok / "google_webview" / "product" / "app" / "TrichromeLibrary-Stub" / "TrichromeLibrary-Stub.apk",
                "com.google.android.trichromelibrary",
                include_dex=False,
            )
            _make_mock_apk(
                staging_ok / "pixel_wallpapers" / "product" / "app" / "PixelThemesStub2025" / "PixelThemesStub2025.apk",
                "com.google.android.apps.customization.pixel",
                include_dex=False,
            )
            # Resource APK whose manifest sets hasCode="false" detected via aapt2 dump xmltree
            _make_mock_apk(
                staging_ok / "pixel_wallpapers" / "product" / "app" / "PixelWallpapers2025" / "PixelWallpapers2025.apk",
                "com.breel.wallpapers2025",
                include_dex=False,
            )

            def fake_aapt2_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if "xmltree" in cmd:
                    apk_arg = cmd[3]
                    if "PixelWallpapers2025.apk" in apk_arg or "Chrome-Stub.apk" in apk_arg:
                        return subprocess.CompletedProcess(cmd, 0, stdout=xmltree_has_code_false, stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout=xmltree_code_app, stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="synthetic apk")

            with mock.patch("validate_payload.shutil.which", return_value="/usr/bin/aapt2"), mock.patch(
                "validate_payload.subprocess.run", side_effect=fake_aapt2_run
            ):
                res_ok = validate_payload.validate_staging(
                    staging_ok,
                    REPO_ROOT / "recipes",
                    REPO_ROOT / "sources" / "microg.toml",
                    allow_test_microg_marker=True,
                )
            self.assertTrue(res_ok["ok"], f"Expected codeless stub/resource APKs to pass, got: {res_ok['errors']}")
            self.assertEqual(res_ok["stats"]["codeless_apks_allowed"], 5)

            # 2. Normal code APK without classes.dex MUST still fail hard
            staging_bad = root / "staging_bad"
            _make_mock_apk(
                staging_bad / "gboard" / "product" / "app" / "LatinIMEGooglePrebuilt" / "LatinIMEGooglePrebuilt.apk",
                "com.google.android.inputmethod.latin",
                include_dex=False,
            )
            with mock.patch("validate_payload.shutil.which", return_value="/usr/bin/aapt2"), mock.patch(
                "validate_payload.subprocess.run", side_effect=fake_aapt2_run
            ):
                res_bad = validate_payload.validate_staging(
                    staging_bad,
                    REPO_ROOT / "recipes",
                    REPO_ROOT / "sources" / "microg.toml",
                    allow_test_microg_marker=True,
                )
            self.assertFalse(res_bad["ok"])
            self.assertTrue(
                any("classes.dex" in e and "LatinIMEGooglePrebuilt.apk" in e for e in res_bad["errors"]),
                f"Expected classes.dex failure for normal code APK, got: {res_bad['errors']}",
            )

    def test_extract_modules_google_webview_overlay_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ext = root / "extracted"

            # WebView stub + flat product/overlay/ layout matching real Pixel images
            _make_mock_apk(
                ext / "product" / "app" / "WebViewGoogle-Stub" / "WebViewGoogle-Stub.apk",
                "com.google.android.webview",
                include_dex=False,
                has_code=False,
            )
            overlay_dir = ext / "product" / "overlay"
            _make_mock_apk(
                overlay_dir / "GoogleWebViewOverlay.apk",
                "com.google.android.overlay.googlewebview",
                include_dex=False,
                is_rro=True,
            )
            _make_mock_apk(
                overlay_dir / "Flipendo__mustang__auto_generated_rro_product.apk",
                "com.google.android.flipendo.auto_generated_rro_product",
                include_dex=False,
                is_rro=True,
            )
            _make_mock_apk(
                overlay_dir / "WifiOverlayMuzel" / "PixelWifiOverlay2025.apk",
                "com.google.android.wifi.resources.pixel",
                include_dex=False,
                is_rro=True,
            )
            _make_mock_apk(
                overlay_dir / "SettingsGoogle__mustang__auto_generated_rro_product.apk",
                "com.google.android.settings.auto_generated_rro_product",
                include_dex=False,
                is_rro=True,
            )
            _make_mock_apk(
                overlay_dir / "UnrelatedOverlay.apk",
                "com.example.unrelated.overlay",
                include_dex=False,
                is_rro=True,
            )

            staging = root / "staging"
            rep = extract_modules.extract_all_modules(ext, REPO_ROOT / "recipes", staging)
            self.assertIn("google_webview", rep["modules"])

            staged_overlay_dir = staging / "google_webview" / "product" / "overlay"
            self.assertTrue(staged_overlay_dir.exists())
            staged_overlays = sorted(
                p.relative_to(staged_overlay_dir).as_posix()
                for p in staged_overlay_dir.rglob("*")
                if p.is_file()
            )
            self.assertEqual(staged_overlays, ["GoogleWebViewOverlay.apk"])

            # Validation gate must also pass cleanly with zero blocklist hits
            val = validate_payload.validate_staging(
                staging,
                REPO_ROOT / "recipes",
                REPO_ROOT / "sources" / "microg.toml",
                allow_test_microg_marker=True,
            )
            self.assertTrue(val["ok"], f"Expected clean validation for google_webview, got: {val['errors']}")


if __name__ == "__main__":
    unittest.main()

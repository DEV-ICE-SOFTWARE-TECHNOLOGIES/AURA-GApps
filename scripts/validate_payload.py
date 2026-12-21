#!/usr/bin/env python3
"""Anti-Bootloop CI Gate for staged AURA GApps modules.

Fails hard (exit code != 0) if ANY gate fails:
  1. DEX Integrity: every non-RRO APK contains classes.dex; zero oat/.odex/.vdex/.art.
  2. uses-library Completeness: every non-optional <uses-library> is either standard
     AOSP or provided by framework/*.jar + etc/permissions/*.xml in the module or its
     transitive `depends` chain.
  3. readelf DT_NEEDED Check: arm64 .so files must not reference forbidden Pixel vendor
     libraries (uses `readelf -d` if available, plus pure-Python ELF64 fallback).
  4. XML Well-formedness & Blocklist Gate: every XML parses cleanly and zero blocklist
     patterns exist anywhere in staging.
  5. MicroG Signature Pinning: verifies staged MicroG APKs against sources/microg.toml.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import shutil
import struct
import subprocess
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from extract_modules import (
    ApkMeta,
    _matches_app_rule,
    inspect_apk,
    is_blocklisted_package,
    is_blocklisted_path,
    load_blocklist,
    load_recipes,
)
from fetch_microg import verify_apk_cert_pin

DT_NEEDED_RE = re.compile(r"\(NEEDED\).*\[([^\]]+)\]")
XMLTREE_ELEMENT_RE = re.compile(r"^(\s*)E:\s*([^\s(]+)")
XMLTREE_HAS_CODE_RE = re.compile(
    r"^\s*A:\s*(?:[^\s=:]*:)?hasCode(?:\([^)]*\))?\s*=\s*(?:\(type\s+0x12\)\s*)?(0x[0-9a-fA-F]+|true|false)\b",
    re.IGNORECASE,
)


def parse_aapt2_xmltree_has_code(xmltree_text: str) -> tuple[bool | None, bool]:
    """Parse `aapt2 dump xmltree` output for `<application android:hasCode=...>` and `<overlay>`.

    Returns `(has_code, is_overlay)` where `has_code` is `False` if `<application>` sets
    `android:hasCode="false"` (`(type 0x12)0x0`), `True` if explicitly true, or `None` if absent.
    """
    has_code: bool | None = None
    is_overlay = False
    in_application = False

    for line in xmltree_text.splitlines():
        em = XMLTREE_ELEMENT_RE.match(line)
        if em:
            tag = em.group(2).rsplit(":", 1)[-1]
            if tag == "overlay":
                is_overlay = True
            in_application = tag == "application"
            continue
        if in_application:
            hm = XMLTREE_HAS_CODE_RE.match(line)
            if hm:
                val = hm.group(1).lower()
                if val == "false" or (val.startswith("0x") and int(val, 16) == 0):
                    has_code = False
                else:
                    has_code = True
    return has_code, is_overlay


def inspect_apk_manifest_xmltree(apk_path: Path) -> tuple[bool | None, bool]:
    """Query `aapt2 dump xmltree` on AndroidManifest.xml to detect hasCode=false / RRO overlays."""
    aapt2 = shutil.which("aapt2")
    if not aapt2:
        return None, False

    for cmd in (
        [aapt2, "dump", "xmltree", str(apk_path), "--file", "AndroidManifest.xml"],
        [aapt2, "dump", "xmltree", str(apk_path), "AndroidManifest.xml"],
    ):
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0 and proc.stdout:
            return parse_aapt2_xmltree_has_code(proc.stdout)
    return None, False


def _recipe_allows_no_dex(meta: ApkMeta, mod_recipe: dict | None) -> bool:
    if not mod_recipe:
        return False
    if bool(mod_recipe.get("allow_no_dex", False)):
        return True
    for app_rule in mod_recipe.get("apps", []):
        if _matches_app_rule(meta, app_rule) and (
            bool(app_rule.get("allow_no_dex", False)) or bool(app_rule.get("is_rro", False))
        ):
            return True
    return False


def is_codeless_apk_allowed(
    apk_path: Path,
    meta: ApkMeta,
    mod_recipe: dict | None = None,
) -> tuple[bool, str | None]:
    """Return `(True, reason)` iff an APK is legitimately code-less (RRO, hasCode=false, or Stub)."""
    if meta.is_rro:
        return True, "rro"
    if meta.has_code is False:
        return True, "meta_hasCode=false"

    has_code_xml, is_overlay_xml = inspect_apk_manifest_xmltree(apk_path)
    if is_overlay_xml:
        return True, "manifest_overlay"
    if has_code_xml is False:
        return True, "manifest_hasCode=false"
    if has_code_xml is True:
        return False, None

    # Fallback when aapt2 is unavailable or manifest omits android:hasCode (e.g. synthetic fixtures / stubs)
    if _recipe_allows_no_dex(meta, mod_recipe):
        return True, "recipe_allow_no_dex"
    if apk_path.name.lower().endswith("-stub.apk"):
        return True, "stub_filename"
    return False, None


def _read_elf64_dt_needed_python(so_path: Path) -> list[str]:
    """Minimal pure-Python ELF64 DT_NEEDED reader (cross-platform fallback for readelf)."""
    data = so_path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return []
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != 2:  # Only ELF64 (arm64)
        return []
    endian = "<" if ei_data == 1 else ">"

    e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 54)

    dynamic_off = dynamic_size = 0
    segments: list[tuple[int, int, int]] = []  # (vaddr, offset, filesz)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            endian + "IIQQQQQQ", data, off
        )
        if p_type == 1:  # PT_LOAD
            segments.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:  # PT_DYNAMIC
            dynamic_off, dynamic_size = p_offset, p_filesz

    if not dynamic_off or not dynamic_size:
        return []

    def vaddr_to_offset(vaddr: int) -> int | None:
        for sv, so, sf in segments:
            if sv <= vaddr < sv + sf:
                return so + (vaddr - sv)
        return None

    needed_offsets: list[int] = []
    strtab_vaddr: int | None = None
    pos = dynamic_off
    end = min(len(data), dynamic_off + dynamic_size)
    while pos + 16 <= end:
        d_tag, d_val = struct.unpack_from(endian + "qQ", data, pos)
        pos += 16
        if d_tag == 0:  # DT_NULL
            break
        if d_tag == 1:  # DT_NEEDED
            needed_offsets.append(d_val)
        elif d_tag == 5:  # DT_STRTAB
            strtab_vaddr = d_val

    if strtab_vaddr is None:
        return []
    strtab_off = vaddr_to_offset(strtab_vaddr)
    if strtab_off is None:
        # In simple synthetic fixtures where strtab_vaddr == file offset
        if strtab_vaddr < len(data):
            strtab_off = strtab_vaddr
        else:
            return []

    names: list[str] = []
    for noff in needed_offsets:
        start = strtab_off + noff
        nul = data.find(b"\x00", start)
        if start < len(data) and nul > start:
            names.append(data[start:nul].decode("utf-8", errors="replace"))
    return names


def read_dt_needed(so_path: Path) -> list[str]:
    readelf = shutil.which("readelf")
    if readelf:
        proc = subprocess.run([readelf, "-d", str(so_path)], capture_output=True, text=True)
        if proc.returncode == 0:
            found = [m.group(1) for m in DT_NEEDED_RE.finditer(proc.stdout)]
            if found:
                return found
    return _read_elf64_dt_needed_python(so_path)


def _collect_provided_libraries(mod_dir: Path) -> set[str]:
    provided: set[str] = set()
    # From etc/permissions/*.xml `<library name="..." file="..."/>`
    for xml_path in mod_dir.rglob("*.xml"):
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError:
            continue
        for el in root.iter("library"):
            name = el.attrib.get("name")
            if name:
                provided.add(name)
    # Also from framework/*.jar stem fallback
    for jar in mod_dir.rglob("framework/*.jar"):
        provided.add(jar.stem)
    return provided


def _transitive_depends(mod_id: str, mod_by_id: dict[str, dict], item_to_mod: dict[str, str]) -> set[str]:
    visited: set[str] = set()
    stack = [mod_id]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        mod = mod_by_id.get(cur)
        if not mod:
            continue
        for dep_item in mod.get("depends", []):
            dep_mod = item_to_mod.get(str(dep_item), str(dep_item))
            if dep_mod not in visited:
                stack.append(dep_mod)
    return visited


def validate_staging(
    staging_dir: Path,
    recipes_dir: Path,
    microg_config: Path,
    allow_test_microg_marker: bool = False,
) -> dict[str, object]:
    blocklist = load_blocklist(recipes_dir / "blocklist.toml")
    recipes = load_recipes(recipes_dir)
    aosp_libs = set(blocklist["aosp_standard_libraries"])
    forbidden_dt = blocklist["forbidden_dt_needed"]
    microg_cfg = tomllib.loads(microg_config.read_text(encoding="utf-8"))
    pinned_microg = [str(x) for x in microg_cfg.get("pinned_cert_sha256", [])]

    mod_by_id = {str(m["id"]): m for m in recipes}
    item_to_mod = {str(m.get("item_id", m["id"])): str(m["id"]) for m in recipes}

    errors: list[str] = []
    stats = {
        "modules_checked": 0,
        "apks_checked": 0,
        "codeless_apks_allowed": 0,
        "xmls_checked": 0,
        "so_checked": 0,
        "microg_verified": 0,
    }

    if not staging_dir.exists():
        raise RuntimeError(f"Staging directory does not exist: {staging_dir}")

    mod_dirs = sorted(p for p in staging_dir.iterdir() if p.is_dir())
    provided_by_mod = {m.name: _collect_provided_libraries(m) for m in mod_dirs}

    for mod_dir in mod_dirs:
        mod_id = mod_dir.name
        stats["modules_checked"] += 1

        # Compute libraries available from this module + transitive dependencies
        available_libs = set(aosp_libs)
        for dep_id in _transitive_depends(mod_id, mod_by_id, item_to_mod):
            available_libs.update(provided_by_mod.get(dep_id, set()))

        for p in sorted(mod_dir.rglob("*")):
            rel = p.relative_to(mod_dir).as_posix()

            # 1. Zero oat/.odex/.vdex/.art & blocklist gate
            if "/oat/" in f"/{rel}" or rel.startswith("oat/"):
                errors.append(f"[{mod_id}] forbidden oat artifact: {rel}")
                continue
            if p.is_file() and p.suffix.lower() in (".odex", ".vdex", ".art"):
                errors.append(f"[{mod_id}] forbidden preopt artifact: {rel}")
                continue
            bh = is_blocklisted_path(rel, blocklist)
            if bh:
                errors.append(f"[{mod_id}] blocklist path hit '{bh}': {rel}")

            if not p.is_file():
                continue

            # 2. XML well-formedness gate
            if p.suffix.lower() == ".xml":
                stats["xmls_checked"] += 1
                try:
                    ET.parse(p)
                except ET.ParseError as exc:
                    errors.append(f"[{mod_id}] malformed XML {rel}: {exc}")

            # 3. APK DEX integrity, blocklist package & uses-library gate
            elif p.suffix.lower() == ".apk":
                stats["apks_checked"] += 1
                if "/" in rel:
                    part, part_rel = rel.split("/", 1)
                else:
                    part, part_rel = "product", rel
                meta = inspect_apk(p, part, part_rel)
                pkg_hit = is_blocklisted_package(meta.package_id, blocklist)
                if pkg_hit:
                    errors.append(f"[{mod_id}] blocklist package hit '{pkg_hit}': {meta.package_id} ({rel})")

                if not zipfile.is_zipfile(p):
                    errors.append(f"[{mod_id}] corrupt/non-ZIP APK: {rel}")
                else:
                    with zipfile.ZipFile(p, "r") as zf:
                        names = set(zf.namelist())
                    if "classes.dex" not in names:
                        codeless_ok, _reason = is_codeless_apk_allowed(p, meta, mod_by_id.get(mod_id))
                        if codeless_ok:
                            stats["codeless_apks_allowed"] += 1
                        else:
                            errors.append(f"[{mod_id}] missing classes.dex in non-RRO APK: {rel}")

                for lib in meta.uses_libraries:
                    if lib not in available_libs:
                        errors.append(
                            f"[{mod_id}] unresolved required <uses-library> '{lib}' in {rel}"
                        )

                # 5. MicroG certificate pinning
                if mod_id == "core_microg":
                    try:
                        verify_apk_cert_pin(p, pinned_microg, allow_test_marker=allow_test_microg_marker)
                        stats["microg_verified"] += 1
                    except Exception as exc:
                        errors.append(f"[{mod_id}] MicroG cert pin failed for {rel}: {exc}")

            # 4. Native arm64 .so DT_NEEDED gate
            elif p.suffix.lower() == ".so":
                stats["so_checked"] += 1
                needed = read_dt_needed(p)
                for dep_so in needed:
                    for pat in forbidden_dt:
                        if fnmatch.fnmatch(dep_so, pat):
                            errors.append(
                                f"[{mod_id}] forbidden vendor DT_NEEDED '{dep_so}' (matched '{pat}') in {rel}"
                            )

    result = {"ok": len(errors) == 0, "stats": stats, "errors": errors}
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate staged AURA GApps payload (Anti-Bootloop CI Gate)")
    ap.add_argument("--staging-dir", type=Path, required=True)
    ap.add_argument("--recipes-dir", type=Path, default=Path("recipes"))
    ap.add_argument("--microg-config", type=Path, default=Path("sources/microg.toml"))
    ap.add_argument("--allow-test-microg-marker", action="store_true")
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    result = validate_staging(
        staging_dir=args.staging_dir,
        recipes_dir=args.recipes_dir,
        microg_config=args.microg_config,
        allow_test_microg_marker=args.allow_test_microg_marker,
    )
    text = json.dumps(result, indent=2)
    print(text)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(text + "\n", encoding="utf-8")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

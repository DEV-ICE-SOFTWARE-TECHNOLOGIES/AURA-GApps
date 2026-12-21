#!/usr/bin/env python3
"""Package-ID-based module extractor, oat/32-bit stripper, and XML permission slicer.

Reads declarative `recipes/*.toml` + `recipes/blocklist.toml`, matches APKs from
extracted Pixel partition trees by real Android `package` ID (with folder-glob
fallback), strips all `oat/` and 32-bit `lib/` folders, rejects blocklisted files,
slices `privapp-permissions-*.xml` and `default-permissions-*.xml` strictly to each
module's included packages, and emits minimal `aura-pixel-<mod>.xml` feature files.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import shutil
import subprocess
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

LIB32_DIRS = {"arm", "armeabi", "armeabi-v7a", "x86"}
SHARED_CONTAINER_DIRS = {"overlay", "app", "priv-app"}
PACKAGE_RE = re.compile(r"package:\s+name='([^']+)'(?:\s+versionCode='([^']*)')?")
USES_LIB_RE = re.compile(r"uses-library(?:-not-required)?:\s*'([^']+)'")


@dataclass
class ApkMeta:
    apk_path: Path
    partition: str
    rel_path: str
    package_id: str | None
    version_code: str | None = None
    uses_libraries: list[str] = field(default_factory=list)
    is_rro: bool = False
    has_code: bool = True


def load_blocklist(path: Path) -> dict[str, list[str]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return {
        "path_patterns": [str(x) for x in data.get("path_patterns", [])],
        "package_patterns": [str(x) for x in data.get("package_patterns", [])],
        "forbidden_dt_needed": [str(x) for x in data.get("forbidden_dt_needed", [])],
        "aosp_standard_libraries": [str(x) for x in data.get("aosp_standard_libraries", [])],
    }


def load_recipes(recipes_dir: Path) -> list[dict]:
    modules: list[dict] = []
    for toml_path in sorted(recipes_dir.glob("*.toml")):
        if toml_path.name in ("blocklist.toml", "40-safe-props.toml"):
            continue
        data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        for mod in data.get("modules", []):
            mod_copy = dict(mod)
            mod_copy["_source_file"] = toml_path.name
            mod_copy["_page_id"] = data.get("page_id", "")
            modules.append(mod_copy)
    return modules


def is_blocklisted_path(rel_path: str, blocklist: dict[str, list[str]]) -> str | None:
    norm = rel_path.replace("\\", "/").lstrip("/")
    name = norm.rsplit("/", 1)[-1]
    for pat in blocklist["path_patterns"]:
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(name, pat):
            return pat
    return None


def is_blocklisted_package(package_id: str | None, blocklist: dict[str, list[str]]) -> str | None:
    if not package_id:
        return None
    for pat in blocklist["package_patterns"]:
        if fnmatch.fnmatch(package_id, pat):
            return pat
    return None


def inspect_apk(apk_path: Path, partition: str, rel_path: str) -> ApkMeta:
    is_rro = "/overlay/" in f"/{rel_path.replace(chr(92), '/')}"
    # 1. Prefer real aapt2 when installed (Linux CI runners with Android build-tools)
    aapt2 = shutil.which("aapt2")
    if aapt2:
        proc = subprocess.run([aapt2, "dump", "badging", str(apk_path)], capture_output=True, text=True)
        if proc.returncode == 0:
            pkg = None
            ver = None
            uses_libs: list[str] = []
            for line in proc.stdout.splitlines():
                m = PACKAGE_RE.search(line)
                if m and pkg is None:
                    pkg = m.group(1)
                    ver = m.group(2) or None
                if line.startswith("uses-library:") and "not-required" not in line:
                    lm = USES_LIB_RE.search(line)
                    if lm:
                        uses_libs.append(lm.group(1))
            return ApkMeta(
                apk_path=apk_path,
                partition=partition,
                rel_path=rel_path,
                package_id=pkg,
                version_code=ver,
                uses_libraries=uses_libs,
                is_rro=is_rro,
            )

    # 2. Pure-Python fallback for synthetic fixtures (aura-apk-meta.json inside APK ZIP)
    if zipfile.is_zipfile(apk_path):
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                if "aura-apk-meta.json" in zf.namelist():
                    meta = json.loads(zf.read("aura-apk-meta.json").decode("utf-8"))
                    return ApkMeta(
                        apk_path=apk_path,
                        partition=partition,
                        rel_path=rel_path,
                        package_id=meta.get("package_id"),
                        version_code=str(meta["version_code"]) if meta.get("version_code") is not None else None,
                        uses_libraries=[str(x) for x in meta.get("uses_libraries", [])],
                        is_rro=bool(meta.get("is_rro", is_rro)),
                        has_code=bool(meta.get("has_code", True)),
                    )
        except Exception:
            pass

    return ApkMeta(apk_path=apk_path, partition=partition, rel_path=rel_path, package_id=None, is_rro=is_rro)


def is_safe_overlay_glob(pattern: str) -> bool:
    """Return True iff an overlay glob targets specific child entries under overlay/."""
    norm = pattern.replace("\\", "/").strip("/")
    if not norm or norm in ("*", "overlay", "overlay/*"):
        return False
    if not norm.startswith("overlay/"):
        return False
    child = norm.split("/", 1)[1]
    if not child or child.startswith(("*", "?")):
        return False
    return True


def _copy_app_dir_clean(
    src_dir: Path,
    dst_dir: Path,
    strip_stats: dict[str, int],
    *,
    blocklist: dict[str, list[str]] | None = None,
    rel_prefix: str = "",
) -> None:
    """Copy an APK directory while stripping oat/, 32-bit lib/, and blocklisted entries."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    prefix = rel_prefix.replace("\\", "/").strip("/")
    for item in src_dir.rglob("*"):
        if item.is_symlink():
            continue
        rel = item.relative_to(src_dir)
        parts = rel.parts
        if "oat" in parts:
            strip_stats["oat_removed"] += 1
            continue
        if any(p.endswith((".odex", ".vdex", ".art")) for p in parts):
            strip_stats["oat_removed"] += 1
            continue
        if len(parts) >= 2 and parts[0] == "lib" and parts[1] in LIB32_DIRS:
            strip_stats["lib32_removed"] += 1
            continue
        if blocklist is not None:
            full_rel = f"{prefix}/{rel.as_posix()}" if prefix else rel.as_posix()
            if is_blocklisted_path(full_rel, blocklist):
                strip_stats["blocklisted_skipped"] = strip_stats.get("blocklisted_skipped", 0) + 1
                continue
        target = dst_dir / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def _matches_app_rule(meta: ApkMeta, app_rule: dict) -> bool:
    rel_posix = meta.rel_path.replace("\\", "/").lstrip("/")
    rel_parts = Path(rel_posix).parts
    is_overlay_target = (
        meta.is_rro
        or bool(app_rule.get("is_rro"))
        or (len(rel_parts) >= 1 and rel_parts[0] == "overlay")
    )

    pkg_patterns = [str(x) for x in app_rule.get("package_ids", [])]
    if meta.package_id:
        for pat in pkg_patterns:
            if fnmatch.fnmatch(meta.package_id, pat):
                return True

    # Strip trailing /Foo.apk for folder-glob matching
    parent_rel = rel_posix.rsplit("/", 1)[0] if "/" in rel_posix else rel_posix
    for g in app_rule.get("folder_globs", []):
        g_norm = str(g).replace("\\", "/").lstrip("/")
        if is_overlay_target or g_norm == "overlay" or g_norm.startswith("overlay/"):
            if not is_safe_overlay_glob(g_norm):
                continue
            if len(rel_parts) < 2 or rel_parts[0] != "overlay":
                continue
            if fnmatch.fnmatch(rel_posix, g_norm) or (
                len(rel_parts) >= 3 and fnmatch.fnmatch(parent_rel, g_norm)
            ):
                return True
        else:
            if fnmatch.fnmatch(parent_rel, g_norm) or fnmatch.fnmatch(rel_posix, g_norm):
                return True
    return False


def slice_permission_xmls(
    source_xml_files: list[Path],
    target_packages: set[str],
    out_privapp: Path | None,
    out_default: Path | None,
) -> tuple[int, int]:
    """Extract ONLY matching `<privapp-permissions>` and `<exception>` nodes as clean XML."""
    priv_root = ET.Element("permissions")
    def_root = ET.Element("exceptions")
    priv_count = 0
    def_count = 0

    for xml_path in sorted(source_xml_files):
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except ET.ParseError:
            continue
        for child in root:
            pkg = child.attrib.get("package", "")
            if pkg not in target_packages:
                continue
            if child.tag == "privapp-permissions":
                priv_root.append(child)
                priv_count += 1
            elif child.tag == "exception":
                def_root.append(child)
                def_count += 1

    if out_privapp and priv_count > 0:
        out_privapp.parent.mkdir(parents=True, exist_ok=True)
        ET.indent(priv_root, space="    ")
        ET.ElementTree(priv_root).write(out_privapp, encoding="utf-8", xml_declaration=True)
    if out_default and def_count > 0:
        out_default.parent.mkdir(parents=True, exist_ok=True)
        ET.indent(def_root, space="    ")
        ET.ElementTree(def_root).write(out_default, encoding="utf-8", xml_declaration=True)
    return priv_count, def_count


def write_curated_feature_xml(features: list[str], out_xml: Path) -> None:
    if not features:
        return
    root = ET.Element("config")
    for feat in features:
        el = ET.SubElement(root, "feature")
        el.set("name", feat)
    out_xml.parent.mkdir(parents=True, exist_ok=True)
    ET.indent(root, space="    ")
    ET.ElementTree(root).write(out_xml, encoding="utf-8", xml_declaration=True)


def _find_source_xmls(extracted_root: Path) -> list[Path]:
    xmls: list[Path] = []
    for part in ("product", "system_ext", "system"):
        pdir = extracted_root / part
        if not pdir.exists():
            continue
        for sub in ("etc/permissions", "etc/default-permissions", "system/etc/permissions", "system/etc/default-permissions"):
            sd = pdir / sub
            if sd.exists():
                xmls.extend(sorted(sd.glob("*.xml")))
    return xmls


def _scan_apks(extracted_root: Path, blocklist: dict[str, list[str]]) -> tuple[list[ApkMeta], list[str]]:
    apks: list[ApkMeta] = []
    blocked_hits: list[str] = []
    for part in ("product", "system_ext"):
        pdir = extracted_root / part
        if not pdir.exists():
            continue
        for apk_path in sorted(pdir.rglob("*.apk")):
            rel = apk_path.relative_to(pdir).as_posix()
            # Skip APKs inside oat/ directly (will be stripped)
            if "/oat/" in f"/{rel}":
                continue
            hit = is_blocklisted_path(f"{part}/{rel}", blocklist)
            if hit:
                blocked_hits.append(f"{part}/{rel} (matched path pattern '{hit}')")
                continue
            meta = inspect_apk(apk_path, part, rel)
            pkg_hit = is_blocklisted_package(meta.package_id, blocklist)
            if pkg_hit:
                blocked_hits.append(f"{part}/{rel} pkg={meta.package_id} (matched package pattern '{pkg_hit}')")
                continue
            apks.append(meta)
    return apks, blocked_hits


def extract_all_modules(
    extracted_root: Path,
    recipes_dir: Path,
    staging_dir: Path,
    fail_on_blocklist: bool = False,
) -> dict[str, object]:
    blocklist = load_blocklist(recipes_dir / "blocklist.toml")
    recipes = load_recipes(recipes_dir)
    apks, blocked_hits = _scan_apks(extracted_root, blocklist)
    if fail_on_blocklist and blocked_hits:
        raise RuntimeError(f"Blocklist hits encountered during extraction: {blocked_hits}")

    source_xmls = _find_source_xmls(extracted_root)
    staging_dir.mkdir(parents=True, exist_ok=True)
    report_modules: dict[str, dict[str, object]] = {}

    for mod in recipes:
        mod_id = str(mod["id"])
        if mod_id == "core_microg":
            # MicroG is fetched & verified separately by fetch_microg.py
            continue
        mod_part = str(mod.get("partition", "product"))
        matched_metas: list[ApkMeta] = []
        matched_packages: set[str] = set()
        seen_dirs: set[Path] = set()
        seen_files: set[Path] = set()
        strip_stats = {"oat_removed": 0, "lib32_removed": 0}

        for app_rule in mod.get("apps", []):
            for meta in apks:
                if _matches_app_rule(meta, app_rule):
                    # Final safety check against blocklist before staging
                    bh = is_blocklisted_path(f"{meta.partition}/{meta.rel_path}", blocklist)
                    if bh:
                        raise RuntimeError(f"Refusing to stage blocklisted path {meta.rel_path} ({bh})")
                    pkg_bh = is_blocklisted_package(meta.package_id, blocklist)
                    if pkg_bh:
                        raise RuntimeError(
                            f"Refusing to stage blocklisted package {meta.package_id} ({pkg_bh})"
                        )

                    rel_posix = meta.rel_path.replace("\\", "/").lstrip("/")
                    rel_parts = Path(rel_posix).parts
                    is_direct_container_apk = len(rel_parts) <= 2 and (
                        len(rel_parts) == 1 or rel_parts[0] in SHARED_CONTAINER_DIRS
                    )

                    if is_direct_container_apk:
                        # Single APK directly under overlay/, app/, or priv-app/: NEVER copy parent container dir!
                        if meta.apk_path in seen_files:
                            continue
                        seen_files.add(meta.apk_path)
                        dst_file = staging_dir / mod_id / meta.partition / Path(rel_posix)
                        dst_file.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(meta.apk_path, dst_file)
                    else:
                        app_dir = meta.apk_path.parent
                        if app_dir in seen_dirs:
                            continue
                        seen_dirs.add(app_dir)
                        parent_rel = Path(rel_posix).parent
                        dst_dir = staging_dir / mod_id / meta.partition / parent_rel
                        _copy_app_dir_clean(
                            app_dir,
                            dst_dir,
                            strip_stats,
                            blocklist=blocklist,
                            rel_prefix=f"{meta.partition}/{parent_rel.as_posix()}",
                        )
                    matched_metas.append(meta)
                    if meta.package_id:
                        matched_packages.add(meta.package_id)

        if not matched_metas:
            continue

        # Copy recipe extra_paths (e.g., support JARs, d3_lms dictionaries, audio)
        extras_copied = 0
        for extra in mod.get("extra_paths", []):
            for part in (mod_part, "product", "system_ext"):
                src_extra = extracted_root / part / extra
                if src_extra.exists():
                    if is_blocklisted_path(f"{part}/{extra}", blocklist):
                        continue
                    dst_extra = staging_dir / mod_id / part / extra
                    if src_extra.is_dir():
                        _copy_app_dir_clean(
                            src_extra,
                            dst_extra,
                            strip_stats,
                            blocklist=blocklist,
                            rel_prefix=f"{part}/{extra}",
                        )
                    else:
                        dst_extra.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_extra, dst_extra)
                    extras_copied += 1
                    break

        # Slice XML permissions strictly to packages actually staged in this module
        priv_out = staging_dir / mod_id / mod_part / "etc" / "permissions" / f"privapp-permissions-aura-{mod_id}.xml"
        def_out = staging_dir / mod_id / mod_part / "etc" / "default-permissions" / f"default-permissions-aura-{mod_id}.xml"
        priv_count, def_count = slice_permission_xmls(source_xmls, matched_packages, priv_out, def_out)

        # Write curated minimal feature XML
        features = [str(f) for f in mod.get("curated_features", [])]
        if features:
            feat_xml = staging_dir / mod_id / mod_part / "etc" / "sysconfig" / f"aura-pixel-{mod_id}.xml"
            write_curated_feature_xml(features, feat_xml)

        report_modules[mod_id] = {
            "packages": sorted(matched_packages),
            "apk_count": len(matched_metas),
            "extras_copied": extras_copied,
            "privapp_entries_sliced": priv_count,
            "default_entries_sliced": def_count,
            "oat_removed": strip_stats["oat_removed"],
            "lib32_removed": strip_stats["lib32_removed"],
        }

    return {
        "modules": report_modules,
        "blocked_ignored": blocked_hits,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract and slice AURA GApps modules from partition trees")
    ap.add_argument("--extracted-root", type=Path, required=True)
    ap.add_argument("--recipes-dir", type=Path, default=Path("recipes"))
    ap.add_argument("--staging-dir", type=Path, required=True)
    ap.add_argument("--fail-on-blocklist", action="store_true")
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    report = extract_all_modules(
        extracted_root=args.extracted_root,
        recipes_dir=args.recipes_dir,
        staging_dir=args.staging_dir,
        fail_on_blocklist=args.fail_on_blocklist,
    )
    text = json.dumps(report, indent=2)
    print(text)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

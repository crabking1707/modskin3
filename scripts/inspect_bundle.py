#!/usr/bin/env python3
"""
Inspects ZIP archives containing Unity AssetBundles, Zstd-compressed blobs,
and Wwise banks to produce a JSON inventory for VGVD -> LQM skin porting.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path
from typing import Any

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
UNITY_MAGICS = (b"UnityFS", b"UnityRaw", b"UnityWeb")
WWISE_MAGIC = b"BKHD"
ZLIB_MAGICS = (b"\x78\x01", b"\x78\x9c", b"\x78\xda")


def detect_magic(data: bytes) -> str:
    if len(data) < 4:
        return "too_short"
    for m in UNITY_MAGICS:
        if data.startswith(m):
            return m.decode("ascii")
    if data.startswith(ZSTD_MAGIC):
        return "zstd"
    if data.startswith(WWISE_MAGIC):
        return "wwise_bnk"
    if data[:2] in ZLIB_MAGICS:
        return "zlib"
    # Check if UnityFS appears after a small custom header (first 64 bytes)
    idx = data[:64].find(b"UnityFS")
    if idx > 0:
        return f"prefixed_UnityFS(offset={idx})"
    return f"unknown(hex={data[:8].hex()})"


def try_inspect_unity(data: bytes) -> dict[str, Any] | None:
    try:
        import UnityPy  # type: ignore
    except ImportError:
        return {"note": "UnityPy not installed; skipping deep bundle inspection"}

    # Strip small prefix if UnityFS starts at an offset within 64 bytes
    offset = data[:64].find(b"UnityFS")
    payload = data[offset:] if offset > 0 else data
    if not any(payload.startswith(m) for m in UNITY_MAGICS):
        return None

    try:
        env = UnityPy.load(payload)
    except Exception as exc:
        return {"error": f"UnityPy load failed: {exc}"}

    unity_versions: set[str] = set()
    containers: list[str] = []
    shaders: set[str] = set()
    materials: list[str] = []
    type_counts: dict[str, int] = {}

    for obj in env.objects:
        tname = obj.type.name
        type_counts[tname] = type_counts.get(tname, 0) + 1
        if getattr(obj, "assets_file", None) and getattr(obj.assets_file, "unity_version", None):
            unity_versions.add(str(obj.assets_file.unity_version))
        if tname == "AssetBundle":
            try:
                tree = obj.read()
                if hasattr(tree, "m_Container") and tree.m_Container:
                    for key in tree.m_Container.keys():
                        if len(containers) < 200:
                            containers.append(str(key))
            except Exception:
                pass
        elif tname == "Shader":
            try:
                tree = obj.read()
                name = getattr(tree, "m_Name", None) or getattr(tree, "name", None)
                if name:
                    shaders.add(str(name))
            except Exception:
                pass
        elif tname == "Material":
            try:
                tree = obj.read()
                name = getattr(tree, "m_Name", None) or getattr(tree, "name", None)
                if name and len(materials) < 100:
                    materials.append(str(name))
            except Exception:
                pass

    return {
        "unity_versions": sorted(unity_versions),
        "type_counts": type_counts,
        "shaders": sorted(shaders),
        "materials_sample": materials,
        "containers_sample": containers,
    }


def inspect_zip(zip_path: Path, deep_unity: bool = True) -> dict[str, Any]:
    if not zip_path.is_file():
        raise FileNotFoundError(f"ZIP file not found: {zip_path}")

    entries: list[dict[str, Any]] = []
    magic_summary: dict[str, int] = {}
    all_shaders: set[str] = set()
    all_unity_versions: set[str] = set()

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.filename.startswith("__MACOSX/") or info.filename.endswith(".DS_Store"):
                continue

            raw = zf.read(info.filename)
            magic = detect_magic(raw)
            magic_summary[magic] = magic_summary.get(magic, 0) + 1

            record: dict[str, Any] = {
                "path": info.filename,
                "size_bytes": len(raw),
                "magic": magic,
            }

            if deep_unity and ("Unity" in magic):
                unity_info = try_inspect_unity(raw)
                if unity_info:
                    record["unity"] = unity_info
                    for v in unity_info.get("unity_versions", []):
                        all_unity_versions.add(v)
                    for s in unity_info.get("shaders", []):
                        all_shaders.add(s)

            entries.append(record)

    return {
        "archive": zip_path.name,
        "total_files": len(entries),
        "magic_summary": magic_summary,
        "detected_unity_versions": sorted(all_unity_versions),
        "detected_shaders": sorted(all_shaders),
        "files": entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect a game mod/asset ZIP archive.")
    parser.add_argument("zip_file", type=Path, help="Path to the .zip archive")
    parser.add_argument("-o", "--output", type=Path, default=Path("inspection_report.json"))
    parser.add_argument("--no-unity", action="store_true", help="Skip UnityPy deep inspection")
    args = parser.parse_args()

    report = inspect_zip(args.zip_file, deep_unity=not args.no_unity)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ok] Wrote report to {args.output} ({report['total_files']} files)")
    print(f"[info] Magic summary: {report['magic_summary']}")
    if report["detected_unity_versions"]:
        print(f"[info] Unity versions: {report['detected_unity_versions']}")
    if report["detected_shaders"]:
        print(f"[info] Shaders found ({len(report['detected_shaders'])}): {report['detected_shaders'][:15]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

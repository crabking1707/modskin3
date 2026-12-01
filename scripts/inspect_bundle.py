#!/usr/bin/env python3
"""
Inspects ZIP archives for VGVD / LQM 1.64.1 skin porting:
  - Decodes nested PK_ZIP (.pkg.bytes) containers and samples inner XML/prefab paths
  - Decodes 22 4A 00 EF (Zstd dict 0x0B4355E7) and 22 4A 67 00/EF (AES-128-CBC ResDReader)
  - Inspects MSES Databin headers (row count + MD5)
  - Inspects Wwise SoundBanks (version + BankID)
  - Inspects UnityFS bundles (supports optional UnityCN decrypt key)
"""
from __future__ import annotations

import argparse
import io
import json
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from lqm_crypto import (
    UNITY_MAGICS,
    WWISE_MAGIC,
    ZIP_MAGIC,
    ZSTD_MAGIC,
    classify_inner_payload,
    decode_game_file,
    is_resd_encrypted,
    is_zstd_wrapped,
)

ZLIB_MAGICS = (b"\x78\x01", b"\x78\x9c", b"\x78\xda")
PATH_SAMPLE_RE = re.compile(
    rb"(?:prefab_[a-z0-9_./-]+|Prefab_[A-Za-z0-9_./-]+|Sound/[A-Za-z0-9_./()-]+|ZMOD_[A-Za-z0-9_.-]+)"
)


def detect_magic(data: bytes) -> str:
    if len(data) < 4:
        return "too_short"
    if data.startswith(ZIP_MAGIC):
        return "PK_ZIP"
    if is_zstd_wrapped(data):
        return "224A00EF_zstd_dict"
    if is_resd_encrypted(data):
        return "224A67EF_aes_zstd" if data[3] == 0xEF else "224A6700_aes_cbc"
    for m in UNITY_MAGICS:
        if data.startswith(m):
            return m.decode("ascii")
    if data.startswith(ZSTD_MAGIC):
        return "zstd_raw"
    if data.startswith(WWISE_MAGIC):
        return "wwise_bnk"
    if data[:2] in ZLIB_MAGICS:
        return "zlib"
    idx = data[:64].find(b"UnityFS")
    if idx > 0:
        return f"prefixed_UnityFS(offset={idx})"
    return f"unknown(hex={data[:8].hex()})"


def inspect_wwise_bnk(data: bytes) -> dict[str, Any]:
    if len(data) < 16 or not data.startswith(WWISE_MAGIC):
        return {}
    chunk_size, ver, bank_id = struct.unpack("<III", data[4:16])
    return {"bkhd_size": chunk_size, "wwise_version": ver, "bank_id": bank_id}


def inspect_inner_pkg_zip(raw: bytes, dict_path: Path | None) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            inner_magics: dict[str, int] = {}
            sample_entries: list[dict[str, Any]] = []
            referenced_paths: list[str] = []

            for info in infos:
                idata = zf.read(info.filename)
                imagic = detect_magic(idata)
                inner_magics[imagic] = inner_magics.get(imagic, 0) + 1

                decoded, _ = decode_game_file(idata, info.filename, dict_path)
                inner_info = classify_inner_payload(decoded) if decoded is not None else {"inner_type": "decode_failed"}

                if decoded and len(referenced_paths) < 40:
                    for m in PATH_SAMPLE_RE.findall(decoded):
                        s = m.decode("utf-8", errors="ignore")
                        if s not in referenced_paths:
                            referenced_paths.append(s)
                            if len(referenced_paths) >= 40:
                                break

                if len(sample_entries) < 25:
                    sample_entries.append({
                        "name": info.filename,
                        "size_bytes": len(idata),
                        "magic": imagic,
                        "decoded": inner_info,
                    })

            return {
                "inner_file_count": len(infos),
                "inner_magic_summary": inner_magics,
                "sample_entries": sample_entries,
                "referenced_paths_sample": referenced_paths,
            }
    except Exception as exc:
        return {"error": f"inner ZIP inspect failed: {exc}"}


def try_inspect_unity(data: bytes, unitycn_key: str | None = None) -> dict[str, Any] | None:
    try:
        import UnityPy  # type: ignore
    except ImportError:
        return {"note": "UnityPy not installed; skipping deep bundle inspection"}

    if unitycn_key:
        try:
            UnityPy.set_assetbundle_decrypt_key(unitycn_key)
        except Exception as exc:
            return {"error": f"Failed to set UnityCN key: {exc}"}

    offset = data[:64].find(b"UnityFS")
    payload = data[offset:] if offset > 0 else data
    if not any(payload.startswith(m) for m in UNITY_MAGICS):
        return None

    # Always extract raw Unity version string from header even if bundle is encrypted
    head_str = payload[:96].decode("latin-1", errors="ignore")
    ver_match = re.search(r"\d{4}\.\d+\.\d+[a-z]\d+", head_str)
    header_unity_ver = ver_match.group(0) if ver_match else None

    try:
        env = UnityPy.load(payload)
    except Exception as exc:
        msg = str(exc)
        is_enc = "encrypted" in msg.lower()
        return {
            "header_unity_version": header_unity_ver,
            "encrypted_unitycn": is_enc,
            "error": msg,
        }

    unity_versions: set[str] = set()
    if header_unity_ver:
        unity_versions.add(header_unity_ver)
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
        "encrypted_unitycn": False,
        "type_counts": type_counts,
        "shaders": sorted(shaders),
        "materials_sample": materials,
        "containers_sample": containers,
    }


def inspect_zip(
    zip_path: Path,
    deep_unity: bool = True,
    unitycn_key: str | None = None,
    dict_path: Path | None = None,
) -> dict[str, Any]:
    if not zip_path.is_file():
        raise FileNotFoundError(f"ZIP file not found: {zip_path}")

    entries: list[dict[str, Any]] = []
    magic_summary: dict[str, int] = {}
    all_shaders: set[str] = set()
    all_unity_versions: set[str] = set()
    encrypted_bundles = 0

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

            if magic == "PK_ZIP":
                record["pkg_zip"] = inspect_inner_pkg_zip(raw, dict_path)
            elif magic in ("224A00EF_zstd_dict", "224A6700_aes_cbc", "224A67EF_aes_zstd"):
                decoded, wrapper = decode_game_file(raw, info.filename, dict_path)
                if decoded is not None:
                    record["decoded"] = classify_inner_payload(decoded)
                else:
                    record["decoded"] = {"status": "decode_failed", "wrapper": wrapper}
            elif magic == "wwise_bnk":
                record["wwise"] = inspect_wwise_bnk(raw)
            elif deep_unity and ("Unity" in magic):
                unity_info = try_inspect_unity(raw, unitycn_key=unitycn_key)
                if unity_info:
                    record["unity"] = unity_info
                    if unity_info.get("encrypted_unitycn"):
                        encrypted_bundles += 1
                    for v in unity_info.get("unity_versions", []):
                        all_unity_versions.add(v)
                    if unity_info.get("header_unity_version"):
                        all_unity_versions.add(unity_info["header_unity_version"])
                    for s in unity_info.get("shaders", []):
                        all_shaders.add(s)

            entries.append(record)

    return {
        "archive": zip_path.name,
        "total_files": len(entries),
        "magic_summary": magic_summary,
        "detected_unity_versions": sorted(all_unity_versions),
        "encrypted_unitycn_bundles": encrypted_bundles,
        "detected_shaders": sorted(all_shaders),
        "files": entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect an LQM/VGVD mod or asset ZIP archive (v2).")
    parser.add_argument("zip_file", type=Path, help="Path to the .zip archive")
    parser.add_argument("-o", "--output", type=Path, default=Path("inspection_report.json"))
    parser.add_argument("--no-unity", action="store_true", help="Skip UnityPy deep inspection")
    parser.add_argument("--unitycn-key", default="", help="Optional 16-char UnityCN decrypt key")
    parser.add_argument("--dict-path", type=Path, default=None, help="Path to Zstd dictionary binary")
    args = parser.parse_args()

    report = inspect_zip(
        args.zip_file,
        deep_unity=not args.no_unity,
        unitycn_key=args.unitycn_key or None,
        dict_path=args.dict_path,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ok] Wrote report to {args.output} ({report['total_files']} files)")
    print(f"[info] Magic summary: {report['magic_summary']}")
    print(f"[info] Unity versions: {report['detected_unity_versions']} | Encrypted UnityCN bundles: {report['encrypted_unitycn_bundles']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

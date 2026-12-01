#!/usr/bin/env python3
"""
Automated VGVD -> LQM cosmetic skin porting pipeline for GitHub Actions.
Supports two modes:
  - inspect: downloads input ZIP(s) and produces a full structural & UnityFS report.
  - port: remaps filenames, UnityFS container paths / shader names (via UnityPy),
          and plain/Zstd string references according to a verified mapping JSON,
          then packs an output ZIP ready for download.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from inspect_bundle import ZSTD_MAGIC, UNITY_MAGICS, detect_magic, inspect_zip

MAX_DOWNLOAD_BYTES = 1024 * 1024 * 1024  # 1 GiB safety cap


def download_zip(url: str, dest: Path, timeout: int = 120) -> Path:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid URL scheme: {url}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"[download] Fetching {url} -> {dest.name}")
    with requests.get(url, stream=True, allow_redirects=True, timeout=timeout) as resp:
        resp.raise_for_status()
        ct = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" in ct:
            raise ValueError(f"URL returned HTML page instead of ZIP binary: {resp.url}")

        total = 0
        tmp = dest.with_suffix(dest.suffix + ".part")
        with tmp.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=131072):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise ValueError(f"Download exceeded safety limit ({MAX_DOWNLOAD_BYTES} bytes)")
                fh.write(chunk)

        if total < 22:
            tmp.unlink(missing_ok=True)
            raise ValueError(f"Downloaded file too small ({total} bytes)")

        with tmp.open("rb") as fh:
            head = fh.read(4)
        if head[:2] != b"PK":
            tmp.unlink(missing_ok=True)
            raise ValueError(f"Downloaded file is not a ZIP archive (magic={head.hex()})")

        tmp.replace(dest)

    print(f"[download] Saved {dest} ({total} bytes)")
    return dest


def apply_str_map(text: str, mapping: dict[str, str]) -> tuple[str, int]:
    changes = 0
    out = text
    for old, new in mapping.items():
        if not old or old == new or old.startswith("REPLACE_WITH_"):
            continue
        if old in out:
            count = out.count(old)
            out = out.replace(old, new)
            changes += count
    return out, changes


def remap_unity_bundle(raw: bytes, cfg: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """
    Remaps AssetBundle container paths and Material shader names using UnityPy.
    Preserves any leading custom prefix (<64 bytes) if detected, and only rewrites
    bundles that UnityPy parses cleanly.
    """
    try:
        import UnityPy  # type: ignore
    except ImportError:
        return raw, {"status": "skipped", "reason": "UnityPy not installed"}

    prefix_offset = raw[:64].find(b"UnityFS")
    if prefix_offset < 0 and not any(raw.startswith(m) for m in UNITY_MAGICS):
        return raw, {"status": "skipped", "reason": "not a plain UnityFS bundle"}

    prefix = raw[:prefix_offset] if prefix_offset > 0 else b""
    body = raw[prefix_offset:] if prefix_offset > 0 else raw

    try:
        env = UnityPy.load(body)
    except Exception as exc:
        return raw, {"status": "error", "reason": f"UnityPy load failed: {exc}"}

    container_map: dict[str, str] = cfg.get("container_path_replacements") or {}
    shader_map: dict[str, str] = cfg.get("shader_name_map") or {}
    modified = False
    stats = {"containers_renamed": 0, "shaders_renamed": 0}

    for obj in env.objects:
        tname = obj.type.name
        if tname == "AssetBundle" and container_map:
            try:
                tree = obj.read_typetree()
                changed_local = False
                if isinstance(tree, dict) and isinstance(tree.get("m_Container"), list):
                    for pair in tree["m_Container"]:
                        if isinstance(pair, (list, tuple)) and len(pair) == 2 and isinstance(pair[0], str):
                            new_key, cnt = apply_str_map(pair[0], container_map)
                            if cnt > 0:
                                pair[0] = new_key
                                stats["containers_renamed"] += cnt
                                changed_local = True
                if changed_local:
                    obj.save_typetree(tree)
                    modified = True
            except Exception:
                pass
        elif tname == "Shader" and shader_map:
            try:
                data = obj.read()
                old_name = getattr(data, "m_Name", "")
                if old_name in shader_map and not shader_map[old_name].startswith("REPLACE_WITH_"):
                    data.m_Name = shader_map[old_name]
                    data.save()
                    stats["shaders_renamed"] += 1
                    modified = True
            except Exception:
                pass

    if not modified:
        return raw, {"status": "unchanged", **stats}

    try:
        saved = env.file.save(packer="lz4")
        return prefix + saved, {"status": "patched", **stats}
    except Exception as exc:
        return raw, {"status": "error", "reason": f"UnityPy save failed: {exc}"}


def remap_zstd_or_text_bytes(raw: bytes, cfg: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    repl_map: dict[str, str] = cfg.get("age_bytes_string_replacements") or {}
    active_rules = {
        k.encode("utf-8"): v.encode("utf-8")
        for k, v in repl_map.items()
        if k and v and k != v and not k.startswith("REPLACE_WITH_")
    }
    if not active_rules:
        return raw, {"status": "unchanged"}

    is_zstd = raw.startswith(ZSTD_MAGIC)
    payload = raw
    if is_zstd:
        try:
            import zstandard as zstd  # type: ignore
            payload = zstd.ZstdDecompressor().decompress(raw)
        except Exception as exc:
            return raw, {"status": "skipped", "reason": f"zstd decompress failed: {exc}"}

    # Only perform safe equal-length or XML/text replacements to avoid breaking binary length prefixes
    looks_text = payload[:64].lstrip().startswith((b"<", b"{", b"["))
    out = payload
    replaced = 0
    skipped_unsafe = 0

    for old_b, new_b in active_rules.items():
        if old_b not in out:
            continue
        if looks_text or len(old_b) == len(new_b):
            cnt = out.count(old_b)
            out = out.replace(old_b, new_b)
            replaced += cnt
        else:
            skipped_unsafe += 1

    if replaced == 0:
        return raw, {"status": "unchanged", "skipped_length_mismatch": skipped_unsafe}

    if is_zstd:
        import zstandard as zstd  # type: ignore
        out = zstd.ZstdCompressor(level=3).compress(out)

    return out, {
        "status": "patched",
        "zstd": is_zstd,
        "replacements": replaced,
        "skipped_length_mismatch": skipped_unsafe,
    }


def run_port(source_zip: Path, cfg: dict[str, Any], out_zip: Path, report_path: Path) -> None:
    fn_map: dict[str, str] = cfg.get("filename_replacements") or {}
    log_entries: list[dict[str, Any]] = []

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source_zip, "r") as zin, zipfile.ZipFile(
        out_zip, "w", compression=zipfile.ZIP_STORED
    ) as zout:
        for info in zin.infolist():
            if info.is_dir():
                continue
            if info.filename.startswith("__MACOSX/") or info.filename.endswith(".DS_Store"):
                continue

            raw = zin.read(info.filename)
            magic = detect_magic(raw)
            new_path, fn_changes = apply_str_map(info.filename, fn_map)
            result_data = raw
            action_info: dict[str, Any] = {"status": "copied"}

            if "Unity" in magic:
                result_data, action_info = remap_unity_bundle(raw, cfg)
            elif magic == "zstd" or new_path.lower().endswith((".bytes", ".xml", ".json", ".txt")):
                result_data, action_info = remap_zstd_or_text_bytes(raw, cfg)

            zout.writestr(new_path, result_data)
            log_entries.append(
                {
                    "src_path": info.filename,
                    "dst_path": new_path,
                    "filename_renamed": fn_changes > 0,
                    "magic": magic,
                    "src_bytes": len(raw),
                    "dst_bytes": len(result_data),
                    "action": action_info,
                }
            )

    sha256 = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    report = {
        "mode": "port",
        "source_zip": source_zip.name,
        "output_zip": out_zip.name,
        "output_size_bytes": out_zip.stat().st_size,
        "output_sha256": sha256,
        "files_processed": len(log_entries),
        "entries": log_entries,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[done] Built {out_zip} ({report['output_size_bytes']} bytes, sha256={sha256})")


def main() -> int:
    parser = argparse.ArgumentParser(description="VGVD -> LQM Skin Porting Pipeline")
    parser.add_argument("--mode", choices=["inspect", "port"], required=True)
    parser.add_argument("--source-url", default="", help="Direct URL to source VGVD ZIP")
    parser.add_argument("--source-file", type=Path, default=None, help="Local path to source ZIP")
    parser.add_argument("--ref-url", default="", help="Optional URL to target LQM reference ZIP")
    parser.add_argument("--mapping", type=Path, default=Path("config/skin_mapping.example.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    parser.add_argument("--job-name", default="ported_skin")
    args = parser.parse_args()

    work_dir = args.output_dir / "_work"
    work_dir.mkdir(parents=True, exist_ok=True)

    if args.source_file and args.source_file.is_file():
        src_zip = args.source_file
    elif args.source_url:
        src_zip = download_zip(args.source_url, work_dir / "source_vgvd.zip")
    else:
        print("[error] Provide either --source-url or --source-file", file=sys.stderr)
        return 2

    if args.mode == "inspect":
        src_report = inspect_zip(src_zip, deep_unity=True)
        out_src = args.output_dir / f"{args.job_name}_source_inspect.json"
        out_src.write_text(json.dumps(src_report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[ok] Source inspection saved to {out_src}")

        if args.ref_url:
            ref_zip = download_zip(args.ref_url, work_dir / "target_lqm_ref.zip")
            ref_report = inspect_zip(ref_zip, deep_unity=True)
            out_ref = args.output_dir / f"{args.job_name}_lqm_ref_inspect.json"
            out_ref.write_text(json.dumps(ref_report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[ok] LQM reference inspection saved to {out_ref}")
        return 0

    cfg = json.loads(args.mapping.read_text(encoding="utf-8"))
    out_zip = args.output_dir / f"{args.job_name}.zip"
    report_path = args.output_dir / f"{args.job_name}_port_report.json"
    run_port(src_zip, cfg, out_zip, report_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

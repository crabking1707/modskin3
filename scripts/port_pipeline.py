#!/usr/bin/env python3
"""
VGVD -> LQM 1.64.1 Skin Porting & Packaging Pipeline (v2) for GitHub Actions.
Supports:
  - inspect: deep inspection of .pkg.bytes (inner ZIP), 224A00EF (Zstd dict),
             224A6700/EF (AES-128-CBC ResDReader), MSES Databin, Wwise BNK, and UnityFS.
  - port: normalizes archive root (strips wrapper folder before Resources/),
          remaps filenames, rewrites inner XML/text inside .pkg.bytes and 224A files,
          converts 224A encoding (keep / 224a6700 / 224a00ef), updates MSES MD5,
          and remaps UnityFS containers/shaders when readable (or safely passes through encrypted bundles).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from inspect_bundle import detect_magic, inspect_zip
from lqm_crypto import (
    MSES_MAGIC,
    UNITY_MAGICS,
    compress_224a00ef,
    decode_game_file,
    encrypt_224a6700,
    fix_mses_md5,
)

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


def normalize_archive_path(path: str, marker: str | None) -> str:
    clean = path.replace("\\", "/").lstrip("/")
    if marker:
        idx = clean.find(marker)
        if idx > 0:
            return clean[idx:]
    return clean


def apply_str_map(text: str, mapping: dict[str, str]) -> tuple[str, int]:
    changes = 0
    out = text
    for old, new in mapping.items():
        if not old or old == new or old.startswith("REPLACE_WITH_"):
            continue
        if old in out:
            cnt = out.count(old)
            out = out.replace(old, new)
            changes += cnt
    return out, changes


def encode_game_payload(
    plain: bytes,
    orig_wrapper: str,
    target_encoding: str,
    file_name: str,
    dict_path: Path | None,
) -> tuple[bytes, str]:
    mode = target_encoding
    if mode == "keep":
        if orig_wrapper == "224A6700":
            mode = "224a6700"
        elif orig_wrapper in ("224A00EF", "224A67EF"):
            mode = "224a00ef"
        else:
            return plain, "raw"

    if mode == "224a6700":
        return encrypt_224a6700(plain, file_name), "224A6700"
    if mode == "224a00ef":
        return compress_224a00ef(plain, dict_path), "224A00EF"
    return plain, "raw"


def process_wrapped_or_text_bytes(
    raw: bytes,
    file_name: str,
    cfg: dict[str, Any],
    output_encoding: str,
    dict_path: Path | None,
) -> tuple[bytes, dict[str, Any]]:
    decoded, wrapper = decode_game_file(raw, file_name, dict_path)
    if decoded is None:
        return raw, {"status": "passthrough_decode_failed", "wrapper": wrapper}

    repl_map: dict[str, str] = cfg.get("xml_and_text_replacements") or {}
    active_rules = {
        k.encode("utf-8"): v.encode("utf-8")
        for k, v in repl_map.items()
        if k and v and k != v and not k.startswith("REPLACE_WITH_")
    }

    head = decoded[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    is_xml_or_text = head.startswith((b"<?xml", b"<Project", b"<Action", b"{", b"[")) or file_name.lower().endswith(".txt")
    is_mses = len(decoded) >= 140 and decoded[:4] == MSES_MAGIC

    out = decoded
    replacements = 0
    skipped_unsafe = 0

    for old_b, new_b in active_rules.items():
        if old_b not in out:
            continue
        # Only replace freely in XML/text; in binary (like MSES) only allow equal-length replacements to avoid shifting record length prefixes
        if is_xml_or_text or len(old_b) == len(new_b):
            cnt = out.count(old_b)
            out = out.replace(old_b, new_b)
            replacements += cnt
        else:
            skipped_unsafe += 1

    need_reencode = (replacements > 0) or (
        output_encoding != "keep" and wrapper in ("224A00EF", "224A6700", "224A67EF")
    )

    if not need_reencode:
        return raw, {"status": "unchanged", "wrapper": wrapper, "skipped_unsafe": skipped_unsafe}

    if is_mses and replacements > 0:
        out = fix_mses_md5(out)

    encoded, out_wrapper = encode_game_payload(out, wrapper, output_encoding, file_name, dict_path)
    return encoded, {
        "status": "patched" if replacements > 0 else "reencoded",
        "in_wrapper": wrapper,
        "out_wrapper": out_wrapper,
        "replacements": replacements,
        "skipped_unsafe": skipped_unsafe,
    }


def process_pkg_zip(
    raw: bytes,
    cfg: dict[str, Any],
    output_encoding: str,
    dict_path: Path | None,
) -> tuple[bytes, dict[str, Any]]:
    fn_map: dict[str, str] = cfg.get("filename_replacements") or {}
    in_buf = io.BytesIO(raw)
    out_buf = io.BytesIO()
    inner_patched = 0
    inner_total = 0

    try:
        with zipfile.ZipFile(in_buf, "r") as zin, zipfile.ZipFile(
            out_buf, "w", compression=zipfile.ZIP_STORED
        ) as zout:
            for info in zin.infolist():
                if info.is_dir():
                    continue
                inner_total += 1
                idata = zin.read(info.filename)
                new_inner_name, fn_chg = apply_str_map(info.filename, fn_map)
                new_idata, res = process_wrapped_or_text_bytes(
                    idata, new_inner_name, cfg, output_encoding="keep", dict_path=dict_path
                )
                if fn_chg > 0 or res.get("status") in ("patched", "reencoded"):
                    inner_patched += 1
                zout.writestr(new_inner_name, new_idata)
    except Exception as exc:
        return raw, {"status": "error", "reason": f"pkg zip rewrite failed: {exc}"}

    if inner_patched == 0:
        return raw, {"status": "unchanged", "inner_files": inner_total}
    return out_buf.getvalue(), {
        "status": "patched",
        "inner_files": inner_total,
        "inner_patched": inner_patched,
    }


def remap_unity_bundle(
    raw: bytes,
    cfg: dict[str, Any],
    unitycn_key: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    try:
        import UnityPy  # type: ignore
    except ImportError:
        return raw, {"status": "passthrough", "reason": "UnityPy not installed"}

    if unitycn_key:
        UnityPy.set_assetbundle_decrypt_key(unitycn_key)

    prefix_offset = raw[:64].find(b"UnityFS")
    if prefix_offset < 0 and not any(raw.startswith(m) for m in UNITY_MAGICS):
        return raw, {"status": "passthrough", "reason": "not plain UnityFS"}

    prefix = raw[:prefix_offset] if prefix_offset > 0 else b""
    body = raw[prefix_offset:] if prefix_offset > 0 else raw

    try:
        env = UnityPy.load(body)
    except Exception as exc:
        msg = str(exc)
        tag = "passthrough_encrypted_unitycn" if "encrypted" in msg.lower() else "passthrough_unity_error"
        return raw, {"status": tag, "reason": msg[:300]}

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


def run_port(
    source_zip: Path,
    cfg: dict[str, Any],
    out_zip: Path,
    report_path: Path,
    output_encoding: str = "keep",
    unitycn_key: str | None = None,
) -> None:
    meta = cfg.get("meta") or {}
    strip_marker = meta.get("strip_top_wrapper_before") or "Resources/"
    dict_path_str = meta.get("zstd_dict_path")
    dict_path = Path(dict_path_str) if dict_path_str else None
    effective_key = unitycn_key or meta.get("unitycn_decrypt_key") or None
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
            norm_path = normalize_archive_path(info.filename, strip_marker)
            new_path, fn_changes = apply_str_map(norm_path, fn_map)

            result_data = raw
            action_info: dict[str, Any] = {"status": "copied"}

            if magic == "PK_ZIP":
                result_data, action_info = process_pkg_zip(raw, cfg, output_encoding, dict_path)
            elif magic in ("224A00EF_zstd_dict", "224A6700_aes_cbc", "224A67EF_aes_zstd") or new_path.lower().endswith((".xml", ".txt")):
                result_data, action_info = process_wrapped_or_text_bytes(
                    raw, new_path, cfg, output_encoding, dict_path
                )
            elif "Unity" in magic:
                result_data, action_info = remap_unity_bundle(raw, cfg, unitycn_key=effective_key)

            zout.writestr(new_path, result_data)
            log_entries.append({
                "src_path": info.filename,
                "dst_path": new_path,
                "filename_renamed": fn_changes > 0,
                "magic": magic,
                "src_bytes": len(raw),
                "dst_bytes": len(result_data),
                "action": action_info,
            })

    sha256 = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    report = {
        "mode": "port",
        "output_encoding": output_encoding,
        "unitycn_key_provided": bool(effective_key),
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
    parser = argparse.ArgumentParser(description="VGVD -> LQM 1.64.1 Skin Porting Pipeline (v2)")
    parser.add_argument("--mode", choices=["inspect", "port"], required=True)
    parser.add_argument("--source-url", default="", help="Direct URL to source ZIP")
    parser.add_argument("--source-file", type=Path, default=None, help="Local path to source ZIP")
    parser.add_argument("--ref-url", default="", help="Optional URL to target LQM reference ZIP")
    parser.add_argument("--mapping", type=Path, default=Path("config/billow_599.json"))
    parser.add_argument("--output-encoding", choices=["keep", "224a6700", "224a00ef"], default="keep")
    parser.add_argument("--unitycn-key", default="", help="Optional 16-char UnityCN decrypt key")
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    parser.add_argument("--job-name", default="billow_599_port")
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

    cfg = json.loads(args.mapping.read_text(encoding="utf-8")) if args.mapping.is_file() else {}
    dict_path_str = (cfg.get("meta") or {}).get("zstd_dict_path")
    dict_path = Path(dict_path_str) if dict_path_str else None
    key = args.unitycn_key.strip() or (cfg.get("meta") or {}).get("unitycn_decrypt_key") or None

    if args.mode == "inspect":
        src_report = inspect_zip(src_zip, deep_unity=True, unitycn_key=key, dict_path=dict_path)
        out_src = args.output_dir / f"{args.job_name}_source_inspect.json"
        out_src.write_text(json.dumps(src_report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[ok] Source inspection saved to {out_src}")

        if args.ref_url:
            ref_zip = download_zip(args.ref_url, work_dir / "target_lqm_ref.zip")
            ref_report = inspect_zip(ref_zip, deep_unity=True, unitycn_key=key, dict_path=dict_path)
            out_ref = args.output_dir / f"{args.job_name}_lqm_ref_inspect.json"
            out_ref.write_text(json.dumps(ref_report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[ok] LQM reference inspection saved to {out_ref}")
        return 0

    out_zip = args.output_dir / f"{args.job_name}.zip"
    report_path = args.output_dir / f"{args.job_name}_port_report.json"
    run_port(
        src_zip,
        cfg,
        out_zip,
        report_path,
        output_encoding=args.output_encoding,
        unitycn_key=key,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

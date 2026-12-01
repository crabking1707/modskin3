#!/usr/bin/env python3
"""
UnityCN 16-byte decryption key finder for GitHub Actions.

Supports scanning:
  - global-metadata.dat
  - libunity.so
  - libil2cpp.so
  - Or extracting those binaries automatically from an .apk / .xapk / .zip URL.

Strategies:
  1. Native UnityPy.helpers.ArchiveStorageManager.brute_force_key() on each binary.
  2. Transformed candidate scan:
     - XOR 0x69 decoded ASCII strings (observed in LQM 1.64.1 libil2cpp.so .rodata)
     - UTF-16LE decoded ASCII strings
  3. Optional deep scan (--deep-scan):
     - 32-char hex strings decoded to 16 raw bytes
     - Raw 16-byte sliding windows around UnityCN / AssetBundle symbols in libunity.so / libil2cpp.so
  4. Cross-verification against multiple (key_sig, data_sig) pairs and optional
     live decryption test against an encrypted .assetbundle from --sample-bundle-zip-url.
"""
from __future__ import annotations

import argparse
import ast
import inspect
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB cap (for APKs / XAPKs)
TARGET_BINARIES = ("global-metadata.dat", "libunity.so", "libil2cpp.so")

ASCII_16_RE = re.compile(rb"[\x20-\x7e]{16,}")
UTF16LE_16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){16,}")
HEX_32_RE = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")

UNITYCN_ANCHORS = (
    b"ArchiveStorage",
    b"UnityCN",
    b"SetAssetBundleDecryptKey",
    b"DecryptKey",
    b"UnityFS",
    b"ArchiveStorageDecryptor",
)


def download_file(url: str, dest: Path, timeout: int = 180) -> Path:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid URL scheme: {url}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"[download] Fetching {url} -> {dest.name}", flush=True)
    with requests.get(url, stream=True, allow_redirects=True, timeout=timeout) as resp:
        resp.raise_for_status()
        ct = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" in ct:
            raise ValueError(
                f"URL returned HTML instead of a binary file ({resp.url}). "
                "Use a direct download link (e.g. GitHub Releases)."
            )
        total = 0
        tmp = dest.with_suffix(dest.suffix + ".part")
        with tmp.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=262144):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    tmp.unlink(missing_ok=True)
                    raise ValueError(f"Download exceeded safety limit ({MAX_DOWNLOAD_BYTES} bytes)")
                fh.write(chunk)
        tmp.replace(dest)
    print(f"[download] Saved {dest} ({total:,} bytes)", flush=True)
    return dest


def is_zip_file(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size < 22:
        return False
    with path.open("rb") as fh:
        return fh.read(4) == b"PK\x03\x04"


def extract_target_binaries_from_archive(
    archive_path: Path,
    out_dir: Path,
    want_names: tuple[str, ...] = TARGET_BINARIES,
    depth: int = 0,
) -> list[Path]:
    """
    Extracts global-metadata.dat, libunity.so, and libil2cpp.so from a ZIP/APK/XAPK.
    Prefers arm64-v8a when multiple ABIs exist, and recurses 1 level into nested APKs (XAPK).
    """
    found: dict[str, Path] = {}
    out_dir.mkdir(parents=True, exist_ok=True)
    want_set = {w.lower() for w in want_names}

    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        # Sort so arm64-v8a entries are preferred over armeabi-v7a / x86
        def abi_priority(info: zipfile.ZipInfo) -> tuple[int, str]:
            low = info.filename.lower()
            if "arm64-v8a" in low:
                return (0, low)
            if "armeabi-v7a" in low:
                return (1, low)
            return (2, low)

        infos.sort(key=abi_priority)

        nested_apks: list[zipfile.ZipInfo] = []
        for info in infos:
            base = Path(info.filename).name.lower()
            if base in want_set and base not in found:
                dest = out_dir / base
                print(f"[extract] {archive_path.name} -> {info.filename} ({info.file_size:,} bytes)", flush=True)
                with zf.open(info, "r") as src, dest.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                found[base] = dest
            elif depth == 0 and base.endswith(".apk"):
                nested_apks.append(info)

        # Recurse into nested APKs inside an XAPK/APKS bundle if still missing targets
        if depth == 0 and len(found) < len(want_set) and nested_apks:
            nested_apks.sort(key=abi_priority)
            for ninfo in nested_apks:
                if len(found) == len(want_set):
                    break
                tmp_apk = out_dir / f"_nested_{Path(ninfo.filename).name}"
                with zf.open(ninfo, "r") as src, tmp_apk.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                if is_zip_file(tmp_apk):
                    sub = extract_target_binaries_from_archive(tmp_apk, out_dir, want_names, depth=1)
                    for sp in sub:
                        found.setdefault(sp.name.lower(), sp)
                tmp_apk.unlink(missing_ok=True)

    return list(found.values())


def extract_sigs_from_bundle_zip(bundle_zip: Path) -> tuple[list[dict[str, Any]], bytes | None, str | None]:
    """
    Scans a ZIP for encrypted UnityFS bundles, extracts (key_sig, data_sig) pairs
    via UnityPy, and returns the smallest encrypted bundle bytes for live verification.
    """
    import UnityPy  # type: ignore

    sigs: list[dict[str, Any]] = []
    smallest_bytes: bytes | None = None
    smallest_name: str | None = None

    with zipfile.ZipFile(bundle_zip, "r") as zf:
        for info in sorted(zf.infolist(), key=lambda x: x.file_size):
            if info.is_dir():
                continue
            raw = zf.read(info.filename)
            if not raw.startswith(b"UnityFS"):
                continue
            try:
                UnityPy.set_assetbundle_decrypt_key(None)
            except Exception:
                pass
            try:
                UnityPy.load(raw)
            except Exception as exc:
                msg = str(exc)
                m_ks = re.search(r"key_sig\s*=\s*(b(?:'[^']*'|\"[^\"]*\"))", msg)
                m_ds = re.search(r"data_sig\s*=\s*(b(?:'[^']*'|\"[^\"]*\"))", msg)
                if m_ks and m_ds:
                    ks = ast.literal_eval(m_ks.group(1))
                    ds = ast.literal_eval(m_ds.group(1))
                    sigs.append({
                        "bundle": Path(info.filename).name,
                        "size_bytes": len(raw),
                        "key_sig_hex": ks.hex(),
                        "data_sig_hex": ds.hex(),
                    })
                    if smallest_bytes is None or len(raw) < len(smallest_bytes):
                        smallest_bytes = raw
                        smallest_name = Path(info.filename).name
    return sigs, smallest_bytes, smallest_name


def normalize_candidate_list(raw_res: Any) -> list[bytes]:
    if not raw_res:
        return []
    items = raw_res if isinstance(raw_res, (list, tuple, set)) else [raw_res]
    out: list[bytes] = []
    for item in items:
        if isinstance(item, bytes) and len(item) == 16:
            if item not in out:
                out.append(item)
        elif isinstance(item, str):
            b = item.encode("utf-8", errors="ignore")
            if len(b) == 16 and b not in out:
                out.append(b)
    return out


def call_unitypy_brute_force(asm_module: Any, fp: Path, key_sig: bytes, data_sig: bytes, pattern: bytes | None = None) -> list[bytes]:
    fn = getattr(asm_module, "brute_force_key", None)
    if fn is None:
        raise RuntimeError("UnityPy.helpers.ArchiveStorageManager.brute_force_key not found")
    sig = inspect.signature(fn)
    kwargs: dict[str, Any] = {}
    if pattern is not None and "pattern" in sig.parameters:
        kwargs["pattern"] = pattern
    if "verbose" in sig.parameters:
        kwargs["verbose"] = False
    res = fn(str(fp), key_sig, data_sig, **kwargs)
    return normalize_candidate_list(res)


def build_transformed_candidate_blob(target_path: Path, out_path: Path) -> dict[str, int]:
    """
    Extracts transformed ASCII candidates from a binary into a compact buffer file
    so UnityPy's native brute_force_key can test them with zero custom crypto assumptions:
      - XOR 0x69 decoded printable ASCII runs >= 16 bytes
      - UTF-16LE decoded printable ASCII runs >= 16 bytes
    """
    data = target_path.read_bytes()
    chunks: list[bytes] = []
    seen: set[bytes] = set()

    # 1) UTF-16LE ASCII runs
    utf16_hits = 0
    for m in UTF16LE_16_RE.finditer(data):
        decoded = m.group(0)[::2]
        if decoded not in seen:
            seen.add(decoded)
            chunks.append(decoded)
            utf16_hits += 1

    # 2) XOR 0x69 decoded ASCII runs (LQM 1.64.1 libil2cpp.so obfuscation observed in v.zip)
    xor_table = bytes(b ^ 0x69 for b in range(256))
    xored = data.translate(xor_table)
    xor69_hits = 0
    for m in ASCII_16_RE.finditer(xored):
        val = m.group(0)
        if val not in seen:
            seen.add(val)
            chunks.append(val)
            xor69_hits += 1

    out_path.write_bytes(b"\x00".join(chunks) + b"\x00")
    return {
        "utf16le_runs": utf16_hits,
        "xor69_runs": xor69_hits,
        "candidate_blob_bytes": out_path.stat().st_size,
    }


def make_single_key_verifier(asm_module: Any) -> Any:
    """
    Returns a callable verify(key_bytes, key_sig, data_sig) -> bool using
    UnityPy's own ArchiveStorageDecryptor / helper logic without hardcoding constants.
    """
    decryptor_cls = getattr(asm_module, "ArchiveStorageDecryptor", None)
    if decryptor_cls is not None:
        # Inspect how ArchiveStorageDecryptor verifies a key
        def _verify_with_decryptor(key: bytes, key_sig: bytes, data_sig: bytes) -> bool:
            try:
                # Some UnityPy builds verify inside __init__ or via check_key / decrypt_key
                dec = decryptor_cls(key_sig, data_sig, key)
                return dec is not None
            except Exception:
                return False
        # Quick smoke test on whether constructor raises on wrong key
        try:
            res_bad = decryptor_cls(b"\x00" * 16, b"\x00" * 16, b"0" * 16)
            # If it didn't raise, check if it exposes a verification method or falls back to brute_force_key on a 16B temp file
            _ = res_bad
        except Exception:
            return _verify_with_decryptor

    # Universal fallback: verify via native brute_force_key on a tiny 16-byte buffer
    def _verify_via_bf(key: bytes, key_sig: bytes, data_sig: bytes) -> bool:
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(key)
            tpath = Path(tf.name)
        try:
            hits = call_unitypy_brute_force(asm_module, tpath, key_sig, data_sig, pattern=rb".{16}")
            return key in hits
        except Exception:
            try:
                hits = call_unitypy_brute_force(asm_module, tpath, key_sig, data_sig)
                return key in hits
            except Exception:
                return False
        finally:
            tpath.unlink(missing_ok=True)

    return _verify_via_bf


def scan_deep_raw_candidates(
    asm_module: Any,
    target_path: Path,
    key_sig: bytes,
    data_sig: bytes,
    max_window: int = 8192,
) -> tuple[list[bytes], dict[str, int]]:
    """
    Extracts 32-hex-char decoded 16-byte candidates + raw 16-byte sliding windows
    around UnityCN anchor strings in libunity.so / libil2cpp.so and tests them
    through UnityPy's native brute_force_key with a raw 16-byte pattern (or decryptor).
    """
    data = target_path.read_bytes()
    hex_cands: list[bytes] = []
    seen_hex: set[bytes] = set()
    for m in HEX_32_RE.finditer(data):
        try:
            raw16 = bytes.fromhex(m.group(0).decode("ascii"))
        except ValueError:
            continue
        if raw16 not in seen_hex:
            seen_hex.add(raw16)
            hex_cands.append(raw16)

    anchor_regions: list[bytes] = []
    anchor_hits = 0
    for anchor in UNITYCN_ANCHORS:
        start = 0
        while True:
            idx = data.find(anchor, start)
            if idx < 0:
                break
            anchor_hits += 1
            lo = max(0, idx - max_window)
            hi = min(len(data), idx + len(anchor) + max_window)
            anchor_regions.append(data[lo:hi])
            start = idx + len(anchor)
            if anchor_hits >= 40:
                break

    found: list[bytes] = []
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        for h in hex_cands:
            tf.write(h)
        for reg in anchor_regions:
            tf.write(reg)
        tmp_path = Path(tf.name)

    try:
        if tmp_path.stat().st_size > 0:
            # First try raw 16-byte pattern if supported, else default
            try:
                found = call_unitypy_brute_force(asm_module, tmp_path, key_sig, data_sig, pattern=rb"[\x00-\xff]{16}")
            except Exception:
                found = call_unitypy_brute_force(asm_module, tmp_path, key_sig, data_sig)
    finally:
        tmp_path.unlink(missing_ok=True)

    return found, {
        "hex32_candidates": len(hex_cands),
        "anchor_hits": anchor_hits,
    }


def live_test_key_on_bundle(key: bytes, bundle_bytes: bytes) -> dict[str, Any]:
    import UnityPy  # type: ignore

    try:
        key_arg: Any = key.decode("ascii") if all(0x20 <= b <= 0x7E for b in key) else key
        UnityPy.set_assetbundle_decrypt_key(key_arg)
        env = UnityPy.load(bundle_bytes)
        type_counts: dict[str, int] = {}
        shaders: list[str] = []
        containers: list[str] = []
        versions: set[str] = set()
        for obj in env.objects:
            tn = obj.type.name
            type_counts[tn] = type_counts.get(tn, 0) + 1
            if getattr(obj, "assets_file", None) and getattr(obj.assets_file, "unity_version", None):
                versions.add(str(obj.assets_file.unity_version))
            if tn == "Shader":
                try:
                    nm = getattr(obj.read(), "m_Name", None)
                    if nm and str(nm) not in shaders:
                        shaders.append(str(nm))
                except Exception:
                    pass
            elif tn == "AssetBundle":
                try:
                    c = getattr(obj.read(), "m_Container", None) or {}
                    for k in list(c.keys())[:30]:
                        containers.append(str(k))
                except Exception:
                    pass
        return {
            "live_decrypt_ok": True,
            "unity_versions": sorted(versions),
            "object_count": sum(type_counts.values()),
            "type_counts": type_counts,
            "shaders": shaders[:40],
            "containers_sample": containers[:20],
        }
    except Exception as exc:
        return {"live_decrypt_ok": False, "error": str(exc)}


def format_key_repr(key: bytes) -> dict[str, Any]:
    is_ascii = all(0x20 <= b <= 0x7E for b in key)
    return {
        "key_ascii": key.decode("ascii") if is_ascii else None,
        "key_hex": key.hex(),
        "is_printable_ascii": is_ascii,
    }


def write_step_summary(report: dict[str, Any], summary_file: str | None) -> None:
    if not summary_file:
        return
    lines = ["## Ket qua do khoa UnityCN (LQM 1.64.1)", ""]
    verified = report.get("verified_keys") or []
    if verified:
        lines.append("### TIM THAY KHOA HOP LE")
        for k in verified:
            lines.append(f"- **Key ASCII:** `{k.get('key_ascii')}`")
            lines.append(f"- **Key HEX:** `{k.get('key_hex')}`")
            lines.append(f"- **Nguon tim thay:** `{k.get('found_in')}` (pass `{k.get('strategy')}`)")
            lines.append(f"- **Khop chu ky:** `{k.get('sigs_matched')}/{k.get('sigs_total')}` bundle")
            if k.get("live_bundle_test"):
                lt = k["live_bundle_test"]
                lines.append(
                    f"- **Test giai ma bundle that:** `{lt.get('live_decrypt_ok')}` "
                    f"(objects={lt.get('object_count', 0)}, shaders={len(lt.get('shaders', []))})"
                )
    else:
        lines.append("### Chua tim thay khoa UnityCN trong cac tep dau vao")
        lines.append(
            "- Kiem tra xem ban da cung cap du ca **`global-metadata.dat`**, **`libunity.so`** "
            "va **`libil2cpp.so`** dung ban build `1.64.1` chua, hoac bat tuy chon **`deep_scan = true`**."
        )
    lines.append("")
    lines.append(f"- Tong thoi gian chay: `{report.get('elapsed_sec')}s`")
    lines.append(f"- So tep da quet: `{len(report.get('scanned_files', []))}`")
    with open(summary_file, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Brute-force UnityCN 16-byte decrypt key for LQM 1.64.1")
    parser.add_argument("--sigs-json", type=Path, default=Path("config/lqm_1641_sigs.json"))
    parser.add_argument("--apk-url", default="", help="Direct URL to APK/XAPK/ZIP containing game binaries")
    parser.add_argument("--metadata-url", default="", help="Direct URL to global-metadata.dat (or ZIP)")
    parser.add_argument("--libunity-url", default="", help="Direct URL to libunity.so (or ZIP)")
    parser.add_argument("--libil2cpp-url", default="", help="Direct URL to libil2cpp.so (or ZIP)")
    parser.add_argument("--sample-bundle-zip-url", default="", help="Optional URL to ZIP with encrypted UnityFS bundles")
    parser.add_argument("--local-files", nargs="*", type=Path, default=[], help="Local binary files to scan (for offline testing)")
    parser.add_argument("--deep-scan", action="store_true", help="Enable raw 16-byte sliding window + hex32 scan")
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    args = parser.parse_args()

    t0 = time.time()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    work_dir = args.output_dir / "_bf_work"
    work_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load target (key_sig, data_sig) pairs
    signatures: list[dict[str, Any]] = []
    if args.sigs_json.is_file():
        cfg = json.loads(args.sigs_json.read_text(encoding="utf-8"))
        signatures = list(cfg.get("signatures") or [])
        print(f"[sigs] Loaded {len(signatures)} signature pairs from {args.sigs_json}", flush=True)

    sample_bundle_bytes: bytes | None = None
    sample_bundle_name: str | None = None
    if args.sample_bundle_zip_url.strip():
        bz = download_file(args.sample_bundle_zip_url.strip(), work_dir / "sample_bundles.zip")
        ext_sigs, sample_bundle_bytes, sample_bundle_name = extract_sigs_from_bundle_zip(bz)
        if ext_sigs:
            signatures = ext_sigs
            print(
                f"[sigs] Auto-extracted {len(signatures)} signature pairs from sample ZIP "
                f"(live-test bundle: {sample_bundle_name})",
                flush=True,
            )

    if not signatures:
        print("[error] No (key_sig, data_sig) pairs available. Check --sigs-json or --sample-bundle-zip-url.", file=sys.stderr)
        return 2

    sig_pairs: list[tuple[bytes, bytes, str]] = [
        (bytes.fromhex(s["key_sig_hex"]), bytes.fromhex(s["data_sig_hex"]), s.get("bundle", "unknown"))
        for s in signatures
    ]
    primary_ks, primary_ds, primary_name = sig_pairs[0]
    print(f"[sigs] Primary target: {primary_name} | key_sig={primary_ks.hex()} | data_sig={primary_ds.hex()}", flush=True)

    # 2. Collect binary files to scan
    scan_targets: list[Path] = []
    for lf in args.local_files:
        if lf.is_file():
            if is_zip_file(lf):
                scan_targets.extend(extract_target_binaries_from_archive(lf, work_dir / lf.stem))
            else:
                scan_targets.append(lf)

    url_inputs = [
        ("apk_or_pack", args.apk_url.strip(), "game_pack.bin"),
        ("global-metadata.dat", args.metadata_url.strip(), "global-metadata.dat"),
        ("libunity.so", args.libunity_url.strip(), "libunity.so"),
        ("libil2cpp.so", args.libil2cpp_url.strip(), "libil2cpp.so"),
    ]
    for label, url, fname in url_inputs:
        if not url:
            continue
        dl_path = download_file(url, work_dir / fname)
        if is_zip_file(dl_path):
            extracted = extract_target_binaries_from_archive(dl_path, work_dir / f"ext_{label}")
            if extracted:
                scan_targets.extend(extracted)
            else:
                print(f"[warn] Archive {dl_path.name} did not contain {TARGET_BINARIES}; skipping.", flush=True)
        else:
            scan_targets.append(dl_path)

    # Deduplicate by resolved path, prioritizing global-metadata.dat -> libunity.so -> libil2cpp.so
    order_map = {"global-metadata.dat": 0, "libunity.so": 1, "libil2cpp.so": 2}
    unique_targets: list[Path] = []
    seen_paths: set[Path] = set()
    for p in sorted(scan_targets, key=lambda x: (order_map.get(x.name.lower(), 9), x.stat().st_size)):
        rp = p.resolve()
        if rp not in seen_paths:
            seen_paths.add(rp)
            unique_targets.append(p)

    if not unique_targets:
        print("[error] No input binaries provided. Supply --apk-url, --metadata-url, --libunity-url, or --libil2cpp-url.", file=sys.stderr)
        return 2

    # 3. Import UnityPy ArchiveStorageManager
    import UnityPy.helpers.ArchiveStorageManager as asm  # type: ignore

    verify_key = make_single_key_verifier(asm)

    scanned_log: list[dict[str, Any]] = []
    raw_hits: list[tuple[bytes, str, str]] = []  # (key, filename, strategy)

    for target in unique_targets:
        fsize = target.stat().st_size
        print(f"\n[scan] === Target: {target.name} ({fsize:,} bytes) ===", flush=True)
        f_entry: dict[str, Any] = {"file": target.name, "size_bytes": fsize, "passes": []}

        # Pass 1: Native UnityPy brute_force_key (ASCII strings)
        t_p1 = time.time()
        try:
            hits1 = call_unitypy_brute_force(asm, target, primary_ks, primary_ds)
            f_entry["passes"].append({
                "strategy": "unitypy_native_ascii",
                "elapsed_sec": round(time.time() - t_p1, 2),
                "hits": len(hits1),
            })
            for k in hits1:
                raw_hits.append((k, target.name, "unitypy_native_ascii"))
            print(f"[pass1] unitypy_native_ascii -> {len(hits1)} hit(s) in {time.time() - t_p1:.2f}s", flush=True)
        except Exception as exc:
            f_entry["passes"].append({"strategy": "unitypy_native_ascii", "error": str(exc)})
            print(f"[pass1] error: {exc}", flush=True)

        # Pass 2: XOR 0x69 + UTF-16LE transformed strings
        if not raw_hits:
            t_p2 = time.time()
            cand_blob = work_dir / f"{target.name}.transformed.bin"
            try:
                stats2 = build_transformed_candidate_blob(target, cand_blob)
                hits2 = (
                    call_unitypy_brute_force(asm, cand_blob, primary_ks, primary_ds)
                    if cand_blob.stat().st_size >= 16
                    else []
                )
                f_entry["passes"].append({
                    "strategy": "xor69_and_utf16le",
                    "elapsed_sec": round(time.time() - t_p2, 2),
                    "hits": len(hits2),
                    **stats2,
                })
                for k in hits2:
                    raw_hits.append((k, target.name, "xor69_and_utf16le"))
                print(
                    f"[pass2] xor69_and_utf16le (xor69={stats2['xor69_runs']}, utf16={stats2['utf16le_runs']}) "
                    f"-> {len(hits2)} hit(s) in {time.time() - t_p2:.2f}s",
                    flush=True,
                )
            except Exception as exc:
                f_entry["passes"].append({"strategy": "xor69_and_utf16le", "error": str(exc)})
                print(f"[pass2] error: {exc}", flush=True)
            finally:
                cand_blob.unlink(missing_ok=True)

        # Pass 3: Optional deep scan (hex32 + raw 16-byte sliding windows around UnityCN anchors)
        if not raw_hits and args.deep_scan:
            t_p3 = time.time()
            try:
                hits3, stats3 = scan_deep_raw_candidates(asm, target, primary_ks, primary_ds)
                f_entry["passes"].append({
                    "strategy": "deep_hex32_and_anchors",
                    "elapsed_sec": round(time.time() - t_p3, 2),
                    "hits": len(hits3),
                    **stats3,
                })
                for k in hits3:
                    raw_hits.append((k, target.name, "deep_hex32_and_anchors"))
                print(f"[pass3] deep_hex32_and_anchors -> {len(hits3)} hit(s) in {time.time() - t_p3:.2f}s", flush=True)
            except Exception as exc:
                f_entry["passes"].append({"strategy": "deep_hex32_and_anchors", "error": str(exc)})
                print(f"[pass3] error: {exc}", flush=True)

        scanned_log.append(f_entry)
        if raw_hits:
            print("[scan] Candidate found; stopping further binary scans to verify.", flush=True)
            break

    # 4. Cross-verify all unique candidate keys across all signature pairs + optional live bundle
    verified_keys: list[dict[str, Any]] = []
    seen_keys: set[bytes] = set()
    for key, src_file, strategy in raw_hits:
        if key in seen_keys:
            continue
        seen_keys.add(key)
        matched = 0
        for ks, ds, _bname in sig_pairs:
            if verify_key(key, ks, ds):
                matched += 1
        info = {
            **format_key_repr(key),
            "found_in": src_file,
            "strategy": strategy,
            "sigs_matched": matched,
            "sigs_total": len(sig_pairs),
        }
        if sample_bundle_bytes is not None:
            info["live_bundle_test"] = live_test_key_on_bundle(key, sample_bundle_bytes)
        verified_keys.append(info)

    # Sort best verified keys first
    verified_keys.sort(key=lambda x: (x["sigs_matched"], bool((x.get("live_bundle_test") or {}).get("live_decrypt_ok"))), reverse=True)

    report = {
        "status": "FOUND" if verified_keys else "NOT_FOUND",
        "elapsed_sec": round(time.time() - t0, 2),
        "signatures_tested": len(sig_pairs),
        "verified_keys": verified_keys,
        "scanned_files": scanned_log,
    }

    report_path = args.output_dir / "unitycn_key_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n[done] Status={report['status']} | Report saved to {report_path}", flush=True)

    if verified_keys:
        best = verified_keys[0]
        key_txt = (
            f"UNITYCN_KEY_ASCII={best['key_ascii']}\n"
            f"UNITYCN_KEY_HEX={best['key_hex']}\n"
            f"FOUND_IN={best['found_in']} ({best['strategy']})\n"
            f"SIGS_MATCHED={best['sigs_matched']}/{best['sigs_total']}\n"
        )
        (args.output_dir / "FOUND_UNITYCN_KEY.txt").write_text(key_txt, encoding="utf-8")
        print(key_txt, flush=True)

    write_step_summary(report, os.environ.get("GITHUB_STEP_SUMMARY"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

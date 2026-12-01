#!/usr/bin/env python3
"""
Verified LQM 1.64.1 container & crypto helpers:
  - 22 4A 67 00 / 22 4A 67 EF: ResDReader AES-128-CBC (zero IV, PKCS7, filename-derived key)
  - 22 4A 00 EF: Zstd compressed payload with dictionary ID 0x0B4355E7
  - MSES: 140-byte Databin table header with ASCII hex MD5 at offsets 96..128 over body[140:]
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

RAW_KEYS = bytes([
    0x99, 0x64, 0xB1, 0xB0, 0x6B, 0x03, 0x8D, 0x7F,
    0xB7, 0x7D, 0xB6, 0xA7, 0x54, 0x90, 0x8B, 0x73,
])

ZSTD_MAGIC = b"\x28\xB5\x2F\xFD"
WRAP_ZSTD_MAGIC = b"\x22\x4A\x00\xEF"
WRAP_AES_PLAIN_MAGIC = b"\x22\x4A\x67\x00"
WRAP_AES_ZSTD_MAGIC = b"\x22\x4A\x67\xEF"
MSES_MAGIC = b"MSES"
ZIP_MAGIC = b"PK\x03\x04"
UNITY_MAGICS = (b"UnityFS", b"UnityRaw", b"UnityWeb")
WWISE_MAGIC = b"BKHD"

DEFAULT_DICT_PATH = Path(__file__).resolve().parent.parent / "config" / "zstd_dict_0B4355E7.bin"
_DICT_CACHE: dict[Path, bytes] = {}


def load_zstd_dict(dict_path: Path | None = None) -> bytes | None:
    p = dict_path or DEFAULT_DICT_PATH
    if p in _DICT_CACHE:
        return _DICT_CACHE[p]
    if not p.is_file():
        return None
    raw = p.read_bytes()
    _DICT_CACHE[p] = raw
    return raw


def get_mixed_key(file_name: str) -> bytes:
    base = str(file_name or "").replace("\\", "/").split("/")[-1]
    dot = base.rfind(".")
    no_ext = base[:dot] if dot > 0 else base
    h = 0
    for ch in no_ext:
        c = ord(ch)
        if 0x61 <= c <= 0x7A:
            c -= 0x20
        h = ((h * 31) + c) & 0xFFFFFFFF
    hb = struct.pack("<I", h)
    return bytes(RAW_KEYS[i] ^ hb[i & 3] for i in range(16))


def is_resd_encrypted(data: bytes) -> bool:
    return len(data) >= 24 and data[:4] in (WRAP_AES_PLAIN_MAGIC, WRAP_AES_ZSTD_MAGIC)


def is_zstd_wrapped(data: bytes) -> bool:
    return len(data) >= 12 and data[:4] == WRAP_ZSTD_MAGIC


def decrypt_raw_cbc(ct: bytes, file_name: str) -> bytes | None:
    if not ct or (len(ct) % 16) != 0:
        return None
    key = get_mixed_key(file_name)
    cipher = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        return None


def encrypt_224a6700(plain: bytes, file_name: str) -> bytes:
    key = get_mixed_key(file_name)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plain) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return WRAP_AES_PLAIN_MAGIC + struct.pack("<I", len(plain)) + ct


def decompress_zstd_with_dict(frame: bytes, dict_path: Path | None = None) -> bytes | None:
    try:
        import zstandard as zstd  # type: ignore
    except ImportError:
        return None
    dict_bytes = load_zstd_dict(dict_path)
    try:
        if dict_bytes:
            dctx = zstd.ZstdDecompressor(dict_data=zstd.ZstdCompressionDict(dict_bytes))
            return dctx.decompress(frame)
        return zstd.ZstdDecompressor().decompress(frame)
    except Exception:
        # Fallback without dictionary if frame does not use dict
        try:
            return zstd.ZstdDecompressor().decompress(frame)
        except Exception:
            return None


def compress_224a00ef(plain: bytes, dict_path: Path | None = None, level: int = 3) -> bytes:
    import zstandard as zstd  # type: ignore

    dict_bytes = load_zstd_dict(dict_path)
    if dict_bytes:
        cctx = zstd.ZstdCompressor(level=level, dict_data=zstd.ZstdCompressionDict(dict_bytes))
    else:
        cctx = zstd.ZstdCompressor(level=level)
    comp = cctx.compress(plain)
    return WRAP_ZSTD_MAGIC + struct.pack("<I", len(plain)) + comp


def decode_game_file(data: bytes, file_name: str = "", dict_path: Path | None = None) -> tuple[bytes | None, str]:
    """
    Decodes LQM wrapped payloads (22 4A 67 00, 22 4A 67 EF, 22 4A 00 EF).
    Returns (decoded_bytes_or_None, wrapper_type).
    """
    if len(data) >= 24 and data[:4] in (WRAP_AES_PLAIN_MAGIC, WRAP_AES_ZSTD_MAGIC):
        if not file_name:
            return None, "224A67_no_filename"
        dec = decrypt_raw_cbc(data[8:], file_name)
        if dec is None:
            return None, "224A67_decrypt_failed"
        if data[:4] == WRAP_AES_ZSTD_MAGIC:
            if dec.startswith(ZSTD_MAGIC):
                unpacked = decompress_zstd_with_dict(dec, dict_path)
                return unpacked, "224A67EF"
            return None, "224A67EF_bad_zstd"
        orig_len = struct.unpack("<I", data[4:8])[0]
        if 0 < orig_len <= len(dec):
            return dec[:orig_len], "224A6700"
        return dec, "224A6700"

    if len(data) >= 12 and data[:4] == WRAP_ZSTD_MAGIC:
        if data[8:12] == ZSTD_MAGIC:
            unpacked = decompress_zstd_with_dict(data[8:], dict_path)
            return unpacked, "224A00EF"
        return None, "224A00EF_bad_zstd"

    return data, "raw"


def classify_inner_payload(raw: bytes | None) -> dict[str, Any]:
    if not raw:
        return {"inner_type": "empty"}
    if len(raw) >= 140 and raw[:4] == MSES_MAGIC:
        return inspect_mses(raw)
    head = raw[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith((b"<?xml", b"<Project", b"<Action")):
        return {"inner_type": "XML", "size_bytes": len(raw)}
    head256 = raw[:256]
    if b"TypeAssetRefAnalyser" in head256 or b"ROOT" in head256[:32]:
        return {"inner_type": "BINARY_ASSETREF", "size_bytes": len(raw)}
    return {"inner_type": "binary_or_text", "size_bytes": len(raw), "head_hex": raw[:8].hex()}


def inspect_mses(raw: bytes) -> dict[str, Any]:
    if len(raw) < 140 or raw[:4] != MSES_MAGIC:
        return {"inner_type": "not_mses"}
    row_count_hdr = struct.unpack("<I", raw[12:16])[0]
    pos = 140
    parsed_rows = 0
    while pos + 4 <= len(raw):
        ln = struct.unpack("<I", raw[pos:pos + 4])[0]
        if pos + 4 + ln > len(raw):
            break
        parsed_rows += 1
        pos += 4 + ln
    stored_md5 = raw[96:128].decode("ascii", errors="replace")
    calc_md5 = hashlib.md5(raw[140:]).hexdigest()
    return {
        "inner_type": "MSES",
        "header_rows": row_count_hdr,
        "parsed_rows": parsed_rows,
        "md5_ok": stored_md5.lower() == calc_md5.lower(),
        "size_bytes": len(raw),
    }


def fix_mses_md5(raw: bytes) -> bytes:
    if len(raw) < 140 or raw[:4] != MSES_MAGIC:
        return raw
    out = bytearray(raw)
    calc_md5 = hashlib.md5(out[140:]).hexdigest().encode("ascii")
    out[96:128] = calc_md5
    return bytes(out)

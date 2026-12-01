#!/usr/bin/env python3
import argparse, inspect, io, json, os, re, shutil, struct, sys, time, zipfile
from pathlib import Path
import requests
from lqm_crypto import decode_game_file

KW_RE = re.compile(rb"(?:SetAssetBundleDecryptKey|DecryptKey|ArchiveStorage|UnityCN|key_sig)", re.I)
RAW16_RE = re.compile(rb"(?s).{16}")

def dl(url, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    with requests.get(url, stream=True, allow_redirects=True, timeout=180) as r:
        r.raise_for_status()
        if "text/html" in (r.headers.get("Content-Type") or "").lower():
            raise ValueError(f"Link tra ve HTML thay vi file nhi phan: {r.url}")
        with dst.open("wb") as f:
            for c in r.iter_content(262144):
                if c: f.write(c)
    return dst

def extract_target(p, out_dir, name):
    with p.open("rb") as f:
        if f.read(4) != b"PK\x03\x04": return p
    out_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p) as zf:
        infos = sorted([i for i in zf.infolist() if not i.is_dir()],
                       key=lambda i: (0 if "arm64-v8a" in i.filename.lower() else 1))
        for i in infos:
            if Path(i.filename).name.lower() == name.lower():
                dst = out_dir / name
                with zf.open(i) as s, dst.open("wb") as d: shutil.copyfileobj(s, d)
                return dst
    return None

def elf64_sections(data):
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2: return {}
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shent, shnum, shstr = struct.unpack_from("<HHH", data, 58)
    if not shoff or shstr >= shnum: return {}
    so, ss = struct.unpack_from("<QQ", data, shoff + shstr * shent + 24)
    strtab = data[so:so + ss]
    secs = {}
    for i in range(shnum):
        o = shoff + i * shent
        nm, tp = struct.unpack_from("<II", data, o)
        fo, fz = struct.unpack_from("<QQ", data, o + 24)
        if tp == 8 or not fz or fo + fz > len(data): continue
        end = strtab.find(b"\x00", nm)
        secs[strtab[nm:end if end >= 0 else nm + 64].decode("latin-1", "ignore")] = data[fo:fo + fz]
    return secs

def run_bf(asm, fp, ks, ds, raw=False):
    kw = {}
    sig = inspect.signature(asm.brute_force_key)
    if "verbose" in sig.parameters: kw["verbose"] = False
    if raw and "pattern" in sig.parameters: kw["pattern"] = RAW16_RE
    res = asm.brute_force_key(str(fp), ks, ds, **kw) or []
    items = res if isinstance(res, (list, tuple, set)) else [res]
    return [x.encode() if isinstance(x, str) else x for x in items if len(x) == 16]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigs-json", type=Path, default=Path("config/lqm_1641_sigs.json"))
    ap.add_argument("--dict-path", type=Path, default=Path("config/zstd_dict_0B4355E7.bin"))
    ap.add_argument("--bundle-zip-url", default="")
    ap.add_argument("--libunity-url", default="")
    ap.add_argument("--output-dir", type=Path, default=Path("output"))
    a = ap.parse_args()

    t0 = time.time()
    work = a.output_dir / "_v4"; work.mkdir(parents=True, exist_ok=True)
    sigs = json.loads(a.sigs_json.read_text("utf-8"))["signatures"]
    ks, ds = bytes.fromhex(sigs[0]["key_sig_hex"]), bytes.fromhex(sigs[0]["data_sig_hex"])

    import UnityPy.helpers.ArchiveStorageManager as asm
    rep = {"status": "NOT_FOUND", "found_keys": [], "lua_scan": None, "libunity_scan": None}

    if a.bundle_zip_url.strip():
        bz = dl(a.bundle_zip_url.strip(), work / "bundle.zip")
        chunks, kw_hits, pkgs = [], [], {}
        dp = a.dict_path if a.dict_path.is_file() else None
        with zipfile.ZipFile(bz) as zf:
            for info in zf.infolist():
                bn = Path(info.filename).name.lower()
                if bn not in ("kernellua.pkg.bytes", "stablesystems_3.pkg.bytes"): continue
                raw_pkg = zf.read(info.filename)
                if not raw_pkg.startswith(b"PK\x03\x04"): continue
                c = 0
                with zipfile.ZipFile(io.BytesIO(raw_pkg)) as pzf:
                    for pi in pzf.infolist():
                        if pi.is_dir(): continue
                        dec, _ = decode_game_file(pzf.read(pi.filename), pi.filename, dp)
                        if not dec: continue
                        c += 1; chunks.append(dec)
                        for m in KW_RE.finditer(dec):
                            if len(kw_hits) < 40:
                                kw_hits.append({"pkg": bn, "file": pi.filename, "txt": dec[max(0, m.start()-30):m.end()+70].decode("utf-8", "replace")})
                pkgs[bn] = c
        blob = work / "lua_all.bin"; blob.write_bytes(b"\x00".join(chunks))
        hits = run_bf(asm, blob, ks, ds, raw=False) if blob.stat().st_size >= 16 else []
        rep["lua_scan"] = {"pkgs": pkgs, "blob_bytes": blob.stat().st_size, "keyword_hits": kw_hits, "hits": [h.hex() for h in hits]}
        for h in hits: rep["found_keys"].append({"src": "lua", "hex": h.hex(), "ascii": h.decode("latin-1")})

    if a.libunity_url.strip():
        u_path = extract_target(dl(a.libunity_url.strip(), work / "libu.bin"), work / "ext", "libunity.so")
        if u_path and u_path.is_file():
            secs = elf64_sections(u_path.read_bytes())
            lrep = {"sections": {}, "keyword_hits": []}
            for sn in (".rodata", ".data.rel.ro", ".data"):
                sd = secs.get(sn)
                if not sd: continue
                for m in KW_RE.finditer(sd):
                    if len(lrep["keyword_hits"]) < 40:
                        lrep["keyword_hits"].append({"sec": sn, "off": hex(m.start()), "txt": sd[max(0, m.start()-20):m.end()+50].decode("latin-1", "replace")})
                sec_hits = []
                for off in (0, 4, 8, 12):
                    if len(sd) - off < 16: continue
                    sf = work / f"u{sn}_{off}.bin"; sf.write_bytes(sd[off:])
                    for h in run_bf(asm, sf, ks, ds, raw=True):
                        if h not in sec_hits: sec_hits.append(h)
                    sf.unlink(missing_ok=True)
                    if sec_hits: break
                lrep["sections"][sn] = {"bytes": len(sd), "hits": len(sec_hits)}
                for h in sec_hits: rep["found_keys"].append({"src": f"libunity:{sn}", "hex": h.hex(), "ascii": h.decode("latin-1")})
            rep["libunity_scan"] = lrep

    if rep["found_keys"]: rep["status"] = "FOUND"
    rep["elapsed_sec"] = round(time.time() - t0, 2)
    out = a.output_dir / "unitycn_deep_v4_report.json"
    out.write_text(json.dumps(rep, indent=2, ensure_ascii=False), "utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as s:
            s.write(f"## Deep Scan v4: `{rep['status']}` ({rep['elapsed_sec']}s)\n")
            for k in rep["found_keys"]:
                s.write(f"- **{k['src']}**: HEX=`{k['hex']}` | ASCII=`{k['ascii']}`\n")
    print(f"[done] {rep['status']} ({rep['elapsed_sec']}s)")

if __name__ == "__main__":
    main()

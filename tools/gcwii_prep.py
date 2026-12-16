#!/usr/bin/env python3
"""Prepare GameCube / Wii discs, WADs, or extracted directories for Binary Ninja (binja-wii-platform)."""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gameroms.formats.wii import (
    MOD_APPLOADER,
    MOD_DOL,
    MOD_REL,
    MOD_RSO,
    MOD_SEL,
    BundleModule,
    GameCubePartitionView,
    SymbolEntry,
    WiiPartitionView,
    build_gcwiiexe,
    decompress_lz77,
    inspect_disc,
    list_wii_partitions,
    load_wii_keys,
    maybe_decompress,
    open_disc_stream,
    parse_symbol_map,
    parse_wad,
    scan_dsp_ucodes_in_dol,
    unpack_archive_if_known,
)

_ARCHIVE_EXTS = {".arc", ".szs", ".szp", ".rarc", ".u8", ".carc", ".pack"}
_CODE_EXTS = {".rel", ".rso", ".sel"}
_MAP_EXTS = {".map", ".sym"}


def _safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "item"


def _write_file(path: Path, data: bytes, force: bool, protected: set[Path]) -> None:
    resolved = path.resolve()
    if resolved in protected:
        raise ValueError(f"refusing to overwrite input: {path}")
    if path.exists() and not force:
        raise ValueError(f"output already exists (use --force to overwrite): {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _is_valid_gcwii_ram_addr(addr: int) -> bool:
    """Match native binja-wii-platform src/loader/common.cpp RAM range check."""
    return (
        (0x80000000 <= addr < 0x84000000)  # MEM1 cached (incl. devkit 64 MiB)
        or (0xC0000000 <= addr < 0xC4000000)  # MEM1 uncached
        or (0x90000000 <= addr < 0x98000000)  # MEM2 cached (Wii / devkit 128 MiB)
        or (0xD0000000 <= addr < 0xD8000000)  # MEM2 uncached
        or (0x00000000 <= addr < 0x04000000)  # Physical MEM1 (pre-MMU DOL)
        or (0x10000000 <= addr < 0x18000000)  # Physical MEM2 (pre-MMU DOL)
    )


def _is_valid_rel_bytes(data: bytes) -> bool:
    if len(data) < 0x40:
        return False
    _id, nxt, prev, nsec, soff = struct.unpack_from(">IIIII", data, 0)
    ver = struct.unpack_from(">I", data, 0x1C)[0]
    if nxt != 0 or prev != 0 or ver not in (1, 2, 3):
        return False
    min_hdr = {1: 0x40, 2: 0x48, 3: 0x4C}[ver]
    if len(data) < min_hdr or nsec < 2 or nsec > 256 or soff < min_hdr or soff + nsec * 8 > len(data):
        return False
    # Section 0 is always the null section; imp_off/imp_size must lie within file bounds.
    s0_off, s0_sz = struct.unpack_from(">II", data, soff)
    if (s0_off & ~1) != 0 or s0_sz != 0:
        return False
    imp_off, imp_sz = struct.unpack_from(">II", data, 0x28)
    if imp_sz > 0 and (imp_off < min_hdr or imp_off + imp_sz > len(data) or imp_sz % 8 != 0):
        return False
    return True


def _is_valid_rso_bytes(data: bytes, *, allow_sel: bool = False) -> bool:
    if len(data) < 0x58:
        return False
    nxt, prev, nsec, soff = struct.unpack_from(">IIII", data, 0)
    ver = struct.unpack_from(">I", data, 0x18)[0]
    if nxt != 0 or prev != 0 or ver != 1 or nsec > 256:
        return False
    exp_off, exp_sz, _exp_str = struct.unpack_from(">III", data, 0x40)
    imp_off, imp_sz, _imp_str = struct.unpack_from(">III", data, 0x4C)
    if exp_sz > 0 and (exp_off + exp_sz > len(data) or exp_sz % 16 != 0):
        return False
    if imp_sz > 0 and (imp_off + imp_sz > len(data) or imp_sz % 12 != 0):
        return False
    if nsec == 0:
        return allow_sel and (exp_sz > 0 or imp_sz > 0)
    return soff == 0x58 and soff + nsec * 8 <= len(data)


def _is_valid_dol_bytes(data: bytes) -> bool:
    if len(data) < 0x100 or any(data[0xE4:0x100]):
        return False
    entry = struct.unpack_from(">I", data, 0xE0)[0]
    if (entry & 3) != 0 or not _is_valid_gcwii_ram_addr(entry):
        return False
    entry_in_text = False
    valid_secs = 0
    for i in range(18):
        off = struct.unpack_from(">I", data, i * 4)[0]
        addr = struct.unpack_from(">I", data, 0x48 + i * 4)[0]
        sz = struct.unpack_from(">I", data, 0x90 + i * 4)[0]
        if sz == 0:
            continue
        if off < 0x100 or off + sz > len(data):
            return False
        if not _is_valid_gcwii_ram_addr(addr):
            return False
        valid_secs += 1
        if i < 7 and addr <= entry < addr + sz:
            entry_in_text = True
    return valid_secs > 0 and entry_in_text


def _is_wad_file(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            hdr = fh.read(8)
        return len(hdr) == 8 and struct.unpack_from(">I", hdr, 0)[0] == 0x20 and hdr[4:8] in (b"Is\x00\x00", b"ib\x00\x00")
    except OSError:
        return False


def _is_dol_file(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        sz = path.stat().st_size
        if sz < 0x100 or sz > 64 * 1024 * 1024:
            return False
        with path.open("rb") as fh:
            hdr = fh.read(0x100)
        if len(hdr) < 0x100 or any(hdr[0xE4:0x100]):
            return False
        entry = struct.unpack_from(">I", hdr, 0xE0)[0]
        if (entry & 3) != 0 or not _is_valid_gcwii_ram_addr(entry):
            return False
        has_text = False
        for i in range(18):
            off = struct.unpack_from(">I", hdr, i * 4)[0]
            addr = struct.unpack_from(">I", hdr, 0x48 + i * 4)[0]
            ssz = struct.unpack_from(">I", hdr, 0x90 + i * 4)[0]
            if ssz == 0:
                continue
            if off < 0x100 or off + ssz > sz or not _is_valid_gcwii_ram_addr(addr):
                return False
            if i < 7 and addr <= entry < addr + ssz:
                has_text = True
        return has_text
    except OSError:
        return False


def _unwrap_ios_elf(data: bytes) -> bytes | None:
    """Return raw ELF bytes from either a bare ELF or a 16-byte-header Starlet IOS binary."""
    if data.startswith(b"\x7fELF"):
        return data
    if len(data) >= 0x50:
        hdr_sz, elf_off, elf_sz = struct.unpack_from(">III", data, 0)
        start = hdr_sz + elf_off
        if hdr_sz == 0x10 and start + 4 <= len(data) and data[start : start + 4] == b"\x7fELF":
            end = min(len(data), start + elf_sz) if elf_sz >= 0x34 else len(data)
            return data[start:end]
    return None


_COMPRESSED_CODE_SUFFIXES = (
    ".rel.szs",
    ".rel.szp",
    ".rel.yaz0",
    ".rel.yay0",
    ".rel.lz77",
    ".rso.szs",
    ".rso.szp",
    ".rso.yaz0",
    ".rso.yay0",
    ".rso.lz77",
    ".sel.szs",
    ".sel.szp",
    ".sel.yaz0",
    ".sel.yay0",
    ".sel.lz77",
)
_COMPRESSED_MAP_SUFFIXES = (".map.szs", ".map.szp", ".map.yaz0", ".map.yay0", ".sym.szs", ".sym.yaz0")


def _is_code_path(rel_path: str) -> bool:
    low = rel_path.lower()
    return Path(rel_path).suffix.lower() in _CODE_EXTS or low.endswith(_COMPRESSED_CODE_SUFFIXES)


def _is_map_path(rel_path: str) -> bool:
    low = rel_path.lower()
    p = Path(rel_path)
    return p.suffix.lower() in _MAP_EXTS or p.name.lower() == "symbols.txt" or low.endswith(_COMPRESSED_MAP_SUFFIXES)


def _classify_code_blob(rel_path: str, data: bytes) -> tuple[int, bytes] | None:
    low = rel_path.lower()
    try:
        raw, _ = maybe_decompress(data)
    except Exception:
        return None
    if low.endswith((".rel", ".rel.szs", ".rel.szp", ".rel.yaz0", ".rel.yay0", ".rel.lz77")):
        if _is_valid_rel_bytes(raw):
            return MOD_REL, raw
    elif low.endswith((".rso", ".rso.szs", ".rso.szp", ".rso.yaz0", ".rso.yay0", ".rso.lz77")):
        if _is_valid_rso_bytes(raw, allow_sel=False):
            return MOD_RSO, raw
    elif low.endswith((".sel", ".sel.szs", ".sel.szp", ".sel.yaz0", ".sel.yay0", ".sel.lz77")):
        if _is_valid_rso_bytes(raw, allow_sel=True):
            return MOD_SEL, raw
    return None


def _module_stem(path: Path) -> str:
    """Strip compound compression+code suffixes like `.rel.szs` -> `foo` (not `foo.rel`)."""
    name = path.name
    low = name.lower()
    for suf in (*_COMPRESSED_CODE_SUFFIXES, ".rel", ".rso", ".sel"):
        if low.endswith(suf):
            return name[: -len(suf)] or path.stem
    return path.stem


def _dedupe_symbols(syms: list[SymbolEntry]) -> list[SymbolEntry]:
    out: list[SymbolEntry] = []
    seen: set[tuple[int, str]] = set()
    for s in syms:
        key = (s.addr, s.name)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def _collect_from_files(
    file_iter,
    *,
    scan_archives: bool,
) -> tuple[list[tuple[int, str, bytes]], list[SymbolEntry]]:
    """Collect REL/RSO/SEL modules and .map symbols (skipping >32 MiB archives BEFORE reading)."""
    mods: list[tuple[int, str, bytes]] = []
    syms: list[SymbolEntry] = []

    for rel_path, fsize, get_bytes in file_iter:
        p = Path(rel_path)
        ext = p.suffix.lower()

        if _is_code_path(rel_path):
            raw = get_bytes()
            hit = _classify_code_blob(rel_path, raw)
            if hit is not None:
                mods.append((hit[0], _module_stem(p), hit[1]))
        elif _is_map_path(rel_path):
            if fsize is not None and fsize > 64 * 1024 * 1024:
                continue
            raw = get_bytes()
            try:
                raw, _ = maybe_decompress(raw)
            except Exception:
                continue
            syms.extend(parse_symbol_map(raw.decode("latin-1", errors="ignore")))
        elif scan_archives and ext in _ARCHIVE_EXTS:
            if fsize is not None and fsize > 32 * 1024 * 1024:
                continue
            raw = get_bytes()
            if len(raw) > 32 * 1024 * 1024:
                continue
            try:
                inner = unpack_archive_if_known(raw)
            except Exception:
                inner = None
            if inner:
                for in_path, in_bytes in sorted(inner.items()):
                    in_p = Path(in_path)
                    if _is_code_path(in_path):
                        hit = _classify_code_blob(in_path, in_bytes)
                        if hit is not None:
                            mods.append((hit[0], f"{p.stem}_{_module_stem(in_p)}", hit[1]))
                    elif _is_map_path(in_path):
                        try:
                            unwrapped, _ = maybe_decompress(in_bytes)
                        except Exception:
                            continue
                        syms.extend(parse_symbol_map(unwrapped.decode("latin-1", errors="ignore")))

    return mods, _dedupe_symbols(syms)


def _emit_outputs(
    out_dir: Path,
    *,
    is_wii: bool,
    dol_bytes: bytes | None,
    apploader_bytes: bytes,
    extra_mods: list[tuple[int, str, bytes]],
    symbols: list[SymbolEntry],
    extra_elfs: list[tuple[str, bytes]],
    want_dsp: bool,
    bundle_path: Path | None,
    extract_only: bool,
    force: bool,
    protected: set[Path],
) -> dict[str, list[str]]:
    written: dict[str, list[str]] = {
        "dol": [],
        "apploader": [],
        "modules": [],
        "dsp": [],
        "ios": [],
        "bundle": [],
    }

    if dol_bytes:
        p = out_dir / "main.dol"
        _write_file(p, dol_bytes, force, protected)
        written["dol"].append(str(p))

    if apploader_bytes:
        p = out_dir / "apploader.img"
        _write_file(p, apploader_bytes, force, protected)
        written["apploader"].append(str(p))

    seen_mod_names: set[str] = set()
    ext_map = {MOD_REL: ".rel", MOD_RSO: ".rso", MOD_SEL: ".sel"}
    bundle_mods: list[BundleModule] = []
    if dol_bytes:
        bundle_mods.append(BundleModule(MOD_DOL, "main.dol", dol_bytes))
    if apploader_bytes:
        bundle_mods.append(BundleModule(MOD_APPLOADER, "apploader.img", apploader_bytes))

    for kind, stem, mdata in extra_mods:
        safe = _safe_name(stem)
        uname = safe
        idx = 1
        while uname.casefold() in seen_mod_names:
            uname = f"{safe}_{idx}"
            idx += 1
        seen_mod_names.add(uname.casefold())
        ext = ext_map[kind]
        if extract_only:
            dest = out_dir / "modules" / f"{uname}{ext}"
            _write_file(dest, mdata, force, protected)
            written["modules"].append(str(dest))
        bundle_mods.append(BundleModule(kind, uname, mdata))

    if want_dsp and dol_bytes:
        for va, gcdsp in scan_dsp_ucodes_in_dol(dol_bytes, is_wii=is_wii):
            dest = out_dir / "dsp" / f"dsp_ucode_{va:08x}.gcdsp"
            _write_file(dest, gcdsp, force, protected)
            written["dsp"].append(str(dest))

    seen_elf_names: set[str] = set()
    for ename, edata in extra_elfs:
        safe_e = _safe_name(ename)
        uname_e = safe_e
        eidx = 1
        while uname_e.casefold() in seen_elf_names:
            uname_e = f"{safe_e}_{eidx}"
            eidx += 1
        seen_elf_names.add(uname_e.casefold())
        dest = out_dir / "ios" / f"{uname_e}.elf"
        _write_file(dest, edata, force, protected)
        written["ios"].append(str(dest))

    deduped_syms = _dedupe_symbols(symbols)
    if not extract_only and bundle_mods and (extra_mods or deduped_syms or bundle_path is not None):
        target = bundle_path if bundle_path is not None else (out_dir / "game.gcwii")
        gcwii = build_gcwiiexe(bundle_mods, deduped_syms, is_wii=is_wii)
        _write_file(target, gcwii, force, protected)
        written["bundle"].append(str(target))

    return written


def _select_wii_partition(parts: list[tuple[int, int]], selector: str | None) -> int:
    if not parts:
        raise ValueError("Wii disc contains no partitions")
    if selector is None:
        data_parts = [poff for ptype, poff in parts if ptype == 0]
        if not data_parts:
            raise ValueError("Wii disc has no DATA partition (use --partition to pick another partition)")
        return data_parts[0]
    sel = selector.strip()
    if sel.isdigit():
        idx = int(sel)
        if not (0 <= idx < len(parts)):
            raise ValueError(f"partition index {idx} out of range (disc has {len(parts)} partitions)")
        return parts[idx][1]
    type_by_name = {"data": 0, "update": 1, "channel": 2}
    low = sel.lower()
    if low in type_by_name:
        want_type = type_by_name[low]
        matches = [poff for ptype, poff in parts if ptype == want_type]
        if not matches:
            raise ValueError(f"Wii disc has no {sel.upper()} partition")
        return matches[0]
    raise ValueError(f"invalid --partition selector {selector!r} (expected index or DATA/UPDATE/CHANNEL)")


def _run(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Inspect, extract, or bundle GameCube/Wii discs, WADs, DOL/REL/RSO, and DSP microcode."
    )
    ap.add_argument("input", type=Path, help="Disc image (ISO/GCM/WBFS/RVZ/WIA/GCZ/CISO/NKit/TGC), WAD, DOL, or extracted dir")
    ap.add_argument("-o", "--out", type=Path, help="Output directory (default: <input_stem>_prep)")
    ap.add_argument("--info", action="store_true", help="Inspect container/disc metadata and exit")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    ap.add_argument("--extract-only", action="store_true", help="Extract raw files without writing a .gcwii bundle")
    ap.add_argument("--bundle", type=Path, help="Output path for the GCWIIEXE (.gcwii) multi-module bundle")
    ap.add_argument("--partition", help="Wii partition to extract (index 0..N-1 or DATA/UPDATE/CHANNEL; default: DATA)")
    ap.add_argument("--wbfs-slot", type=int, help="Disc slot index for multi-game WBFS images (default: first used slot)")
    ap.add_argument("--no-archives", action="store_true", help="Do not unpack nested U8/RARC/SZS archives while scanning for REL/RSO")
    ap.add_argument("--no-dsp", action="store_true", help="Skip scanning main.dol for embedded Macronix DSP microcode")
    ap.add_argument("--map", type=Path, action="append", default=[], help="Additional symbol map (.map or symbols.txt)")
    ap.add_argument("--keys", type=Path, help="External Wii keyfile (BootMii keys.bin, 16B key, or key=hex text)")
    ap.add_argument("--common-key", help="External Wii common key (32 hex chars)")
    ap.add_argument("--korean-key", help="External Wii Korean common key (32 hex chars)")
    ap.add_argument("--vwii-key", help="External vWii common key (32 hex chars)")
    ap.add_argument("--title-key", help="External Wii title key (32 hex chars)")
    ap.add_argument("-f", "--force", action="store_true", help="Overwrite existing output files")
    args = ap.parse_args(argv)

    inp: Path = args.input
    if not inp.exists():
        print(f"error: input not found: {inp}", file=sys.stderr)
        return 1

    if args.extract_only and args.bundle is not None:
        print("error: --extract-only and --bundle cannot be used together", file=sys.stderr)
        return 2

    keys = load_wii_keys(
        keys_path=args.keys,
        common_key_hex=args.common_key,
        korean_key_hex=args.korean_key,
        vwii_key_hex=args.vwii_key,
        title_key_hex=args.title_key,
    )
    extra_syms: list[SymbolEntry] = []
    for mp in args.map:
        extra_syms.extend(parse_symbol_map(mp.read_text(encoding="latin-1", errors="ignore")))

    is_wad = inp.is_file() and (inp.suffix.lower() == ".wad" or _is_wad_file(inp))
    is_dol = inp.is_file() and not is_wad and _is_dol_file(inp)
    if inp.is_file() and not is_wad and inp.suffix.lower() == ".dol" and not is_dol:
        raise ValueError(f"invalid or truncated DOL file: {inp}")

    # Fast --info inspection mode (reads unencrypted TMD on WAD without requiring keys!)
    if args.info:
        if is_wad:
            wad = parse_wad(inp, decrypt=False)
            info = {
                "format": "wad",
                "title_id": f"{wad.title_id:016x}",
                "ios_version": f"{wad.ios_version:016x}",
                "boot_index": wad.boot_index,
                "contents": [{"id": c.content_id, "index": c.index, "size": c.size} for c in wad.contents],
            }
        elif is_dol:
            dol_bytes = inp.read_bytes()
            entry = struct.unpack_from(">I", dol_bytes, 0xE0)[0]
            info = {
                "format": "dol",
                "console": "wii" if (b"<< RVL_SDK" in dol_bytes or b"/dev/es" in dol_bytes) else "gamecube",
                "entry_point": f"0x{entry:08x}",
                "size": len(dol_bytes),
            }
        elif inp.is_dir():
            all_files = sorted(
                ((p.relative_to(inp).as_posix(), p) for p in inp.rglob("*") if p.is_file()),
                key=lambda kv: kv[0],
            )
            by_lower = {rel.casefold(): p for rel, p in all_files}
            boot_p = by_lower.get("data/sys/boot.bin") or by_lower.get("sys/boot.bin") or by_lower.get("boot.bin")
            console = "unknown"
            gid = ""
            title = ""
            if boot_p and boot_p.stat().st_size >= 0x60:
                bh = boot_p.read_bytes()[:0x60]
                gid = bh[0:6].decode("ascii", errors="replace").rstrip("\x00")
                title = bh[0x20:0x60].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                wii_m, gc_m = struct.unpack_from(">II", bh, 0x18)
                console = "wii" if wii_m == 0x5D1C9EA3 else ("gamecube" if gc_m == 0xC2339F3D else "unknown")
            info = {
                "format": "dir",
                "console": console,
                "game_id": gid,
                "title": title,
                "file_count": len(all_files),
            }
        else:
            s = inspect_disc(inp, wbfs_slot=args.wbfs_slot)
            info = {
                "format": s.format_name,
                "console": s.console,
                "game_id": s.game_id,
                "title": s.title,
                "partitions": s.partitions,
                **s.extra,
            }
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print(f"{info.get('format', '?').upper()} | {info.get('console', 'wad')} | {info.get('game_id', info.get('title_id', info.get('entry_point', '')))} | {info.get('title', '')}")
            for p in info.get("partitions", []):
                zk = "plaintext" if p.get("plaintext") else ("zero-key" if p.get("zero_key_decrypted") else "encrypted (key required)")
                print(f"  partition {p['type']} @ 0x{p['offset']:x} ({zk})")
        return 0

    resolved_inp = inp.resolve()
    out_dir = args.out or resolved_inp.with_name(f"{resolved_inp.stem or resolved_inp.name}_prep")
    protected = {resolved_inp}
    bundle_path = args.bundle

    # Case 1: Extracted directory (supports sys/, DATA/sys/, or flat layouts without casefolding collisions)
    if inp.is_dir():
        all_files = sorted(
            ((p.relative_to(inp).as_posix(), p) for p in inp.rglob("*") if p.is_file()),
            key=lambda kv: kv[0],
        )
        by_lower = {rel.casefold(): p for rel, p in all_files}
        protected |= {p.resolve() for _, p in all_files}
        dol_p = by_lower.get("data/sys/main.dol") or by_lower.get("sys/main.dol") or by_lower.get("main.dol")
        dol_bytes = dol_p.read_bytes() if dol_p else None
        app_p = (
            by_lower.get("data/sys/apploader.img")
            or by_lower.get("sys/apploader.img")
            or by_lower.get("apploader.img")
        )
        app_bytes = app_p.read_bytes() if app_p else b""
        boot_p = by_lower.get("data/sys/boot.bin") or by_lower.get("sys/boot.bin") or by_lower.get("boot.bin")
        is_wii = False
        if boot_p and boot_p.stat().st_size >= 0x20:
            wii_m = struct.unpack_from(">I", boot_p.read_bytes()[:0x20], 0x18)[0]
            is_wii = wii_m == 0x5D1C9EA3
        if not is_wii:
            is_wii = bool(dol_bytes and (b"<< RVL_SDK" in dol_bytes or b"/dev/es" in dol_bytes))
        mods, syms = _collect_from_files(
            ((rel, p.stat().st_size, p.read_bytes) for rel, p in all_files),
            scan_archives=not args.no_archives,
        )
        written = _emit_outputs(
            out_dir,
            is_wii=is_wii,
            dol_bytes=dol_bytes,
            apploader_bytes=app_bytes,
            extra_mods=mods,
            symbols=syms + extra_syms,
            extra_elfs=[],
            want_dsp=not args.no_dsp,
            bundle_path=bundle_path,
            extract_only=args.extract_only,
            force=args.force,
            protected=protected,
        )
    # Case 2: Standalone .dol (e.g. for DSP extraction or bundling with --map)
    elif is_dol:
        dol_bytes = inp.read_bytes()
        is_wii = b"<< RVL_SDK" in dol_bytes or b"/dev/es" in dol_bytes
        written = _emit_outputs(
            out_dir,
            is_wii=is_wii,
            dol_bytes=dol_bytes,
            apploader_bytes=b"",
            extra_mods=[],
            symbols=extra_syms,
            extra_elfs=[],
            want_dsp=not args.no_dsp,
            bundle_path=bundle_path,
            extract_only=args.extract_only,
            force=args.force,
            protected=protected,
        )
    # Case 3: Wii WAD (PPC DOL, U8/RARC REL/RSO archives, bare-LZ11 WiiWare DOLs, or Starlet IOS ELF)
    elif is_wad:
        wad = parse_wad(inp, keys)
        dol_bytes = None
        boot_dol: bytes | None = None
        other_dols: list[bytes] = []
        elfs: list[tuple[str, bytes]] = []
        wad_mods: list[tuple[int, str, bytes]] = []
        wad_syms: list[SymbolEntry] = []
        for c in wad.contents:
            try:
                unwrapped, _ = maybe_decompress(c.data)
            except ValueError:
                unwrapped = c.data
            # WiiWare/VC content .app files frequently use bare 0x11 LZ11 without the 'LZ77' prefix.
            if (
                not _is_valid_dol_bytes(unwrapped)
                and _unwrap_ios_elf(unwrapped) is None
                and len(unwrapped) >= 8
                and unwrapped[0] == 0x11
            ):
                try:
                    cand = decompress_lz77(unwrapped)
                    if _is_valid_dol_bytes(cand) or _unwrap_ios_elf(cand) is not None or cand[:4] in (b"RARC", b"\x55\xaa\x38\x2d"):
                        unwrapped = cand
                except Exception:
                    pass
            ios_elf = _unwrap_ios_elf(unwrapped)
            if ios_elf is not None:
                elfs.append((f"ios_{wad.title_id:016x}_{c.index:02d}", ios_elf))
            elif _is_valid_dol_bytes(unwrapped):
                if c.index == wad.boot_index:
                    boot_dol = unwrapped
                else:
                    other_dols.append(unwrapped)
            elif not args.no_archives and len(unwrapped) <= 32 * 1024 * 1024:
                try:
                    inner = unpack_archive_if_known(unwrapped)
                except Exception:
                    inner = None
                if inner:
                    for in_path, in_bytes in sorted(inner.items()):
                        in_p = Path(in_path)
                        if _is_code_path(in_path):
                            hit = _classify_code_blob(in_path, in_bytes)
                            if hit is not None:
                                wad_mods.append((hit[0], f"content{c.index:02d}_{_module_stem(in_p)}", hit[1]))
                        elif _is_map_path(in_path):
                            try:
                                map_raw, _ = maybe_decompress(in_bytes)
                            except Exception:
                                continue
                            wad_syms.extend(parse_symbol_map(map_raw.decode("latin-1", errors="ignore")))
        if boot_dol is not None and len(boot_dol) < 0x10000 and other_dols:
            dol_bytes = max(other_dols, key=len)
        elif boot_dol is not None:
            dol_bytes = boot_dol
        elif other_dols:
            dol_bytes = max(other_dols, key=len)
        written = _emit_outputs(
            out_dir,
            is_wii=True,
            dol_bytes=dol_bytes,
            apploader_bytes=b"",
            extra_mods=wad_mods,
            symbols=wad_syms + extra_syms,
            extra_elfs=elfs,
            want_dsp=not args.no_dsp,
            bundle_path=bundle_path,
            extract_only=args.extract_only,
            force=args.force,
            protected=protected,
        )
    # Case 4: Disc container (ISO/GCM/WBFS/RVZ/WIA/GCZ/CISO/NKit/TGC)
    else:
        with open_disc_stream(inp, wbfs_slot=args.wbfs_slot) as stream:
            hdr = stream.read_at(0, 0x40)
            wii_m = struct.unpack_from(">I", hdr, 0x18)[0]
            gc_m = struct.unpack_from(">I", hdr, 0x1C)[0]
            is_wii = wii_m == 0x5D1C9EA3
            if not is_wii and gc_m != 0xC2339F3D:
                raise ValueError(f"disc header magic invalid in {inp}")
            if is_wii:
                parts = list_wii_partitions(stream)
                part_off = _select_wii_partition(parts, args.partition)
                part = WiiPartitionView(stream, part_off, keys)
            else:
                part = GameCubePartitionView(stream)

            dol_bytes = part.read_main_dol()
            app_bytes = part.read_apploader()
            fst_files = part.list_files()
            mods, syms = _collect_from_files(
                ((f.path, f.size, lambda f=f: part.read_at(f.offset, f.size)) for f in fst_files),
                scan_archives=not args.no_archives,
            )
            written = _emit_outputs(
                out_dir,
                is_wii=is_wii,
                dol_bytes=dol_bytes,
                apploader_bytes=app_bytes,
                extra_mods=mods,
                symbols=syms + extra_syms,
                extra_elfs=[],
                want_dsp=not args.no_dsp,
                want_bundle=want_bundle,
                bundle_path=bundle_path,
                extract_only=args.extract_only,
                force=args.force,
                protected=protected,
            )

    if args.json:
        print(json.dumps(written, indent=2))
    else:
        for k, vals in written.items():
            for v in vals:
                print(f"[{k}] {v}")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except (ValueError, RuntimeError, OSError, struct.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

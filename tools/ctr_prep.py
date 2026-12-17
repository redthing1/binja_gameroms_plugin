#!/usr/bin/env python3
"""Prepare Nintendo 3DS titles (.cia, .3ds/.cci, .cxi/.ncch, or dir) for Binary Ninja."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gameroms.formats.ctr.bundle import (
    CxiBundleModule,
    CxiBundleSymbol,
    KIND_CODE,
    KIND_CRO,
    KIND_CRS,
    KIND_EXHEADER,
    build_cxiexe_v2,
    parse_ctr_symbol_map,
)
from gameroms.formats.ctr.container import extract_ctr_input
from gameroms.formats.ctr.crypto import load_ctr_keys


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ctr_prep.py",
        description="Decrypt and pack Nintendo 3DS titles (.cia, .3ds/.cci, .cxi/.ncch, or dir) into CXIEXE v2.",
    )
    p.add_argument("input", type=Path, help="Input .cia, .3ds/.cci, .cxi/.ncch, or extracted directory")
    p.add_argument("-o", "--out", help="Output .cxiexe file (or directory with --extract-only)")
    p.add_argument("--info", action="store_true", help="Inspect input metadata without writing files")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    p.add_argument("--extract-only", action="store_true", help="Write code.bin, exheader.bin, and .crs/.cro files")
    p.add_argument("--no-romfs", action="store_true", help="Skip scanning RomFS for .crs/.cro modules")
    p.add_argument("--keys", type=Path, help="Path to 3DS aes_keys.txt (or set CTR_AES_KEYS)")
    p.add_argument("--seeddb", type=Path, help="Path to seeddb.bin (or set CTR_SEEDDB)")
    p.add_argument("--seed", help="Explicit 32-hex 16-byte NCCH seed override")
    p.add_argument("--title-key", help="Explicit 32-hex 16-byte CIA title key override")
    p.add_argument("--common-key", help="Explicit 32-hex 16-byte CIA common key override")
    p.add_argument("--fixed-key", help="Explicit 32-hex 16-byte FixedSystemKey override")
    p.add_argument("--map", type=Path, action="append", default=[], help="Optional symbol map file(s)")
    p.add_argument("-f", "--force", action="store_true", help="Overwrite existing output files")
    return p


def _safe_leaf_name(name: str, fallback: str) -> str:
    leaf = Path(name.replace("\\", "/")).name
    if not leaf or leaf in (".", ".."):
        return fallback
    return leaf


def _run(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inp: Path = args.input.expanduser().resolve()
    if not inp.exists():
        raise FileNotFoundError(f"input does not exist: {inp}")

    keys = load_ctr_keys(
        keys_path=args.keys.expanduser().resolve() if args.keys else None,
        seeddb_path=args.seeddb.expanduser().resolve() if args.seeddb else None,
        seed_hex=args.seed,
        title_key_hex=args.title_key,
        common_key_hex=args.common_key,
        fixed_key_hex=args.fixed_key,
    )

    cxi = extract_ctr_input(inp, keys, extract_romfs=not args.no_romfs)

    info = {
        "input": str(inp),
        "program_id": f"0x{cxi.program_id:016x}",
        "product_code": cxi.product_code,
        "app_name": cxi.app_name,
        "encryption": cxi.encryption_note,
        "code_size": len(cxi.code_bytes),
        "text": {"addr": f"0x{cxi.text_addr:08x}", "size": cxi.text_size},
        "rodata": {"addr": f"0x{cxi.rodata_addr:08x}", "size": cxi.rodata_size},
        "data": {"addr": f"0x{cxi.data_addr:08x}", "size": cxi.data_size},
        "bss_size": cxi.bss_size,
        "has_exheader": len(cxi.exheader_bytes) >= 0x400,
        "crs": cxi.crs_name or None,
        "cros": [name for name, _ in cxi.cros],
    }

    if args.info:
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print(f"3DS {cxi.app_name or inp.stem} ({cxi.product_code or 'n/a'}) | ProgramID {info['program_id']}")
            print(f"  Encryption: {cxi.encryption_note}")
            print(f"  .code:   {len(cxi.code_bytes):,} bytes  (text=0x{cxi.text_addr:08x}+0x{cxi.text_size:x}, "
                  f"ro=0x{cxi.rodata_addr:08x}+0x{cxi.rodata_size:x}, "
                  f"data=0x{cxi.data_addr:08x}+0x{cxi.data_size:x}, bss=0x{cxi.bss_size:x})")
            if cxi.crs_name:
                print(f"  CRS:     {cxi.crs_name} ({len(cxi.crs_bytes or b''):,} bytes)")
            if cxi.cros:
                print(f"  CROs:    {len(cxi.cros)} module(s): {', '.join(n for n, _ in cxi.cros[:8])}"
                      + (" ..." if len(cxi.cros) > 8 else ""))
        return 0

    if args.extract_only:
        out_dir = Path(args.out).expanduser().resolve() if args.out else inp.parent / f"{inp.stem}_ctr"
        out_dir.mkdir(parents=True, exist_ok=True)
        written: list[str] = []

        def _write(dest: Path, blob: bytes) -> None:
            if dest.exists() and not args.force:
                raise FileExistsError(f"refusing to overwrite {dest} (pass --force)")
            dest.write_bytes(blob)
            written.append(str(dest))

        _write(out_dir / "code.bin", cxi.code_bytes)
        if cxi.exheader_bytes:
            _write(out_dir / "exheader.bin", cxi.exheader_bytes)
        if cxi.crs_bytes:
            _write(out_dir / _safe_leaf_name(cxi.crs_name or "static.crs", "static.crs"), cxi.crs_bytes)
        for idx, (cname, cdata) in enumerate(cxi.cros):
            _write(out_dir / _safe_leaf_name(cname, f"module_{idx}.cro"), cdata)

        if args.json:
            print(json.dumps({"written": written, "info": info}, indent=2))
        else:
            for w in written:
                print(f"[extracted] {w}")
        return 0

    # Pack CXIEXE v2 bundle
    raw_out = args.out or ""
    out_path = Path(args.out).expanduser().resolve() if args.out else inp.with_suffix(".cxiexe")
    if raw_out.endswith(("/", "\\")) or out_path.is_dir():
        out_path = out_path / f"{inp.stem}.cxiexe"
    if out_path.exists() and not args.force:
        raise FileExistsError(f"refusing to overwrite {out_path} (pass --force)")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    modules: list[CxiBundleModule] = [
        CxiBundleModule(
            kind=KIND_CODE,
            name="code",
            payload=cxi.code_bytes,
            text_addr=cxi.text_addr,
            text_size=cxi.text_size,
            rodata_addr=cxi.rodata_addr,
            rodata_size=cxi.rodata_size,
            data_addr=cxi.data_addr,
            data_size=cxi.data_size,
            bss_size=cxi.bss_size,
        )
    ]
    if len(cxi.exheader_bytes) >= 0x400:
        modules.append(CxiBundleModule(kind=KIND_EXHEADER, name="exheader", payload=cxi.exheader_bytes[:0x400]))
    if cxi.crs_bytes:
        modules.append(CxiBundleModule(kind=KIND_CRS, name=cxi.crs_name or "static.crs", payload=cxi.crs_bytes))
    for cname, cdata in cxi.cros:
        modules.append(CxiBundleModule(kind=KIND_CRO, name=cname, payload=cdata))

    symbols: list[CxiBundleSymbol] = []
    for mp in args.map:
        symbols.extend(parse_ctr_symbol_map(mp.expanduser().resolve().read_text(encoding="utf-8", errors="ignore")))

    blob = build_cxiexe_v2(program_id=cxi.program_id, modules=modules, symbols=symbols)
    out_path.write_bytes(blob)

    if args.json:
        print(json.dumps({"output": str(out_path), "size": len(blob), "info": info}, indent=2))
    else:
        print(f"[cxiexe] {out_path} ({len(blob):,} bytes, {len(modules)} module(s))")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except (ValueError, RuntimeError, OSError, struct.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

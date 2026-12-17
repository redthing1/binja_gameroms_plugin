#!/usr/bin/env python3
"""Prepare Nintendo Switch ExeFS / NSO0 / NRO0 / KIP1 / NCA inputs for Binary Ninja."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gameroms.formats.nx.bundle import (
    KIND_NPDM,
    NxBundleModule,
    NxBundleSymbol,
    build_nxexe_v2,
    parse_nx_symbol_map,
)
from gameroms.formats.nx.parse import ParsedNxModule, parse_kip1, parse_nro0, parse_nso0
from gameroms.formats.nx.pfs0 import NpdmInfo, list_pfs0_or_hfs0, parse_npdm, read_pfs0_file

NSTOOL_FORK_URL = "https://github.com/redthing1/nstool"


def _horizon_module_sort_key(name: str) -> tuple[int, str]:
    """Canonical Horizon rtld load order: rtld -> main -> wkc* -> subsdk* -> sdk -> other."""
    low = name.lower()
    if low == "rtld":
        return (0, low)
    if low == "main":
        return (1, low)
    if low.startswith("wkc"):
        return (2, low)
    if low.startswith("subsdk"):
        return (3, low)
    if low == "sdk":
        return (4, low)
    return (5, low)


def _parse_single_blob(data: bytes, name: str) -> ParsedNxModule:
    if len(data) >= 0x100 and data[:4] == b"NSO0":
        return parse_nso0(data, name=name)
    if len(data) >= 0x80 and data[0x10:0x14] == b"NRO0":
        return parse_nro0(data, name=name)
    if len(data) >= 0x100 and data[:4] == b"KIP1":
        return parse_kip1(data, name=name)
    raise ValueError(f"unsupported Switch module binary '{name}' (expected NSO0, NRO0, or KIP1)")


def _read_magic_head(path: Path, n: int = 0x20) -> bytes:
    with path.open("rb") as fp:
        return fp.read(n)


def _safe_leaf_name(name: str, fallback: str) -> str:
    leaf = Path(name.replace("\\", "/")).name
    if not leaf or leaf in (".", ".."):
        return fallback
    return leaf


def _collect_exefs_dir(
    root: Path, selected_modules: set[str] | None
) -> tuple[list[ParsedNxModule], bytes | None, NpdmInfo | None]:
    mods: list[ParsedNxModule] = []
    npdm_bytes: bytes | None = None
    npdm_info: NpdmInfo | None = None

    for p in sorted(root.iterdir()):
        if not p.is_file():
            continue
        head = _read_magic_head(p)
        if head[:4] == b"META" and npdm_bytes is None:
            npdm_bytes = p.read_bytes()
            npdm_info = parse_npdm(npdm_bytes)
            continue
        if head[:4] in (b"NSO0", b"KIP1") or head[0x10:0x14] == b"NRO0":
            if selected_modules and p.name not in selected_modules and p.stem not in selected_modules:
                continue
            mods.append(_parse_single_blob(p.read_bytes(), p.name))

    mods.sort(key=lambda m: _horizon_module_sort_key(m.name))
    return mods, npdm_bytes, npdm_info


def _collect_pfs0_exefs(
    path: Path, selected_modules: set[str] | None
) -> tuple[list[ParsedNxModule], bytes | None, NpdmInfo | None]:
    magic, entries = list_pfs0_or_hfs0(path)
    names = [e.name for e in entries]
    # Detect outer NSP/XCI container (contains .nca files rather than ExeFS NSOs)
    if any(n.lower().endswith(".nca") for n in names) and not any(n in ("main", "main.npdm", "rtld") for n in names):
        tflag = "hfs0" if magic == "HFS0" else "nsp"
        raise ValueError(
            f"{path.name} is a Switch package container ({len(entries)} entries including .nca files), "
            f"not a decrypted ExeFS.\n"
            f"Extract the Program NCA / ExeFS first with nstool ({NSTOOL_FORK_URL}):\n"
            f"  nstool -k prod.keys -t {tflag} -x ./out \"{path}\"\n"
            f"  nstool -k prod.keys -t nca -x /0/ ./exefs ./out/<program>.nca\n"
            f"  python3 tools/nx_prep.py ./exefs -o title.nxexe"
        )

    mods: list[ParsedNxModule] = []
    npdm_bytes: bytes | None = None
    npdm_info: NpdmInfo | None = None
    for e in entries:
        blob = read_pfs0_file(path, e)
        if blob[:4] == b"META" and npdm_bytes is None:
            npdm_bytes = blob
            npdm_info = parse_npdm(blob)
            continue
        if blob[:4] in (b"NSO0", b"KIP1") or blob[0x10:0x14] == b"NRO0":
            if selected_modules and e.name not in selected_modules:
                continue
            mods.append(_parse_single_blob(blob, e.name))

    mods.sort(key=lambda m: _horizon_module_sort_key(m.name))
    return mods, npdm_bytes, npdm_info


def _extract_nca_via_nstool(
    nca_path: Path,
    nstool_bin: str,
    keys_path: Path | None,
    tik_path: Path | None,
    basenca_path: Path | None,
    tmp_dir: Path,
) -> Path:
    expanded = str(Path(nstool_bin).expanduser())
    exe = shutil.which(expanded) or (expanded if Path(expanded).is_file() else None)
    if not exe:
        raise ValueError(
            f"could not find nstool binary '{nstool_bin}'. "
            f"Install from {NSTOOL_FORK_URL} or pass --nstool /path/to/nstool."
        )
    exefs_dir = tmp_dir / "exefs"
    exefs_dir.mkdir(parents=True, exist_ok=True)
    cmd = [exe, "-t", "nca", "-x", "/0/", str(exefs_dir)]
    if keys_path is not None:
        cmd += ["-k", str(keys_path)]
    if tik_path is not None:
        cmd += ["--tik", str(tik_path)]
    if basenca_path is not None:
        cmd += ["--basenca", str(basenca_path)]
    cmd.append(str(nca_path))
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"nstool failed ({res.returncode}): {(res.stderr or res.stdout).strip()}")
    return exefs_dir


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nx_prep.py",
        description="Pack Nintendo Switch ExeFS / NSO0 / NRO0 / KIP1 / NCA inputs into NXEXE v2.",
    )
    p.add_argument("input", type=Path, help="ExeFS dir, raw ExeFS PFS0/HFS0, NSO0/NRO0/KIP1, or .nca/.nsp/.nsz/.xci")
    p.add_argument("-o", "--out", help="Output .nxexe file (or directory with --extract-only)")
    p.add_argument("--info", action="store_true", help="Inspect input without writing files")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    p.add_argument("--extract-only", action="store_true", help="Write decompressed flat module images")
    p.add_argument("-m", "--module", action="append", default=[], help="Restrict to named ExeFS module(s)")
    p.add_argument("--arch", choices=("auto", "aarch64", "aarch32"), default="auto", help="Override architecture")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0, help="Override base virtual address")
    p.add_argument("--map", type=Path, action="append", default=[], help="Optional symbol map file(s)")
    p.add_argument("--nstool", default="nstool", help=f"Path to nstool ({NSTOOL_FORK_URL}) for .nca extraction")
    p.add_argument("--keys", type=Path, help="Path to Switch prod.keys (passed to --nstool)")
    p.add_argument("--tik", type=Path, help="Path to title ticket .tik (passed to --nstool)")
    p.add_argument("--basenca", type=Path, help="Base Program NCA for patch/update NCAs (passed to --nstool)")
    p.add_argument("-f", "--force", action="store_true", help="Overwrite existing output files")
    return p


def _run(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inp: Path = args.input.expanduser().resolve()
    if not inp.exists():
        raise FileNotFoundError(f"input does not exist: {inp}")

    low_ext = inp.suffix.lower()
    if low_ext in (".nsp", ".nsz", ".xci"):
        msg = (
            f"{inp.name} is an outer Switch {low_ext.upper()} package.\n"
            f"Extract with redthing1/nstool ({NSTOOL_FORK_URL}, includes NSZ support):\n"
        )
        if low_ext == ".nsz":
            msg += (
                f"  nstool -k prod.keys -t nsz -x ./out \"{inp}\"\n"
                f"  nstool -k prod.keys -t nca -x /0/ ./exefs ./out/<program>.nca\n"
            )
        elif low_ext == ".nsp":
            msg += (
                f"  nstool -k prod.keys -t nsp -x ./out \"{inp}\"\n"
                f"  nstool -k prod.keys -t nca -x /0/ ./exefs ./out/<program>.nca\n"
            )
        else:
            msg += (
                f"  nstool -k prod.keys -t xci -x ./out \"{inp}\"\n"
                f"  nstool -k prod.keys -t nca -x /0/ ./exefs ./out/secure/<program>.nca\n"
            )
        msg += "  python3 tools/nx_prep.py ./exefs -o title.nxexe"
        if args.info:
            if args.json:
                print(json.dumps({"container": low_ext.lstrip("."), "input": str(inp), "nstool": NSTOOL_FORK_URL}, indent=2))
            else:
                print(msg)
            return 0
        raise ValueError(msg)

    selected = set(args.module) if args.module else None
    mods: list[ParsedNxModule] = []
    npdm_bytes: bytes | None = None
    npdm_info: NpdmInfo | None = None

    with tempfile.TemporaryDirectory(prefix="nx_prep_") as td:
        if inp.is_dir():
            mods, npdm_bytes, npdm_info = _collect_exefs_dir(inp, selected)
        elif low_ext == ".nca":
            exefs_dir = _extract_nca_via_nstool(
                inp,
                args.nstool,
                args.keys.expanduser().resolve() if args.keys else None,
                args.tik.expanduser().resolve() if args.tik else None,
                args.basenca.expanduser().resolve() if args.basenca else None,
                Path(td),
            )
            mods, npdm_bytes, npdm_info = _collect_exefs_dir(exefs_dir, selected)
        else:
            head = _read_magic_head(inp)
            if head[:4] in (b"PFS0", b"HFS0"):
                mods, npdm_bytes, npdm_info = _collect_pfs0_exefs(inp, selected)
            else:
                mods = [_parse_single_blob(inp.read_bytes(), inp.stem)]

    if not mods:
        raise ValueError(f"no Switch executable modules (NSO0/NRO0/KIP1) found in {inp}")

    if args.arch == "aarch64":
        is_aarch32 = False
    elif args.arch == "aarch32":
        is_aarch32 = True
    elif npdm_info is not None:
        is_aarch32 = not npdm_info.is_64bit
    else:
        main_mod = next((m for m in mods if m.name.lower() == "main"), None)
        is_aarch32 = main_mod.is_aarch32 if main_mod is not None else any(m.is_aarch32 for m in mods)

    info = {
        "input": str(inp),
        "arch": "aarch32" if is_aarch32 else "aarch64",
        "npdm": (
            {
                "title_name": npdm_info.title_name,
                "program_id": f"0x{npdm_info.program_id:016x}",
                "is_64bit": npdm_info.is_64bit,
                "sac_count": len(npdm_info.sac_services),
                "svc_count": len(npdm_info.allowed_svcs),
            }
            if npdm_info
            else None
        ),
        "modules": [
            {
                "name": m.name,
                "kind": {1: "NSO0", 2: "NRO0", 3: "KIP1"}[m.kind],
                "flat_size": len(m.flat),
                "text": {"off": m.text_off, "size": m.text_size},
                "rodata": {"off": m.rodata_off, "size": m.rodata_size},
                "data": {"off": m.data_off, "size": m.data_size},
                "bss": {"off": m.bss_off, "size": m.bss_size},
                "build_id": m.build_id.hex() if any(m.build_id) else None,
            }
            for m in mods
        ],
    }

    if args.info:
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print(f"Switch {info['arch']} | {len(mods)} module(s)")
            if npdm_info:
                print(f"  NPDM: {npdm_info.title_name} | ProgramID 0x{npdm_info.program_id:016x} | "
                      f"SACs={len(npdm_info.sac_services)} SVCs={len(npdm_info.allowed_svcs)}")
            for m in mods:
                print(f"  - {m.name:12s} flat={len(m.flat):,}B text=0x{m.text_size:x} "
                      f"ro=0x{m.rodata_size:x} data=0x{m.data_size:x} bss=0x{m.bss_size:x}")
        return 0

    if args.extract_only:
        out_dir = Path(args.out).expanduser().resolve() if args.out else inp.parent / f"{inp.stem}_nx"
        out_dir.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for idx, m in enumerate(mods):
            dest = out_dir / f"{_safe_leaf_name(m.name, f'module_{idx}')}.bin"
            if dest.exists() and not args.force:
                raise FileExistsError(f"refusing to overwrite {dest} (pass --force)")
            dest.write_bytes(m.flat)
            written.append(str(dest))
        if npdm_bytes:
            dest = out_dir / "main.npdm"
            if dest.exists() and not args.force:
                raise FileExistsError(f"refusing to overwrite {dest} (pass --force)")
            dest.write_bytes(npdm_bytes)
            written.append(str(dest))
        if args.json:
            print(json.dumps({"written": written, "info": info}, indent=2))
        else:
            for w in written:
                print(f"[extracted] {w}")
        return 0

    raw_out = args.out or ""
    out_path = Path(args.out).expanduser().resolve() if args.out else inp.parent / f"{inp.stem}.nxexe"
    if raw_out.endswith(("/", "\\")) or out_path.is_dir():
        out_path = out_path / f"{inp.stem}.nxexe"
    if out_path.exists() and not args.force:
        raise FileExistsError(f"refusing to overwrite {out_path} (pass --force)")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    bundle_mods: list[NxBundleModule] = []
    for m in mods:
        mflags = (1 if is_aarch32 else 0) | (2 if m.flag_aligned_header else 0)
        bundle_mods.append(
            NxBundleModule(
                kind=m.kind,
                name=m.name,
                payload=m.flat,
                base_addr=0,
                text_off=m.text_off,
                text_size=m.text_size,
                rodata_off=m.rodata_off,
                rodata_size=m.rodata_size,
                data_off=m.data_off,
                data_size=m.data_size,
                bss_off=m.bss_off,
                bss_size=m.bss_size,
                mod0_off=m.mod0_off,
                flags=mflags,
                build_id=m.build_id,
            )
        )
    if npdm_bytes:
        bundle_mods.append(NxBundleModule(kind=KIND_NPDM, name="main.npdm", payload=npdm_bytes))

    symbols: list[NxBundleSymbol] = []
    for mp in args.map:
        symbols.extend(parse_nx_symbol_map(mp.expanduser().resolve().read_text(encoding="utf-8", errors="ignore")))

    blob = build_nxexe_v2(
        modules=bundle_mods,
        is_aarch32=is_aarch32,
        explicit_arch=args.arch != "auto",
        base_addr=args.base,
        symbols=symbols,
    )
    out_path.write_bytes(blob)

    if args.json:
        print(json.dumps({"output": str(out_path), "size": len(blob), "info": info}, indent=2))
    else:
        print(f"[nxexe] {out_path} ({len(blob):,} bytes, {len(mods)} executable module(s), {info['arch']})")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except (ValueError, RuntimeError, OSError, struct.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Selectively extract ready-to-open PS2 EE ELFs, IOP IRX modules, and VU overlays."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gameroms.formats.ps2.prepare import (
    extract_romdir,
    extract_vu_overlays_from_elf,
    parse_boot2_path,
)
from gameroms.formats.ps3.iso import IsoImage

_ROMDIR_META = {"RESET", "ROMDIR", "EXTINFO"}


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "overlay"


def _write_file(path: Path, data: bytes, force: bool, protected: set[Path]) -> None:
    resolved = path.resolve()
    if resolved in protected:
        raise ValueError(f"refusing to overwrite input: {path}")
    if path.exists() and not force:
        raise ValueError(f"output already exists (use --force to overwrite): {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _unpack_ioprp(img_bytes: bytes, out_dir: Path, force: bool, protected: set[Path]) -> list[Path]:
    written: list[Path] = []
    for entry in extract_romdir(img_bytes):
        if entry.size == 0 or entry.name.upper() in _ROMDIR_META:
            continue
        if not entry.data.startswith(b"\x7fELF"):
            continue
        dest = out_dir / f"{_safe_filename(entry.name)}.irx"
        _write_file(dest, entry.data, force, protected)
        written.append(dest)
    return written


def _extract_vu(elf_bytes: bytes, out_dir: Path, force: bool, protected: set[Path]) -> list[Path]:
    written: list[Path] = []
    for idx, (name, blob) in enumerate(extract_vu_overlays_from_elf(elf_bytes)):
        dest = out_dir / f"{idx:02d}_{_safe_filename(name)}.ps2vu"
        _write_file(dest, blob, force, protected)
        written.append(dest)
    return written


def _unique_dest(base_dir: Path, rel_path: str, seen_names: set[str]) -> Path:
    rel = Path(rel_path)
    key = rel.name.casefold()
    if key not in seen_names:
        seen_names.add(key)
        return base_dir / rel.name
    return base_dir / rel


def _prepare_iso(
    iso_path: Path, out_dir: Path, *, want_iop: bool, want_vu: bool, force: bool
) -> dict[str, list[Path]]:
    protected = {iso_path.resolve()}
    out: dict[str, list[Path]] = {"ee": [], "irx": [], "ioprp": [], "vu": []}
    with iso_path.open("rb") as fh:
        img = IsoImage(fh)
        cnf_entry = img.entries.get("system.cnf")
        if cnf_entry is None:
            raise ValueError("SYSTEM.CNF not found in ISO")
        boot_rel = parse_boot2_path(img.read_file(cnf_entry).decode("ascii", errors="replace"))
        if not boot_rel:
            raise ValueError("BOOT2 entry missing in SYSTEM.CNF")
        ee_entry = img.entries.get(boot_rel.casefold())
        if ee_entry is None:
            raise ValueError(f"main executable '{boot_rel}' from SYSTEM.CNF not found in ISO")
        ee_bytes = img.read_file(ee_entry)
        ee_dest = out_dir / Path(ee_entry.path).name
        _write_file(ee_dest, ee_bytes, force, protected)
        out["ee"].append(ee_dest)

        if want_vu:
            out["vu"].extend(_extract_vu(ee_bytes, out_dir / "vu", force, protected))

        if want_iop:
            seen_irx: set[str] = set()
            for key in sorted(img.entries):
                entry = img.entries[key]
                name_low = Path(entry.path).name.casefold()
                if name_low.endswith(".irx"):
                    dest = _unique_dest(out_dir / "irx", entry.path, seen_irx)
                    _write_file(dest, img.read_file(entry), force, protected)
                    out["irx"].append(dest)
                elif name_low.startswith("ioprp") and name_low.endswith(".img"):
                    stem = Path(entry.path).stem
                    out["ioprp"].extend(
                        _unpack_ioprp(img.read_file(entry), out_dir / "ioprp" / stem, force, protected)
                    )
    return out


def _prepare_dir(
    root: Path, out_dir: Path, *, want_iop: bool, want_vu: bool, force: bool
) -> dict[str, list[Path]]:
    files = {p.relative_to(root).as_posix().casefold(): p for p in root.rglob("*") if p.is_file()}
    protected = {p.resolve() for p in files.values()}
    out: dict[str, list[Path]] = {"ee": [], "irx": [], "ioprp": [], "vu": []}

    cnf_path = files.get("system.cnf")
    if cnf_path is None:
        raise ValueError("SYSTEM.CNF not found in directory")
    boot_rel = parse_boot2_path(cnf_path.read_text(encoding="ascii", errors="replace"))
    if not boot_rel:
        raise ValueError("BOOT2 entry missing in SYSTEM.CNF")
    ee_path = files.get(boot_rel.casefold())
    if ee_path is None:
        raise ValueError(f"main executable '{boot_rel}' from SYSTEM.CNF not found in directory")
    ee_bytes = ee_path.read_bytes()
    ee_dest = out_dir / ee_path.name
    _write_file(ee_dest, ee_bytes, force, protected)
    out["ee"].append(ee_dest)

    if want_vu:
        out["vu"].extend(_extract_vu(ee_bytes, out_dir / "vu", force, protected))

    if want_iop:
        seen_irx: set[str] = set()
        for key in sorted(files):
            path = files[key]
            name_low = path.name.casefold()
            if name_low.endswith(".irx"):
                dest = _unique_dest(out_dir / "irx", path.relative_to(root).as_posix(), seen_irx)
                _write_file(dest, path.read_bytes(), force, protected)
                out["irx"].append(dest)
            elif name_low.startswith("ioprp") and name_low.endswith(".img"):
                out["ioprp"].extend(_unpack_ioprp(path.read_bytes(), out_dir / "ioprp" / path.stem, force, protected))
    return out


def prepare_ps2(
    input_path: Path, out_dir: Path, *, want_iop: bool = False, want_vu: bool = False, force: bool = False
) -> dict[str, list[Path]]:
    if input_path.is_dir():
        return _prepare_dir(input_path, out_dir, want_iop=want_iop, want_vu=want_vu, force=force)
    if not input_path.is_file():
        raise ValueError(f"input not found: {input_path}")

    protected = {input_path.resolve()}
    if input_path.suffix.casefold() == ".iso":
        return _prepare_iso(input_path, out_dir, want_iop=want_iop, want_vu=want_vu, force=force)

    blob = input_path.read_bytes()
    if blob.startswith(b"\x7fELF"):
        return {"ee": [], "irx": [], "ioprp": [], "vu": _extract_vu(blob, out_dir, force, protected)}
    if extract_romdir(blob):
        return {"ee": [], "irx": [], "ioprp": _unpack_ioprp(blob, out_dir, force, protected), "vu": []}
    raise ValueError(f"unsupported PS2 input (expected .iso, disc directory, EE ELF, or IOPRP*.IMG): {input_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="PS2 ISO, extracted disc directory, EE ELF, or IOPRP*.IMG")
    parser.add_argument("-o", "--output", type=Path, required=True, help="output directory")
    parser.add_argument("--iop", action="store_true", help="also extract .irx modules and unpack IOPRP*.IMG")
    parser.add_argument("--vu", action="store_true", help="also extract DVP VU overlays as .ps2vu containers")
    parser.add_argument("--all", action="store_true", help="extract EE ELF, IOP modules, and VU overlays")
    parser.add_argument("-f", "--force", action="store_true", help="overwrite existing files in output directory")
    args = parser.parse_args(argv)

    try:
        result = prepare_ps2(
            args.input,
            args.output,
            want_iop=args.iop or args.all,
            want_vu=args.vu or args.all,
            force=args.force,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"ps2_prep: {error}\n")

    for p in result["ee"]:
        print(f"[ee]    {p} ({p.stat().st_size:,} bytes)")
    if result["irx"]:
        print(f"[irx]   {len(result['irx'])} modules -> {args.output / 'irx'}")
    if result["ioprp"]:
        target = args.output / "ioprp" if result["ee"] else args.output
        print(f"[ioprp] {len(result['ioprp'])} modules -> {target}")
    if result["vu"]:
        target = args.output / "vu" if result["ee"] else args.output
        print(f"[vu]    {len(result['vu'])} overlays -> {target}")
    if not any(result.values()):
        print("nothing extracted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
